#!/usr/bin/env python3
"""ids_live.py - near-real-time reference loop for the Layer-2 model (micro-batching).

  tcpdump (classic pcap, rotated every --chunk seconds)
    -> CICFlowMeter 55f60ad (docker image cicflowmeter:cns2022), one closed chunk at a time
    -> ids_runtime model scores; each batch carries the last 128 flows of the same sources
       as history, so scores equal scoring the whole stream at once
    -> scan_layer: one alert per source per day; new/changed alerts appended to alerts.jsonl
A chunk that yields no CSV is rewritten with tcpdump and retried once; if it still fails a
'system' event is written and the pcap is kept in failed/. Nothing fails silently.
--inbox: same pipeline for a remote sensor (ids_sensor.sh uploads closed UTC-named chunks).
Reference/demo implementation: production ingestion belongs to Layer 1.
"""
import argparse, calendar, glob, json, os, shutil, signal, subprocess, sys, time
from datetime import datetime
from pathlib import Path
import numpy as np
import pandas as pd
sys.path.insert(0, str(Path(__file__).resolve().parent))
from scan_layer import source_alerts

# History kept per source = W_L (128): a window needs the 127 previous flows, and the oldest of
# those needs ITS predecessor too, otherwise its gap feature is computed as "first flow of host".
HIST, IMAGE = 128, "cicflowmeter:cns2022"
LITE = ["Src IP", "Dst Port", "Timestamp", "Total Fwd Packet"]


def flow_end(df):
    t = pd.to_datetime(df["Timestamp"], format="mixed", errors="coerce")
    d = pd.to_numeric(df["Flow Duration"], errors="coerce").fillna(0).clip(lower=0)
    return t + pd.to_timedelta(d, unit="us")


class Scorer:
    """Model scores per batch, carrying per-source history across batches."""

    def __init__(self, bundle, bs=2048):
        sys.path.insert(0, bundle)
        import ids_runtime as R
        self.R, self.rt, self.buf, self.bs = R, R.IDSRuntime(bundle), None, bs

    def _nn_new(self, df, k):
        """NN ensemble mean for input rows k.. only. History rows (0..k-1) are used to build
        the windows but are not scored again. Same windows and model as IDSRuntime.score."""
        p = self.rt.prepare(df)
        self.rt._load_nn()
        inv = np.empty(len(p), dtype=np.int64)
        inv[p.order] = np.arange(len(p))              # input row -> model row
        t = np.sort(inv[k:])                          # model rows of the new flows
        out = np.empty(len(t), dtype=np.float32)
        for i in range(0, len(t), self.bs):
            tt = t[i:i + self.bs]
            xb = self.R.build_batch(p.X, p.Q, tt, p.seg[tt], self.rt.mu, self.rt.sd, self.rt.W_L)
            out[i:i + self.bs] = self.rt._nn_scores(xb).mean(1)
        nn = np.empty(len(df) - k, dtype=np.float32)
        nn[p.order[t] - k] = out                      # back to input order of the new rows
        return nn

    def score(self, new):
        new = new.reset_index(drop=True)
        srcs = set(new["Src IP"].astype(str))
        hist = None if self.buf is None else self.buf[self.buf["Src IP"].astype(str).isin(srcs)]
        df = new if hist is None or not len(hist) else pd.concat([hist, new], ignore_index=True)
        k = len(df) - len(new)
        nn = self._nn_new(df, k)
        allr = new if self.buf is None else pd.concat([self.buf, new], ignore_index=True)
        allr = allr.assign(_t=flow_end(allr))
        allr = allr[allr["_t"] >= allr["_t"].max().normalize() - pd.Timedelta(days=1)]
        allr = allr.sort_values("_t", kind="mergesort")
        allr = allr.groupby(allr["Src IP"].astype(str), sort=False).tail(HIST)
        self.buf = allr.drop(columns="_t").reset_index(drop=True)
        return nn


class Alerter:
    """Source-level alerts; writes only new or changed alerts."""

    def __init__(self, cfg, wd):
        self.cfg, self.wd, self.rows, self.state = cfg, wd, None, {}
        self.out = open(wd / "alerts.jsonl", "a", buffering=1)

    def _emit(self, rec):
        self.out.write(json.dumps(rec, default=str, ensure_ascii=False) + "\n")

    def system(self, kind, chunk, detail):
        self._emit(dict(event="system", kind=kind, chunk=chunk, detail=detail[-300:],
                        at=datetime.now().isoformat(timespec="seconds")))
        print(f"[SYSTEM] {kind} {chunk}", flush=True)

    def update(self, new, nn, chunk):
        lite = new[LITE].copy()
        lite["nn"] = nn
        lite["_t"] = pd.to_datetime(lite["Timestamp"], format="mixed", errors="coerce")
        rows = lite if self.rows is None else pd.concat([self.rows, lite], ignore_index=True)
        rows = rows[rows["_t"] >= rows["_t"].max().normalize() - pd.Timedelta(days=1)]
        self.rows = rows
        al = source_alerts(rows, rows["nn"].to_numpy(dtype=float), self.cfg)
        n = 0
        for r in al.to_dict("records"):
            key = (r["src"], str(r["day"]))
            sig = (r["reasons"], r["severity"], r["alert_type"])
            if self.state.get(key) == sig:
                continue
            ev = "new" if key not in self.state else "update"
            self.state[key] = sig
            n += 1
            self._emit(dict(event=ev, chunk=chunk, at=datetime.now().isoformat(timespec="seconds"), **r))
            if not r["suppressed"]:
                print(f"[ALERT {ev}] {r['severity']} {r['alert_type']} src={r['src']} port={r['top_port']} "
                      f"flows={r['flows']} ports={r['n_ports']} nn={r['nn_max']:.3f} ({r['reasons']})",
                      flush=True)
        al.to_csv(self.wd / "alerts_current.csv", index=False)
        return n


def extract(pcap, csvdir):
    out = Path(csvdir) / f"{pcap.name}_Flow.csv"
    r = subprocess.run(["docker", "run", "--rm", "-v", f"{pcap.parent}:/pcap", "-v", f"{csvdir}:/flows",
                        IMAGE, f"/pcap/{pcap.name}", "/flows"], capture_output=True, text=True, timeout=900)
    return (out if out.exists() else None), (r.stdout + r.stderr)


def process(p, wd, sc, al, chunk, utc=False):
    t0 = time.time()
    if p.stat().st_size <= 24:  # header only: no packets in this chunk
        p.unlink()
        return
    csv, log = extract(p, wd / "csv")
    if csv is None:
        fixed = wd / "failed" / f"retry_{p.name}"
        subprocess.run(["tcpdump", "-r", str(p), "-w", str(fixed)], capture_output=True)
        csv, log = extract(fixed, wd / "csv")
        fixed.unlink(missing_ok=True)
        if csv is None:
            al.system("chunk_failed", p.name, log)
            shutil.move(str(p), str(wd / "failed" / p.name))
            return
        al.system("chunk_retried_ok", p.name, "")
    df = pd.read_csv(csv, low_memory=False)
    n = al.update(df, sc.score(df), p.name) if len(df) else 0
    p.unlink()
    try:
        t = datetime.strptime(p.stem.split("live_")[1], "%Y%m%d_%H%M%S")
        start = calendar.timegm(t.timetuple()) if utc else t.timestamp()
        lag = time.time() - (start + chunk)
    except Exception:
        lag = float("nan")
    print(f"[batch] {p.name} flows={len(df)} events={n} proc={time.time() - t0:.1f}s lag={lag:.0f}s",
          flush=True)


def main():
    ap = argparse.ArgumentParser(description="near-real-time Layer-2 loop")
    default_bundle = str(Path(__file__).resolve().parents[1] / "ids_bundle_v2_ft")
    ap.add_argument("--bundle", default=os.environ.get("IDS_BUNDLE_DIR", default_bundle))
    ap.add_argument("--workdir", default=os.environ.get("LIVE_DIR", "/var/lib/ids/live"))
    ap.add_argument("--iface", default=os.environ.get("IDS_IFACE", "eth0"))
    ap.add_argument("--chunk", type=int, default=int(os.environ.get("IDS_CHUNK_SECONDS", "60")))
    ap.add_argument("--config", default=os.environ.get("IDS_LIVE_CONFIG"))
    ap.add_argument("--inbox", action="store_true",
                    help="remote-sensor mode: no local capture; consume complete live_YYYYmmdd_HHMMSS.pcap "
                         "files (UTC names) that the ingest endpoint drops into <workdir>/pcap")
    ap.add_argument("--replay-csv", help="verification: process existing chunk CSVs in name order")
    a = ap.parse_args()
    cfg = json.load(open(a.config)) if a.config else {}
    wd = Path(a.workdir).resolve()
    for s in ("pcap", "csv", "failed"):
        (wd / s).mkdir(parents=True, exist_ok=True)
    sc, al = Scorer(a.bundle), Alerter(cfg, wd)

    if a.replay_csv:
        parts = []
        t_all = time.time()
        for f in sorted(glob.glob(os.path.join(a.replay_csv, "*.csv"))):
            df = pd.read_csv(f, low_memory=False)
            if not len(df):
                continue
            t0 = time.time()
            nn = sc.score(df)
            t1 = time.time()
            al.update(df, nn, Path(f).name)
            print(f"[replay] {Path(f).name[:20]} flows={len(df)} score={t1 - t0:.2f}s "
                  f"alerts={time.time() - t1:.2f}s", flush=True)
            parts.append(pd.DataFrame({"file": Path(f).name, "row": range(len(df)), "nn": nn}))
        pd.concat(parts).to_parquet(wd / "replay_scores.parquet")
        print(f"replay done in {time.time() - t_all:.0f}s")
        return

    if a.inbox:
        def stop_inbox(*_):
            sys.exit(0)
        signal.signal(signal.SIGTERM, stop_inbox)
        signal.signal(signal.SIGINT, stop_inbox)
        print(f"inbox: waiting for sensor uploads in {wd / 'pcap'}", flush=True)
        while True:
            for p in sorted((wd / "pcap").glob("live_*.pcap")):  # ingest renames .part -> .pcap only when complete
                try:
                    process(p, wd, sc, al, a.chunk, utc=True)
                except Exception as e:
                    al.system("batch_error", p.name, repr(e))
                    if p.exists():
                        shutil.move(str(p), str(wd / "failed" / p.name))
            time.sleep(5)

    cap = subprocess.Popen(["tcpdump", "-i", a.iface, "-n", "-s", "0", "-G", str(a.chunk), "-Z", "root",
                            "-w", str(wd / "pcap" / "live_%Y%m%d_%H%M%S.pcap")],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def stop(*_):
        cap.terminate()
        sys.exit(0)

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    print(f"live: capturing {a.iface} every {a.chunk}s -> {wd}", flush=True)
    while True:
        if cap.poll() is not None:
            al.system("capture_stopped", "-", f"tcpdump exit {cap.returncode}")
            sys.exit(1)
        for p in sorted((wd / "pcap").glob("live_*.pcap"))[:-1]:  # newest file is still being written
            try:
                process(p, wd, sc, al, a.chunk)
            except Exception as e:
                al.system("batch_error", p.name, repr(e))
                if p.exists():
                    shutil.move(str(p), str(wd / "failed" / p.name))
        time.sleep(5)


if __name__ == "__main__":
    main()
