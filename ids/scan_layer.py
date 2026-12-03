#!/usr/bin/env python3
"""scan_layer.py - source-level alerting on top of the Layer-2 model.

Turns per-flow model scores into ONE alert per source per day, and adds a
behavioural scan detector that a per-flow model cannot provide (single-packet
probes carry no flow statistics).

Rules (tuned on 2026-11-28, validated on held-out 2026-11-29):
  model    : some flow of the source has model score >= nn_threshold
  scan_1h  : >= p_hour distinct dst ports within one hour window,
             with >= f1_min of that window's flows having <= 2 fwd packets
  scan_day : >= p_day distinct dst ports within the day, same packet condition
Internal/protected hosts are excluded as alert sources in this version.
Allowlisted sources are kept in the output, marked suppressed=True.
'severity' is a display priority heuristic, not an evaluated quantity.
"""
import argparse, ipaddress, json, os, sys
import numpy as np, pandas as pd

_DEFAULT_INTERNAL = [x.strip() for x in os.environ.get("IDS_INTERNAL_NETS", "203.0.113.10/32").split(",") if x.strip()]
_DEFAULT_ALLOWLIST = [x.strip() for x in os.environ.get("IDS_ALLOWLIST_NETS", "").split(",") if x.strip()]
DEFAULTS = dict(nn_threshold=0.0431, p_hour=15, p_day=20, f1_min=0.5, window="1h",
                internal=_DEFAULT_INTERNAL, allowlist=_DEFAULT_ALLOWLIST)
SSH_PORTS = {22, 2222, 2299}

def _nets(xs): return [ipaddress.ip_network(x, strict=False) for x in xs]
def _in(ip, nets):
    try: a = ipaddress.ip_address(ip)
    except ValueError: return False
    return any(a in n for n in nets)

def source_alerts(flows, nn, cfg=None):
    c = {**DEFAULTS, **(cfg or {})}
    internal, allow = _nets(c["internal"]), _nets(c["allowlist"])
    t = pd.to_datetime(flows["Timestamp"], format="mixed", dayfirst=True, errors="coerce")
    d = pd.DataFrame({"src": flows["Src IP"].astype(str).to_numpy(),
                      "port": pd.to_numeric(flows["Dst Port"], errors="coerce").to_numpy(),
                      "t": t.to_numpy(),
                      "small": (pd.to_numeric(flows["Total Fwd Packet"], errors="coerce") <= 2).to_numpy(),
                      "nn": np.asarray(nn, dtype=float)}).dropna(subset=["t"])
    is_int = {s: _in(s, internal) for s in d["src"].unique()}
    d = d[~d["src"].map(is_int)].copy()
    d["day"] = d["t"].dt.floor("1D"); d["w"] = d["t"].dt.floor(c["window"])
    hr = d.groupby(["src","day","w"]).agg(np_=("port","nunique"), f1=("small","mean")).reset_index()
    hr = hr[hr.f1 >= c["f1_min"]].groupby(["src","day"])["np_"].max().rename("max_ports_hour")
    grp = d.groupby(["src","day"])
    g = grp.agg(flows=("nn","size"), n_ports=("port","nunique"), f1=("small","mean"),
                nn_max=("nn","max"), first_seen=("t","min"), last_seen=("t","max"))
    g = g.join(hr).join(grp["port"].agg(lambda x: x.value_counts().index[0]).rename("top_port")) \
         .join(grp["port"].agg(lambda x: x.value_counts(normalize=True).iloc[0]).rename("top_share"))
    g["max_ports_hour"] = g["max_ports_hour"].fillna(0).astype(int)
    r_model = g.nn_max >= c["nn_threshold"]
    r_hour = g.max_ports_hour >= c["p_hour"]
    r_day = (g.n_ports >= c["p_day"]) & (g.f1 >= c["f1_min"])
    keep = r_model | r_hour | r_day
    g = g[keep].copy()
    g["reasons"] = [",".join(n for n, f in (("model", a), ("scan_1h", b), ("scan_day", e)) if f)
                    for a, b, e in zip(r_model[keep], r_hour[keep], r_day[keep])]
    def _type(r):
        if "scan" in r.reasons: return "port_scan"
        if r.top_share >= 0.9 and int(r.top_port) in SSH_PORTS: return "ssh_bruteforce_suspected"
        return f"model_alert_port_{int(r.top_port)}"
    g["alert_type"] = [_type(r) for r in g.itertuples()]
    g["severity"] = np.where((g.nn_max >= 0.5) | (g.n_ports >= 100), "high", "medium")
    g = g.reset_index()
    g["suppressed"] = [_in(s, allow) for s in g["src"]]
    cols = ["day","src","alert_type","severity","reasons","nn_max","flows","n_ports",
            "max_ports_hour","top_port","top_share","first_seen","last_seen","suppressed"]
    return g[cols].sort_values(["severity","nn_max","n_ports"], ascending=[True, False, False]).reset_index(drop=True)

def main():
    ap = argparse.ArgumentParser(description="source-level alerts for Layer 2")
    ap.add_argument("--scored", help="parquet with flows + 'nn' column")
    ap.add_argument("--flows", nargs="*", help="CICFlowMeter csv / csv.gz files")
    ap.add_argument("--bundle", help="model bundle dir (needed with --flows)")
    ap.add_argument("--config", help="json overriding DEFAULTS")
    ap.add_argument("--out", default="alerts.csv")
    a = ap.parse_args()
    cfg = json.load(open(a.config)) if a.config else {}
    if a.scored:
        df = pd.read_parquet(a.scored); nn = df["nn"].to_numpy()
    else:
        df = pd.concat([pd.read_csv(f, low_memory=False) for f in a.flows], ignore_index=True)
        sys.path.insert(0, a.bundle); import ids_runtime as R
        rt = R.IDSRuntime(a.bundle); nn = rt.score(rt.prepare(df), progress=False)["nn_mean"].to_numpy()
    al = source_alerts(df, nn, cfg); al.to_csv(a.out, index=False)
    print(f"{len(df):,} flows -> {len(al):,} source alerts ({int(al.suppressed.sum())} suppressed) -> {a.out}")
    print(al["alert_type"].value_counts().to_string())

if __name__ == "__main__":
    main()
