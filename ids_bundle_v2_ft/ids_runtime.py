"""ids_runtime: score CICFlowMeter flows with the exported NN (TCN + Patch Transformer + gated fusion) and B2 (LightGBM).

The preprocessing reproduces the training path exactly (checked bit-for-bit by `selftest` against golden files):
  flows of one host and one segment (host + day) ordered by flow END time (timestamp + Flow Duration in microseconds)
  -> gap to the host's previous flow (seconds) -> Q = [log1p(gap), first-flow flag]
  -> features: float32 -> sign(x)*log1p(|x|) -> (v - fit_mean)/fit_std -> clip(-8, 8) -> float16 (NaN = missing)
  -> second-stage normalisation (v - fold_mu)/fold_sd_effective
  -> 128-flow causal window ending at each flow (padding before the host's first flow of the segment)
NN score = sigmoid(logit) per seed and their mean.  B2 score = LightGBM probability per seed and their mean.

Usage:
  python ids_runtime.py selftest  BUNDLE_DIR
  python ids_runtime.py score     BUNDLE_DIR flows.csv [more.csv ...] --out scores.parquet [--dayfirst] [--models nn,b2]
  python ids_runtime.py calibrate BUNDLE_DIR benign_scores.parquet --out server_thresholds.json
  python ids_runtime.py alarms    BUNDLE_DIR scores.parquet --profile server --budget 0.001 [--thresholds server_thresholds.json]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd

ID_KEYS = {"src ip": ("src ip", "source ip", "srcip", "entity"), "timestamp": ("timestamp",),
           "flow duration": ("flow duration",)}


def norm_key(c):
    """header normalisation: lower case, no spaces/underscores/slashes (CICFlowMeter versions differ in spelling)"""
    return re.sub(r"[\s_/\-]+", "", str(c).strip().lower())


def slog(a):
    return np.sign(a) * np.log1p(np.abs(a))


# ----------------------------------------------------------------------------------------------- windows / features
def build_batch(Xa, Qa, t, sg, mu, sd, W_L):
    """Identical to the training build_batch (no augmentation, no missing-data test levels)."""
    offs = np.arange(-W_L + 1, 1)
    idx = t[:, None] + offs[None, :]
    valid = idx >= sg[:, None]
    idx = np.where(valid, idx, t[:, None])
    x = Xa[idx].astype(np.float32)
    x = (x - mu) / sd
    q = Qa[idx].astype(np.float32)
    nan = np.isnan(x)
    miss = nan.mean(-1, keepdims=True, dtype=np.float32)
    x[nan] = 0.0
    x[~valid] = 0.0; q[~valid] = 0.0; miss[~valid] = 0.0
    pad = (~valid)[..., None].astype(np.float32)
    return np.concatenate([x, q, miss, pad], axis=-1)


def lgb_features_from_batch(xb, F_IN, W_S, W_L):
    """Identical to the training lgb_features (B2 input)."""
    parts = [xb[:, -1, :F_IN]]
    v = 1.0 - xb[..., -1:]
    for L in (W_S, W_L):
        xs, vs = xb[:, -L:, :F_IN], v[:, -L:]
        n = vs.sum(1).clip(min=1)
        parts += [(xs * vs).sum(1) / n, np.where(vs > 0, xs, -9.0).max(1), vs.sum(1) / L]
    return np.concatenate(parts, 1).astype(np.float32)


# ----------------------------------------------------------------------------------------------- torch model (fallback backend)
def make_torch_model(n_in, W_S, W_M, W_L, PATCH, n_fam, d=128):
    """Verbatim copy of the training QualityAwareDetector (only window sizes passed in)."""
    import torch
    import torch.nn as nn
    import torch.nn.functional as Fnn

    class CausalBlock(nn.Module):
        def __init__(self, c, dilation, k=3, drop=0.1):
            super().__init__()
            self.pad = (k - 1) * dilation
            self.c1 = nn.Conv1d(c, c, k, dilation=dilation)
            self.c2 = nn.Conv1d(c, c, k, dilation=dilation)
            self.n1, self.n2 = nn.LayerNorm(c), nn.LayerNorm(c)
            self.drop = nn.Dropout(drop)

        def _conv(self, conv, norm, h):
            h = conv(Fnn.pad(h, (self.pad, 0)))
            return self.drop(Fnn.gelu(norm(h.transpose(1, 2)).transpose(1, 2)))

        def forward(self, h):
            return h + self._conv(self.c2, self.n2, self._conv(self.c1, self.n1, h))

    class QualityAwareDetector(nn.Module):
        def __init__(self):
            super().__init__()
            self.tcn_in = nn.Conv1d(n_in, d, 1)
            self.tcn = nn.Sequential(*[CausalBlock(d, 2 ** i) for i in range(5)])
            self.short_proj = nn.Linear(2 * d, d)
            self.n_patch = W_L // PATCH
            self.patch = nn.Linear(PATCH * n_in, d)
            self.pos = nn.Parameter(torch.zeros(1, self.n_patch, d))
            enc = nn.TransformerEncoderLayer(d, 4, 2 * d, dropout=0.1, batch_first=True, norm_first=True)
            self.trf = nn.TransformerEncoder(enc, 2, enable_nested_tensor=False)
            self.long_proj = nn.Linear(2 * d, d)
            self.q_mlp = nn.Sequential(nn.Linear(8, 32), nn.GELU(), nn.Linear(32, 32))
            self.gate = nn.Linear(2 * d + 32, d)
            self.head = nn.Sequential(nn.Linear(d + 32, d), nn.GELU(), nn.Dropout(0.1))
            self.bin = nn.Linear(d, 1)
            self.fam = nn.Linear(d, n_fam)

        @staticmethod
        def quality(x):
            pad, miss, gap, first = x[..., -1], x[..., -2], x[..., -4], x[..., -3]
            val = 1 - pad
            nval = val.sum(1).clamp(min=1)
            return torch.stack([
                pad[:, -W_S:].mean(1), pad[:, -W_M:].mean(1), pad.mean(1),
                (miss * val).sum(1) / nval, miss[:, -1],
                (gap * val).sum(1) / nval, (gap * val).amax(1) / 10,
                first[:, -1]], 1)

        def forward(self, x, return_gate=False):
            q = self.q_mlp(self.quality(x))
            h = self.tcn(self.tcn_in(x[:, -W_M:].transpose(1, 2))).transpose(1, 2)
            val_s = (1 - x[:, -W_S:, -1:])
            short_mean = (h[:, -W_S:] * val_s).sum(1) / val_s.sum(1).clamp(min=1)
            h_s = self.short_proj(torch.cat([h[:, -1], short_mean], 1))
            B = x.shape[0]
            p = x.reshape(B, self.n_patch, PATCH * x.shape[-1])
            empty = x[..., -1].reshape(B, self.n_patch, PATCH).amin(2) > 0.5
            tok = self.trf(self.patch(p) + self.pos, src_key_padding_mask=empty)
            keep = (~empty).float().unsqueeze(-1)
            h_l = self.long_proj(torch.cat([tok[:, -1], (tok * keep).sum(1) / keep.sum(1).clamp(min=1)], 1))
            g = torch.sigmoid(self.gate(torch.cat([h_s, h_l, q], 1)))
            h_f = self.head(torch.cat([g * h_s + (1 - g) * h_l, q], 1))
            out = (self.bin(h_f).squeeze(1), self.fam(h_f))
            return (*out, g.mean(1)) if return_gate else out

    return QualityAwareDetector()


# ----------------------------------------------------------------------------------------------- runtime
class Prepared:
    """Flows in model order.  `order[i]` = input row of model row i."""

    def __init__(self, X, Q, seg, order, entity, segment_day, t_end):
        self.X, self.Q, self.seg, self.order = X, Q, seg, order
        self.entity, self.segment_day, self.t_end = entity, segment_day, t_end

    def __len__(self):
        return len(self.order)


class IDSRuntime:
    def __init__(self, bundle_dir, backend="auto", providers=None, threads=None):
        self.dir = Path(bundle_dir)
        self.cfg = json.loads((self.dir / "config.json").read_text(encoding="utf-8"))
        c = self.cfg
        self.feat = c["feature_names"]
        self.fit_mean = np.asarray(c["fit_mean"], dtype=np.float32)
        self.fit_std = np.asarray(c["fit_std"], dtype=np.float32)
        self.mu = np.asarray(c["fold_mu"], dtype=np.float32)
        self.sd = np.asarray(c["fold_sd_effective"], dtype=np.float32)
        self.clip = float(c["clip"])
        self.W_S, self.W_M, self.W_L, self.PATCH = c["W_S"], c["W_M"], c["W_L"], c["PATCH"]
        self.F_IN = len(self.feat) + 3
        self.N_IN = len(self.feat) + 4
        assert c["n_in"] == self.N_IN, "config n_in does not match the feature list"
        self.backend_req, self.providers, self.threads = backend, providers, threads
        self._nn = self._b2 = None
        self.backend = None

    # ---------------- preprocessing
    def map_columns(self, df, allow_missing=False):
        keys = {}
        for col in df.columns:
            keys.setdefault(norm_key(col), col)
        out, missing = {}, []
        for f in self.feat:
            col = keys.get(norm_key(f))
            if col is None:
                missing.append(f)
            out[f] = col
        ids = {}
        for k, alts in ID_KEYS.items():
            col = next((keys[norm_key(a)] for a in alts if norm_key(a) in keys), None)
            if col is None:
                raise KeyError(f"required column '{k}' not found in input")
            ids[k] = col
        if missing and not allow_missing:
            raise KeyError(f"{len(missing)} model features missing from input (first: {missing[:8]}). "
                           "Use the same modified CICFlowMeter as the training data, or allow_missing=True (treated as missing values).")
        return out, ids, missing

    def prepare(self, df, segment_day=None, dayfirst=False, allow_missing=False):
        """df: CICFlowMeter rows (any order).  segment_day: column name or array with the day/segment of each row;
        default = calendar date of the flow start timestamp (training segments were host + day file)."""
        cols, ids, missing = self.map_columns(df, allow_missing)
        n = len(df)
        ts = pd.to_datetime(df[ids["timestamp"]], errors="coerce", format="mixed", dayfirst=dayfirst)
        if ts.isna().any():
            raise ValueError(f"{int(ts.isna().sum())} rows with an unparseable timestamp")
        dur = pd.to_numeric(df[ids["flow duration"]], errors="coerce").astype("float32")
        dur = dur.fillna(0).clip(lower=0)
        t_end = ts + pd.to_timedelta(dur, unit="us")
        ent = df[ids["src ip"]].astype(str).to_numpy()
        if segment_day is None:
            sday = ts.dt.strftime("%Y-%m-%d").to_numpy()
        elif isinstance(segment_day, str):
            sday = df[segment_day].astype(str).to_numpy()
        else:
            sday = np.asarray(segment_day).astype(str)
        key = pd.DataFrame({"d": sday, "e": ent, "t": t_end.to_numpy()})
        order = key.sort_values(["d", "e", "t"], kind="mergesort").index.to_numpy()
        d_o, e_o, t_o = sday[order], ent[order], t_end.to_numpy()[order]
        new = np.r_[True, (d_o[1:] != d_o[:-1]) | (e_o[1:] != e_o[:-1])]
        dt = np.full(n, -1.0, dtype=np.float32)
        if n > 1:
            gap = (t_o[1:] - t_o[:-1]) / np.timedelta64(1, "s")
            dt[1:] = np.where(new[1:], -1.0, gap).astype(np.float32)
        Q = np.empty((n, 2), dtype=np.float16)
        Q[:, 0] = np.log1p(np.clip(dt, 0, None)).astype(np.float16)
        Q[:, 1] = (dt < 0).astype(np.float16)
        seg = np.maximum.accumulate(np.where(new, np.arange(n), 0)).astype(np.int64)
        raw = np.full((n, len(self.feat)), np.nan, dtype=np.float32)
        for j, f in enumerate(self.feat):
            if cols[f] is not None:
                raw[:, j] = pd.to_numeric(df[cols[f]], errors="coerce").astype("float32").to_numpy()
        raw = raw[order]
        raw[~np.isfinite(raw)] = np.nan
        with np.errstate(invalid="ignore", divide="ignore"):
            z = (slog(raw) - self.fit_mean) / self.fit_std
            X = np.clip(z, -self.clip, self.clip).astype(np.float16)
        p = Prepared(X, Q, seg, order, e_o, d_o, t_o)
        p.missing_features = missing
        return p

    def batches(self, p, bs=2048):
        for i in range(0, len(p), bs):
            t = np.arange(i, min(i + bs, len(p)))
            yield t, build_batch(p.X, p.Q, t, p.seg[t], self.mu, self.sd, self.W_L)

    # ---------------- models
    def _load_nn(self):
        if self._nn is not None:
            return
        nc = self.cfg["nn"]
        want = self.backend_req
        if want in ("auto", "onnx") and nc.get("onnx") and (self.dir / nc["onnx"]).exists():
            try:
                import onnxruntime as ort
                so = ort.SessionOptions()
                if self.threads:
                    so.intra_op_num_threads = int(self.threads)
                prov = self.providers or ["CPUExecutionProvider"]
                self._nn = ort.InferenceSession(str(self.dir / nc["onnx"]), so, providers=prov)
                self.backend = "onnx:" + ",".join(self._nn.get_providers())
                return
            except ImportError:
                if want == "onnx":
                    raise
        import torch
        if self.threads:
            torch.set_num_threads(int(self.threads))
        dev = "cuda" if (self.providers == ["cuda"] and torch.cuda.is_available()) else "cpu"
        models = []
        for f in nc["torch_state"]:
            m = make_torch_model(self.N_IN, self.W_S, self.W_M, self.W_L, self.PATCH, len(self.cfg["families"]))
            m.load_state_dict(torch.load(self.dir / f, map_location=dev, weights_only=True))
            models.append(m.to(dev).eval())
        self._nn, self._dev = models, dev
        self.backend = f"torch:{dev}"

    def _nn_scores(self, xb):
        if isinstance(self._nn, list):
            import torch
            with torch.no_grad():
                xt = torch.from_numpy(xb).to(self._dev)
                return np.stack([torch.sigmoid(m(xt)[0].float()).cpu().numpy() for m in self._nn], 1)
        return self._nn.run(["prob_seeds"], {"x": xb})[0]

    def _load_b2(self):
        if self._b2 is None:
            import lightgbm as lgb
            self._b2 = [lgb.Booster(model_file=str(self.dir / f)) for f in self.cfg["b2"]["models"]]

    def score(self, p, models=("nn", "b2"), bs=2048, progress=True):
        """Scores in INPUT row order: DataFrame with nn_s{k}, nn_mean, b2_s{k}, b2_mean."""
        n = len(p)
        out = {}
        if "nn" in models:
            self._load_nn()
            k = len(self.cfg["nn"]["seeds"])
            nn_ = np.empty((n, k), dtype=np.float32)
        if "b2" in models:
            self._load_b2()
            b2_ = np.empty((n, len(self._b2)), dtype=np.float32)
        t0 = time.time()
        for t, xb in self.batches(p, bs):
            if "nn" in models:
                nn_[t] = self._nn_scores(xb)
            if "b2" in models:
                F_ = lgb_features_from_batch(xb, self.F_IN, self.W_S, self.W_L)
                for j, b in enumerate(self._b2):
                    b2_[t, j] = b.predict(F_)
            if progress and (t[-1] + 1) % (bs * 50) < bs:
                print(f"  {t[-1] + 1:,}/{n:,} flows ({time.time() - t0:.0f}s)", file=sys.stderr)
        inv = np.empty(n, dtype=np.int64); inv[p.order] = np.arange(n)
        if "nn" in models:
            for j in range(nn_.shape[1]):
                out[f"nn_s{j}"] = nn_[inv, j]
            out["nn_mean"] = nn_.mean(1)[inv]
        if "b2" in models:
            for j in range(b2_.shape[1]):
                out[f"b2_s{j}"] = b2_[inv, j]
            out["b2_mean"] = b2_.mean(1)[inv]
        return pd.DataFrame(out)

    # ---------------- thresholds
    @staticmethod
    def fpr_threshold(benign_scores, target_fpr):
        """Same tie-safe rule as training: lowest threshold with benign alarm rate <= target (alarm = score >= th)."""
        ben = np.sort(np.asarray(benign_scores, dtype=np.float32))
        allowed = int(np.floor(target_fpr * len(ben)))
        up = lambda v: np.nextafter(np.float32(v), np.float32(np.inf))
        if allowed == 0:
            return float(up(ben[-1]))
        cut = ben[-allowed]
        n_ge = len(ben) - np.searchsorted(ben, cut, side="left")
        return float(cut if n_ge <= allowed else up(cut))

    def thresholds(self, profile, path=None):
        if path:
            return json.loads(Path(path).read_text(encoding="utf-8"))
        return self.cfg["thresholds"][profile]


# ----------------------------------------------------------------------------------------------- self test
def selftest(bundle_dir):
    d = Path(bundle_dir)
    ok_all = True

    def rep(name, ok, detail=""):
        nonlocal ok_all
        ok_all &= bool(ok)
        print(("PASS " if ok else "FAIL ") + name, detail)

    sums = [l.split(None, 1) for l in (d / "BUNDLE_SHA256.txt").read_text().splitlines() if l.strip()]
    bad = [f for h, f in sums if hashlib.sha256((d / f.strip()).read_bytes()).hexdigest() != h]
    rep("bundle files match BUNDLE_SHA256.txt", not bad, bad[:5])
    rt = IDSRuntime(d)
    gi = pd.read_parquet(d / "golden_input.parquet")
    ge = np.load(d / "golden_expected.npz")
    p = rt.prepare(gi, segment_day="segment_day")
    inv = np.empty(len(p), dtype=np.int64); inv[p.order] = np.arange(len(p))
    Xr, Qr = p.X[inv], p.Q[inv]
    same_nan = np.array_equal(np.isnan(Xr), np.isnan(ge["X"]))
    rep("features X bit-identical to the training arrays", same_nan and np.array_equal(Xr.view(np.uint16), ge["X"].view(np.uint16)),
        f"rows {len(Xr):,}")
    rep("Q (gap, first flow) bit-identical to the training arrays", np.array_equal(Qr.view(np.uint16), ge["Q"].view(np.uint16)))
    rep("segments identical to training (same history start)", np.array_equal(inv - p.seg[inv], ge["seg_rel"]))
    s = rt.score(p, progress=False)
    rep(f"NN ({rt.backend}) == bundle reference (max |diff| < 1e-4)",
        np.abs(s.filter(like="nn_s").to_numpy() - ge["nn_ref"]).max() < 1e-4, f"{np.abs(s.filter(like='nn_s').to_numpy() - ge['nn_ref']).max():.2e}")
    d_tr = np.abs(s.filter(like="nn_s").to_numpy() - ge["nn_train_path"]).max()
    rep("NN close to the training-path scores (GPU fp16 autocast there; |diff| < 5e-3)", d_tr < 5e-3, f"{d_tr:.2e}")
    d_b2 = np.abs(s.filter(like="b2_s").to_numpy() - ge["b2_train_path"]).max()
    rep("B2 == training-path scores (|diff| < 1e-6)", d_b2 < 1e-6, f"{d_b2:.2e}")
    print("SELFTEST", "PASSED" if ok_all else "FAILED")
    return ok_all


# ----------------------------------------------------------------------------------------------- CLI
def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("selftest"); a.add_argument("bundle")
    a = sub.add_parser("score"); a.add_argument("bundle"); a.add_argument("csv", nargs="+"); a.add_argument("--out", required=True)
    a.add_argument("--dayfirst", action="store_true"); a.add_argument("--models", default="nn,b2")
    a.add_argument("--allow-missing", action="store_true"); a.add_argument("--threads", type=int)
    a.add_argument("--backend", default="auto")
    a = sub.add_parser("calibrate"); a.add_argument("bundle"); a.add_argument("scores"); a.add_argument("--out", required=True)
    a.add_argument("--budgets", default="0.0001,0.001,0.01")
    a = sub.add_parser("alarms"); a.add_argument("bundle"); a.add_argument("scores"); a.add_argument("--profile", default="server")
    a.add_argument("--budget", default="0.001"); a.add_argument("--thresholds"); a.add_argument("--out")
    args = ap.parse_args(argv)

    if args.cmd == "selftest":
        sys.exit(0 if selftest(args.bundle) else 1)
    rt = IDSRuntime(args.bundle, backend=getattr(args, "backend", "auto"), threads=getattr(args, "threads", None))
    if args.cmd == "score":
        df = pd.concat([pd.read_csv(f, low_memory=False).assign(_source_file=Path(f).name) for f in args.csv], ignore_index=True)
        df.columns = [c.strip() for c in df.columns]
        p = rt.prepare(df, dayfirst=args.dayfirst, allow_missing=args.allow_missing)
        if p.missing_features:
            print("WARNING missing features treated as missing values:", p.missing_features, file=sys.stderr)
        s = rt.score(p, models=tuple(args.models.split(",")))
        keep = [c for c in df.columns if norm_key(c) in {"flowid", "srcip", "srcport", "dstip", "dstport", "protocol", "timestamp",
                                                         "flowduration", "label", "_sourcefile"}]
        res = pd.concat([df[keep].reset_index(drop=True), s], axis=1)
        res["first_flow_of_host"] = p.Q[np.argsort(p.order), 1].astype(bool)
        res.to_parquet(args.out, index=False)
        print(f"scored {len(res):,} flows with {rt.backend or 'b2 only'} -> {args.out}")
    elif args.cmd == "calibrate":
        s = pd.read_parquet(args.scores)
        th = {"source": str(args.scores), "n_benign_flows": int(len(s)), "budgets": {}}
        for b in args.budgets.split(","):
            th["budgets"][b] = {m: rt.fpr_threshold(s[m].to_numpy(), float(b)) for m in ("nn_mean", "b2_mean") if m in s}
        Path(args.out).write_text(json.dumps(th, indent=1), encoding="utf-8")
        print(json.dumps(th, indent=1))
    elif args.cmd == "alarms":
        s = pd.read_parquet(args.scores)
        th = rt.thresholds(args.profile, args.thresholds)["budgets"][args.budget]
        for m, v in th.items():
            if m in s:
                s[f"alarm_{m.split('_')[0]}"] = s[m] >= v
        out = args.out or str(Path(args.scores).with_suffix("")) + f"_alarms_{args.profile}_{args.budget}.parquet"
        s.to_parquet(out, index=False)
        print({c: int(s[c].sum()) for c in s.columns if c.startswith("alarm_")}, "->", out)


if __name__ == "__main__":
    main()
