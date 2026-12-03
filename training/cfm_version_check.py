"""Which CICFlowMeter commit made the improved CIC CSVs?  Read-only fingerprints on the Layer-1 parquet (raw values).
Run:  python training/cfm_version_check.py"""
import os
import re
from pathlib import Path
import numpy as np
import pyarrow.parquet as pq

L1 = Path(os.environ.get("CIC_DATA_DIR", "./data")) / "layer1_forward"
norm = lambda c: re.sub(r"[\s_/\-]+", "", str(c).strip().lower())
WANT = ["Protocol", "Flow Duration", "Total Fwd Packet", "Total Bwd packets", "Subflow Fwd Packets", "Subflow Fwd Bytes",
        "Subflow Bwd Packets", "Fwd Bytes/Bulk Avg", "Fwd Packet/Bulk Avg", "Fwd Bulk Rate Avg", "Bwd Bulk Rate Avg",
        "Flow Bytes/s", "Flow Packets/s", "Flow IAT Mean", "Bwd Init Win Bytes", "Total TCP Flow Time"]
days = [sorted(L1.glob("2017/*.parquet"))[1], sorted(L1.glob("2018/*.parquet"))[3]]
for f in days:
    pf = pq.ParquetFile(f)
    names = {norm(c): c for c in pf.schema_arrow.names}
    cols = [names[norm(w)] for w in WANT if norm(w) in names]
    miss = [w for w in WANT if norm(w) not in names]
    b = next(pf.iter_batches(columns=cols, batch_size=2_000_000)).to_pandas()
    b.columns = [next(w for w in WANT if norm(w) == norm(c)) for c in b.columns]
    print(f"\n===== {f.parent.name}/{f.name}: {len(b):,} rows (missing columns: {miss})")
    nonint = lambda s: float(((s.dropna() % 1) != 0).mean())
    for c in ["Subflow Fwd Packets", "Subflow Fwd Bytes", "Fwd Bytes/Bulk Avg", "Fwd Packet/Bulk Avg", "Fwd Bulk Rate Avg", "Bwd Bulk Rate Avg"]:
        if c in b:
            s = b[c]; print(f"{c:22s} non-integer share {nonint(s):.4f} | zero share {(s == 0).mean():.4f} | median {s.median():.4g} | max {s.max():.4g}")
    tot = b["Total Fwd Packet"]; sub = b["Subflow Fwd Packets"]; m = tot >= 10
    print(f"Subflow Fwd Packets / Total Fwd Packet (flows with >= 10 fwd packets): median {(sub[m] / tot[m]).median():.4f}")
    one = (b["Total Fwd Packet"] + b["Total Bwd packets"]) == 1
    zero = b["Flow Duration"] == 0
    print(f"zero-duration flows {int(zero.sum()):,}: Flow Bytes/s == -1: {int((b.loc[zero, 'Flow Bytes/s'] == -1).sum()):,}, "
          f"NaN/inf: {int(b.loc[zero, 'Flow Bytes/s'].isna().sum()):,}")
    print(f"single-packet flows {int(one.sum()):,}: Flow IAT Mean NaN {int(b.loc[one, 'Flow IAT Mean'].isna().sum()):,}, "
          f"== 0 {int((b.loc[one, 'Flow IAT Mean'] == 0).sum()):,}")
    print("Protocol values:", sorted(b["Protocol"].dropna().unique().astype(int).tolist()))
