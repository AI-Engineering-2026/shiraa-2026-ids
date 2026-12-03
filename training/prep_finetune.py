r"""Phase 1 of fine-tuning: prepare server-1 flows into model space (read-only on frozen results).
Processes server benign + our attack sessions through the DEPLOYED runtime (same preprocessing as training,
verified by golden parity), splits benign into train vs a held-out TEST day, labels attacks by target port,
and saves compact arrays for the fine-tune notebook. Nothing here trains or touches the frozen model.

Run on your PC:
    python training/prep_finetune.py
"""
import os, sys, glob, json, re
from pathlib import Path
import numpy as np, pandas as pd

_DATA_DIR = Path(os.environ.get("CIC_DATA_DIR", "./data"))
BUNDLE = Path(os.environ.get("IDS_V1_BUNDLE_DIR", str(_DATA_DIR / "deploy/final_model_v1/bundle")))
FLOWS  = Path(os.environ.get("IDS_FINETUNE_FLOWS_DIR", str(_DATA_DIR / "deploy/server1_flows")))
OUT    = Path(os.environ.get("IDS_FINETUNE_OUT_DIR", str(_DATA_DIR / "deploy/finetune_data"))); OUT.mkdir(parents=True, exist_ok=True)
sys.path.insert(0, str(BUNDLE)); sys.dont_write_bytecode = True
import ids_runtime as R

rt = R.IDSRuntime(BUNDLE)
ATTACKER = os.environ.get("IDS_LAB_ATTACKER_IP", "203.0.113.50")                       # NAT gateway: ONLY its flows to our target ports are attacks
TARGET_PORTS = {2299: "ssh_bruteforce", 8899: "web_attack", 8898: "dos"}
# attack-hour files (server UTC): run1 -> 2130 on 24th; run2 -> 1930+2030 on 25th
ATTACK_FILES = {"cap_20261124_2130", "cap_20261125_1930", "cap_20261125_2030"}
HELDOUT_DAY = "20261128"                       # last full day -> held-out TEST, never in fine-tune training

def file_tag(p): return re.sub(r"\.csv\.gz$", "", Path(p).name)      # cap_YYYYMMDD_HHMM
def file_day(p): return file_tag(p).split("_")[1][:8]

def load_concat(paths):
    fr = []
    for p in paths:
        d = pd.read_csv(p, low_memory=False); d.columns = [c.strip() for c in d.columns]
        d["_file"] = file_tag(p); fr.append(d)
    return pd.concat(fr, ignore_index=True)

def process(df, tag):
    """df -> compact model-space arrays in INPUT row order, plus seg (history start, relative)."""
    p = rt.prepare(df)                                   # X,Q,seg,order in MODEL order
    inv = np.empty(len(p), np.int64); inv[p.order] = np.arange(len(p))
    X = np.asarray(p.X)[inv]                             # back to input order
    Q = np.asarray(p.Q)[inv]
    seg_rel = (np.arange(len(p)) - p.seg)[inv]           # how many flows of history available (same segment)
    print(f"  [{tag}] {len(df):,} flows -> X{X.shape} dtype {X.dtype}")
    return X.astype(np.float16), Q.astype(np.float16), seg_rel.astype(np.int32)

# ---------------------------------------------------------------- benign
allf = sorted(glob.glob(str(FLOWS / "*.csv.gz")))
benign_files = [p for p in allf if file_tag(p) not in ATTACK_FILES]
print(f"benign files: {len(benign_files)} (excluded {len(allf)-len(benign_files)} attack-hour files)")
bdf = load_concat(benign_files)
# drop any flow that still matches the attack signature (safety; attacker IP also carries legit traffic)
dport = pd.to_numeric(bdf["Dst Port"], errors="coerce")
sig = (bdf["Src IP"].astype(str) == ATTACKER) & (dport.isin(TARGET_PORTS))
print(f"  dropping {int(sig.sum())} residual attack-signature flows from benign")
bdf = bdf[~sig].reset_index(drop=True)
bXh, bQh, bseg = process(bdf, "benign")
day = bdf["_file"].str.split("_").str[1].str[:8].to_numpy()
is_test = day == HELDOUT_DAY
# segment context must stay within one capture file -> cap seg_rel at position within file is already handled by prepare's day segmentation
np.savez_compressed(OUT / "benign.npz", X=bXh, Q=bQh, seg=bseg, is_test=is_test,
                    src_port=pd.to_numeric(bdf["Src Port"], errors="coerce").fillna(-1).astype(np.int32).to_numpy(),
                    dst_port=dport.fillna(-1).astype(np.int32).to_numpy())
print(f"benign saved: train {int((~is_test).sum()):,} | held-out test(day {HELDOUT_DAY}) {int(is_test.sum()):,}")

# ---------------------------------------------------------------- attacks
atk_files = [p for p in allf if file_tag(p) in ATTACK_FILES]
adf = load_concat(atk_files)
adport = pd.to_numeric(adf["Dst Port"], errors="coerce")
asip = adf["Src IP"].astype(str)
lab = np.array(["BENIGN"] * len(adf), dtype=object)
for port, name in TARGET_PORTS.items():
    lab[(asip == ATTACKER) & (adport == port)] = name
# portscan: attacker, single forward packet, to a port not one of ours
fwd = pd.to_numeric(adf.get("Total Fwd Packet", pd.Series([np.nan]*len(adf))), errors="coerce")
scan = (asip == ATTACKER) & (~adport.isin(TARGET_PORTS)) & (fwd <= 2) & (lab == "BENIGN")
lab[scan.to_numpy()] = "portscan"
keep = lab != "BENIGN"
print(f"attack flows labelled: {dict(pd.Series(lab[keep]).value_counts())}")
aXh, aQh, aseg = process(adf, "attack")
np.savez_compressed(OUT / "attacks.npz", X=aXh[keep], Q=aQh[keep], seg=aseg[keep],
                    label=lab[keep].astype(str))
print(f"attacks saved: {int(keep.sum()):,} attack flows")

# ---------------------------------------------------------------- manifest + quick score sanity
import hashlib
man = {"benign_train": int((~is_test).sum()), "benign_test_day": HELDOUT_DAY, "benign_test": int(is_test.sum()),
       "attacks": {k: int(v) for k, v in pd.Series(lab[keep]).value_counts().items()},
       "feature_count": len(rt.feat), "W_L": rt.W_L, "runtime_sha256": hashlib.sha256((BUNDLE/"ids_runtime.py").read_bytes()).hexdigest()[:16]}
(OUT / "prep_manifest.json").write_text(json.dumps(man, indent=1), encoding="utf-8")
print("\nmanifest:", json.dumps(man, indent=1))
print(f"\nDONE. Prepared data in {OUT}")
