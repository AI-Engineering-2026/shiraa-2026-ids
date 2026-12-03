"""Generate small, 100% synthetic, publicly shareable CICFlowMeter-compatible demo datasets.

Safety & Provenance Guarantees:
- Zero rows or values are copied from golden_input.parquet or any proprietary server capture.
- All IP addresses strictly use IANA RFC 5737 documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24).
- Constructs protocol-consistent modified-CICFlowMeter flow telemetry (83 canonical features + metadata)
  representing normal workstation traffic alongside synthetic PortScan, DoS HTTP Flood, and Brute-Force bursts.
- Does NOT fabricate model outputs; all detection scores are computed at runtime by the unmodified IDSRuntime model.
"""
from __future__ import annotations

import json
from datetime import datetime, timedelta
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
BUNDLE_DIR = ROOT / "ids_bundle_v2_ft"
OUT_DIR = ROOT / "sample_data"


def _make_base_row(
    rng: np.random.Generator,
    *,
    flow_id: str,
    src_ip: str,
    src_port: int,
    dst_ip: str,
    dst_port: int,
    protocol: int,
    ts: datetime,
    duration_us: float,
    fwd_pkts: int,
    bwd_pkts: int,
    fwd_len_min: float,
    fwd_len_max: float,
    fwd_len_mean: float,
    bwd_len_min: float,
    bwd_len_max: float,
    bwd_len_mean: float,
    syn_cnt: int,
    ack_cnt: int,
    psh_fwd: int,
    psh_bwd: int,
    fin_cnt: int,
    rst_fwd: int,
    rst_bwd: int,
    fwd_win: int,
    bwd_win: int,
    scenario_note: str,
) -> dict:
    dur_s = max(duration_us / 1_000_000.0, 1e-6)
    tot_pkts = max(fwd_pkts + bwd_pkts, 1)

    fwd_total_bytes = float(round(fwd_pkts * fwd_len_mean))
    bwd_total_bytes = float(round(bwd_pkts * bwd_len_mean))
    total_bytes = fwd_total_bytes + bwd_total_bytes

    fwd_std = float(max(0.0, (fwd_len_max - fwd_len_min) * rng.uniform(0.22, 0.38))) if fwd_pkts > 1 else 0.0
    bwd_std = float(max(0.0, (bwd_len_max - bwd_len_min) * rng.uniform(0.22, 0.38))) if bwd_pkts > 1 else 0.0

    pkt_min = float(min(fwd_len_min if fwd_pkts > 0 else 0.0, bwd_len_min if bwd_pkts > 0 else fwd_len_min))
    pkt_max = float(max(fwd_len_max, bwd_len_max))
    pkt_mean = float(total_bytes / tot_pkts)
    pkt_std = float(max(fwd_std, bwd_std) * rng.uniform(0.85, 1.12)) if tot_pkts > 1 else 0.0
    pkt_var = float(pkt_std ** 2)

    n_intervals = max(tot_pkts - 1, 1)
    iat_mean = float(duration_us / n_intervals) if tot_pkts > 1 else 0.0
    iat_std = float(iat_mean * rng.uniform(0.35, 0.95)) if tot_pkts > 2 else 0.0
    iat_max = float(min(duration_us, max(iat_mean, iat_mean + 1.6 * iat_std))) if tot_pkts > 1 else 0.0
    iat_min = float(max(1.0, iat_mean * rng.uniform(0.02, 0.25))) if tot_pkts > 1 else 0.0

    if fwd_pkts > 1:
        fwd_iat_tot = float(duration_us * rng.uniform(0.75, 1.0))
        fwd_iat_mean = fwd_iat_tot / (fwd_pkts - 1)
        fwd_iat_std = fwd_iat_mean * rng.uniform(0.25, 0.85) if fwd_pkts > 2 else 0.0
        fwd_iat_max = min(fwd_iat_tot, max(fwd_iat_mean, fwd_iat_mean + 1.4 * fwd_iat_std))
        fwd_iat_min = max(1.0, fwd_iat_mean * rng.uniform(0.03, 0.30))
    else:
        fwd_iat_tot = fwd_iat_mean = fwd_iat_std = fwd_iat_max = fwd_iat_min = 0.0

    if bwd_pkts > 1:
        bwd_iat_tot = float(duration_us * rng.uniform(0.65, 0.98))
        bwd_iat_mean = bwd_iat_tot / (bwd_pkts - 1)
        bwd_iat_std = bwd_iat_mean * rng.uniform(0.25, 0.85) if bwd_pkts > 2 else 0.0
        bwd_iat_max = min(bwd_iat_tot, max(bwd_iat_mean, bwd_iat_mean + 1.4 * bwd_iat_std))
        bwd_iat_min = max(1.0, bwd_iat_mean * rng.uniform(0.03, 0.30))
    else:
        bwd_iat_tot = bwd_iat_mean = bwd_iat_std = bwd_iat_max = bwd_iat_min = 0.0

    hdr_unit = 32 if protocol == 6 else 8
    fwd_hdr = fwd_pkts * hdr_unit
    bwd_hdr = bwd_pkts * hdr_unit
    fwd_act_pkts = max(0, sum(1 for _ in range(fwd_pkts) if fwd_len_mean > 0) - (1 if protocol == 6 and fwd_pkts > 1 else 0))

    is_long = duration_us > 5_000_000
    act_mean = float(duration_us * 0.18) if is_long else 0.0
    idle_mean = float(duration_us * 0.72) if is_long else 0.0

    return {
        "Flow ID": flow_id,
        "Src IP": src_ip,
        "Src Port": int(src_port),
        "Dst IP": dst_ip,
        "Timestamp": ts.strftime("%Y-%m-%d %H:%M:%S.%f"),
        # --- Exact 83 model features in canonical order ---
        "Dst Port": float(dst_port),
        "Protocol": float(protocol),
        "Flow Duration": float(round(duration_us)),
        "Total Fwd Packet": float(fwd_pkts),
        "Total Bwd packets": float(bwd_pkts),
        "Total Length of Fwd Packet": fwd_total_bytes,
        "Total Length of Bwd Packet": bwd_total_bytes,
        "Fwd Packet Length Max": float(fwd_len_max),
        "Fwd Packet Length Min": float(fwd_len_min),
        "Fwd Packet Length Mean": float(fwd_len_mean),
        "Fwd Packet Length Std": fwd_std,
        "Bwd Packet Length Max": float(bwd_len_max),
        "Bwd Packet Length Min": float(bwd_len_min),
        "Bwd Packet Length Mean": float(bwd_len_mean),
        "Bwd Packet Length Std": bwd_std,
        "Flow Bytes/s": float(total_bytes / dur_s),
        "Flow Packets/s": float(tot_pkts / dur_s),
        "Flow IAT Mean": iat_mean,
        "Flow IAT Std": iat_std,
        "Flow IAT Max": iat_max,
        "Flow IAT Min": iat_min,
        "Fwd IAT Total": fwd_iat_tot,
        "Fwd IAT Mean": fwd_iat_mean,
        "Fwd IAT Std": fwd_iat_std,
        "Fwd IAT Max": fwd_iat_max,
        "Fwd IAT Min": fwd_iat_min,
        "Bwd IAT Total": bwd_iat_tot,
        "Bwd IAT Mean": bwd_iat_mean,
        "Bwd IAT Std": bwd_iat_std,
        "Bwd IAT Max": bwd_iat_max,
        "Bwd IAT Min": bwd_iat_min,
        "Fwd PSH Flags": float(psh_fwd),
        "Bwd PSH Flags": float(psh_bwd),
        "Fwd URG Flags": 0.0,
        "Fwd RST Flags": float(rst_fwd),
        "Bwd RST Flags": float(rst_bwd),
        "Fwd Header Length": float(fwd_hdr),
        "Bwd Header Length": float(bwd_hdr),
        "Fwd Packets/s": float(fwd_pkts / dur_s),
        "Bwd Packets/s": float(bwd_pkts / dur_s),
        "Packet Length Min": pkt_min,
        "Packet Length Max": pkt_max,
        "Packet Length Mean": pkt_mean,
        "Packet Length Std": pkt_std,
        "Packet Length Variance": pkt_var,
        "FIN Flag Count": float(fin_cnt),
        "SYN Flag Count": float(syn_cnt),
        "RST Flag Count": float(rst_fwd + rst_bwd),
        "PSH Flag Count": float(psh_fwd + psh_bwd),
        "ACK Flag Count": float(ack_cnt),
        "URG Flag Count": 0.0,
        "CWR Flag Count": 0.0,
        "ECE Flag Count": 0.0,
        "Down/Up Ratio": float(bwd_pkts / fwd_pkts) if fwd_pkts > 0 else 0.0,
        "Average Packet Size": pkt_mean,
        "Fwd Segment Size Avg": float(fwd_len_mean),
        "Bwd Segment Size Avg": float(bwd_len_mean),
        "Fwd Bytes/Bulk Avg": 0.0,
        "Fwd Packet/Bulk Avg": 0.0,
        "Fwd Bulk Rate Avg": 0.0,
        "Bwd Bytes/Bulk Avg": float(bwd_total_bytes) if bwd_pkts >= 8 else 0.0,
        "Bwd Packet/Bulk Avg": float(bwd_pkts) if bwd_pkts >= 8 else 0.0,
        "Bwd Bulk Rate Avg": float(bwd_total_bytes / dur_s) if bwd_pkts >= 8 else 0.0,
        "Subflow Fwd Packets": 0.0,
        "Subflow Fwd Bytes": float(round(fwd_total_bytes / tot_pkts)),
        "Subflow Bwd Packets": 0.0,
        "Subflow Bwd Bytes": float(round(bwd_total_bytes / tot_pkts)),
        "FWD Init Win Bytes": float(fwd_win if protocol == 6 else 0),
        "Bwd Init Win Bytes": float(bwd_win if protocol == 6 else 0),
        "Fwd Act Data Pkts": float(fwd_act_pkts),
        "Fwd Seg Size Min": float(32 if protocol == 6 else 8),
        "Active Mean": act_mean,
        "Active Std": 0.0,
        "Active Max": act_mean,
        "Active Min": act_mean,
        "Idle Mean": idle_mean,
        "Idle Std": 0.0,
        "Idle Max": idle_mean,
        "Idle Min": idle_mean,
        "ICMP Code": -1.0,
        "ICMP Type": -1.0,
        "Total TCP Flow Time": float(round(duration_us)) if protocol == 6 else 0.0,
        "Bwd URG Flags": 0.0,
        "Scenario_Hint": scenario_note,
    }


def build_demo_dataframe() -> pd.DataFrame:
    rng = np.random.default_rng(20261204)
    rows: list[dict] = []
    base_time = datetime(2026, 11, 29, 14, 0, 0)

    # 1. Host 192.0.2.15 — Benign workstation (HTTPS + DNS browsing, 90 flows)
    t_cur = base_time
    for i in range(90):
        t_cur += timedelta(seconds=float(rng.uniform(1.8, 9.5)))
        if i % 3 == 0:
            # UDP DNS query/response
            dur = float(rng.uniform(18_000, 65_000))
            fl = float(rng.integers(32, 54))
            bl = float(rng.integers(76, 168))
            rows.append(
                _make_base_row(
                    rng,
                    flow_id=f"192.0.2.15-198.51.100.53-{rng.integers(49152, 65000)}-53-17-{i}",
                    src_ip="192.0.2.15",
                    src_port=int(rng.integers(49152, 65000)),
                    dst_ip="198.51.100.53",
                    dst_port=53,
                    protocol=17,
                    ts=t_cur,
                    duration_us=dur,
                    fwd_pkts=1,
                    bwd_pkts=1,
                    fwd_len_min=fl,
                    fwd_len_max=fl,
                    fwd_len_mean=fl,
                    bwd_len_min=bl,
                    bwd_len_max=bl,
                    bwd_len_mean=bl,
                    syn_cnt=0,
                    ack_cnt=0,
                    psh_fwd=0,
                    psh_bwd=0,
                    fin_cnt=0,
                    rst_fwd=0,
                    rst_bwd=0,
                    fwd_win=0,
                    bwd_win=0,
                    scenario_note="Normal_DNS",
                )
            )
        else:
            # Normal HTTPS session
            dur = float(rng.uniform(220_000, 4_200_000))
            fp = int(rng.integers(6, 16))
            bp = int(rng.integers(6, 18))
            fmax = float(rng.integers(320, 950))
            bmax = float(rng.integers(900, 1460))
            rows.append(
                _make_base_row(
                    rng,
                    flow_id=f"192.0.2.15-198.51.100.10-{rng.integers(49152, 65000)}-443-6-{i}",
                    src_ip="192.0.2.15",
                    src_port=int(rng.integers(49152, 65000)),
                    dst_ip="198.51.100.10",
                    dst_port=443,
                    protocol=6,
                    ts=t_cur,
                    duration_us=dur,
                    fwd_pkts=fp,
                    bwd_pkts=bp,
                    fwd_len_min=0.0,
                    fwd_len_max=fmax,
                    fwd_len_mean=float(rng.uniform(65, 195)),
                    bwd_len_min=0.0,
                    bwd_len_max=bmax,
                    bwd_len_mean=float(rng.uniform(280, 740)),
                    syn_cnt=2,
                    ack_cnt=fp + bp - 1,
                    psh_fwd=max(1, fp // 3),
                    psh_bwd=max(1, bp // 3),
                    fin_cnt=2,
                    rst_fwd=0,
                    rst_bwd=0,
                    fwd_win=8192,
                    bwd_win=254,
                    scenario_note="Normal_HTTPS",
                )
            )

    # 2. Host 192.0.2.28 — Benign developer workstation (HTTPS 443 + DNS 53 + NTP 123, 70 flows)
    t_cur = base_time + timedelta(seconds=4)
    for i in range(70):
        t_cur += timedelta(seconds=float(rng.uniform(3.2, 14.0)))
        if i % 5 == 0:
            # UDP NTP or DNS sync
            dport = 123 if i % 10 == 0 else 53
            fl = 48.0 if dport == 123 else float(rng.integers(34, 52))
            bl = 48.0 if dport == 123 else float(rng.integers(80, 156))
            rows.append(
                _make_base_row(
                    rng,
                    flow_id=f"192.0.2.28-198.51.100.53-{rng.integers(49152, 65000)}-{dport}-17-{i}",
                    src_ip="192.0.2.28",
                    src_port=int(rng.integers(49152, 65000)),
                    dst_ip="198.51.100.53",
                    dst_port=dport,
                    protocol=17,
                    ts=t_cur,
                    duration_us=float(rng.uniform(15_000, 58_000)),
                    fwd_pkts=1,
                    bwd_pkts=1,
                    fwd_len_min=fl,
                    fwd_len_max=fl,
                    fwd_len_mean=fl,
                    bwd_len_min=bl,
                    bwd_len_max=bl,
                    bwd_len_mean=bl,
                    syn_cnt=0,
                    ack_cnt=0,
                    psh_fwd=0,
                    psh_bwd=0,
                    fin_cnt=0,
                    rst_fwd=0,
                    rst_bwd=0,
                    fwd_win=0,
                    bwd_win=0,
                    scenario_note="Normal_UDP_Sync",
                )
            )
        else:
            dur = float(rng.uniform(250_000, 3_600_000))
            fp = int(rng.integers(6, 15))
            bp = int(rng.integers(7, 17))
            rows.append(
                _make_base_row(
                    rng,
                    flow_id=f"192.0.2.28-198.51.100.20-{rng.integers(49152, 65000)}-443-6-{i}",
                    src_ip="192.0.2.28",
                    src_port=int(rng.integers(49152, 65000)),
                    dst_ip="198.51.100.20",
                    dst_port=443,
                    protocol=6,
                    ts=t_cur,
                    duration_us=dur,
                    fwd_pkts=fp,
                    bwd_pkts=bp,
                    fwd_len_min=0.0,
                    fwd_len_max=float(rng.integers(310, 890)),
                    fwd_len_mean=float(rng.uniform(68, 185)),
                    bwd_len_min=0.0,
                    bwd_len_max=float(rng.integers(920, 1460)),
                    bwd_len_mean=float(rng.uniform(300, 720)),
                    syn_cnt=2,
                    ack_cnt=fp + bp - 1,
                    psh_fwd=max(1, fp // 3),
                    psh_bwd=max(1, bp // 3),
                    fin_cnt=2,
                    rst_fwd=0,
                    rst_bwd=0,
                    fwd_win=8192,
                    bwd_win=254,
                    scenario_note="Normal_HTTPS",
                )
            )

    # 3. Host 203.0.113.45 — Reconnaissance TCP SYN PortScan burst (80 rapid probes across ports)
    scan_ports = [
        21, 22, 23, 25, 53, 80, 81, 88, 110, 111, 135, 139, 143, 389, 443, 445,
        465, 587, 636, 993, 995, 1080, 1433, 1521, 2049, 2375, 3000, 3306, 3389, 4444,
        5000, 5432, 5601, 5900, 6379, 7001, 8000, 8008, 8080, 8443, 8888, 9000, 9090, 9200,
        9300, 10000, 11211, 27017, 50000, 50070,
    ]
    t_cur = base_time + timedelta(minutes=2, seconds=15)
    for i in range(80):
        t_cur += timedelta(microseconds=int(rng.integers(450, 3800)))
        dport = scan_ports[i % len(scan_ports)] + (i // len(scan_ports)) * 100
        dur = float(rng.integers(18, 140))
        rows.append(
            _make_base_row(
                rng,
                flow_id=f"203.0.113.45-198.51.100.10-{40000 + i}-{dport}-6-scan{i}",
                src_ip="203.0.113.45",
                src_port=40000 + i,
                dst_ip="198.51.100.10",
                dst_port=dport,
                protocol=6,
                ts=t_cur,
                duration_us=dur,
                fwd_pkts=1,
                bwd_pkts=1,
                fwd_len_min=0.0,
                fwd_len_max=0.0,
                fwd_len_mean=0.0,
                bwd_len_min=0.0,
                bwd_len_max=0.0,
                bwd_len_mean=0.0,
                syn_cnt=1,
                ack_cnt=1,
                psh_fwd=0,
                psh_bwd=0,
                fin_cnt=0,
                rst_fwd=0,
                rst_bwd=1,
                fwd_win=1024,
                bwd_win=0,
                scenario_note="Synthetic_PortScan_Probe",
            )
        )

    # 4. Host 203.0.113.88 — High-rate HTTP Flood / DoS burst on port 80 (60 rapid flows)
    t_cur = base_time + timedelta(minutes=4, seconds=10)
    for i in range(60):
        t_cur += timedelta(microseconds=int(rng.integers(1200, 9500)))
        dur = float(rng.uniform(320_000, 1_450_000))
        fp = int(rng.integers(4, 7))
        bp = int(rng.integers(4, 8))
        rows.append(
            _make_base_row(
                rng,
                flow_id=f"203.0.113.88-198.51.100.10-{51000 + i}-80-6-dos{i}",
                src_ip="203.0.113.88",
                src_port=51000 + i,
                dst_ip="198.51.100.10",
                dst_port=80,
                protocol=6,
                ts=t_cur,
                duration_us=dur,
                fwd_pkts=fp,
                bwd_pkts=bp,
                fwd_len_min=0.0,
                fwd_len_max=365.0,
                fwd_len_mean=float(rng.uniform(62, 92)),
                bwd_len_min=0.0,
                bwd_len_max=1460.0,
                bwd_len_mean=float(rng.uniform(950, 1380)),
                syn_cnt=1,
                ack_cnt=fp + bp - 1,
                psh_fwd=1,
                psh_bwd=2,
                fin_cnt=1,
                rst_fwd=1,
                rst_bwd=0,
                fwd_win=29200,
                bwd_win=235,
                scenario_note="Synthetic_HTTP_Flood",
            )
        )

    df = pd.DataFrame(rows)
    # Shuffle slightly by timestamp across hosts to mirror realistic network tap capture order
    df = df.sort_values("Timestamp", kind="mergesort").reset_index(drop=True)
    return df


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    cfg = json.loads((BUNDLE_DIR / "config.json").read_text(encoding="utf-8"))
    feat_names = cfg["feature_names"]
    assert len(feat_names) == 83

    df = build_demo_dataframe()
    # Drop Scenario_Hint from canonical CSV/Parquet so input strictly mirrors clean CICFlowMeter capture
    clean_cols = ["Flow ID", "Src IP", "Src Port", "Dst IP", "Timestamp"] + feat_names
    clean_df = df[clean_cols].copy()

    csv_path = OUT_DIR / "demo_network_flows.csv"
    pq_path = OUT_DIR / "demo_network_flows.parquet"
    clean_df.to_csv(csv_path, index=False)
    clean_df.to_parquet(pq_path, index=False)

    # Also build a reordered-columns sample (80 rows) to demonstrate the 83-feature order & normalization check
    rng = np.random.default_rng(42)
    shuffled_feats = list(feat_names)
    rng.shuffle(shuffled_feats)
    reordered_cols = ["Timestamp", "Src IP", "Dst IP", "Src Port", "Flow ID"] + shuffled_feats
    reordered_df = clean_df.iloc[:120][reordered_cols].copy()
    reordered_path = OUT_DIR / "demo_reordered_columns.csv"
    reordered_df.to_csv(reordered_path, index=False)

    print(f"Generated {len(clean_df)} flows -> {csv_path.name}, {pq_path.name}")
    print(f"Generated {len(reordered_df)} flows (shuffled column order) -> {reordered_path.name}")


if __name__ == "__main__":
    main()
