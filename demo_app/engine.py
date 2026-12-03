"""Real inference engine wrapper around unmodified ids_bundle_v2_ft/ids_runtime.py.

Strictly enforces:
- Zero modification to ids_runtime.py, model weights, preprocessing constants, or bundle files.
- Zero synthetic/fake detection rates: all scores come directly from IDSRuntime.prepare() & IDSRuntime.score().
- Honest calibration profiles via demo_app/calibration_profiles.json (server2_v2 default for real/uploaded traffic;
  CIC budgets loaded dynamically from bundle config.json and labelled honestly as original v1 calibration).
"""
from __future__ import annotations

import hashlib
import io
import json
import sys
import threading
import time
import uuid
from collections import OrderedDict
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd

ROOT_DIR = Path(__file__).resolve().parents[1]
BUNDLE_DIR = ROOT_DIR / "ids_bundle_v2_ft"
CALIBRATION_PROFILES_PATH = Path(__file__).resolve().parent / "calibration_profiles.json"

if str(BUNDLE_DIR) not in sys.path:
    sys.path.insert(0, str(BUNDLE_DIR))

import ids_runtime as ir  # noqa: E402
from demo_app.validator import validate_flow_dataframe  # noqa: E402


PROTOCOL_NAMES = {1: "ICMP", 6: "TCP", 17: "UDP"}


def verify_bundle_sha256(bundle_dir: Path = BUNDLE_DIR) -> dict[str, Any]:
    """Verify every file listed in BUNDLE_SHA256.txt matches its cryptographic digest."""
    sha_file = bundle_dir / "BUNDLE_SHA256.txt"
    entries = [
        line.split(None, 1)
        for line in sha_file.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    mismatched: list[str] = []
    verified_files: list[dict[str, str]] = []
    for expected_hex, rel_name in entries:
        fname = rel_name.strip()
        fpath = bundle_dir / fname
        if not fpath.exists():
            mismatched.append(f"{fname} (missing)")
            continue
        actual_hex = hashlib.sha256(fpath.read_bytes()).hexdigest()
        if actual_hex != expected_hex:
            mismatched.append(fname)
        else:
            verified_files.append({"file": fname, "sha256_prefix": actual_hex[:12]})
    return {
        "verified": len(mismatched) == 0,
        "file_count": len(entries),
        "mismatched": mismatched,
        "files": verified_files,
    }


def load_calibration_catalog(
    bundle_thresholds: dict[str, Any],
    profiles_path: Path = CALIBRATION_PROFILES_PATH,
) -> dict[str, Any]:
    """Build runtime calibration catalog combining server2_v2 and dynamic bundle CIC v1 thresholds."""
    raw = json.loads(profiles_path.read_text(encoding="utf-8"))
    profiles_out: dict[str, Any] = {}

    for prof_id, pdef in raw.get("profiles", {}).items():
        src = pdef.get("source")
        if src == "static":
            profiles_out[prof_id] = {
                "id": prof_id,
                "kind": "server_calibrated",
                "has_budgets": False,
                "nn_mean": float(pdef["nn_mean"]),
                "b2_mean": float(pdef["b2_mean"]) if pdef.get("b2_mean") is not None else None,
                "b2_calibrated": pdef.get("b2_mean") is not None,
                "label_en": pdef["label_en"],
                "label_ar": pdef["label_ar"],
                "note_en": pdef["note_en"],
                "note_ar": pdef["note_ar"],
                "budgets": {},
            }
        elif src == "bundle":
            bkey = pdef["bundle_key"]
            b_cfg = bundle_thresholds.get(bkey, {})
            budgets_raw = b_cfg.get("budgets", {})
            blabels = pdef.get("budget_labels", {})
            budgets_out: dict[str, Any] = {}
            for bud_key, th in budgets_raw.items():
                bl = blabels.get(bud_key, {})
                budgets_out[bud_key] = {
                    "nn_mean": float(th["nn_mean"]),
                    "b2_mean": float(th["b2_mean"]) if th.get("b2_mean") is not None else None,
                    "label_en": bl.get("label_en", f"CIC {bud_key} (v1 calibration)"),
                    "label_ar": bl.get("label_ar", f"ميزانية CIC {bud_key} (معايرة v1)"),
                }
            profiles_out[prof_id] = {
                "id": prof_id,
                "kind": "cic_v1_legacy",
                "has_budgets": True,
                "n_benign_flows": b_cfg.get("n_benign_flows"),
                "b2_calibrated": True,
                "label_en": pdef["label_en"],
                "label_ar": pdef["label_ar"],
                "note_en": pdef["note_en"],
                "note_ar": pdef["note_ar"],
                "budgets": budgets_out,
            }

    return {
        "default_upload_profile": raw.get("default_upload_profile", "server2_v2"),
        "default_sample_profile": raw.get("default_sample_profile", "cic_2017"),
        "default_sample_budget": raw.get("default_sample_budget", "0.001"),
        "profiles": profiles_out,
    }


class ThreatDetectionEngine:
    """Thread-safe local wrapper around IDSRuntime for Hackathon Demo inference & export."""

    def __init__(self, bundle_dir: Path = BUNDLE_DIR) -> None:
        self.bundle_dir = Path(bundle_dir)
        self.integrity = verify_bundle_sha256(self.bundle_dir)
        if not self.integrity["verified"]:
            raise RuntimeError(
                f"Bundle integrity check failed for: {self.integrity['mismatched']}"
            )
        self.runtime = ir.IDSRuntime(self.bundle_dir, backend="auto")
        # Warm up both model ensembles once at startup so backend string is populated
        self.runtime._load_nn()
        self.runtime._load_b2()
        self.calibration_catalog = load_calibration_catalog(self.runtime.cfg["thresholds"])
        self._lock = threading.Lock()
        self._cache: OrderedDict[str, dict[str, Any]] = OrderedDict()
        self._max_cache = 6

    def resolve_calibration(self, profile: str | None, budget: str | None) -> dict[str, Any]:
        profiles = self.calibration_catalog["profiles"]
        eff_profile = profile if (profile and profile in profiles) else self.calibration_catalog["default_upload_profile"]
        pinfo = profiles[eff_profile]

        if pinfo["has_budgets"]:
            budgets = pinfo["budgets"]
            eff_budget: str | None = budget if (budget and budget in budgets) else "0.001"
            if eff_budget not in budgets:
                eff_budget = next(iter(budgets.keys()))
            b_entry = budgets[eff_budget]
            th_nn = float(b_entry["nn_mean"])
            th_b2: float | None = float(b_entry["b2_mean"]) if b_entry["b2_mean"] is not None else None
            budget_label_en = b_entry["label_en"]
            budget_label_ar = b_entry["label_ar"]
        else:
            eff_budget = None
            th_nn = float(pinfo["nn_mean"])
            th_b2 = float(pinfo["b2_mean"]) if pinfo.get("b2_mean") is not None else None
            budget_label_en = None
            budget_label_ar = None

        return {
            "profile": eff_profile,
            "budget": eff_budget,
            "nn_threshold": th_nn,
            "b2_threshold": th_b2,
            "b2_calibrated": th_b2 is not None,
            "b2_status_en": None if th_b2 is not None else "not calibrated for this network",
            "b2_status_ar": None if th_b2 is not None else "غير معاير لهذه الشبكة",
            "label_en": pinfo["label_en"],
            "label_ar": pinfo["label_ar"],
            "budget_label_en": budget_label_en,
            "budget_label_ar": budget_label_ar,
            "note_en": pinfo["note_en"],
            "note_ar": pinfo["note_ar"],
        }

    def health_info(self) -> dict[str, Any]:
        cfg = self.runtime.cfg
        return {
            "status": "ready",
            "title": "AI-Powered Network Threat Detection Agent",
            "mode": "Hackathon Prototype — Network Flow Detection (File Analysis + 60-s Live Micro-Batches)",
            "bundle_name": cfg["name"],
            "backend": self.runtime.backend,
            "nn_seeds": len(cfg["nn"]["seeds"]),
            "b2_seeds": len(cfg["b2"]["models"]),
            "feature_count": len(self.runtime.feat),
            "feature_names": self.runtime.feat,
            "windows": {
                "short": self.runtime.W_S,
                "medium": self.runtime.W_M,
                "long": self.runtime.W_L,
                "patch": self.runtime.PATCH,
            },
            "thresholds": cfg["thresholds"],
            "calibration_catalog": self.calibration_catalog,
            "bundle_integrity": self.integrity,
        }

    def analyze_dataframe(
        self,
        df: pd.DataFrame,
        *,
        source_name: str,
        profile: str = "server2_v2",
        budget: str | None = "0.001",
        is_synthetic_sample: bool = False,
        dayfirst: bool = False,
        allow_missing: bool = False,
        max_ui_rows: int = 2000,
    ) -> dict[str, Any]:
        df = df.copy()
        df.columns = [str(c).strip() for c in df.columns]

        validation = validate_flow_dataframe(
            df,
            self.runtime.feat,
            dayfirst=dayfirst,
            allow_missing=allow_missing,
        )
        if not validation["valid"]:
            return {
                "ok": False,
                "source_name": source_name,
                "validation": validation,
            }

        effective_dayfirst = bool(validation["data_health"]["used_dayfirst"])
        seg_col = "segment_day" if "segment_day" in df.columns else None

        with self._lock:
            t0 = time.perf_counter()
            prepared = self.runtime.prepare(
                df,
                segment_day=seg_col,
                dayfirst=effective_dayfirst,
                allow_missing=allow_missing,
            )
            t_prep = time.perf_counter()
            scores_df = self.runtime.score(prepared, models=("nn", "b2"), progress=False)
            t_done = time.perf_counter()

        prep_ms = round((t_prep - t0) * 1000.0, 2)
        infer_ms = round((t_done - t_prep) * 1000.0, 2)
        total_ms = round((t_done - t0) * 1000.0, 2)

        calib = self.resolve_calibration(profile, budget)
        th_nn: float = calib["nn_threshold"]
        th_b2: float | None = calib["b2_threshold"]

        # Assemble exportable results DataFrame in original input row order
        keep_norm = {
            "flowid", "srcip", "sourceip", "entity", "srcport",
            "dstip", "dstport", "protocol", "timestamp", "flowduration",
        }
        meta_cols = [c for c in df.columns if ir.norm_key(c) in keep_norm]
        export_df = pd.concat([df[meta_cols].reset_index(drop=True), scores_df], axis=1)

        inv_order = np.argsort(prepared.order)
        export_df["first_flow_of_host"] = prepared.Q[inv_order, 1].astype(bool)
        export_df["alarm_nn"] = export_df["nn_mean"] >= th_nn

        if th_b2 is None:
            # Change 1: when b2_mean threshold is null, B2 is uncalibrated for this network
            export_df["alarm_b2"] = False
            export_df["b2_calibration_note"] = "not calibrated for this network"
            export_df["consensus_alert"] = export_df["alarm_nn"]
            export_df["any_alert"] = export_df["alarm_nn"]
            verdicts = np.where(
                export_df["alarm_nn"] & (export_df["nn_mean"] >= 0.50),
                "HIGH_THREAT",
                np.where(export_df["alarm_nn"], "SUSPICIOUS", "BENIGN"),
            )
        else:
            export_df["alarm_b2"] = export_df["b2_mean"] >= th_b2
            export_df["consensus_alert"] = export_df["alarm_nn"] & export_df["alarm_b2"]
            export_df["any_alert"] = export_df["alarm_nn"] | export_df["alarm_b2"]
            verdicts = np.where(
                export_df["consensus_alert"] & (export_df["nn_mean"] >= 0.50),
                "HIGH_THREAT",
                np.where(
                    export_df["consensus_alert"] | export_df["alarm_nn"],
                    "SUSPICIOUS",
                    np.where(export_df["alarm_b2"], "REVIEW_B2", "BENIGN"),
                ),
            )
        export_df["detection_verdict"] = verdicts

        run_id = uuid.uuid4().hex[:12]
        self._store_run(run_id, source_name, export_df)

        return self._build_response_payload(
            run_id=run_id,
            source_name=source_name,
            is_synthetic_sample=is_synthetic_sample,
            df=df,
            export_df=export_df,
            prepared=prepared,
            validation=validation,
            calibration=calib,
            prep_ms=prep_ms,
            infer_ms=infer_ms,
            total_ms=total_ms,
            max_ui_rows=max_ui_rows,
        )

    def _store_run(self, run_id: str, source_name: str, export_df: pd.DataFrame) -> None:
        with self._lock:
            self._cache[run_id] = {
                "source_name": source_name,
                "created_at": time.time(),
                "df": export_df,
            }
            while len(self._cache) > self._max_cache:
                self._cache.popitem(last=False)

    def export_run(
        self,
        run_id: str,
        fmt: str = "csv",
        filter_mode: str = "all",
    ) -> tuple[bytes, str, str]:
        with self._lock:
            if run_id not in self._cache:
                raise KeyError(f"Run ID '{run_id}' not found or expired.")
            entry = self._cache[run_id]
        sub: pd.DataFrame = entry["df"]
        if filter_mode == "consensus":
            sub = sub[sub["consensus_alert"]]
        elif filter_mode == "suspicious":
            sub = sub[sub["any_alert"]]

        stem = Path(entry["source_name"]).stem
        suffix_tag = f"_{filter_mode}" if filter_mode != "all" else ""
        if fmt == "parquet":
            buf = io.BytesIO()
            sub.to_parquet(buf, index=False)
            return (
                buf.getvalue(),
                "application/octet-stream",
                f"{stem}_scored_results{suffix_tag}.parquet",
            )
        csv_bytes = sub.to_csv(index=False).encode("utf-8")
        return (
            csv_bytes,
            "text/csv; charset=utf-8",
            f"{stem}_scored_results{suffix_tag}.csv",
        )

    def _build_response_payload(
        self,
        *,
        run_id: str,
        source_name: str,
        is_synthetic_sample: bool,
        df: pd.DataFrame,
        export_df: pd.DataFrame,
        prepared: Any,
        validation: dict[str, Any],
        calibration: dict[str, Any],
        prep_ms: float,
        infer_ms: float,
        total_ms: float,
        max_ui_rows: int,
    ) -> dict[str, Any]:
        n = len(export_df)
        ids_map = validation["matched_id_columns"]
        src_col = ids_map["src ip"]
        ts_col = ids_map["timestamp"]
        dur_col = ids_map["flow duration"]

        norm_lookup = {ir.norm_key(c): c for c in df.columns}
        dst_ip_col = norm_lookup.get("dstip") or norm_lookup.get("destinationip")
        dst_port_col = norm_lookup.get("dstport")
        proto_col = norm_lookup.get("protocol")
        flow_id_col = norm_lookup.get("flowid")

        nn_arr = export_df["nn_mean"].to_numpy(dtype=np.float64)
        b2_arr = export_df["b2_mean"].to_numpy(dtype=np.float64)

        n_consensus = int(export_df["consensus_alert"].sum())
        n_nn = int(export_df["alarm_nn"].sum())
        n_b2 = int(export_df["alarm_b2"].sum())
        n_any = int(export_df["any_alert"].sum())
        n_benign = int(n - n_any)

        host_series = df[src_col].astype(str)
        host_stats_df = pd.DataFrame(
            {
                "host": host_series,
                "nn_mean": nn_arr,
                "b2_mean": b2_arr,
                "consensus": export_df["consensus_alert"].to_numpy(),
                "alarm_nn": export_df["alarm_nn"].to_numpy(),
                "any_alert": export_df["any_alert"].to_numpy(),
            }
        )
        host_summary = []
        for host, grp in host_stats_df.groupby("host", sort=False):
            host_summary.append(
                {
                    "host": str(host),
                    "flow_count": int(len(grp)),
                    "consensus_alerts": int(grp["consensus"].sum()),
                    "nn_alerts": int(grp["alarm_nn"].sum()),
                    "any_alerts": int(grp["any_alert"].sum()),
                    "max_nn_score": round(float(grp["nn_mean"].max()), 6),
                    "mean_nn_score": round(float(grp["nn_mean"].mean()), 6),
                    "max_b2_score": round(float(grp["b2_mean"].max()), 6),
                    "mean_b2_score": round(float(grp["b2_mean"].mean()), 6),
                }
            )
        host_summary.sort(key=lambda x: (x["consensus_alerts"], x["max_nn_score"]), reverse=True)

        step = max(1, n // 350)
        timeline_indices = list(range(0, n, step))
        timeline = [
            {
                "idx": int(i + 1),
                "host": str(host_series.iloc[i]),
                "ts": str(df[ts_col].iloc[i]),
                "nn": round(float(nn_arr[i]), 6),
                "b2": round(float(b2_arr[i]), 6),
                "verdict": str(export_df["detection_verdict"].iloc[i]),
            }
            for i in timeline_indices
        ]

        bins = np.linspace(0.0, 1.0, 11)
        nn_hist, _ = np.histogram(nn_arr, bins=bins)
        b2_hist, _ = np.histogram(b2_arr, bins=bins)

        if n <= max_ui_rows:
            row_idx_list = list(range(n))
        else:
            alert_idx = np.flatnonzero(export_df["any_alert"].to_numpy()).tolist()
            benign_idx = np.flatnonzero(~export_df["any_alert"].to_numpy()).tolist()
            quota_alert = min(len(alert_idx), max_ui_rows // 2 + 200)
            quota_benign = max(0, max_ui_rows - quota_alert)
            row_idx_list = sorted(alert_idx[:quota_alert] + benign_idx[:quota_benign])

        table_rows = []
        for i in row_idx_list:
            proto_val = int(round(float(df[proto_col].iloc[i]))) if proto_col else 0
            dport_val = int(round(float(df[dst_port_col].iloc[i]))) if dst_port_col else 0
            dur_val = float(pd.to_numeric(df[dur_col].iloc[i], errors="coerce") or 0.0)
            table_rows.append(
                {
                    "row_num": int(i + 1),
                    "flow_id": str(df[flow_id_col].iloc[i]) if flow_id_col else f"flow-{i + 1}",
                    "src_ip": str(host_series.iloc[i]),
                    "dst_ip": str(df[dst_ip_col].iloc[i]) if dst_ip_col else "—",
                    "dst_port": dport_val,
                    "protocol": PROTOCOL_NAMES.get(proto_val, str(proto_val)),
                    "timestamp": str(df[ts_col].iloc[i]),
                    "duration_us": round(dur_val, 1),
                    "nn_mean": round(float(export_df["nn_mean"].iloc[i]), 6),
                    "nn_seeds": [
                        round(float(export_df["nn_s0"].iloc[i]), 6),
                        round(float(export_df["nn_s1"].iloc[i]), 6),
                        round(float(export_df["nn_s2"].iloc[i]), 6),
                    ],
                    "b2_mean": round(float(export_df["b2_mean"].iloc[i]), 6),
                    "b2_seeds": [
                        round(float(export_df["b2_s0"].iloc[i]), 6),
                        round(float(export_df["b2_s1"].iloc[i]), 6),
                        round(float(export_df["b2_s2"].iloc[i]), 6),
                    ],
                    "alarm_nn": bool(export_df["alarm_nn"].iloc[i]),
                    "alarm_b2": bool(export_df["alarm_b2"].iloc[i]),
                    "consensus_alert": bool(export_df["consensus_alert"].iloc[i]),
                    "any_alert": bool(export_df["any_alert"].iloc[i]),
                    "first_flow": bool(export_df["first_flow_of_host"].iloc[i]),
                    "verdict": str(export_df["detection_verdict"].iloc[i]),
                }
            )

        throughput = round(n / max(total_ms / 1000.0, 1e-6), 1)

        return {
            "ok": True,
            "run_id": run_id,
            "source_name": source_name,
            "is_synthetic_sample": is_synthetic_sample,
            "backend": self.runtime.backend,
            "calibration": calibration,
            "timing": {
                "preprocess_ms": prep_ms,
                "inference_ms": infer_ms,
                "total_ms": total_ms,
                "throughput_flows_per_sec": throughput,
            },
            "summary": {
                "total_flows": n,
                "unique_hosts": int(validation["data_health"]["unique_hosts"]),
                "unique_segments": int(validation["data_health"]["unique_segments"]),
                "consensus_threats": n_consensus,
                "nn_alerts": n_nn,
                "b2_alerts": n_b2,
                "any_suspicious": n_any,
                "benign_flows": n_benign,
                "suspicious_nn_rate_pct": round(100.0 * n_nn / max(n, 1), 2),
                "consensus_rate_pct": round(100.0 * n_consensus / max(n, 1), 2),
                "max_nn_score": round(float(nn_arr.max()), 6),
                "median_nn_score": round(float(np.median(nn_arr)), 6),
                "max_b2_score": round(float(b2_arr.max()), 6),
                "median_b2_score": round(float(np.median(b2_arr)), 6),
            },
            "validation": validation,
            "host_summary": host_summary,
            "charts": {
                "timeline": timeline,
                "histogram_bins": [f"{bins[k]:.1f}–{bins[k + 1]:.1f}" for k in range(10)],
                "nn_histogram": [int(v) for v in nn_hist],
                "b2_histogram": [int(v) for v in b2_hist],
            },
            "table": {
                "displayed_rows": len(table_rows),
                "total_rows": n,
                "truncated_for_ui": n > max_ui_rows,
                "rows": table_rows,
            },
        }
