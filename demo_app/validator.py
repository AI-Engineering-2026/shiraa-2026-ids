"""Strict 83-feature schema, column-order, and data-health validator for CICFlowMeter inputs.

Wraps the canonical normalisation rules from ids_runtime.py without modifying ids_runtime.py.
"""
from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd

ROOT_DIR = Path(__file__).resolve().parents[1]
BUNDLE_DIR = ROOT_DIR / "ids_bundle_v2_ft"
if str(BUNDLE_DIR) not in sys.path:
    sys.path.insert(0, str(BUNDLE_DIR))

import ids_runtime as ir  # noqa: E402


def validate_flow_dataframe(
    df: pd.DataFrame,
    expected_features: list[str],
    *,
    dayfirst: bool = False,
    allow_missing: bool = False,
) -> dict[str, Any]:
    """Validate presence of all 83 features, inspect their column order, and check data health."""
    errors: list[str] = []
    warnings: list[str] = []

    if df is None or len(df) == 0:
        return {
            "valid": False,
            "errors": ["Uploaded dataset is empty (0 rows)."],
            "warnings": [],
            "row_count": 0,
            "column_count": 0 if df is None else int(len(df.columns)),
        }

    raw_cols = [str(c).strip() for c in df.columns]
    norm_to_col: dict[str, str] = {}
    norm_to_idx: dict[str, int] = {}
    duplicate_norm_headers: list[str] = []

    for idx, col in enumerate(raw_cols):
        nk = ir.norm_key(col)
        if nk in norm_to_col:
            duplicate_norm_headers.append(col)
        else:
            norm_to_col[nk] = df.columns[idx]
            norm_to_idx[nk] = idx

    if duplicate_norm_headers:
        warnings.append(
            f"Duplicate normalized column headers ignored after first match: {duplicate_norm_headers[:5]}"
        )

    # 1. Check required flow context keys (src ip, timestamp, flow duration)
    matched_ids: dict[str, str | None] = {}
    missing_ids: list[str] = []
    for req_key, aliases in ir.ID_KEYS.items():
        col = next((norm_to_col[ir.norm_key(a)] for a in aliases if ir.norm_key(a) in norm_to_col), None)
        matched_ids[req_key] = col
        if col is None:
            missing_ids.append(req_key)

    if missing_ids:
        errors.append(
            f"Missing required flow identifier/timing column(s): {', '.join(missing_ids)}. "
            "Expected Src IP (or entity), Timestamp, and Flow Duration."
        )

    # 2. Check all 83 model features & inspect their relative order
    feature_manifest: list[dict[str, Any]] = []
    missing_features: list[str] = []
    matched_input_indices: list[int] = []
    exact_name_matches = 0
    total_nan_cells = 0
    total_inf_cells = 0
    non_numeric_coerced_cells = 0

    n_rows = len(df)
    for canonical_idx, feat_name in enumerate(expected_features):
        nk = ir.norm_key(feat_name)
        matched_col = norm_to_col.get(nk)
        input_idx = norm_to_idx.get(nk)

        if matched_col is None:
            missing_features.append(feat_name)
            feature_manifest.append(
                {
                    "canonical_index": canonical_idx + 1,
                    "feature_name": feat_name,
                    "matched_column": None,
                    "input_column_index": None,
                    "present": False,
                    "exact_name": False,
                    "nan_count": n_rows,
                    "inf_count": 0,
                }
            )
            continue

        matched_input_indices.append(int(input_idx))
        is_exact_name = str(matched_col).strip() == feat_name
        if is_exact_name:
            exact_name_matches += 1

        s_raw = df[matched_col]
        orig_na = int(s_raw.isna().sum())
        s_num = pd.to_numeric(s_raw, errors="coerce")
        coerced_na = int(s_num.isna().sum())
        non_num = max(0, coerced_na - orig_na)
        non_numeric_coerced_cells += non_num

        arr = s_num.to_numpy(dtype=np.float64, copy=False)
        nan_cnt = int(np.isnan(arr).sum())
        inf_cnt = int(np.isinf(arr).sum())
        total_nan_cells += nan_cnt
        total_inf_cells += inf_cnt

        feature_manifest.append(
            {
                "canonical_index": canonical_idx + 1,
                "feature_name": feat_name,
                "matched_column": str(matched_col),
                "input_column_index": int(input_idx) + 1,
                "present": True,
                "exact_name": is_exact_name,
                "nan_count": nan_cnt,
                "inf_count": inf_cnt,
            }
        )

    present_count = len(expected_features) - len(missing_features)

    # Check whether the present features appear in strictly increasing order matching canonical [0..82]
    is_canonical_order = (
        len(missing_features) == 0
        and matched_input_indices == sorted(matched_input_indices)
    )
    # Count how many features sit in the exact relative slot among the 83 feature columns
    sorted_positions = {col_idx: rank for rank, col_idx in enumerate(sorted(matched_input_indices))}
    in_order_count = sum(
        1 for rank, col_idx in enumerate(matched_input_indices) if sorted_positions.get(col_idx) == rank
    )
    for rank, item in enumerate(i for i in feature_manifest if i["present"]):
        col_idx = matched_input_indices[rank]
        item["in_canonical_relative_order"] = sorted_positions.get(col_idx) == rank

    if missing_features and not allow_missing:
        errors.append(
            f"{len(missing_features)} of 83 required features are missing "
            f"(first missing: {', '.join(missing_features[:6])})."
        )
    elif missing_features and allow_missing:
        warnings.append(
            f"{len(missing_features)} missing feature(s) will be treated as NaN (missing-data path): "
            f"{', '.join(missing_features[:6])}"
        )

    if len(missing_features) == 0 and not is_canonical_order:
        warnings.append(
            f"Input feature columns are in a custom/permuted order ({in_order_count}/83 in canonical slot). "
            "IDSRuntime automatically maps and reorders all 83 features to exact training order [1..83]."
        )

    # 3. Validate timestamps, negative durations, and host/segment counts
    unparseable_timestamps = 0
    negative_durations = 0
    unique_hosts = 0
    unique_segments = 0
    used_dayfirst = dayfirst

    if matched_ids.get("timestamp") is not None:
        ts_col = matched_ids["timestamp"]
        ts = pd.to_datetime(df[ts_col], errors="coerce", format="mixed", dayfirst=dayfirst)
        if ts.isna().any() and not dayfirst:
            # Try dayfirst=True automatically if standard parsing had NaTs (common in DD/MM/YYYY CICFlowMeter CSVs)
            ts_alt = pd.to_datetime(df[ts_col], errors="coerce", format="mixed", dayfirst=True)
            if int(ts_alt.isna().sum()) < int(ts.isna().sum()):
                ts = ts_alt
                used_dayfirst = True
                warnings.append("Detected DD/MM/YYYY timestamp format; enabled dayfirst=True automatically.")
        unparseable_timestamps = int(ts.isna().sum())
        if unparseable_timestamps > 0:
            errors.append(
                f"{unparseable_timestamps} row(s) have unparseable values in '{ts_col}'."
            )
        elif matched_ids.get("src ip") is not None:
            ent = df[matched_ids["src ip"]].astype(str)
            unique_hosts = int(ent.nunique())
            if "segment_day" in df.columns:
                sday = df["segment_day"].astype(str)
            else:
                sday = ts.dt.strftime("%Y-%m-%d")
            unique_segments = int(pd.DataFrame({"d": sday, "e": ent}).drop_duplicates().shape[0])

    if matched_ids.get("flow duration") is not None:
        dur = pd.to_numeric(df[matched_ids["flow duration"]], errors="coerce")
        negative_durations = int((dur < 0).sum())
        if negative_durations > 0:
            warnings.append(
                f"{negative_durations} flow(s) have negative Flow Duration and will be clipped to 0 µs (training rule)."
            )

    if total_inf_cells > 0:
        warnings.append(
            f"{total_inf_cells} infinite (±Inf) cell(s) detected across features; handled safely as missing (NaN) per training pipeline."
        )
    if non_numeric_coerced_cells > 0:
        warnings.append(
            f"{non_numeric_coerced_cells} non-numeric feature cell(s) coerced to NaN."
        )

    valid = len(errors) == 0
    return {
        "valid": valid,
        "errors": errors,
        "warnings": warnings,
        "row_count": int(n_rows),
        "column_count": int(len(df.columns)),
        "expected_feature_count": len(expected_features),
        "present_feature_count": int(present_count),
        "missing_features": missing_features,
        "exact_name_matches": int(exact_name_matches),
        "is_canonical_order": bool(is_canonical_order),
        "in_order_feature_count": int(in_order_count),
        "matched_id_columns": {k: (str(v) if v is not None else None) for k, v in matched_ids.items()},
        "data_health": {
            "unparseable_timestamps": unparseable_timestamps,
            "negative_durations": negative_durations,
            "total_nan_cells": total_nan_cells,
            "total_inf_cells": total_inf_cells,
            "non_numeric_coerced_cells": non_numeric_coerced_cells,
            "unique_hosts": unique_hosts,
            "unique_segments": unique_segments,
            "used_dayfirst": used_dayfirst,
        },
        "feature_manifest": feature_manifest,
    }
