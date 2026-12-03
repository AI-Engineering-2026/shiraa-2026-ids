"""Read-only reader for the live 60-second micro-batch detection service (/var/lib/ids/live/).

Strictly enforces:
- Read-only access to LIVE_DIR (default: /var/lib/ids/live).
- Never modifies, starts, stops, or restarts ids-live.service.
- Tail-based bounded reading for growing log/JSONL files (live.log, alerts.jsonl).
- Returns clean {"available": False, "reason": "..."} dicts when files are missing or unreadable.
"""
from __future__ import annotations

import csv
import json
import os
import re
import shutil
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

BATCH_RE = re.compile(
    r"^\[batch\]\s+(?P<chunk>\S+)\s+flows=(?P<flows>\d+)\s+events=(?P<events>\d+)\s+"
    r"proc=(?P<proc>[0-9.]+)s\s+lag=(?P<lag>-?[0-9.]+|nan)s"
)
CHUNK_TS_RE = re.compile(r"live_(?P<ymd>\d{8})_(?P<hms>\d{6})\.pcap")

SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def get_live_dir() -> Path:
    return Path(os.environ.get("LIVE_DIR", "/var/lib/ids/live"))


def read_tail_lines(path: Path, max_lines: int = 200, chunk_bytes: int = 65536) -> list[str]:
    """Read at most the last `max_lines` non-empty lines from `path` without loading the whole file."""
    with path.open("rb") as fh:
        fh.seek(0, os.SEEK_END)
        file_size = fh.tell()
        if file_size == 0:
            return []

        buf = b""
        pos = file_size
        while pos > 0 and buf.count(b"\n") <= max_lines + 2:
            read_len = min(chunk_bytes, pos)
            pos -= read_len
            fh.seek(pos, os.SEEK_SET)
            buf = fh.read(read_len) + buf

    lines = [ln for ln in buf.decode("utf-8", errors="replace").splitlines() if ln.strip()]
    return lines[-max_lines:]


def _query_sensor_unit(unit_name: str | None) -> str | None:
    """Query systemd state ONLY for remote sensor units (ids-sensor-proc@*), never for ids-live."""
    if not unit_name or "ids-live" in unit_name:
        return None
    if os.environ.get("SENSORS_SKIP_SYSTEMCTL") == "1":
        return None
    systemctl_bin = shutil.which("systemctl")
    if not systemctl_bin:
        return None
    try:
        proc = subprocess.run(
            [systemctl_bin, "is-active", unit_name],
            capture_output=True,
            text=True,
            timeout=2.0,
            check=False,
        )
        state = (proc.stdout or proc.stderr or "").strip()
        return state or None
    except Exception:
        return None


def _parse_chunk_completion_epoch(chunk_name: str, proc_s: float) -> float | None:
    """Estimate batch completion UTC timestamp from chunk filename + 60s capture + proc_s."""
    m = CHUNK_TS_RE.search(chunk_name)
    if not m:
        return None
    try:
        dt = datetime.strptime(m.group("ymd") + m.group("hms"), "%Y%m%d%H%M%S").replace(
            tzinfo=timezone.utc
        )
        return dt.timestamp() + 60.0 + proc_s
    except ValueError:
        return None


def _check_live_dir_accessible(live_dir: Path, required_files: tuple[str, ...]) -> tuple[bool, str, dict[str, bool]]:
    try:
        if not live_dir.exists():
            return False, f"Live directory '{live_dir}' does not exist.", {}
        if not live_dir.is_dir():
            return False, f"LIVE_DIR '{live_dir}' is not a directory.", {}
    except OSError as exc:
        return False, f"Cannot access live directory '{live_dir}': {exc}", {}

    known = ("alerts_current.csv", "alerts.jsonl", "live.log")
    files_present: dict[str, bool] = {}
    for fname in known:
        fpath = live_dir / fname
        try:
            files_present[fname] = fpath.is_file() and os.access(fpath, os.R_OK)
        except OSError:
            files_present[fname] = False

    missing = [f for f in required_files if not files_present.get(f, False)]
    if missing:
        return (
            False,
            f"Required live output file(s) missing or unreadable in '{live_dir}': {', '.join(missing)}",
            files_present,
        )
    return True, "", files_present


def _parse_bool(val: Any) -> bool:
    if isinstance(val, bool):
        return val
    return str(val or "").strip().lower() in {"true", "1", "yes"}


def _safe_float(val: Any, default: float = 0.0) -> float:
    try:
        return float(val)
    except (TypeError, ValueError):
        return default


def _safe_int(val: Any, default: int = 0) -> int:
    try:
        return int(float(val))
    except (TypeError, ValueError):
        return default


def read_live_status(live_dir: Path | None = None, *, unit_name: str | None = None) -> dict[str, Any]:
    target_dir = live_dir if live_dir is not None else get_live_dir()
    ok, reason, files_present = _check_live_dir_accessible(target_dir, ("live.log",))
    if not ok:
        # If alerts_current.csv exists even without live.log, still check if totally empty
        if not files_present.get("alerts_current.csv", False):
            return {
                "available": False,
                "reason": reason,
                "files_present": files_present,
            }

    now_ts = time.time()
    log_path = target_dir / "live.log"
    csv_path = target_dir / "alerts_current.csv"

    mtime_candidates: list[float] = []
    for p in (log_path, csv_path):
        try:
            if p.is_file():
                mtime_candidates.append(p.stat().st_mtime)
        except OSError:
            pass

    last_batch_line: str | None = None
    last_lag_s: float | None = None
    last_proc_s: float | None = None
    last_flows: int | None = None
    last_events: int | None = None
    batches_last_10min = 0
    parsed_batches: list[dict[str, Any]] = []

    if files_present.get("live.log", False):
        try:
            tail = read_tail_lines(log_path, max_lines=250)
        except OSError as exc:
            return {
                "available": False,
                "reason": f"Failed reading '{log_path.name}': {exc}",
                "files_present": files_present,
            }

        for line in tail:
            m = BATCH_RE.match(line.strip())
            if m:
                proc_v = float(m.group("proc"))
                raw_lag = m.group("lag")
                lag_v = None if raw_lag == "nan" else float(raw_lag)
                chunk_v = m.group("chunk")
                comp_epoch = _parse_chunk_completion_epoch(chunk_v, proc_v)
                parsed_batches.append(
                    {
                        "line": line.strip(),
                        "chunk": chunk_v,
                        "flows": int(m.group("flows")),
                        "events": int(m.group("events")),
                        "proc_s": proc_v,
                        "lag_s": lag_v,
                        "epoch": comp_epoch,
                    }
                )

    if parsed_batches:
        last_b = parsed_batches[-1]
        last_batch_line = last_b["line"]
        last_lag_s = last_b["lag_s"]
        last_proc_s = last_b["proc_s"]
        last_flows = last_b["flows"]
        last_events = last_b["events"]
        for b in parsed_batches:
            if b["epoch"] is not None and (now_ts - b["epoch"]) <= 600.0:
                batches_last_10min += 1

    has_any_batch = bool(parsed_batches) or files_present.get("alerts_current.csv", False)
    last_batch_epoch: float | None = None
    if has_any_batch:
        last_batch_epoch = max(mtime_candidates) if mtime_candidates else None
        if parsed_batches and parsed_batches[-1]["epoch"] is not None:
            try:
                if log_path.is_file():
                    last_batch_epoch = log_path.stat().st_mtime
            except OSError:
                last_batch_epoch = parsed_batches[-1]["epoch"]

    last_batch_at: str | None = None
    age_s: float | None = None
    running = False
    if last_batch_epoch is not None:
        age_s = round(max(0.0, now_ts - last_batch_epoch), 1)
        running = age_s <= 180.0
        last_batch_at = datetime.fromtimestamp(last_batch_epoch, tz=timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )

    if unit_name:
        systemd_state = _query_sensor_unit(unit_name)
    else:
        systemd_state = "active" if running else ("stale" if has_any_batch else None)

    return {
        "available": True,
        "running": bool(running),
        "systemd_state": systemd_state,
        "last_batch_at": last_batch_at,
        "last_batch_age_s": age_s,
        "last_batch_line": last_batch_line,
        "last_lag_s": last_lag_s,
        "last_proc_s": last_proc_s,
        "last_batch_flows": last_flows,
        "last_batch_events": last_events,
        "batches_last_10min": batches_last_10min,
        "files_present": files_present,
    }


def read_live_alerts(
    *,
    include_suppressed: bool = False,
    live_dir: Path | None = None,
) -> dict[str, Any]:
    target_dir = live_dir if live_dir is not None else get_live_dir()
    ok, reason, files_present = _check_live_dir_accessible(target_dir, ("alerts_current.csv",))
    if not ok:
        return {
            "available": False,
            "reason": reason,
            "files_present": files_present,
        }

    csv_path = target_dir / "alerts_current.csv"
    try:
        with csv_path.open("r", encoding="utf-8", newline="") as fh:
            reader = csv.DictReader(fh)
            raw_rows = list(reader)
    except OSError as exc:
        return {
            "available": False,
            "reason": f"Failed reading '{csv_path.name}': {exc}",
            "files_present": files_present,
        }

    parsed_all: list[dict[str, Any]] = []
    suppressed_total = 0
    for r in raw_rows:
        is_sup = _parse_bool(r.get("suppressed"))
        if is_sup:
            suppressed_total += 1
        item = {
            "day": str(r.get("day", "")).strip(),
            "src": str(r.get("src", "")).strip(),
            "alert_type": str(r.get("alert_type", "")).strip(),
            "severity": str(r.get("severity", "")).strip().lower(),
            "reasons": str(r.get("reasons", "")).strip(),
            "nn_max": _safe_float(r.get("nn_max")),
            "flows": _safe_int(r.get("flows")),
            "n_ports": _safe_int(r.get("n_ports")),
            "max_ports_hour": _safe_int(r.get("max_ports_hour")),
            "top_port": _safe_int(r.get("top_port")),
            "top_share": _safe_float(r.get("top_share")),
            "first_seen": str(r.get("first_seen", "")).strip(),
            "last_seen": str(r.get("last_seen", "")).strip(),
            "suppressed": is_sup,
        }
        parsed_all.append(item)

    rows = parsed_all if include_suppressed else [x for x in parsed_all if not x["suppressed"]]
    rows.sort(
        key=lambda x: (
            SEVERITY_RANK.get(x["severity"], 99),
            -x["nn_max"],
        )
    )

    counts_by_type: dict[str, int] = {}
    counts_by_severity: dict[str, int] = {}
    counts_by_category = {
        "port_scan": 0,
        "ssh_bruteforce_suspected": 0,
        "model_alert_port_other": 0,
    }

    for x in rows:
        atype = x["alert_type"] or "unknown"
        sev = x["severity"] or "unknown"
        counts_by_type[atype] = counts_by_type.get(atype, 0) + 1
        counts_by_severity[sev] = counts_by_severity.get(sev, 0) + 1
        if atype == "port_scan":
            counts_by_category["port_scan"] += 1
        elif atype == "ssh_bruteforce_suspected":
            counts_by_category["ssh_bruteforce_suspected"] += 1
        elif atype.startswith("model_alert_port_"):
            counts_by_category["model_alert_port_other"] += 1
        else:
            counts_by_category["model_alert_port_other"] += 1

    return {
        "available": True,
        "include_suppressed": include_suppressed,
        "total_rows_in_file": len(parsed_all),
        "suppressed_count": suppressed_total,
        "active_alert_count": len(parsed_all) - suppressed_total,
        "count": len(rows),
        "counts_by_type": counts_by_type,
        "counts_by_category": counts_by_category,
        "counts_by_severity": counts_by_severity,
        "rows": rows,
    }


def read_live_events(
    *,
    limit: int = 100,
    live_dir: Path | None = None,
) -> dict[str, Any]:
    target_dir = live_dir if live_dir is not None else get_live_dir()
    ok, reason, files_present = _check_live_dir_accessible(target_dir, ("alerts.jsonl",))
    if not ok:
        return {
            "available": False,
            "reason": reason,
            "files_present": files_present,
        }

    eff_limit = max(1, min(int(limit), 500))
    jsonl_path = target_dir / "alerts.jsonl"
    try:
        lines = read_tail_lines(jsonl_path, max_lines=eff_limit)
    except OSError as exc:
        return {
            "available": False,
            "reason": f"Failed reading '{jsonl_path.name}': {exc}",
            "files_present": files_present,
        }

    events: list[dict[str, Any]] = []
    for ln in reversed(lines):
        try:
            obj = json.loads(ln)
            if isinstance(obj, dict):
                events.append(obj)
        except json.JSONDecodeError:
            continue

    return {
        "available": True,
        "limit": eff_limit,
        "count": len(events),
        "events": events[:eff_limit],
    }
