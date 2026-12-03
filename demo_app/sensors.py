"""Remote capture sensor registry, push-only PCAP ingest, and workdir-parameterised live views.

Hard safety & security rules enforced:
- Never touches ids-live.service, LIVE_DIR (/var/lib/ids/live), ids_bundle_v2_ft/, ids/scan_layer.py, or live_config.json;
  or ids_bundle_v2_ft/.
- Never logs or persists plaintext sensor tokens; stores only sha256(token) in registry.json (mode 0600).
- Compares token digests in constant time via hmac.compare_digest.
- Enforces strict 50 MB wire cap, ^live_\\d{8}_\\d{6}\\.pcap\\.gz$ filename regex, 300 MB gunzip bomb cap,
  classic libpcap 4-byte magic check, atomic .part -> .pcap rename, and 10 uploads/min/sensor rate limit.
- Caps active (non-revoked) remote sensor processors at 3.
"""
from __future__ import annotations

import gzip
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import shutil
import subprocess
import threading
import time
import zlib
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from demo_app.live_reader import get_live_dir, read_live_alerts, read_live_events, read_live_status

SENSOR_ID_RE = re.compile(r"^[a-z0-9-]{1,32}$")
IFACE_HINT_RE = re.compile(r"^[A-Za-z0-9._:-]{1,32}$")
UPLOAD_FILENAME_RE = re.compile(r"^live_\d{8}_\d{6}\.pcap\.gz$")

PCAP_MAGICS = frozenset(
    {
        bytes.fromhex("a1b2c3d4"),
        bytes.fromhex("d4c3b2a1"),
        bytes.fromhex("a1b23c4d"),
        bytes.fromhex("4d3cb2a1"),
    }
)

MAX_ACTIVE_SENSORS = 3
MAX_SENSOR_WIRE_BYTES = 50 * 1024 * 1024  # 50 MB compressed request limit
MAX_SENSOR_DECOMPRESSED_BYTES = 300 * 1024 * 1024  # 300 MB gunzip bomb guard
RATE_LIMIT_UPLOADS_PER_MIN = 10
DECOMPRESS_CHUNK_SIZE = 1024 * 1024  # 1 MB streaming chunks

def get_central_server_ip() -> str:
    return os.environ.get("IDS_SERVER_ALLOWLIST_IP", "203.0.113.10").strip() or "203.0.113.10"


def get_central_allowlist() -> list[str]:
    return [f"{get_central_server_ip()}/32"]


CENTRAL_SERVER_IP = get_central_server_ip()
CENTRAL_ALLOWLIST = get_central_allowlist()

_REGISTRY_LOCK = threading.Lock()
_RATE_LOCK = threading.Lock()
_UPLOAD_TIMESTAMPS: dict[str, deque[float]] = {}


class SensorApiError(Exception):
    def __init__(self, status_code: int, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.message = message


def get_sensors_dir() -> Path:
    return Path(os.environ.get("SENSORS_DIR", "/var/lib/ids/sensors"))


def get_central_public_url() -> str:
    return os.environ.get("CENTRAL_PUBLIC_URL", "https://example.org").rstrip("/")


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_iso_epoch(ts: str | None) -> float | None:
    if not ts:
        return None
    try:
        s = ts.strip()
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        return datetime.fromisoformat(s).timestamp()
    except Exception:
        return None


def _registry_path(sensors_dir: Path | None = None) -> Path:
    base = sensors_dir if sensors_dir is not None else get_sensors_dir()
    return base / "registry.json"


def _load_registry_unlocked(sensors_dir: Path | None = None) -> list[dict[str, Any]]:
    reg_file = _registry_path(sensors_dir)
    if not reg_file.is_file():
        return []
    try:
        raw = json.loads(reg_file.read_text(encoding="utf-8"))
    except Exception:
        return []
    if isinstance(raw, list):
        return [x for x in raw if isinstance(x, dict)]
    if isinstance(raw, dict) and isinstance(raw.get("sensors"), list):
        return [x for x in raw["sensors"] if isinstance(x, dict)]
    return []


def _save_registry_unlocked(entries: list[dict[str, Any]], sensors_dir: Path | None = None) -> None:
    base = sensors_dir if sensors_dir is not None else get_sensors_dir()
    base.mkdir(parents=True, exist_ok=True)
    reg_file = base / "registry.json"
    tmp_file = base / f"registry.json.tmp.{os.getpid()}.{threading.get_ident()}"
    payload = json.dumps({"sensors": entries}, indent=2, ensure_ascii=False) + "\n"

    fd = os.open(str(tmp_file), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, payload.encode("utf-8"))
        os.fsync(fd)
    finally:
        os.close(fd)
    try:
        os.chmod(tmp_file, 0o600)
    except OSError:
        pass
    os.replace(tmp_file, reg_file)
    try:
        os.chmod(reg_file, 0o600)
    except OSError:
        pass


def validate_sensor_id(sensor_id: str, *, allow_builtin_live: bool = False) -> str:
    sid = str(sensor_id or "").strip()
    if sid == "live":
        if allow_builtin_live:
            return "live"
        raise SensorApiError(400, "Sensor id 'live' is reserved for the built-in Server 2 feed.")
    if not SENSOR_ID_RE.fullmatch(sid):
        raise SensorApiError(400, "Sensor id must match ^[a-z0-9-]{1,32}$ and must not be 'live'.")
    return sid


def _derive_sensor_id(
    name: str,
    explicit_id: str | None,
    entries: list[dict[str, Any]],
    sensors_dir: Path,
) -> str:
    active_ids = {str(e.get("id", "")) for e in entries if not e.get("revoked", False)}
    all_ids = {str(e.get("id", "")) for e in entries}

    def _is_taken(cand: str) -> bool:
        return cand == "live" or cand in all_ids or (sensors_dir / cand).exists()

    if explicit_id is not None and str(explicit_id).strip() != "":
        sid = validate_sensor_id(str(explicit_id).strip(), allow_builtin_live=False)
        if sid in active_ids:
            raise SensorApiError(409, f"Active sensor id '{sid}' already exists in registry.")
        if not _is_taken(sid):
            return sid
        slug = sid
    else:
        slug = re.sub(r"[^a-z0-9-]+", "-", name.strip().lower())
        slug = re.sub(r"-{2,}", "-", slug).strip("-")[:28]
        if not slug or slug == "live":
            slug = "srv"
        if not _is_taken(slug):
            return validate_sensor_id(slug, allow_builtin_live=False)

    idx = 2
    while True:
        suffix = f"-{idx}"
        candidate = f"{slug[: 32 - len(suffix)]}{suffix}"
        if not _is_taken(candidate):
            return validate_sensor_id(candidate, allow_builtin_live=False)
        idx += 1


def _normalize_sensor_ips(raw_ips: Any) -> tuple[list[str], list[str]]:
    """Return (clean_ips, host_cidrs) validated via stdlib ipaddress."""
    if isinstance(raw_ips, str):
        tokens = [t.strip() for t in re.split(r"[\s,;]+", raw_ips) if t.strip()]
    elif isinstance(raw_ips, list):
        tokens = []
        for item in raw_ips:
            for sub in re.split(r"[\s,;]+", str(item or "").strip()):
                if sub:
                    tokens.append(sub)
    else:
        tokens = []

    if not tokens:
        raise SensorApiError(400, "Provide at least one public/monitored IP address in sensor_ips.")

    clean_ips: list[str] = []
    cidrs: list[str] = []
    seen: set[str] = set()
    for tok in tokens:
        try:
            if "/" in tok:
                iface = ipaddress.ip_interface(tok)
                ip_obj = iface.ip
                prefix = 32 if ip_obj.version == 4 else 128
                # Preserve explicit subnet if user gave e.g. /24, otherwise /32 or /128
                cidr_str = str(iface.network) if iface.network.prefixlen != prefix else f"{ip_obj}/{prefix}"
            else:
                ip_obj = ipaddress.ip_address(tok)
                prefix = 32 if ip_obj.version == 4 else 128
                cidr_str = f"{ip_obj}/{prefix}"
        except ValueError as exc:
            raise SensorApiError(400, f"Invalid IP address '{tok}': {exc}") from exc

        ip_str = str(ip_obj)
        if ip_str not in seen:
            seen.add(ip_str)
            clean_ips.append(ip_str)
        if cidr_str not in cidrs:
            cidrs.append(cidr_str)

    return clean_ips, cidrs


def _run_sensor_systemctl(action_args: list[str], sensor_id: str) -> None:
    """Manage ONLY ids-sensor-proc@<id>; strictly forbidden from touching ids-live."""
    validate_sensor_id(sensor_id, allow_builtin_live=False)
    if os.environ.get("SENSORS_SKIP_SYSTEMCTL") == "1":
        return
    systemctl_bin = shutil.which("systemctl")
    if not systemctl_bin or os.name == "nt":
        return

    unit = f"ids-sensor-proc@{sensor_id}"
    if "ids-live" in unit:
        raise RuntimeError("Refusing to invoke systemctl on ids-live.")

    proc = subprocess.run(
        [systemctl_bin, *action_args, unit],
        capture_output=True,
        text=True,
        timeout=15.0,
        check=False,
    )
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "").strip()
        raise SensorApiError(500, f"systemctl {' '.join(action_args)} {unit} failed: {err}")


def _read_sensor_status_json(sensor_dir: Path) -> dict[str, Any]:
    st_path = sensor_dir / "status.json"
    if not st_path.is_file():
        return {}
    try:
        data = json.loads(st_path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _write_sensor_status_json_unlocked(sensor_dir: Path, payload: dict[str, Any]) -> None:
    st_path = sensor_dir / "status.json"
    tmp_path = sensor_dir / f"status.json.tmp.{os.getpid()}.{threading.get_ident()}"
    tmp_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp_path, st_path)


def create_sensor(
    *,
    name: str,
    sensor_ips: Any,
    explicit_id: str | None = None,
    iface_hint: str | None = None,
) -> dict[str, Any]:
    clean_name = str(name or "").strip()
    if not clean_name:
        raise SensorApiError(400, "Sensor name is required.")
    if len(clean_name) > 80:
        raise SensorApiError(400, "Sensor name must be 80 characters or fewer.")

    clean_iface = str(iface_hint or "").strip()
    if clean_iface and not IFACE_HINT_RE.fullmatch(clean_iface):
        raise SensorApiError(400, "Invalid iface_hint format.")

    clean_ips, internal_cidrs = _normalize_sensor_ips(sensor_ips)
    sensors_dir = get_sensors_dir()

    token = secrets.token_urlsafe(32)
    token_sha256 = hashlib.sha256(token.encode("utf-8")).hexdigest()
    created_at = _utc_now_iso()

    with _REGISTRY_LOCK:
        entries = _load_registry_unlocked(sensors_dir)
        active_count = sum(1 for e in entries if not e.get("revoked", False))
        if active_count >= MAX_ACTIVE_SENSORS:
            raise SensorApiError(
                400,
                f"Maximum of {MAX_ACTIVE_SENSORS} active sensors reached. Revoke an unused sensor before adding a new one.",
            )

        sensor_id = _derive_sensor_id(clean_name, explicit_id, entries, sensors_dir)

        sensor_dir = sensors_dir / sensor_id
        for sub in ("pcap", "csv", "failed"):
            (sensor_dir / sub).mkdir(parents=True, exist_ok=True)

        # Ensure live.log exists for append output and clean initial status reads
        log_file = sensor_dir / "live.log"
        if not log_file.exists():
            log_file.write_text("", encoding="utf-8")

        cfg_payload = {
            "internal": internal_cidrs,
            "allowlist": get_central_allowlist(),
        }
        (sensor_dir / "config.json").write_text(
            json.dumps(cfg_payload, indent=2) + "\n",
            encoding="utf-8",
        )

        entry = {
            "id": sensor_id,
            "name": clean_name,
            "created_at": created_at,
            "token_sha256": token_sha256,
            "sensor_ips": clean_ips,
            "iface_hint": clean_iface or None,
            "revoked": False,
        }
        entries.append(entry)
        _save_registry_unlocked(entries, sensors_dir)

    try:
        _run_sensor_systemctl(["enable", "--now"], sensor_id)
    except Exception:
        with _REGISTRY_LOCK:
            cur = [e for e in _load_registry_unlocked(sensors_dir) if e.get("id") != sensor_id]
            _save_registry_unlocked(cur, sensors_dir)
        raise

    central = get_central_public_url()
    iface_env = f"IFACE={clean_iface} " if clean_iface else ""
    install_command = (
        f"curl -fsSL {central}/sensor/ids_sensor.sh -o /tmp/ids_sensor.sh && \\\n"
        f"sudo CENTRAL={central} SENSOR_ID={sensor_id} TOKEN={token} {iface_env}bash /tmp/ids_sensor.sh install"
    )

    public_entry = {k: v for k, v in entry.items() if k != "token_sha256"}
    return {
        "ok": True,
        "id": sensor_id,
        "sensor": public_entry,
        "token": token,
        "install_command": install_command,
    }


def authenticate_sensor_bearer(sensor_id: str, auth_header: str | None) -> dict[str, Any]:
    """Step 1 of upload: validate sensor_id, non-revoked status, and Bearer token with hmac.compare_digest."""
    try:
        sid = validate_sensor_id(sensor_id, allow_builtin_live=False)
    except SensorApiError as exc:
        raise SensorApiError(403, "Invalid sensor credentials.") from exc

    if not auth_header:
        raise SensorApiError(403, "Missing Bearer token.")
    parts = auth_header.strip().split(None, 1)
    if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
        raise SensorApiError(403, "Invalid Authorization header.")

    raw_token = parts[1].strip()
    cand_sha = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()

    with _REGISTRY_LOCK:
        entries = _load_registry_unlocked()
        entry = next((e for e in entries if e.get("id") == sid), None)

    if entry is None:
        raise SensorApiError(403, "Unknown sensor.")
    if entry.get("revoked", False):
        raise SensorApiError(403, "Sensor token has been revoked.")

    expected_sha = str(entry.get("token_sha256") or "")
    if not expected_sha or not hmac.compare_digest(cand_sha, expected_sha):
        raise SensorApiError(403, "Invalid sensor token.")

    return entry


def check_sensor_upload_rate_limit(sensor_id: str) -> None:
    """Enforce at most 10 uploads per minute per sensor."""
    now = time.monotonic()
    cutoff = now - 60.0
    with _RATE_LOCK:
        dq = _UPLOAD_TIMESTAMPS.setdefault(sensor_id, deque())
        while dq and dq[0] < cutoff:
            dq.popleft()
        if len(dq) >= RATE_LIMIT_UPLOADS_PER_MIN:
            raise SensorApiError(429, "Upload rate limit exceeded (max 10 per minute per sensor).")
        dq.append(now)


def reset_rate_limits_for_tests() -> None:
    with _RATE_LOCK:
        _UPLOAD_TIMESTAMPS.clear()


def ingest_sensor_pcap_gz(
    *,
    sensor_id: str,
    filename: str | None,
    fileobj: Any,
) -> dict[str, Any]:
    """Validate filename, gunzip (<=300 MB), check classic pcap magic, atomically rename .part -> .pcap."""
    sid = validate_sensor_id(sensor_id, allow_builtin_live=False)

    # Step 3: filename must match ^live_\d{8}_\d{6}\.pcap\.gz$
    raw_name = str(filename or "")
    if "/" in raw_name or "\\" in raw_name or not UPLOAD_FILENAME_RE.fullmatch(raw_name):
        raise SensorApiError(400, "Invalid filename; must match ^live_\\d{8}_\\d{6}\\.pcap\\.gz$.")

    # Double-check compressed size <= 50 MB
    fileobj.seek(0, os.SEEK_END)
    compressed_bytes = fileobj.tell()
    fileobj.seek(0)
    if compressed_bytes > MAX_SENSOR_WIRE_BYTES:
        raise SensorApiError(413, "Compressed upload exceeds 50 MB limit.")

    sensor_dir = get_sensors_dir() / sid
    pcap_dir = sensor_dir / "pcap"
    pcap_dir.mkdir(parents=True, exist_ok=True)

    pcap_name = raw_name[:-3]  # strip ".gz" -> live_YYYYmmdd_HHMMSS.pcap
    part_path = pcap_dir / f"{pcap_name}.part"
    final_path = pcap_dir / pcap_name

    decompressed_total = 0
    try:
        try:
            with gzip.GzipFile(fileobj=fileobj, mode="rb") as gz:
                first_chunk = gz.read(min(65536, MAX_SENSOR_DECOMPRESSED_BYTES + 1))
                if len(first_chunk) < 4 or first_chunk[:4] not in PCAP_MAGICS:
                    raise SensorApiError(400, "Payload is not a classic libpcap file (bad 4-byte magic).")

                decompressed_total += len(first_chunk)
                if decompressed_total > MAX_SENSOR_DECOMPRESSED_BYTES:
                    raise SensorApiError(413, "Decompressed PCAP exceeds 300 MB zip-bomb limit.")

                with part_path.open("wb") as out_fh:
                    out_fh.write(first_chunk)
                    while True:
                        chunk = gz.read(DECOMPRESS_CHUNK_SIZE)
                        if not chunk:
                            break
                        decompressed_total += len(chunk)
                        if decompressed_total > MAX_SENSOR_DECOMPRESSED_BYTES:
                            raise SensorApiError(413, "Decompressed PCAP exceeds 300 MB zip-bomb limit.")
                        out_fh.write(chunk)
                    out_fh.flush()
                    os.fsync(out_fh.fileno())
        except SensorApiError:
            raise
        except (gzip.BadGzipFile, EOFError, zlib.error, OSError) as exc:
            raise SensorApiError(400, f"Invalid gzip payload: {exc}") from exc

        # Step 6: atomic rename .part -> .pcap (os.replace invokes rename(2) on POSIX)
        os.replace(part_path, final_path)
    finally:
        if part_path.exists():
            try:
                part_path.unlink()
            except OSError:
                pass

    # Step 7: update status.json
    uploaded_at = _utc_now_iso()
    with _REGISTRY_LOCK:
        st = _read_sensor_status_json(sensor_dir)
        st["last_upload_at"] = uploaded_at
        st["uploads_total"] = int(st.get("uploads_total", 0)) + 1
        st["bytes_total"] = int(st.get("bytes_total", 0)) + int(compressed_bytes)
        st["pcap_bytes_total"] = int(st.get("pcap_bytes_total", 0)) + int(decompressed_total)
        st["last_chunk"] = pcap_name
        _write_sensor_status_json_unlocked(sensor_dir, st)

    return {"ok": True}


def revoke_sensor(sensor_id: str) -> dict[str, Any]:
    sid = validate_sensor_id(sensor_id, allow_builtin_live=False)
    sensors_dir = get_sensors_dir()

    with _REGISTRY_LOCK:
        entries = _load_registry_unlocked(sensors_dir)
        target = next((e for e in entries if e.get("id") == sid), None)
        if target is None:
            raise SensorApiError(404, f"Sensor '{sid}' not found.")
        target["revoked"] = True
        target["revoked_at"] = _utc_now_iso()
        _save_registry_unlocked(entries, sensors_dir)

    _run_sensor_systemctl(["disable", "--now"], sid)
    return {"ok": True, "id": sid, "revoked": True}


def delete_revoked_sensor(sensor_id: str) -> dict[str, Any]:
    raw_sid = str(sensor_id or "").strip()
    if raw_sid == "live":
        raise SensorApiError(400, "The built-in 'live' sensor (Server 2) can never be deleted.")
    sid = validate_sensor_id(raw_sid, allow_builtin_live=False)
    sensors_dir = get_sensors_dir()

    with _REGISTRY_LOCK:
        entries = _load_registry_unlocked(sensors_dir)
        target = next((e for e in entries if e.get("id") == sid), None)
        if target is None:
            raise SensorApiError(404, f"Sensor '{sid}' not found.")
        if not bool(target.get("revoked", False)):
            raise SensorApiError(400, f"Sensor '{sid}' must be revoked before it can be deleted.")

        src_dir = sensors_dir / sid
        archived_to: str | None = None
        if src_dir.exists():
            archive_root = sensors_dir / "_archive"
            archive_root.mkdir(parents=True, exist_ok=True)
            ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            dest_dir = archive_root / f"{sid}-{ts}"
            suffix_idx = 2
            while dest_dir.exists():
                dest_dir = archive_root / f"{sid}-{ts}-{suffix_idx}"
                suffix_idx += 1
            shutil.move(str(src_dir), str(dest_dir))
            archived_to = str(dest_dir)

        remaining = [e for e in entries if e.get("id") != sid]
        _save_registry_unlocked(remaining, sensors_dir)

    return {
        "ok": True,
        "id": sid,
        "deleted": True,
        "archived_to": archived_to,
    }


def _compute_remote_sensor_status(revoked: bool, last_upload_at: str | None, now_epoch: float) -> str:
    if revoked:
        return "offline"
    if not last_upload_at:
        return "waiting"
    ts = _parse_iso_epoch(last_upload_at)
    if ts is None:
        return "waiting"
    return "online" if (now_epoch - ts) < 180.0 else "offline"


def _alert_severity_counts(workdir: Path) -> tuple[int, int]:
    al = read_live_alerts(include_suppressed=False, live_dir=workdir)
    if not al.get("available"):
        return 0, 0
    sev = al.get("counts_by_severity") or {}
    high_cnt = int(sev.get("high", 0)) + int(sev.get("critical", 0))
    med_cnt = int(sev.get("medium", 0))
    return high_cnt, med_cnt


def list_sensors() -> list[dict[str, Any]]:
    now_epoch = time.time()
    result: list[dict[str, Any]] = []

    # 1. Built-in Server 2 sensor ("live" -> /var/lib/ids/live, read-only, non-deletable)
    live_dir = get_live_dir()
    live_st = read_live_status(live_dir=live_dir, unit_name=None)
    live_high, live_med = _alert_severity_counts(live_dir)
    live_online = bool(live_st.get("available") and live_st.get("running"))
    result.append(
        {
            "id": "live",
            "name": "Server 2 (built-in)",
            "builtin": True,
            "sensor_ips": [get_central_server_ip()],
            "status": "online" if live_online else "offline",
            "last_upload_at": None,
            "last_batch": live_st.get("last_batch_at"),
            "lag": live_st.get("last_lag_s"),
            "alerts_high": live_high,
            "alerts_med": live_med,
            "revoked": False,
        }
    )

    # 2. Registered remote capture sensors
    sensors_dir = get_sensors_dir()
    with _REGISTRY_LOCK:
        entries = _load_registry_unlocked(sensors_dir)

    for entry in entries:
        sid = str(entry.get("id", ""))
        if not sid:
            continue
        sdir = sensors_dir / sid
        st_json = _read_sensor_status_json(sdir)
        last_up = st_json.get("last_upload_at")
        is_revoked = bool(entry.get("revoked", False))
        status_str = _compute_remote_sensor_status(is_revoked, last_up, now_epoch)

        live_info = read_live_status(live_dir=sdir, unit_name=f"ids-sensor-proc@{sid}")
        high_cnt, med_cnt = _alert_severity_counts(sdir)

        result.append(
            {
                "id": sid,
                "name": entry.get("name", sid),
                "builtin": False,
                "sensor_ips": entry.get("sensor_ips", []),
                "iface_hint": entry.get("iface_hint"),
                "created_at": entry.get("created_at"),
                "status": status_str,
                "uploads_total": int(st_json.get("uploads_total", 0)),
                "bytes_total": int(st_json.get("bytes_total", 0)),
                "last_upload_at": last_up,
                "last_batch": live_info.get("last_batch_at"),
                "lag": live_info.get("last_lag_s"),
                "alerts_high": high_cnt,
                "alerts_med": med_cnt,
                "revoked": is_revoked,
            }
        )

    return result


def _resolve_sensor_workdir(sensor_id: str) -> tuple[str, Path, dict[str, Any] | None]:
    sid = validate_sensor_id(sensor_id, allow_builtin_live=True)
    if sid == "live":
        return "live", get_live_dir(), None

    sensors_dir = get_sensors_dir()
    with _REGISTRY_LOCK:
        entries = _load_registry_unlocked(sensors_dir)
    entry = next((e for e in entries if e.get("id") == sid), None)
    if entry is None:
        raise SensorApiError(404, f"Sensor '{sid}' not found.")
    return sid, sensors_dir / sid, entry


def get_sensor_status_payload(sensor_id: str) -> dict[str, Any]:
    sid, workdir, entry = _resolve_sensor_workdir(sensor_id)
    if sid == "live":
        data = read_live_status(live_dir=workdir, unit_name=None)
        data["sensor_id"] = "live"
        data["sensor_name"] = "Server 2 (built-in)"
        data["builtin"] = True
        data["revoked"] = False
        data["sensor_status"] = "online" if data.get("running") else "offline"
        data["last_upload_at"] = None
        return data

    assert entry is not None
    st_json = _read_sensor_status_json(workdir)
    last_up = st_json.get("last_upload_at")
    is_revoked = bool(entry.get("revoked", False))
    s_status = _compute_remote_sensor_status(is_revoked, last_up, time.time())

    data = read_live_status(live_dir=workdir, unit_name=f"ids-sensor-proc@{sid}")
    if not data.get("available") and workdir.is_dir():
        # Fresh sensor directory before first batch/log flush
        data = {
            "available": True,
            "running": s_status == "online",
            "systemd_state": data.get("systemd_state"),
            "last_batch_at": None,
            "last_batch_age_s": None,
            "last_batch_line": None,
            "last_lag_s": None,
            "last_proc_s": None,
            "last_batch_flows": None,
            "last_batch_events": None,
            "batches_last_10min": 0,
            "files_present": data.get("files_present", {}),
        }
    elif s_status == "online" and not data.get("running"):
        # Empty heartbeat chunks keep the sensor online even before first TCP/UDP flow batch
        data["running"] = True

    data["sensor_id"] = sid
    data["sensor_name"] = entry.get("name", sid)
    data["builtin"] = False
    data["revoked"] = is_revoked
    data["sensor_status"] = s_status
    data["last_upload_at"] = last_up
    data["uploads_total"] = int(st_json.get("uploads_total", 0))
    data["bytes_total"] = int(st_json.get("bytes_total", 0))
    return data


def get_sensor_alerts_payload(sensor_id: str, *, include_suppressed: bool = False) -> dict[str, Any]:
    sid, workdir, _ = _resolve_sensor_workdir(sensor_id)
    data = read_live_alerts(include_suppressed=include_suppressed, live_dir=workdir)
    if sid != "live" and not data.get("available") and workdir.is_dir():
        # Remote sensor exists, but no alerts_current.csv written yet (0 alerts / waiting for first batch)
        return {
            "available": True,
            "waiting_for_first_alerts": True,
            "include_suppressed": include_suppressed,
            "total_rows_in_file": 0,
            "suppressed_count": 0,
            "active_alert_count": 0,
            "count": 0,
            "counts_by_type": {},
            "counts_by_category": {
                "port_scan": 0,
                "ssh_bruteforce_suspected": 0,
                "model_alert_port_other": 0,
            },
            "counts_by_severity": {},
            "rows": [],
        }
    return data


def get_sensor_events_payload(sensor_id: str, *, limit: int = 100) -> dict[str, Any]:
    sid, workdir, _ = _resolve_sensor_workdir(sensor_id)
    data = read_live_events(limit=limit, live_dir=workdir)
    if sid != "live" and not data.get("available") and workdir.is_dir():
        return {
            "available": True,
            "waiting_for_first_events": True,
            "count": 0,
            "events": [],
        }
    return data
