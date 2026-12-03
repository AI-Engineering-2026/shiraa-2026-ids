"""Comprehensive verification suite for the AI-Powered Network Threat Detection Agent Demo.

Verifies:
1. Unmodified bundle cryptographic integrity (6/6 shipped files match BUNDLE_SHA256.txt).
2. Exact numerical identity between Demo Engine outputs and raw IDSRuntime outputs (0.0 diff).
3. 83-feature validator behavior on canonical CSV, Parquet, shuffled-column CSV, missing-feature CSV, and corrupt timestamps.
4. Column-order invariance: shuffled 83-feature columns produce bit-identical scores to canonical order.
5. FastAPI endpoints (/, /api/health, /api/analyze, /api/sample/*, /api/export/*) and UI constraint checks
   (exact title, Prototype notice, zero external CDN URLs, zero reference to other layers, no 'Real-Time' claim).
6. v2 Hardening & Upgrade checks:
   - profile=server2_v2 -> alarm_b2 all False, zero REVIEW_B2 verdicts.
   - /api/live/alerts?include_suppressed=true row count == (wc -l alerts_current.csv) - 1.
   - Empty LIVE_DIR -> /api/live/status, /api/live/alerts, /api/live/events return HTTP 200 with available=False.
   - Upload of a 30 MB file -> HTTP 413.
   - /api/docs and /openapi.json -> HTTP 404.
"""
from __future__ import annotations

import io
import os
import re
import sys
import tempfile
from pathlib import Path

import numpy as np
import pandas as pd
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "ids_bundle_v2_ft") not in sys.path:
    sys.path.insert(0, str(ROOT / "ids_bundle_v2_ft"))

import ids_runtime as ir  # noqa: E402
from demo_app.engine import verify_bundle_sha256  # noqa: E402
from demo_app.public_view import find_ip_tokens_outside_testnet3, pseudonymize_ip, pseudonymize_text  # noqa: E402
from demo_app.server import app  # noqa: E402


def _count_csv_lines(path: Path) -> int:
    """Equivalent to `wc -l` for newline-terminated CSV files (or non-empty lines if trailing newline omitted)."""
    raw = path.read_bytes()
    if not raw:
        return 0
    nl_count = raw.count(b"\n")
    return nl_count if raw.endswith(b"\n") else nl_count + 1


def main() -> int:
    passed = 0
    failed = 0

    def check(name: str, ok: bool, detail: str = "") -> None:
        nonlocal passed, failed
        if ok:
            passed += 1
            print(f"[PASS] {name}" + (f" — {detail}" if detail else ""))
        else:
            failed += 1
            print(f"[FAIL] {name}" + (f" — {detail}" if detail else ""))

    # 1. Bundle SHA-256 check
    integ = verify_bundle_sha256(ROOT / "ids_bundle_v2_ft")
    check(
        "Bundle SHA-256 integrity (zero modifications to weights, preprocessing, or ids_runtime.py)",
        integ["verified"] and integ["file_count"] == 6,
        f"{integ['file_count']}/6 files verified",
    )

    client = TestClient(app)
    admin_client = TestClient(app, headers={"X-IDS-Role": "admin"})

    # 2. UI & Constraint verification (HTML + CSS + JS)
    r_idx = client.get("/")
    r_css = client.get("/static/styles.css")
    r_js = client.get("/static/app.js")
    html = r_idx.text
    all_ui_assets = "\n".join([html, r_css.text, r_js.text])
    check(
        "UI serves title 'AI-Powered Network Threat Detection Agent', Prototype notice & static assets",
        r_idx.status_code == 200
        and r_css.status_code == 200
        and r_js.status_code == 200
        and "AI-Powered Network Threat Detection Agent" in html
        and "HACKATHON PROTOTYPE" in html,
    )
    ext_urls = re.findall(r'https?://[^\s"\'<>]+', all_ui_assets)
    check(
        "UI assets contain zero external CDN / network URLs (strict offline safety)",
        len(ext_urls) == 0,
        f"external URLs found: {len(ext_urls)}",
    )
    forbidden_layers = re.findall(
        r"\blayer\s*[1345]\b|الطبقة\s*(الأولى|الثالثة|الرابعة|الخامسة)",
        all_ui_assets,
        flags=re.I,
    )
    check(
        "UI assets contain zero references to Layers 1, 3, 4, or 5",
        len(forbidden_layers) == 0,
    )
    realtime_claims = re.findall(r"real[\s-]*time", html + "\n" + r_js.text, flags=re.I)
    check(
        "Honest wording: UI makes zero 'Real-Time' claims and includes Synthetic Demo Data badge",
        len(realtime_claims) == 0 and "Synthetic demo data" in html,
        f"real-time occurrences={len(realtime_claims)}",
    )

    # 3. Health endpoint
    r_health = client.get("/api/health")
    h_json = r_health.json()
    check(
        "GET /api/health reports ready status, 83 canonical features & server2_v2 calibration catalog",
        r_health.status_code == 200
        and h_json["status"] == "ready"
        and h_json["feature_count"] == 83
        and h_json["bundle_integrity"]["verified"] is True
        and "server2_v2" in h_json.get("calibration_catalog", {}).get("profiles", {}),
        f"backend={h_json['backend']}",
    )

    # 4. Direct IDSRuntime vs Demo API bit-identical score check (CSV & Parquet)
    csv_path = ROOT / "sample_data" / "demo_network_flows.csv"
    pq_path = ROOT / "sample_data" / "demo_network_flows.parquet"
    rt = ir.IDSRuntime(ROOT / "ids_bundle_v2_ft")
    df_csv = pd.read_csv(csv_path)
    direct_scores = rt.score(rt.prepare(df_csv), progress=False)

    with csv_path.open("rb") as fh:
        r_csv = admin_client.post(
            "/api/analyze",
            files={"file": ("demo_network_flows.csv", fh, "text/csv")},
            data={"profile": "cic_2017", "budget": "0.001"},
        )
    j_csv = r_csv.json()
    check(
        "POST /api/analyze accepts CSV & validates 83/83 canonical order (backward-compatible cic_2017)",
        r_csv.status_code == 200
        and j_csv["ok"] is True
        and j_csv["validation"]["present_feature_count"] == 83
        and j_csv["validation"]["is_canonical_order"] is True,
        f"flows={j_csv['summary']['total_flows']}, consensus={j_csv['summary']['consensus_threats']}",
    )

    with pq_path.open("rb") as fh:
        r_pq = admin_client.post(
            "/api/analyze",
            files={"file": ("demo_network_flows.parquet", fh, "application/octet-stream")},
            data={"profile": "cic_2017", "budget": "0.001"},
        )
    j_pq = r_pq.json()
    check(
        "POST /api/analyze accepts Parquet & matches CSV summary identically",
        r_pq.status_code == 200 and j_pq["summary"] == j_csv["summary"],
    )

    # 5. Export verification (CSV & Parquet downloads match direct IDSRuntime bit-for-bit)
    run_id = j_csv["run_id"]
    exp_csv = admin_client.get(f"/api/export/{run_id}?format=csv&filter=all")
    exp_pq = admin_client.get(f"/api/export/{run_id}?format=parquet&filter=all")
    df_exp_csv = pd.read_csv(io.BytesIO(exp_csv.content))
    df_exp_pq = pd.read_parquet(io.BytesIO(exp_pq.content))

    max_diff_pq = max(
        float(np.abs(df_exp_pq["nn_mean"].to_numpy() - direct_scores["nn_mean"].to_numpy()).max()),
        float(np.abs(df_exp_pq["b2_mean"].to_numpy() - direct_scores["b2_mean"].to_numpy()).max()),
    )
    max_diff_csv = max(
        float(np.abs(df_exp_csv["nn_mean"].to_numpy() - direct_scores["nn_mean"].to_numpy()).max()),
        float(np.abs(df_exp_csv["b2_mean"].to_numpy() - direct_scores["b2_mean"].to_numpy()).max()),
    )
    check(
        "Exported Parquet scores match raw IDSRuntime bit-for-bit",
        exp_pq.status_code == 200 and max_diff_pq == 0.0,
        f"max |diff| = {max_diff_pq:.2e}",
    )
    check(
        "Exported CSV scores match raw IDSRuntime within float text serialization",
        exp_csv.status_code == 200 and max_diff_csv < 1e-7,
        f"max |diff| = {max_diff_csv:.2e}",
    )

    # 6. Shuffled 83-feature column order detection & score invariance
    shuf_path = ROOT / "sample_data" / "demo_reordered_columns.csv"
    with shuf_path.open("rb") as fh:
        r_shuf = admin_client.post(
            "/api/analyze",
            files={"file": ("demo_reordered_columns.csv", fh, "text/csv")},
            data={"profile": "cic_2017", "budget": "0.001"},
        )
    j_shuf = r_shuf.json()
    exp_shuf = pd.read_parquet(
        io.BytesIO(admin_client.get(f"/api/export/{j_shuf['run_id']}?format=parquet").content)
    )
    direct_sub = rt.score(rt.prepare(df_csv.iloc[:120].reset_index(drop=True)), progress=False)
    shuf_diff = max(
        float(np.abs(exp_shuf["nn_mean"].to_numpy() - direct_sub["nn_mean"].to_numpy()).max()),
        float(np.abs(exp_shuf["b2_mean"].to_numpy() - direct_sub["b2_mean"].to_numpy()).max()),
    )
    check(
        "Validator detects permuted 83-feature order & reorders to produce bit-identical scores",
        j_shuf["ok"] is True
        and j_shuf["validation"]["is_canonical_order"] is False
        and shuf_diff == 0.0,
        f"in_order={j_shuf['validation']['in_order_feature_count']}/83, score max |diff|={shuf_diff:.2e}",
    )

    # 7. Negative validation tests (missing features & corrupt timestamps)
    bad_missing_df = df_csv.drop(columns=["Dst Port", "SYN Flag Count", "Idle Mean"]).iloc[:10]
    buf_missing = io.BytesIO(bad_missing_df.to_csv(index=False).encode("utf-8"))
    r_miss = admin_client.post(
        "/api/analyze",
        files={"file": ("missing_cols.csv", buf_missing, "text/csv")},
    )
    check(
        "Validator rejects input missing any of the 83 required features (HTTP 422)",
        r_miss.status_code == 422
        and r_miss.json()["ok"] is False
        and len(r_miss.json()["validation"]["missing_features"]) == 3,
    )

    bad_ts_df = df_csv.iloc[:10].copy()
    bad_ts_df.loc[2, "Timestamp"] = "NOT_A_TIMESTAMP"
    buf_ts = io.BytesIO(bad_ts_df.to_csv(index=False).encode("utf-8"))
    r_ts = admin_client.post(
        "/api/analyze",
        files={"file": ("bad_ts.csv", buf_ts, "text/csv")},
    )
    check(
        "Validator rejects input with unparseable timestamps (HTTP 422)",
        r_ts.status_code == 422
        and r_ts.json()["validation"]["data_health"]["unparseable_timestamps"] == 1,
    )

    # ==================== NEW V2 ACCEPTANCE TESTS ====================

    # 8. profile=server2_v2 on demo CSV -> alarm_b2 all False, zero REVIEW_B2 verdicts
    with csv_path.open("rb") as fh:
        r_s2 = admin_client.post(
            "/api/analyze",
            files={"file": ("demo_network_flows.csv", fh, "text/csv")},
            data={"profile": "server2_v2"},
        )
    j_s2 = r_s2.json()
    exp_s2 = pd.read_parquet(
        io.BytesIO(admin_client.get(f"/api/export/{j_s2['run_id']}?format=parquet&filter=all").content)
    )
    rows_s2 = j_s2["table"]["rows"]
    all_b2_false_ui = all(r["alarm_b2"] is False for r in rows_s2)
    all_b2_false_exp = not bool(exp_s2["alarm_b2"].any())
    no_review_b2_ui = all(r["verdict"] != "REVIEW_B2" for r in rows_s2)
    no_review_b2_exp = not bool((exp_s2["detection_verdict"] == "REVIEW_B2").any())
    check(
        "profile=server2_v2 sets alarm_b2=False on all rows and emits zero REVIEW_B2 verdicts",
        r_s2.status_code == 200
        and j_s2["calibration"]["profile"] == "server2_v2"
        and j_s2["calibration"]["nn_threshold"] == 0.0431
        and j_s2["calibration"]["b2_threshold"] is None
        and j_s2["summary"]["b2_alerts"] == 0
        and all_b2_false_ui
        and all_b2_false_exp
        and no_review_b2_ui
        and no_review_b2_exp,
        f"nn_alerts={j_s2['summary']['nn_alerts']}, b2_alerts={j_s2['summary']['b2_alerts']}",
    )

    # 9. /api/live/alerts?include_suppressed=true row count == wc -l alerts_current.csv - 1
    real_live_csv = Path(os.environ.get("LIVE_DIR", "/var/lib/ids/live")) / "alerts_current.csv"
    if real_live_csv.is_file():
        expected_rows = max(0, _count_csv_lines(real_live_csv) - 1)
        r_live_alerts = client.get("/api/live/alerts?include_suppressed=true")
        j_live_alerts = r_live_alerts.json()
        check(
            "/api/live/alerts?include_suppressed=true row count matches (wc -l $LIVE_DIR/alerts_current.csv) - 1",
            r_live_alerts.status_code == 200
            and j_live_alerts.get("available") is True
            and len(j_live_alerts.get("rows", [])) == expected_rows,
            f"api_rows={len(j_live_alerts.get('rows', []))}, csv_data_lines={expected_rows}",
        )
    else:
        prev_live_env = os.environ.get("LIVE_DIR")
        with tempfile.TemporaryDirectory() as tmp_live:
            fixture_csv = Path(tmp_live) / "alerts_current.csv"
            fixture_csv.write_text(
                "day,src,alert_type,severity,reasons,nn_max,flows,n_ports,max_ports_hour,top_port,top_share,first_seen,last_seen,suppressed\n"
                "2026-12-01,203.0.113.10,port_scan,high,ports=300,0.612,310,300,300,22,0.01,05:01:00,05:01:40,False\n"
                "2026-12-01,203.0.113.25,ssh_bruteforce_suspected,high,ssh_flows=42,0.941,42,1,1,22,1.00,05:02:00,05:04:10,False\n"
                "2026-12-01,198.51.100.7,model_alert_port_443,medium,nn_max=0.22,0.220,14,2,2,443,0.90,05:05:00,05:06:00,False\n"
                "2026-12-01,192.0.2.5,model_alert_port_80,low,allowlisted,0.085,12,1,1,80,1.00,05:00:10,05:08:00,True\n",
                encoding="utf-8",
            )
            os.environ["LIVE_DIR"] = tmp_live
            try:
                expected_rows = _count_csv_lines(fixture_csv) - 1
                r_la = client.get("/api/live/alerts?include_suppressed=true")
                j_la = r_la.json()
                check(
                    "/api/live/alerts?include_suppressed=true row count matches (wc -l alerts_current.csv) - 1 [fixture]",
                    r_la.status_code == 200
                    and j_la.get("available") is True
                    and len(j_la.get("rows", [])) == expected_rows
                    and j_la["rows"][0]["nn_max"] == 0.941,
                    f"api_rows={len(j_la.get('rows', []))}, csv_data_lines={expected_rows}",
                )
            finally:
                if prev_live_env is None:
                    os.environ.pop("LIVE_DIR", None)
                else:
                    os.environ["LIVE_DIR"] = prev_live_env

    # 10. Empty LIVE_DIR -> all three live endpoints return available: false, HTTP 200
    prev_env = os.environ.get("LIVE_DIR")
    with tempfile.TemporaryDirectory() as empty_dir:
        os.environ["LIVE_DIR"] = empty_dir
        try:
            r_ls = client.get("/api/live/status")
            r_la = client.get("/api/live/alerts")
            r_le = client.get("/api/live/events")
            check(
                "Empty LIVE_DIR: /api/live/status, /api/live/alerts, /api/live/events return HTTP 200 & available=false",
                r_ls.status_code == 200
                and r_la.status_code == 200
                and r_le.status_code == 200
                and r_ls.json().get("available") is False
                and r_la.json().get("available") is False
                and r_le.json().get("available") is False,
                f"statuses={[r_ls.status_code, r_la.status_code, r_le.status_code]}",
            )
        finally:
            if prev_env is None:
                os.environ.pop("LIVE_DIR", None)
            else:
                os.environ["LIVE_DIR"] = prev_env

    # 11. Upload of a 30 MB file -> HTTP 413
    oversized_payload = io.BytesIO(b"0" * (30 * 1024 * 1024))
    r_big = admin_client.post(
        "/api/analyze",
        files={"file": ("oversized_30mb.csv", oversized_payload, "text/csv")},
    )
    check(
        "Upload of a 30 MB file is rejected while streaming with HTTP 413",
        r_big.status_code == 413,
        f"status={r_big.status_code}",
    )

    # 12. /api/docs and /openapi.json -> HTTP 404
    r_docs = client.get("/api/docs")
    r_openapi = client.get("/openapi.json")
    r_default_docs = client.get("/docs")
    check(
        "Swagger/OpenAPI endpoints (/api/docs, /docs, /openapi.json) return HTTP 404",
        r_docs.status_code == 404
        and r_openapi.status_code == 404
        and r_default_docs.status_code == 404,
        f"codes={r_docs.status_code}/{r_default_docs.status_code}/{r_openapi.status_code}",
    )

    # 13. Cache-busting (?v=<8-char sha256>) & Cache-Control: no-cache on index.html and /static/*
    import gzip
    import hashlib
    import json
    import struct
    from demo_app.sensors import reset_rate_limits_for_tests

    exp_css_v = hashlib.sha256((ROOT / "demo_app" / "static" / "styles.css").read_bytes()).hexdigest()[:8]
    exp_js_v = hashlib.sha256((ROOT / "demo_app" / "static" / "app.js").read_bytes()).hexdigest()[:8]
    r_head_js = client.head("/static/app.js")
    r_head_idx = client.head("/")
    check(
        "Cache-busting ?v=<sha256[:8]> in index.html and Cache-Control: no-cache on / & /static/*",
        f'href="static/styles.css?v={exp_css_v}"' in html
        and f'src="static/app.js?v={exp_js_v}"' in html
        and r_idx.headers.get("cache-control", "").lower() == "no-cache"
        and r_css.headers.get("cache-control", "").lower() == "no-cache"
        and r_js.headers.get("cache-control", "").lower() == "no-cache"
        and r_head_js.headers.get("cache-control", "").lower() == "no-cache"
        and r_head_idx.status_code == 200
        and r_head_idx.headers.get("cache-control", "").lower() == "no-cache",
        f"styles.css?v={exp_css_v}, app.js?v={exp_js_v}",
    )

    # ==================== REMOTE CAPTURE SENSORS ACCEPTANCE TESTS ====================
    r_sh = client.get("/sensor/ids_sensor.sh")
    disk_sh = (ROOT / "demo_app" / "static" / "sensor" / "ids_sensor.sh").read_bytes()
    check(
        "GET /sensor/ids_sensor.sh serves unmodified sensor installer script",
        r_sh.status_code == 200 and r_sh.content == disk_sh and b"cmd_install()" in r_sh.content,
        f"bytes={len(r_sh.content)}",
    )

    prev_sensors_dir = os.environ.get("SENSORS_DIR")
    prev_skip_sys = os.environ.get("SENSORS_SKIP_SYSTEMCTL")
    with tempfile.TemporaryDirectory() as tmp_sensors:
        os.environ["SENSORS_DIR"] = tmp_sensors
        os.environ["SENSORS_SKIP_SYSTEMCTL"] = "1"
        reset_rate_limits_for_tests()
        try:
            # Create test sensor in isolated temp SENSORS_DIR (never logs or prints token)
            r_create = admin_client.post(
                "/api/sensors",
                json={"id": "unit-srv1", "name": "Unit Test Sensor 1", "sensor_ips": ["198.51.100.42"]},
            )
            c_json = r_create.json()
            tok = c_json.get("token", "")
            reg_path = Path(tmp_sensors) / "registry.json"
            reg_raw = reg_path.read_text(encoding="utf-8") if reg_path.is_file() else ""
            cfg_path = Path(tmp_sensors) / "unit-srv1" / "config.json"
            cfg_json = json.loads(cfg_path.read_text(encoding="utf-8")) if cfg_path.is_file() else {}
            r_reserved = admin_client.post(
                "/api/sensors",
                json={"id": "live", "name": "Reserved Live", "sensor_ips": ["198.51.100.99"]},
            )
            check(
                "POST /api/sensors creates sensor workdir, stores sha256(token) only, writes /32 config.json & rejects id='live'",
                r_create.status_code == 200
                and c_json.get("ok") is True
                and bool(tok)
                and tok not in reg_raw
                and hashlib.sha256(tok.encode("utf-8")).hexdigest() in reg_raw
                and cfg_json == {"internal": ["198.51.100.42/32"], "allowlist": [f"{os.environ.get('IDS_SERVER_ALLOWLIST_IP', '203.0.113.10')}/32"]}
                and r_reserved.status_code == 400,
                "id=unit-srv1, plaintext token absent from registry.json",
            )

            # Valid minimal classic libpcap (little-endian magic d4 c3 b2 a1, v2.4, snaplen 65535, LINKTYPE_ETHERNET=1)
            valid_pcap_bytes = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
            valid_gz = gzip.compress(valid_pcap_bytes)
            auth_hdr = {"Authorization": f"Bearer {tok}"}

            # (a) Upload with a bad token -> 403
            r_bad_tok = client.post(
                "/api/sensors/unit-srv1/upload",
                headers={"Authorization": "Bearer wrong-token-value"},
                files={"file": ("live_20261201_073000.pcap.gz", io.BytesIO(valid_gz), "application/gzip")},
            )
            check(
                "Sensor upload with a bad token -> HTTP 403",
                r_bad_tok.status_code == 403,
                f"status={r_bad_tok.status_code}",
            )

            # (b) Upload with a bad filename -> 400
            r_bad_name = client.post(
                "/api/sensors/unit-srv1/upload",
                headers=auth_hdr,
                files={"file": ("evil_capture.pcap.gz", io.BytesIO(valid_gz), "application/gzip")},
            )
            check(
                "Sensor upload with a bad filename -> HTTP 400",
                r_bad_name.status_code == 400,
                f"status={r_bad_name.status_code}",
            )

            # (c) Upload with a non-pcap gzipped payload -> 400
            non_pcap_gz = gzip.compress(b"NOT_A_PCAP_FILE_HEADER_1234567890")
            r_non_pcap = client.post(
                "/api/sensors/unit-srv1/upload",
                headers=auth_hdr,
                files={"file": ("live_20261201_073000.pcap.gz", io.BytesIO(non_pcap_gz), "application/gzip")},
            )
            check(
                "Sensor upload with non-pcap payload -> HTTP 400",
                r_non_pcap.status_code == 400,
                f"status={r_non_pcap.status_code}",
            )

            # (d) Upload oversize (> 50 MB wire body) -> 413
            oversize_sensor_buf = io.BytesIO(b"X" * (51 * 1024 * 1024))
            r_oversize_sensor = client.post(
                "/api/sensors/unit-srv1/upload",
                headers=auth_hdr,
                files={"file": ("live_20261201_073000.pcap.gz", oversize_sensor_buf, "application/gzip")},
            )
            check(
                "Sensor upload oversize (> 50 MB) -> HTTP 413",
                r_oversize_sensor.status_code == 413,
                f"status={r_oversize_sensor.status_code}",
            )

            # (e) Good gzipped classic pcap -> HTTP 200 and uncompressed .pcap appears in pcap/
            r_good_up = client.post(
                "/api/sensors/unit-srv1/upload",
                headers=auth_hdr,
                files={"file": ("live_20261201_073000.pcap.gz", io.BytesIO(valid_gz), "application/gzip")},
            )
            landed_pcap = Path(tmp_sensors) / "unit-srv1" / "pcap" / "live_20261201_073000.pcap"
            r_list = client.get("/api/sensors")
            sensors_list = r_list.json() if r_list.status_code == 200 else []
            srv1_row = next((s for s in sensors_list if s.get("id") == "unit-srv1"), {})
            r_s_status = client.get("/api/sensors/unit-srv1/status")
            r_s_alerts = client.get("/api/sensors/unit-srv1/alerts")
            r_s_events = client.get("/api/sensors/unit-srv1/events")
            check(
                "Sensor good pcap.gz upload -> HTTP 200, decompressed file appears in pcap/ & status='online'",
                r_good_up.status_code == 200
                and r_good_up.json() == {"ok": True}
                and landed_pcap.is_file()
                and landed_pcap.read_bytes() == valid_pcap_bytes
                and any(s.get("id") == "live" for s in sensors_list)
                and srv1_row.get("status") == "online"
                and r_s_status.status_code == 200
                and r_s_alerts.status_code == 200
                and r_s_events.status_code == 200,
                f"pcap_bytes={landed_pcap.stat().st_size if landed_pcap.is_file() else 0}, status={srv1_row.get('status')}",
            )

            # Enforce max 3 active sensors cap
            r_c2 = admin_client.post("/api/sensors", json={"id": "unit-srv2", "name": "S2", "sensor_ips": ["198.51.100.43"]})
            r_c3 = admin_client.post("/api/sensors", json={"id": "unit-srv3", "name": "S3", "sensor_ips": ["198.51.100.44"]})
            r_c4 = admin_client.post("/api/sensors", json={"id": "unit-srv4", "name": "S4", "sensor_ips": ["198.51.100.45"]})
            check(
                "Active sensor cap allows up to 3 active sensors and rejects a 4th active sensor (HTTP 400)",
                r_c2.status_code == 200 and r_c3.status_code == 200 and r_c4.status_code == 400,
                f"codes={[r_c2.status_code, r_c3.status_code, r_c4.status_code]}",
            )

            # (f) Revoke sensor -> subsequent upload with revoked token returns HTTP 403
            r_rev = admin_client.post("/api/sensors/unit-srv1/revoke")
            r_after_rev = client.post(
                "/api/sensors/unit-srv1/upload",
                headers=auth_hdr,
                files={"file": ("live_20261201_073100.pcap.gz", io.BytesIO(valid_gz), "application/gzip")},
            )
            check(
                "Revoked sensor token -> HTTP 403 on upload while keeping existing sensor data",
                r_rev.status_code == 200
                and r_rev.json().get("revoked") is True
                and r_after_rev.status_code == 403
                and landed_pcap.is_file(),
                f"revoke={r_rev.status_code}, upload_after_revoke={r_after_rev.status_code}",
            )

            # (g) Re-registering the same host/name/IP after revoke succeeds with a new unique ID (unit-srv1-2)
            r_rereg = admin_client.post(
                "/api/sensors",
                json={"id": "unit-srv1", "name": "Unit Test Sensor 1", "sensor_ips": ["198.51.100.42"]},
            )
            rereg_json = r_rereg.json()
            r_rev_rereg = admin_client.post(f"/api/sensors/{rereg_json.get('id', 'missing')}/revoke")
            r_bad_ip = admin_client.post(
                "/api/sensors",
                json={"name": "Bad IP Host", "sensor_ips": ["not-an-ip"]},
            )
            check(
                "Revoked sensor does not block re-registering same host/IP (assigns unique id) & invalid IP returns JSON error",
                r_rereg.status_code == 200
                and rereg_json.get("ok") is True
                and rereg_json.get("id") == "unit-srv1-2"
                and r_rev_rereg.status_code == 200
                and r_bad_ip.status_code == 400
                and r_bad_ip.json().get("ok") is False
                and bool(r_bad_ip.json().get("error")),
                f"new_id={rereg_json.get('id')}, bad_ip_status={r_bad_ip.status_code}",
            )

            # (h) Delete action: rejects 'live' & active sensors, removes revoked entry from registry.json, archives folder intact
            r_del_live_post = admin_client.post("/api/sensors/live/delete")
            r_del_live_http = admin_client.delete("/api/sensors/live")
            r_del_active = admin_client.delete("/api/sensors/unit-srv2")
            r_del_missing = admin_client.delete("/api/sensors/no-such-sensor")
            r_del_revoked = admin_client.post("/api/sensors/unit-srv1/delete")
            del_json = r_del_revoked.json()
            r_del_revoked2 = admin_client.delete("/api/sensors/unit-srv1-2")
            archive_root = Path(tmp_sensors) / "_archive"
            archived_dirs = sorted(archive_root.glob("unit-srv1-*")) if archive_root.is_dir() else []
            archived_srv1 = [d for d in archived_dirs if not d.name.startswith("unit-srv1-2-")]
            archived_pcap_ok = (
                len(archived_srv1) == 1
                and (archived_srv1[0] / "pcap" / "live_20261201_073000.pcap").is_file()
                and (archived_srv1[0] / "pcap" / "live_20261201_073000.pcap").read_bytes() == valid_pcap_bytes
            )
            reg_after_del = json.loads(reg_path.read_text(encoding="utf-8")).get("sensors", [])
            ids_after_del = [s.get("id") for s in reg_after_del]
            list_after_del = [s.get("id") for s in client.get("/api/sensors").json()]
            check(
                "Delete sensor: blocks 'live' & active sensors, removes revoked from registry.json, moves folder to _archive/<id>-<ts>",
                r_del_live_post.status_code == 400
                and r_del_live_http.status_code == 400
                and r_del_active.status_code == 400
                and r_del_missing.status_code == 404
                and r_del_revoked.status_code == 200
                and del_json.get("ok") is True
                and r_del_revoked2.status_code == 200
                and not (Path(tmp_sensors) / "unit-srv1").exists()
                and archived_pcap_ok
                and "unit-srv1" not in ids_after_del
                and "unit-srv1" not in list_after_del,
                f"archived_to={del_json.get('archived_to')}",
            )

            # (i) Frontend dialog, delete-button gating & record-mode full 203.0.113.0/24 IP/token masking checks
            js_text = r_js.text
            check(
                "Frontend dialog submit, revoked-only Delete button & full 203.0.113.0/24 record-mode IP/token masking",
                'id="addSensorForm" class="sensor-form" novalidate' in html
                and 'type="button" class="btn btn-primary" id="submitAddSensorBtn"' in html
                and "ids-record-net3:" in js_text
                and "$1.x" not in js_text
                and "[HIDDEN IN RECORD MODE]" in js_text
                and "TOKEN=<HIDDEN_IN_RECORD_MODE>" in js_text
                and "delete-sensor-btn" in js_text,
                "novalidate + explicit click/submit + 203.0.113.0/24 + token redaction verified",
            )

            # (j) Task 1 Check 1: Unauthenticated state-changing & upload endpoints return HTTP 401
            pub_explicit = TestClient(app, headers={"X-IDS-Role": "public"})
            spoof_client = TestClient(app, headers={"X-IDS-Role": "superadmin"})
            r_unauth_create = client.post(
                "/api/sensors",
                json={"name": "Blocked Public Create", "sensor_ips": ["198.51.100.88"]},
            )
            r_pub_create = pub_explicit.post(
                "/api/sensors",
                json={"name": "Blocked Public Create 2", "sensor_ips": ["198.51.100.89"]},
            )
            r_spoof_create = spoof_client.post(
                "/api/sensors",
                json={"name": "Blocked Spoof Create", "sensor_ips": ["198.51.100.90"]},
            )
            r_dup_hdr_create = client.post(
                "/api/sensors",
                headers=[("X-IDS-Role", "admin"), ("X-IDS-Role", "public")],
                json={"name": "Blocked Dup Header", "sensor_ips": ["198.51.100.91"]},
            )
            r_unauth_revoke = client.post("/api/sensors/unit-srv2/revoke")
            r_unauth_del_post = client.post("/api/sensors/unit-srv2/delete")
            r_unauth_del_http = client.delete("/api/sensors/unit-srv2")
            with csv_path.open("rb") as fh_unauth:
                r_unauth_analyze = client.post(
                    "/api/analyze",
                    files={"file": ("demo_network_flows.csv", fh_unauth, "text/csv")},
                )
            r_unauth_admin_exp = client.get(f"/api/export/{run_id}?format=csv&filter=all")
            check(
                "POST /api/sensors (and revoke, delete, /api/analyze, non-sample export) without admin auth -> HTTP 401",
                r_unauth_create.status_code == 401
                and r_pub_create.status_code == 401
                and r_spoof_create.status_code == 401
                and r_dup_hdr_create.status_code == 401
                and r_unauth_revoke.status_code == 401
                and r_unauth_del_post.status_code == 401
                and r_unauth_del_http.status_code == 401
                and r_unauth_analyze.status_code == 401
                and r_unauth_admin_exp.status_code == 401,
                f"codes={[r_unauth_create.status_code, r_unauth_revoke.status_code, r_unauth_del_post.status_code, r_unauth_del_http.status_code, r_unauth_analyze.status_code]}",
            )

            # (k) Task 1 Check 2: Public GET returns HTTP 200 and body has ZERO IPs outside 203.0.113.0/24
            r_dash = admin_client.post(
                "/api/sensors",
                json={"name": "Edge Sensor 198.51.100.77", "sensor_ips": ["198.51.100.77"]},
            )
            dash_real_id = r_dash.json().get("id", "")
            dash_pub_id = pseudonymize_text(dash_real_id)
            prev_live_for_pub = os.environ.get("LIVE_DIR")
            with tempfile.TemporaryDirectory() as tmp_pub_live:
                (Path(tmp_pub_live) / "alerts_current.csv").write_text(
                    "day,src,alert_type,severity,reasons,nn_max,flows,n_ports,max_ports_hour,top_port,top_share,first_seen,last_seen,suppressed\n"
                    "2026-12-03,198.51.100.43,port_scan,high,dst=198.51.100.10:22,0.881,120,95,95,22,0.02,06:01:00,06:01:40,False\n"
                    "2026-12-03,2001:db8::9,ssh_bruteforce_suspected,high,peer=::ffff:192.0.2.88,0.912,40,1,1,22,1.00,06:02:00,06:03:10,False\n",
                    encoding="utf-8",
                )
                (Path(tmp_pub_live) / "events.jsonl").write_text(
                    json.dumps(
                        {
                            "ts": "2026-12-03T06:03:12Z",
                            "kind": "batch",
                            "src": "192.0.2.53",
                            "dst": "198.51.100.10",
                            "note": "flow 198.51.100.43 -> 198.51.100.10 and 2001:db8::9",
                            "flows": 160,
                        }
                    )
                    + "\n",
                    encoding="utf-8",
                )
                os.environ["LIVE_DIR"] = tmp_pub_live
                try:
                    pub_urls = [
                        "/api/health",
                        "/api/live/status",
                        "/api/live/alerts?include_suppressed=true",
                        "/api/live/events?limit=100",
                        "/api/sensors",
                        f"/api/sensors/{dash_pub_id}/status",
                        f"/api/sensors/{dash_pub_id}/alerts?include_suppressed=true",
                        f"/api/sensors/{dash_pub_id}/events?limit=100",
                        "/api/sample/demo_csv?profile=server2_v2",
                        "/api/sample/reordered_csv?profile=cic_2017&budget=0.001",
                    ]
                    pub_resps = {u: client.get(u) for u in pub_urls}
                    sample_pub_json = pub_resps["/api/sample/demo_csv?profile=server2_v2"].json()
                    reord_pub_json = pub_resps["/api/sample/reordered_csv?profile=cic_2017&budget=0.001"].json()
                    sample_pub_run = sample_pub_json.get("run_id", "")
                    r_pub_exp_csv = client.get(f"/api/export/{sample_pub_run}?format=csv&filter=all")
                    r_pub_exp_pq = client.get(f"/api/export/{sample_pub_run}?format=parquet&filter=all")
                    df_pub_pq = pd.read_parquet(io.BytesIO(r_pub_exp_pq.content))
                    pq_text_dump = df_pub_pq.to_csv(index=False)

                    leaked: dict[str, list[str]] = {}
                    for u, resp in pub_resps.items():
                        bad_ips = find_ip_tokens_outside_testnet3(resp.text)
                        if bad_ips:
                            leaked[u] = bad_ips
                    for tag, txt in [("export_csv", r_pub_exp_csv.text), ("export_parquet", pq_text_dump)]:
                        bad_ips = find_ip_tokens_outside_testnet3(txt)
                        if bad_ips:
                            leaked[tag] = bad_ips

                    admin_sensors_raw = admin_client.get("/api/sensors").text
                    pub_sensors_raw = pub_resps["/api/sensors"].text
                    expected_masked_77 = pseudonymize_ip("198.51.100.77")
                    r_admin_html = admin_client.get("/admin")

                    check(
                        "Public GET endpoints return HTTP 200 & contain ZERO IPs outside 203.0.113.0/24 (fixture + samples + exports)",
                        all(r.status_code == 200 for r in pub_resps.values())
                        and r_pub_exp_csv.status_code == 200
                        and r_pub_exp_pq.status_code == 200
                        and len(leaked) == 0
                        and "198.51.100.77" in admin_sensors_raw
                        and "198.51.100.77" not in pub_sensors_raw
                        and expected_masked_77 in pub_sensors_raw
                        and pub_resps["/api/sensors"].headers.get("x-ids-view") == "public-pseudonymized"
                        and reord_pub_json.get("ok") is True
                        and reord_pub_json.get("validation", {}).get("present_feature_count") == 83
                        and reord_pub_json.get("validation", {}).get("is_canonical_order") is False
                        and '<meta name="ids-view-role" content="public" />' in html
                        and '<meta name="ids-view-role" content="admin" />' in r_admin_html.text,
                        f"checked={len(pub_resps) + 2} payloads, leaked={leaked}",
                    )
                finally:
                    if prev_live_for_pub is None:
                        os.environ.pop("LIVE_DIR", None)
                    else:
                        os.environ["LIVE_DIR"] = prev_live_for_pub
        finally:
            reset_rate_limits_for_tests()
            if prev_sensors_dir is None:
                os.environ.pop("SENSORS_DIR", None)
            else:
                os.environ["SENSORS_DIR"] = prev_sensors_dir
            if prev_skip_sys is None:
                os.environ.pop("SENSORS_SKIP_SYSTEMCTL", None)
            else:
                os.environ["SENSORS_SKIP_SYSTEMCTL"] = prev_skip_sys

    # Also verify real LIVE_DIR / SENSORS_DIR (if present on Server 2) leak zero non-203.0.113.0/24 IPs on public GETs
    real_pub_urls = [
        "/api/live/status",
        "/api/live/alerts?include_suppressed=true",
        "/api/live/events?limit=100",
        "/api/sensors",
    ]
    real_pub_resps = {u: client.get(u) for u in real_pub_urls}
    real_leaks = {
        u: find_ip_tokens_outside_testnet3(resp.text)
        for u, resp in real_pub_resps.items()
        if find_ip_tokens_outside_testnet3(resp.text)
    }
    check(
        "Real-disk public GETs (/api/live/*, /api/sensors) return HTTP 200 with zero IPs outside 203.0.113.0/24",
        all(r.status_code == 200 for r in real_pub_resps.values()) and len(real_leaks) == 0,
        f"leaks={real_leaks}",
    )

    print(f"\nSUMMARY: {passed} passed, {failed} failed.")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
