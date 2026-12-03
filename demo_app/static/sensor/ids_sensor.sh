#!/usr/bin/env bash
# ids_sensor.sh - lightweight capture sensor for the Layer-2 IDS (demo / reference).
#
# Runs on the server you want to monitor. Every CHUNK seconds it closes a classic-pcap file
# (UTC-named live_YYYYmmdd_HHMMSS.pcap), gzips it and uploads it over HTTPS to the central
# IDS server, which runs CICFlowMeter + the model + the source-level alert layer.
# The sensor never receives commands, and the central server holds no credentials for this host:
# the sensor only pushes files with its own revocable token.
#
#   install:   sudo CENTRAL=https://host:port SENSOR_ID=srv1 TOKEN=... IFACE=eth0 bash ids_sensor.sh install
#   status:    systemctl status ids-sensor ; journalctl -u ids-sensor -f
#   uninstall: sudo bash /usr/local/bin/ids-sensor uninstall
#
# Only install it on servers you own or are authorized to monitor: it captures all traffic on IFACE.
set -euo pipefail

ENV_FILE=/etc/ids-sensor.env
BIN=/usr/local/bin/ids-sensor
UNIT=/etc/systemd/system/ids-sensor.service
SPOOL=/var/lib/ids-sensor/spool

log() { echo "[ids-sensor] $(date -u +%FT%TZ) $*"; }
die() { log "ERROR: $*"; exit 1; }

need_root() { [ "$(id -u)" -eq 0 ] || die "run as root (sudo)"; }

cmd_install() {
  need_root
  : "${CENTRAL:?set CENTRAL=https://host:port}" "${SENSOR_ID:?set SENSOR_ID}" "${TOKEN:?set TOKEN}"
  IFACE="${IFACE:-$(ip route show default 2>/dev/null | awk '/default/ {print $5; exit}')}"
  [ -n "$IFACE" ] || die "could not detect interface; set IFACE=..."
  [[ "$SENSOR_ID" =~ ^[a-z0-9-]{1,32}$ ]] || die "SENSOR_ID must match [a-z0-9-]{1,32}"
  [[ "$CENTRAL" =~ ^https:// ]] || die "CENTRAL must be an https:// URL"

  for t in tcpdump curl gzip; do
    if ! command -v "$t" >/dev/null; then
      if command -v apt-get >/dev/null; then apt-get update -qq && apt-get install -y -qq tcpdump curl gzip
      else die "$t is missing; install it and retry"; fi
    fi
  done

  install -m 0755 "$0" "$BIN"
  umask 077
  cat > "$ENV_FILE" <<EOF
CENTRAL=$CENTRAL
SENSOR_ID=$SENSOR_ID
TOKEN=$TOKEN
IFACE=$IFACE
CHUNK=${CHUNK:-60}
MAX_SPOOL_MB=${MAX_SPOOL_MB:-500}
EOF
  chmod 600 "$ENV_FILE"
  umask 022

  cat > "$UNIT" <<EOF
[Unit]
Description=Layer-2 IDS capture sensor ($SENSOR_ID)
After=network-online.target
Wants=network-online.target

[Service]
EnvironmentFile=$ENV_FILE
# Offloads off so packets match what CICFlowMeter expects (same setting as the central server).
ExecStartPre=-/usr/sbin/ethtool -K \${IFACE} gro off tso off gso off lro off
ExecStart=$BIN run
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable --now ids-sensor
  log "installed: sensor=$SENSOR_ID iface=$IFACE central=$CENTRAL"
  log "check: systemctl status ids-sensor ; journalctl -u ids-sensor -f"
}

cmd_uninstall() {
  need_root
  systemctl disable --now ids-sensor 2>/dev/null || true
  rm -f "$UNIT" "$ENV_FILE" "$BIN"
  rm -rf /var/lib/ids-sensor
  systemctl daemon-reload
  log "uninstalled (token removed from this host; revoke it on the central server too)"
}

spool_cap() {
  local max_kb=$(( MAX_SPOOL_MB * 1024 ))
  while [ "$(du -sk "$SPOOL" | cut -f1)" -gt "$max_kb" ]; do
    local oldest; oldest=$(ls -1 "$SPOOL"/live_*.pcap 2>/dev/null | head -n1) || true
    [ -n "$oldest" ] || break
    log "spool over ${MAX_SPOOL_MB} MB (central unreachable?): dropping $(basename "$oldest")"
    rm -f "$oldest"
  done
}

upload() {
  local f="$1" name gz
  name=$(basename "$f")
  gz="$f.gz"
  gzip -c "$f" > "$gz"
  if curl -fsS --max-time 120 --retry 2 \
       -H "Authorization: Bearer $TOKEN" \
       -F "file=@$gz;filename=$name.gz;type=application/gzip" \
       "$CENTRAL/api/sensors/$SENSOR_ID/upload" >/dev/null; then
    rm -f "$f" "$gz"
    return 0
  fi
  rm -f "$gz"
  return 1
}

cmd_run() {
  need_root
  # shellcheck disable=SC1090
  [ -f "$ENV_FILE" ] && . "$ENV_FILE"
  : "${CENTRAL:?}" "${SENSOR_ID:?}" "${TOKEN:?}" "${IFACE:?}"
  CHUNK="${CHUNK:-60}"; MAX_SPOOL_MB="${MAX_SPOOL_MB:-500}"
  mkdir -p "$SPOOL"

  # Do not capture our own uploads to the central server.
  local hostport host port
  hostport="${CENTRAL#https://}"; hostport="${hostport%%/*}"
  host="${hostport%%:*}"; port="${hostport##*:}"; [ "$port" = "$hostport" ] && port=443
  local filter="not (host $host and tcp port $port)"

  TZ=UTC tcpdump -i "$IFACE" -n -s 0 -G "$CHUNK" -Z root -w "$SPOOL/live_%Y%m%d_%H%M%S.pcap" "$filter" \
    >/dev/null 2>&1 &
  local cap=$!
  trap 'kill $cap 2>/dev/null; exit 0' TERM INT
  log "capturing $IFACE every ${CHUNK}s -> $CENTRAL (sensor $SENSOR_ID), filter: $filter"

  local fails=0
  while true; do
    kill -0 "$cap" 2>/dev/null || die "tcpdump stopped (check interface $IFACE)"
    # every file except the newest is closed; empty chunks are uploaded too (they act as a heartbeat)
    mapfile -t files < <(ls -1 "$SPOOL"/live_*.pcap 2>/dev/null | head -n -1)
    for f in "${files[@]}"; do
      if upload "$f"; then
        [ "$fails" -gt 0 ] && log "central reachable again"
        fails=0
      else
        fails=$((fails + 1))
        [ $((fails % 10)) -eq 1 ] && log "upload failed for $(basename "$f") (attempt $fails); keeping it in spool"
        break
      fi
    done
    spool_cap
    sleep 5
  done
}

case "${1:-}" in
  install)   cmd_install ;;
  run)       cmd_run ;;
  uninstall) cmd_uninstall ;;
  *) echo "usage: $0 install|run|uninstall"; exit 2 ;;
esac
