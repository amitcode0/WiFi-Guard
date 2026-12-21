#!/bin/bash
set -uo pipefail

APP_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$APP_DIR" || exit 1
HOST="${HOST:-0.0.0.0}"
PORT="${PORT:-8090}"
LOG_DIR="$APP_DIR/logs"
LOG_FILE="$LOG_DIR/wifi-guard.log"

if [ "$(id -u)" -ne 0 ]; then
  echo "Root privileges are required to scan and block devices. Elevating with sudo..."
  exec sudo -- env "HOST=$HOST" "PORT=$PORT" "$APP_DIR/start.command" "$@"
fi

if [ ! -x "$APP_DIR/.venv/bin/python" ]; then
  echo "Setting up the virtual environment..."
  python3 -m venv "$APP_DIR/.venv" || exit 1
  "$APP_DIR/.venv/bin/pip" install --quiet --upgrade pip || exit 1
  "$APP_DIR/.venv/bin/pip" install --quiet -r "$APP_DIR/requirements.txt" || exit 1
fi

echo "Stopping any running WiFi Guard process on port $PORT..."
OLD_PIDS="$(lsof -nP -tiTCP:"$PORT" -sTCP:LISTEN 2>/dev/null || true)"

if [ -n "$OLD_PIDS" ]; then
  for pid in $OLD_PIDS; do
    CMD="$(ps -p "$pid" -o command= 2>/dev/null || true)"
    case "$CMD" in
      *app.py*) ;;
      *)
        echo "Port $PORT is in use by a process that is not WiFi Guard:"
        echo "  $CMD"
        echo "Stop it first, or run with a different port: PORT=9000 $0"
        exit 1
        ;;
    esac
  done

  kill -TERM $OLD_PIDS 2>/dev/null || true
  for _ in 1 2 3 4 5 6 7 8 9 10; do
    [ -z "$(lsof -nP -tiTCP:"$PORT" -sTCP:LISTEN 2>/dev/null || true)" ] && break
    sleep 0.5
  done

  REMAINING="$(lsof -nP -tiTCP:"$PORT" -sTCP:LISTEN 2>/dev/null || true)"
  if [ -n "$REMAINING" ]; then
    echo "Force-stopping leftover process(es): $REMAINING"
    kill -KILL $REMAINING 2>/dev/null || true
    sleep 0.5
  fi
fi

if [ -n "$(lsof -nP -tiTCP:"$PORT" -sTCP:LISTEN 2>/dev/null || true)" ]; then
  echo "Could not free port $PORT:"
  lsof -nP -iTCP:"$PORT" -sTCP:LISTEN
  exit 1
fi

mkdir -p "$LOG_DIR" || exit 1
if [ -f "$LOG_FILE" ] && [ "$(wc -c < "$LOG_FILE" | tr -d ' ')" -gt 5242880 ]; then
  mv -f "$LOG_FILE" "$LOG_FILE.1"
fi

LAN_IP="$(ipconfig getifaddr en0 2>/dev/null || python3 -c 'import socket; s=socket.socket(); s.connect(("8.8.8.8", 80)); print(s.getsockname()[0]); s.close()' 2>/dev/null || echo unknown)"

printf '\n===== WiFi Guard started %s =====\n' "$(date '+%Y-%m-%d %H:%M:%S %Z')" | tee -a "$LOG_FILE"
echo "Dashboard on this Mac: http://127.0.0.1:$PORT"
if [ "$HOST" = "0.0.0.0" ]; then
  if [ "$LAN_IP" != "unknown" ]; then
    echo "Open on iPhone / same WiFi: http://$LAN_IP:$PORT"
  fi
  echo "LAN access: enabled (no login; use only on a trusted home network)."
else
  echo "LAN access: off (set HOST=0.0.0.0 to use the dashboard from iPhone)."
fi
echo "Log file:  $LOG_FILE"
echo "Keep this window open. Press Ctrl+C to stop."
echo

PYTHONUNBUFFERED=1 "$APP_DIR/.venv/bin/python" "$APP_DIR/app.py" 2>&1 | tee -a "$LOG_FILE"
