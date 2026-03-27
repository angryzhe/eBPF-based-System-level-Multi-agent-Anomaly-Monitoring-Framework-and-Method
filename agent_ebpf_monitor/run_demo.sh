#!/usr/bin/env bash
set -euo pipefail

PROFILE="${1:-demo}"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT_DIR="${ROOT_DIR}/out/${PROFILE}-$(date +%Y%m%d-%H%M%S)"
mkdir -p "${OUT_DIR}"

case "${PROFILE}" in
  demo)
    CONNECT_THRESHOLD=5
    LOOP_THRESHOLD=6
    WINDOW_SECONDS=20
    ALERT_COOLDOWN_SECONDS=5
    EXCLUDE_COMM="systemd-oomd,irqbalance,gnome-terminal-"
    ENABLE_SSL_UPROBES=1
    ;;
  production)
    CONNECT_THRESHOLD=30
    LOOP_THRESHOLD=40
    WINDOW_SECONDS=10
    ALERT_COOLDOWN_SECONDS=15
    EXCLUDE_COMM="systemd-oomd,irqbalance"
    ENABLE_SSL_UPROBES=1
    ;;
  *)
    echo "unknown profile: ${PROFILE} (use demo|production)"
    exit 1
    ;;
esac

SUDO=""
if [[ "${EUID}" -ne 0 ]]; then
  SUDO="sudo"
fi

MONITOR_CMD=(
  python3 "${ROOT_DIR}/monitor.py"
  --json
  --detect-anomaly
  --baseline-enable
  --baseline-state-file "${OUT_DIR}/baseline_state.json"
  --baseline-interval-seconds 15
  --workspace-root "${ROOT_DIR}"
  --events-file "${OUT_DIR}/events.jsonl"
  --alerts-file "${OUT_DIR}/alerts.jsonl"
  --connect-threshold "${CONNECT_THRESHOLD}"
  --loop-threshold "${LOOP_THRESHOLD}"
  --window-seconds "${WINDOW_SECONDS}"
  --alert-cooldown-seconds "${ALERT_COOLDOWN_SECONDS}"
  --exclude-comm "${EXCLUDE_COMM}"
)
if [[ "${ENABLE_SSL_UPROBES}" -eq 1 ]]; then
  MONITOR_CMD+=(--enable-ssl-uprobes)
fi

echo "[1/4] starting monitor (${PROFILE}) ..."
${SUDO} "${MONITOR_CMD[@]}" >"${OUT_DIR}/monitor.log" 2>&1 &
MONITOR_PID=$!
cleanup() {
  if kill -0 "${MONITOR_PID}" >/dev/null 2>&1; then
    # Prefer graceful shutdown so monitor can flush/save state files.
    kill -INT "${MONITOR_PID}" >/dev/null 2>&1 || true
    for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
      if ! kill -0 "${MONITOR_PID}" >/dev/null 2>&1; then
        break
      fi
      sleep 0.3
    done
    # Fallback force stop if still alive.
    if kill -0 "${MONITOR_PID}" >/dev/null 2>&1; then
      kill "${MONITOR_PID}" >/dev/null 2>&1 || true
    fi
    wait "${MONITOR_PID}" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT
sleep 2
if ! kill -0 "${MONITOR_PID}" >/dev/null 2>&1; then
  echo "monitor failed to start; check ${OUT_DIR}/monitor.log"
  exit 1
fi

echo "[2/4] triggering base workload ..."
python3 "${ROOT_DIR}/simulate_agents.py" || true

echo "[3/4] triggering anomaly workload ..."
python3 "${ROOT_DIR}/simulate_anomalies.py" || true
python3 "${ROOT_DIR}/simulate_ssl_traffic.py" --host example.com --count 3 || true
sleep 3

echo "[4/4] stopping monitor ..."
cleanup
trap - EXIT

python3 "${ROOT_DIR}/summarize_demo.py" --out-dir "${OUT_DIR}" || true
