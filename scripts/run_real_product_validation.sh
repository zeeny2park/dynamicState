#!/usr/bin/env bash
# Helper script for docs/REAL_PROJECT_VALIDATION_PROCEDURE.md (Phase 1.3-C3).
# Runs 5 repeated `dynamic-state diagnose` measurements (Run 1 = cold DWARF cache,
# Runs 2-5 = warm DWARF cache), preserving both JSON output and `/usr/bin/time -v`
# host peak RSS / timing logs for local OR remote SSH targets.
# Never writes SSH key paths or credentials into archived JSON artifacts.

set -euo pipefail

PID=""
DEBUG_ELF=""
OUT_DIR=""
SSH_HOST=""
SSH_USER=""
SSH_PORT="22"
SSH_KEY=""
REPEATS=5

while [[ $# -gt 0 ]]; do
  case "$1" in
    -p|--pid) PID="$2"; shift 2 ;;
    -d|--debug-image) DEBUG_ELF="$2"; shift 2 ;;
    --out-dir) OUT_DIR="$2"; shift 2 ;;
    --host|--remote-host) SSH_HOST="$2"; shift 2 ;;
    --user|--ssh-user) SSH_USER="$2"; shift 2 ;;
    --port|--ssh-port) SSH_PORT="$2"; shift 2 ;;
    --identity|--ssh-key) SSH_KEY="$2"; shift 2 ;;
    --repeats) REPEATS="$2"; shift 2 ;;
    *) echo "Unknown argument: $1" >&2; exit 2 ;;
  esac
done

if [[ -z "$PID" || -z "$DEBUG_ELF" || -z "$OUT_DIR" ]]; then
  echo "Usage: $0 --pid PID --debug-image DEBUG_ELF --out-dir DIR [--host HOST --user USER --port PORT --identity KEY] [--repeats 5]" >&2
  exit 2
fi

mkdir -p "$OUT_DIR"
export DYNAMICSTATE_DWARF_CACHE_DIR="$OUT_DIR/dwarf_cache"
rm -rf "$DYNAMICSTATE_DWARF_CACHE_DIR" && mkdir -p "$DYNAMICSTATE_DWARF_CACHE_DIR"

REMOTE_ARGS=()
if [[ -n "$SSH_HOST" ]]; then
  REMOTE_ARGS+=(--host "$SSH_HOST" --port "$SSH_PORT" --auto-deploy-collector)
  [[ -n "$SSH_USER" ]] && REMOTE_ARGS+=(--user "$SSH_USER")
  [[ -n "$SSH_KEY" ]] && REMOTE_ARGS+=(--identity "$SSH_KEY")
fi

# Record Build ID & binary metadata (never recording SSH keys/credentials)
{
  echo "dynamicstate_sha=$(git rev-parse HEAD 2>/dev/null || echo unknown)"
  echo "date_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "target_mode=$([[ -n "$SSH_HOST" ]] && echo remote_ssh || echo local)"
  echo "companion_elf_size=$(stat -c%s "$DEBUG_ELF" 2>/dev/null || echo unknown)"
  readelf -n "$DEBUG_ELF" 2>/dev/null | grep -E 'Build ID:' || true
  if [[ -z "$SSH_HOST" && -r "/proc/$PID/status" ]]; then
    grep -E '^(Name|Threads|VmSize|VmRSS|VmData):' "/proc/$PID/status" || true
    echo "target_vma_count=$(wc -l < "/proc/$PID/maps" 2>/dev/null || echo unknown)"
    readelf -n "/proc/$PID/exe" 2>/dev/null | grep -E 'Build ID:' || true
  fi
} > "$OUT_DIR/pre_complexity.txt"

for i in $(seq 1 "$REPEATS"); do
  CACHE_LABEL=$([[ "$i" -eq 1 ]] && echo "cold" || echo "warm")
  echo "[run $i/$REPEATS ($CACHE_LABEL)] diagnosing PID $PID..."
  /usr/bin/time -v dynamic-state diagnose -p "$PID" -d "$DEBUG_ELF" \
    "${REMOTE_ARGS[@]}" \
    --corpus "$OUT_DIR/corpus_${i}" --json \
    > "$OUT_DIR/run_${i}.json" 2> "$OUT_DIR/run_${i}.time"
done

echo "Validation artifacts saved to: $OUT_DIR (run_{1..$REPEATS}.json, run_{1..$REPEATS}.time, pre_complexity.txt)"
