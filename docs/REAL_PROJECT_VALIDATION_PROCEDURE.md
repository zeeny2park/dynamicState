# Real-Project Large C/C++ Validation Procedure (Phase 1.3-C)

> **Current Status:** `BLOCKED` — No authorized production C/C++ product source/binary is available in this sandbox environment. Do not treat synthetic 102K LOC benchmarks as a substitute for real-product validation.

---

## 1. Prerequisites
- An authorized, running Linux C/C++ target process (`PID`) on a local or remote SSH host.
- Matching **unstripped** companion ELF binary (`DEBUG_ELF`) with matching GNU Build ID (and optionally source tree for exact source-line & static-candidate verification).
- Read permissions (`ptrace_scope` / `CAP_SYS_PTRACE` locally, or SSH key access for remote targets).

---

## 2. Pre-Diagnosis Complexity Baseline Commands

Collect and record all runtime and binary complexity metrics **before** running `dynamic-state diagnose`:

```bash
# 1) Source LOC (if source tree is available)
find "$SRC_DIR" -type f \( -name '*.c' -o -name '*.cc' -o -name '*.cpp' -o -name '*.h' -o -name '*.hpp' \) -print0 \
  | xargs -0 wc -l | tail -n 1

# 2) ELF size and DWARF section sizes (.debug_info, .debug_line, .debug_str, .eh_frame)
ls -lh "$DEBUG_ELF"
readelf -S -W "$DEBUG_ELF" | awk '/\.debug_|\.eh_frame/ {print $2, $6}'

# 3) Compilation unit (CU) count and function/subprogram count
readelf --debug-dump=info "$DEBUG_ELF" | grep -c 'DW_TAG_compile_unit'
nm -C "$DEBUG_ELF" | grep -cE ' [TtWwVv] '

# 4) Live process runtime complexity (Thread count, RSS, VSZ, VMA count)
grep -E '^(Name|Threads|VmSize|VmRSS|VmData):' "/proc/$PID/status"
wc -l "/proc/$PID/maps"

# 5) Allocator / libc detection
ldd "$(readlink -f "/proc/$PID/exe")" 2>/dev/null || grep -E 'libc|jemalloc|tcmalloc|musl' "/proc/$PID/maps" | head -n 10
```

---

## 3. Execution & Repeated Measurement Procedure

Run at least **5 repeated measurements** (recording cold vs warm DWARF cache separately) using the default `LOW_IMPACT` zero-stop budget (do **not** inflate budgets to hide bottlenecks):

```bash
# Local target (5 runs)
for i in 1 2 3 4 5; do
  /usr/bin/time -v dynamic-state diagnose -p "$PID" -d "$DEBUG_ELF" \
    --corpus "/tmp/ds_real_val_run_${i}" --json \
    > "/tmp/ds_real_val_run_${i}.json" 2> "/tmp/ds_real_val_run_${i}.time"
done

# Remote SSH target (5 runs, zero target-side Python/GDB/web dependencies)
for i in 1 2 3 4 5; do
  dynamic-state diagnose -p "$PID" -d "$DEBUG_ELF" \
    --host "$SSH_HOST" --user "$SSH_USER" --identity "$SSH_KEY" --auto-deploy-collector \
    --corpus "/tmp/ds_real_remote_run_${i}" --json \
    > "/tmp/ds_real_remote_run_${i}.json"
done
```

---

## 4. Required Validation Metrics Table

Record every field below from the resulting JSON reports and `/usr/bin/time -v` logs:

| Metric | Source Field |
| :--- | :--- |
| Source LOC | `wc -l` total |
| ELF size & DWARF section sizes | `ls -lh` / `readelf -S -W` |
| Functions & Compilation Units | `nm` / `DW_TAG_compile_unit` count |
| Live Thread Count / RSS / VSZ / VMA Count | `/proc/$PID/status`, `/proc/$PID/maps` |
| Heap & Allocator Characteristics | `target.abi`, `not_covered` (`heap_cap`, `unsupported_on_target`) |
| Recipe Coverage | `len(checks_run)`, `not_covered` |
| Evidence Volume & Linkage | `EvidenceLedger` admitted count vs `findings[].evidence_ids` |
| Total Diagnosis Time (median / p95 / min / max) | `duration_s` across 5 runs |
| Peak Host Memory | `Maximum resident set size` from `/usr/bin/time -v` |
| Collection Impact | `collection_impact.zero_stop`, `measured_stop_ms`, remote command count & bytes |
| Verdict Quality | `verdict`, `confidence`, `stop_reason`, `healthy_scope` |

---

## 5. Acceptance Gate for Full GO
- Zero target stops (`measured_stop_ms == 0.0`) under default `LOW_IMPACT`.
- Known fault scenarios confirm with traceable `EvidenceLedger` records (`CONFIRMED_FAULT` / `PROBABLE_FAULT`).
- Healthy baseline never returns `HEALTHY` if required baseline checks failed or were skipped.
- Remote SSH runs complete within budget without target-side Python, GDB, daemon, or web server dependencies.
