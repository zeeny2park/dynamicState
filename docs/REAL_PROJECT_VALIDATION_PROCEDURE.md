# Real-Project Large C/C++ Validation Procedure (Phase 1.3-C3)

> **Current Status:** `BLOCKED` — No authorized production 100K+ LOC C/C++ product binary or live remote SSH embedded endpoint is available in this sandbox environment. Do not treat synthetic 102K LOC benchmarks as a substitute for real-product validation.

---

## 1. Prerequisites
- An authorized, running Linux C/C++ target process (`PID`) on a local or remote SSH host.
- Matching **unstripped** companion ELF binary (`DEBUG_ELF`) on the host with matching GNU Build ID (and optional source tree for exact source-line & static-candidate verification).
- Read permissions (`kernel.yama.ptrace_scope` / `CAP_SYS_PTRACE` locally, or SSH key-based access for remote targets).
- **Security Rule:** Never write SSH private keys, key paths, passphrases, or credentials into `validation_result.json` or any archived artifact.

---

## 2. Pre-Diagnosis Complexity & Build ID Verification

Collect and archive all runtime, binary, and GNU Build ID metrics **before** running `dynamic-state diagnose`:

```bash
# 1) Source LOC (if source tree is available)
find "$SRC_DIR" -type f \( -name '*.c' -o -name '*.cc' -o -name '*.cpp' -o -name '*.h' -o -name '*.hpp' \) -print0 \
  | xargs -0 wc -l | tail -n 1

# 2) ELF size, GNU Build ID, and DWARF section sizes (.debug_info, .debug_line, .debug_str, .eh_frame)
ls -lh "$DEBUG_ELF"
readelf -n "$DEBUG_ELF" | grep -E 'Build ID:'
readelf -S -W "$DEBUG_ELF" | awk '/\.debug_|\.eh_frame/ {print $2, $6}'

# 3) Live executable GNU Build ID verification (local; on remote SSH run readelf -n /proc/$PID/exe on target)
readelf -n "/proc/$PID/exe" | grep -E 'Build ID:'

# 4) Compilation unit (CU) count and function/subprogram count
readelf --debug-dump=info "$DEBUG_ELF" | grep -c 'DW_TAG_compile_unit'
nm -C "$DEBUG_ELF" | grep -cE ' [TtWwVv] '

# 5) Live process runtime complexity (Target Thread count, Target RSS/VSZ, VMA count)
grep -E '^(Name|Threads|VmSize|VmRSS|VmData):' "/proc/$PID/status"
wc -l "/proc/$PID/maps"

# 6) Allocator / libc detection
ldd "$(readlink -f "/proc/$PID/exe")" 2>/dev/null || grep -E 'libc|jemalloc|tcmalloc|musl' "/proc/$PID/maps" | head -n 10
```

---

## 3. Execution & Five-Run Cold/Warm Cache Methodology

Use the default `LOW_IMPACT` zero-stop budget (do **not** inflate `--time-limit` to hide bottlenecks).
- **Run 1 (Cold DWARF cache):** Start with an empty `DYNAMICSTATE_DWARF_CACHE_DIR`.
- **Runs 2–5 (Warm DWARF cache):** Reuse the same `DYNAMICSTATE_DWARF_CACHE_DIR` to measure steady-state latency separately from cold indexing.
- **Host vs. Target Memory:** Target memory is recorded from `/proc/$PID/status` (`VmRSS`/`VmSize`); **Host diagnostic peak RSS** is recorded independently per run from `/usr/bin/time -v` (`Maximum resident set size (kbytes)`).

You can run the helper script directly:
```bash
# Local 5-run validation
scripts/run_real_product_validation.sh --pid "$PID" --debug-image "$DEBUG_ELF" --out-dir /tmp/ds_real_val

# Remote SSH 5-run validation (zero target-side Python/GDB/web dependencies)
scripts/run_real_product_validation.sh --pid "$PID" --debug-image "$DEBUG_ELF" \
  --host "$SSH_HOST" --user "$SSH_USER" --identity "$SSH_KEY" --out-dir /tmp/ds_real_remote_val
```

Or invoke `dynamic-state diagnose` directly (every CLI flag matches `extractor/cli.py`):

```bash
export DYNAMICSTATE_DWARF_CACHE_DIR="/tmp/ds_real_val/dwarf_cache"
rm -rf "$DYNAMICSTATE_DWARF_CACHE_DIR" && mkdir -p "$DYNAMICSTATE_DWARF_CACHE_DIR"

# Local target (5 runs, preserving both JSON output and /usr/bin/time -v timing artifacts)
for i in 1 2 3 4 5; do
  /usr/bin/time -v dynamic-state diagnose -p "$PID" -d "$DEBUG_ELF" \
    --corpus "/tmp/ds_real_val/corpus_${i}" --json \
    > "/tmp/ds_real_val/run_${i}.json" 2> "/tmp/ds_real_val/run_${i}.time"
done

# Remote SSH target (5 runs, preserving BOTH JSON output and /usr/bin/time -v timing artifacts)
for i in 1 2 3 4 5; do
  /usr/bin/time -v dynamic-state diagnose -p "$PID" -d "$DEBUG_ELF" \
    --host "$SSH_HOST" --user "$SSH_USER" --identity "$SSH_KEY" --auto-deploy-collector \
    --corpus "/tmp/ds_real_remote_val/corpus_${i}" --json \
    > "/tmp/ds_real_remote_val/run_${i}.json" 2> "/tmp/ds_real_remote_val/run_${i}.time"
done
```

---

## 4. Required Validation Metrics Table (Matched to Actual CLI JSON Output)

| Metric | Actual Source / JSON Field |
| :--- | :--- |
| DynamicState SHA | `git rev-parse HEAD` |
| Target vs. Companion GNU Build ID | `readelf -n /proc/$PID/exe` vs `readelf -n "$DEBUG_ELF"` |
| Target Architecture & libc | `target.abi` |
| Source LOC / ELF & DWARF sizes / CUs / Functions | Section 2 `pre_complexity.txt` |
| Target Thread Count / Target RSS & VSZ / VMA Count | `/proc/$PID/status`, `/proc/$PID/maps` |
| Recipe Coverage & Skipped/Not-Covered | `len(checks_run)`, `not_covered` |
| Evidence Volume & Authority Linkage | `findings[].evidence_ids` + `EvidenceLedger` |
| Diagnosis Wall Time (Run 1 cold + Runs 2–5 warm median/p95/min/max) | `duration_s` |
| Host Diagnostic Peak RSS (KiB, per-run isolated) | `/usr/bin/time -v` → `Maximum resident set size (kbytes)` |
| Collection Impact & Remote Accounting | `collection_impact.zero_stop`, `collection_impact.measured_stop_ms`, `collection_impact.performance_metrics` |
| Verdict, Confidence & Stop Reason | `verdict`, `confidence`, `stop_reason`, `healthy_scope` |

---

## 5. Acceptance Gate for Full GO
- Zero target stops (`collection_impact.measured_stop_ms == 0.0`) under default `LOW_IMPACT`.
- Live target executable GNU Build ID matches Companion ELF GNU Build ID.
- Known fault scenarios confirm with traceable `ACCEPTED` `EvidenceLedger` records (`CONFIRMED_FAULT` / `PROBABLE_FAULT`).
- Healthy baseline never returns `HEALTHY` if required baseline checks failed or were skipped.
- Remote SSH runs complete within default budget without target-side Python, GDB, daemon, or web server dependencies.

---

## 6. Required Artifacts Checklist

Archive the following (with **no** SSH keys or credentials):
1. `pre_complexity.txt`: Output of Section 2 commands (`wc -l`, `readelf -n`, `readelf -S -W`, `nm`, `/proc/$PID/status`, `/proc/$PID/maps`, `ldd`).
2. `run_{1..5}.json` and `run_{1..5}.time`: All 5 repeated JSON diagnosis outputs and `/usr/bin/time -v` logs (both local and remote runs).
3. `validation_result.json`: Populated machine-readable summary using the schema below.
4. `corpus_1/` report exports (`report.md`, `report.html`, `report.json`).

> **Synthetic vs. Real-Product Separation:** Synthetic 102K LOC benchmarks (`benchmarks/large_process_profile.py`) validate algorithmic scaling only and MUST NEVER be substituted into `real_product_validation`.

---

## 7. Machine-Readable Validation Result Template (`validation_result.json`)

```json
{
  "schema_version": "1.1",
  "validation_scope": "real_product_validation",
  "status": "BLOCKED",
  "dynamicstate_git_sha": "<40-char HEAD SHA>",
  "date_utc": "YYYY-MM-DDTHH:MM:SSZ",
  "environment": {
    "target_mode": "local | remote_ssh",
    "host_os": "",
    "target_os": "",
    "target_arch": "x86_64 | aarch64",
    "libc": "glibc | musl",
    "python_version": "",
    "compiler_version": ""
  },
  "target_complexity": {
    "source_loc": null,
    "elf_size_bytes": null,
    "target_exe_build_id": "",
    "companion_elf_build_id": "",
    "build_id_match": false,
    "dwarf_section_bytes": {
      "debug_info": null,
      "debug_line": null,
      "debug_str": null,
      "eh_frame": null
    },
    "compilation_units": null,
    "function_count": null,
    "thread_count": null,
    "target_rss_kb": null,
    "target_vsz_kb": null,
    "vma_count": null,
    "allocator": ""
  },
  "runs": {
    "repeats": 5,
    "cold_run_1_wall_s": null,
    "warm_runs_2_to_5_wall_s": { "min": null, "median": null, "p95": null, "max": null },
    "host_diagnostic_peak_rss_kb": { "unit": "KiB", "min": null, "median": null, "p95": null, "max": null },
    "verdicts": [],
    "stop_reasons": [],
    "checks_run_count": null,
    "not_covered_kinds": [],
    "evidence_admitted_count": null,
    "zero_stop": true,
    "measured_stop_ms": 0.0,
    "remote_command_count": null,
    "remote_bytes_transferred": null
  },
  "acceptance": {
    "build_id_verified": false,
    "zero_stop_verified": false,
    "evidence_authority_verified": false,
    "verdict_quality_verified": false,
    "no_target_runtime_deps": false,
    "final_decision": "BLOCKED"
  }
}
```
