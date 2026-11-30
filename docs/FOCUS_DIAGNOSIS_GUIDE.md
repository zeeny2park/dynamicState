# Focused Diagnosis Guide (YAML, CLI, MCP & Web UI)

`dynamicState` supports **Focused Diagnosis** so you can steer live runtime collection toward specific **C/C++ buffers, memory pools, and thread TIDs** without stopping the target process.

Every focused run—whether started from the **Web UI Preflight**, **CLI**, or **MCP**—passes through the exact same validation, live target identity verification, `CaptureTransaction`, and `EvidenceLedger` pipeline.

---

## 1. Routine YAML / JSON Focus File Schema

For recurring checks (CI smoke checks, staging soak tests, nightly embedded board checks), store your target expressions in a small `.yaml` (or `.json`) file.

### Concise Routine Format (Recommended)

```yaml
# routine_pool_check.yaml
symptom: "buffer pool ownership and worker stall check"
debug_image: "/opt/symbols/app_nostrip"   # optional; overrides only if CLI/MCP flag is omitted
time_limit_s: 20                          # optional wall-clock budget (seconds)

buffers:
  - gpMem->buffers[9]                     # shorthand: RUNTIME_SYMBOL_EVAL
  - expression: "gpMem->buffers[0]"       # detailed form with pool metadata
    pool_expression: "*gpMem"
    slot_index: 0
    evidence_basis: "POOL_SCAN"

threads:
  - 12345                                 # live TID belonging to the target PID
```

### Supported Top-Level Fields

| Field | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `buffers` | `list[str \| dict]` | Yes (if `threads` empty) | C/C++ symbol or member/array expressions (e.g. `gpMem->buffers[9]`). Raw hex addresses (`0x...`) are rejected. |
| `threads` | `list[int \| dict]` | Yes (if `buffers` empty) | Live thread TIDs belonging to the target PID. |
| `symptom` | `string` | No | Default symptom text used when `--symptom` / `symptom` is not passed on the command line or MCP call. |
| `debug_image` | `string \| dict` | No | Path to the matching unstripped companion ELF (or canonical `{companion_elf, build_id, arch}` dict). |
| `time_limit_s` | `number` | No | Default wall-clock observation budget in seconds. |
| `focus_selection` / `focus` | `dict` | No | Optional wrapper if you want to embed a full canonical Web Preflight JSON/YAML payload. |

> **Precedence:** Explicit CLI flags (`-d`, `--symptom`, `--time-limit`) and MCP arguments always override defaults in the YAML file. Repeatable `--focus-buffer` / `--focus-tid` (CLI) or `focus_buffers` / `focus_tids` (MCP) are **appended** to entries loaded from `focus_file`.

---

## 2. CLI Usage (`dynamic-state diagnose`)

| Option | Repeatable | Description |
| :--- | :--- | :--- |
| `--focus-file PATH` (alias `--focus`) | No | Load routine focus configuration from a `.yaml`, `.yml`, or `.json` file. |
| `--focus-buffer EXPR` | Yes | Add a C/C++ buffer or pool slot expression to inspect at runtime. |
| `--focus-tid TID` | Yes | Add a specific live thread TID to sample and correlate. |

### Examples

```bash
# 1) Routine check from a YAML file
dynamic-state diagnose -p 4210 --focus-file ./routine_pool_check.yaml --json

# 2) Ad-hoc buffer + thread focus via flags
dynamic-state diagnose -p 4210 -d ./app_nostrip \
  --focus-buffer "gpMem->buffers[9]" \
  --focus-buffer "g_rx_ring->head" \
  --focus-tid 4218 --json

# 3) Combine a shared routine YAML with an incident-specific TID override
dynamic-state diagnose -p 4210 --focus-file ./routine_pool_check.yaml --focus-tid 4225
```

Invalid focus inputs (missing file, malformed YAML/JSON, raw hex address like `0x7f...`, or `STATIC_ONLY` basis) fail fast with exit code `2` before any target collection begins.

---

## 3. MCP Usage (`runtime_diagnose_process`)

AI agents connected to `dynamic-state-mcp` can pass any combination of:

- `focus_file`: path to a routine `.yaml` / `.json` focus file
- `focus_buffers`: list of C/C++ expressions (e.g. `["gpMem->buffers[9]"]`)
- `focus_tids`: list of integer TIDs (e.g. `[4218]`)
- `focus_selection`: full canonical `focus_selection` dictionary (e.g. exported from Web UI Preflight)

### Example MCP Tool Calls

```json
{
  "tool": "runtime_diagnose_process",
  "arguments": {
    "pid": 4210,
    "focus_file": "/srv/ops/checks/routine_pool_check.yaml",
    "language": "ko"
  }
}
```

```json
{
  "tool": "runtime_diagnose_process",
  "arguments": {
    "pid": 4210,
    "debug_image": "/opt/symbols/app_nostrip",
    "symptom": "worker thread stalled holding slot 9",
    "focus_buffers": ["gpMem->buffers[9]"],
    "focus_tids": [4218],
    "language": "en"
  }
}
```

Invalid focus parameters return a structured JSON error with `"error_code": "INVALID_PARAM"`.

---

## 4. Concrete Use Cases

### Use Case 1: Nightly / CI Routine Memory Pool Check (YAML + CLI)

**Scenario:** A long-running C++ media/packet daemon manages a fixed ring or slab pool (`gpMem->buffers[]`). You want an automated nightly check to verify specific critical slots without pausing the service.

1. Keep `checks/media_pool.yaml` in your ops repo:
   ```yaml
   symptom: "nightly buffer pool health check"
   debug_image: "/opt/symbols/media_daemon.debug"
   time_limit_s: 20
   buffers:
     - expression: "gpMem->buffers[0]"
       pool_expression: "*gpMem"
       slot_index: 0
       evidence_basis: "POOL_SCAN"
     - expression: "gpMem->buffers[9]"
       pool_expression: "*gpMem"
       slot_index: 9
       evidence_basis: "POOL_SCAN"
   ```
2. Run in cron or CI against the live PID:
   ```bash
   PID=$(pgrep -n media_daemon)
   dynamic-state diagnose -p "$PID" --focus-file checks/media_pool.yaml --json > /var/log/ds_nightly.json
   ```
3. Verify `target.focus_selection.status == "applied"` and `target.focus_selection.identity_verified == true` in the JSON output.

### Use Case 2: Hung Worker Thread + Suspected Buffer Ownership

**Scenario:** Monitoring alerts show one worker thread (`TID 4218`) stopped progressing while `gpMem->buffers[9]` remains marked in-use.

```bash
dynamic-state diagnose -p 4210 -d /opt/symbols/worker.debug \
  --symptom "worker stalled holding buffer slot 9" \
  --focus-buffer "gpMem->buffers[9]" \
  --focus-tid 4218 \
  --lang ko
```

`dynamicState` prioritizes focused collection for `gpMem->buffers[9]` and targeted per-TID sampling for `TID 4218`, records the observations in the `EvidenceLedger` with provenance (`fresh` / `cached`), and includes a dedicated **Selected Focus** section in the Markdown, HTML, and JSON reports.

### Use Case 3: Remote Embedded Linux Target over SSH

**Scenario:** An ARM64 embedded board runs a stripped binary (`/usr/bin/gateway`), while the unstripped companion ELF (`gateway.debug`) lives on your host workstation.

```yaml
# checks/gateway_remote.yaml
symptom: "embedded gateway rx buffer stall"
debug_image: "./symbols/gateway.debug"
time_limit_s: 90
buffers:
  - g_gateway_ctx->rx_pool[3]
```

```bash
dynamic-state diagnose -p 812 \
  --host 192.0.2.10 --user root --identity ~/.ssh/id_ed25519 \
  --auto-deploy-collector \
  --focus-file checks/gateway_remote.yaml --json
```

`dynamicState` verifies the live remote target's GNU Build ID, boot ID, host identity, PID, and process start time against the host's companion ELF before issuing authoritative `LiveCaptureReceipt` records.

### Use Case 4: AI Agent Triage Workflow via MCP

**Scenario:** An on-call engineer asks an AI assistant: *"Check PID 4210 using `checks/media_pool.yaml` and also watch TID 4218."*

The agent invokes a single MCP call:
```json
{
  "tool": "runtime_diagnose_process",
  "arguments": {
    "pid": 4210,
    "focus_file": "checks/media_pool.yaml",
    "focus_tids": [4218],
    "language": "ko"
  }
}
```
The response includes `human_summary`, `target.focus_selection` (binding status, `identity_verified`, `live_build_id`, `companion_build_id`, observation breakdown), and `report_path`.

---

## 5. Fail-Closed Trust & Identity Guarantees

Focused diagnosis enforces strict fail-closed verification:

1. **No Raw Hex Addresses or Static-Only Authority:** `buffers[]` must be DWARF-resolvable symbol expressions (not raw hex addresses like `0x7f...`), and `evidence_basis: "STATIC_ONLY"` is rejected.
2. **Independent Live vs. Companion Build ID Verification:** The target's live executable GNU Build ID is read directly from the live process and is **never** substituted with the companion ELF's Build ID. If they differ or the live Build ID is unavailable, `identity_verified` stays `false` and no authoritative `LiveCaptureReceipt` is issued.
3. **Zero-Stop Default:** Focused reads use `LOW_IMPACT` (`process_vm_readv` / `/proc` or the remote collector) without pausing the target process.
4. **Safe Resume:** Resuming an investigation re-verifies the live target's canonical identity (`pid`, `host_identity`, `boot_id`, `process_start_time`, `live_build_id`, `companion_build_id`). If the process restarted or identity cannot be verified, prior evidence is invalidated rather than reused as current.

---

## 6. Input Contract, Precedence & Error Codes (Phase 1.2-C.2)

### Supported YAML / JSON Fallback Parser Contract
- **Supported**: Nested block mappings (`focus:`, `focus_selection:`, `target:`, `target.process_identity:`, `debug_image:`), block sequences (`buffers:`, `threads:`, scalars or mappings), single/double-quoted strings containing `#`, `:`, `[`, `]`, and escapes, empty `[]`/`{}`, integers, floats, booleans, and `null`.
- **Explicitly Rejected** (fail fast, never silently skipped): Tab indentation, unclosed quotes, duplicate keys (in both YAML and JSON), non-mapping roots, unknown top-level/nested schema keys, simultaneous `focus` + `focus_selection` wrappers, flow collections (`{a: 1}`, `[1, 2]`), anchors/aliases (`&`/`*`), tags (`!`), block scalars (`|`/`>`), and multi-document streams (`---`).
- **`time_limit_s`**: Must be a finite positive number in `(0, 3600]` (booleans, strings, `<= 0`, `NaN`, `Inf`, and `> 3600` are rejected).

### Deterministic Input Precedence (Highest -> Lowest)
1. Explicit CLI flags (`-d`, `--symptom`, `--time-limit`, `--focus-buffer`, `--focus-tid`) or MCP direct arguments (`debug_image`, `symptom`, `time_limit_s`, `focus_buffers`, `focus_tids`).
2. Explicit `focus_selection` dictionary argument (MCP/API).
3. Defaults loaded from `focus_file` (`.yaml` / `.yml` / `.json`).
- Overriding `debug_image` refreshes both `companion_elf` and `build_id` from the overriding ELF.
- `buffers` and `threads` merge in order (`focus_file` -> `focus_selection` -> explicit flags) with deterministic deduplication; conflicting `pool_expression` or `slot_index` on the same buffer expression raises `CONFLICTING_BUFFER_ENTRY`.

### Stable `FocusSelectionError` Codes
- CLI exits with code `2` and prints `error: <CODE>: <message>` (no traceback).
- MCP returns `{"success": false, "error_code": "INVALID_PARAM", "focus_error_code": "<CODE>", "error": "<CODE>: <message>"}` (no traceback).
- Codes: `FOCUS_FILE_NOT_FOUND`, `FOCUS_FILE_READ_ERROR`, `INVALID_FOCUS_FILE`, `INVALID_FOCUS_YAML`, `INVALID_FOCUS_JSON`, `DUPLICATE_YAML_KEY`, `DUPLICATE_JSON_KEY`, `INVALID_FOCUS_SCHEMA`, `INVALID_TIME_LIMIT`, `INVALID_TARGET_PID`, `TARGET_PID_MISMATCH`, `INVALID_BUFFER_EXPRESSION`, `CONFLICTING_BUFFER_ENTRY`, `RAW_ADDRESS_NOT_ALLOWED`, `INVALID_THREAD_TID`, `EMPTY_FOCUS_SELECTION`.

### Explicit State Distinctions
Parsing and normalizing a Focus Selection (`config_parsed=True`, `focus_normalized=True`) **never** marks `identity_verified=True`. Adapter init failures, local/SSH lookup errors, SSH timeouts, remote process exit, malformed identity responses, missing live Build IDs, live PID mismatches, and companion ELF Build ID mismatches are recorded explicitly in `identity_resolution` without silent exception swallowing, and fail closed at runtime capture.
