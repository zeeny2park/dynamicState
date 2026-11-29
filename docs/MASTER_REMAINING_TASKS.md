# dynamicState — Master Remaining Tasks & Readiness Tracker

- **Baseline HEAD**: `057b7ace` + Phase 1.2-C P0-1~P0-3 Closure Commit (see `git rev-parse HEAD`)
- **Last Updated**: 2026-11-29
- **Status Legend**:
  - `DONE`: Implemented and verified with deterministic automated tests.
  - `IMPLEMENTED_UNVERIFIED`: Code and local/simulated tests exist; requires real target host, real SSH, or GitHub Actions CI run verification.
  - `OPEN`: Active engineering gap requiring root-cause investigation, implementation, or new dataset/benchmark work.
  - `DEFERRED`: Intentionally scheduled after core diagnosis quality and release blockers stabilize.

## P0. Release Blockers

| ID | Task | Status | Code / Test Location | Remaining Completion Criteria |
|---|---|---|---|---|
| **P0-1** | Legacy Identity Migration | `DONE` | `extractor/preflight_focus.py:migrate_target_identity()`, `tests/test_phase1_2c_identity_ledger_consistency.py:test_11` | Ambiguous legacy `build_id` is preserved under `legacy_unverified_build_id` and never promoted into `live_build_id`. |
| **P0-2** | Resume Fail-Closed | `DONE` | `extractor/expert_diagnostic_engine.py:_reconcile_focus_ledger_on_resume()`, `extractor/incident_report.py:result_from_session()`, `tests/test_phase1_2c_identity_ledger_consistency.py:test_14` | Missing PID/adapter, timeout, exception, or malformed identity invalidates stale Focus state, isolates historical evidence, and blocks unqualified `HEALTHY` verdicts. |
| **P0-3** | Capture Epoch Lifecycle | `DONE` | `extractor/expert_diagnostic_engine.py`, `extractor/runtime_evidence_provider.py`, `tests/test_phase1_2c_identity_ledger_consistency.py:test_12` | Full Epoch 1 -> real target change -> stale isolation -> Epoch 2 fresh capture + distinct `LiveCaptureReceipt` verified end-to-end. |
| **P0-4** | Real SSH Target Verification | `IMPLEMENTED_UNVERIFIED` | `extractor/target_adapter.py:RemoteSshTargetAdapter`, `tests/test_phase1_2c_identity_ledger_consistency.py:test_10`, `tests/test_remote_diagnostics_performance.py` | Run against an actual remote SSH host (not local `/bin/sh`) and record live Build ID + collection metrics. |
| **P0-5** | Evidence Authority Re-audit | `DONE` | `extractor/evidence_ledger.py`, `extractor/trust_store.py`, `tests/test_trust_boundary_*.py`, `tests/test_p0_trust_closure_audit.py` | Re-verified locally (36/36 trust tests + 228/228 regression tests); re-confirm `test_trust_boundary_pbt.py` under CI (`hypothesis`). |
| **P0-6** | Full CI & Release Verification | `OPEN` | `.github/workflows/test.yml`, `embedded-matrix.yml`, `gdb92.yml` | Push latest commit to GitHub and confirm green CI runs across Python/x86_64/AArch64/GDB 9.2/Playwright/Hypothesis. |
| **P0-7** | Documentation Alignment | `DONE` | `docs/MASTER_REMAINING_TASKS.md` | Single source of truth separating `DONE`, `IMPLEMENTED_UNVERIFIED`, `OPEN`, and `DEFERRED` anchored to latest SHA. |

## P1. Core Product Quality, Remote Reliability, Engine, C++ Runtime, Reports & MCP

| ID | Task | Status | Code / Test Location | Remaining Completion Criteria |
|---|---|---|---|---|
| **P1-1** | 100K+ LOC Complex Process Diagnosis | `OPEN` | `extractor/expert_diagnostic_engine.py`, `extractor/dwarf_indexer.py`, `extractor/heap_walker.py`, `extractor/observation_budget.py` | Profile where 400s+ is spent on 100K+ LOC C++ targets, eliminate bottlenecks, and confirm deterministic verdicts within budget on Local and SSH. |
| **P1-2** | Adaptive Investigation | `IMPLEMENTED_UNVERIFIED` | `extractor/expert_diagnostic_engine.py`, `extractor/observation_selector.py`, `extractor/followup_value.py` | Validate dynamic next-recipe selection & stop-on-low-information-gain on 100K+ LOC targets. |
| **P1-3** | Integrated Investigation Budget | `DONE` | `extractor/observation_budget.py`, `extractor/check_budget.py`, `extractor/collection_impact.py` | Measured vs. estimated vs. cache-reuse accounting separated; verify accuracy on large processes. |
| **P1-4** | Failure Isolation | `DONE` | `extractor/expert_diagnostic_engine.py`, `extractor/runtime_evidence_provider.py` | Per-recipe/per-focus exception and budget-exhaustion isolation preserves partial evidence. |
| **P1-5** | Competing Hypotheses | `IMPLEMENTED_UNVERIFIED` | `extractor/competing_hypotheses.py`, `extractor/hypothesis.py`, `extractor/typed_evidence.py` | Validate supporting/refuting/unverified separation on complex multi-fault targets. |
| **P1-6** | Diagnostic Verdict Transitions | `DONE` | `extractor/verdict_engine.py`, `extractor/diagnostic_verdict_aggregator.py`, `extractor/healthy_verdict.py` | Stale Focus scope guarded against unqualified `HEALTHY`; verified in regression suite. |
| **P1-7** | Confidence Calibration | `IMPLEMENTED_UNVERIFIED` | `extractor/verdict_engine.py`, `extractor/investigation_quality.py`, `tests/test_investigation_quality_benchmark.py` | Re-validate calibration on independent Held-out benchmark (P2-2). |
| **P1-8** | Investigation Resume | `IMPLEMENTED_UNVERIFIED` | `extractor/tracking_ledger.py`, `extractor/playbook_loop_runner.py`, `extractor/expert_diagnostic_engine.py` | Local restart-level Resume verified (P0-2/P0-3); validate multi-recipe Resume on 100K+ LOC targets. |
| **P1-9** | SSH Call Optimization | `IMPLEMENTED_UNVERIFIED` | `extractor/target_adapter.py`, `tests/test_remote_diagnostics_performance.py` | Measure actual SSH round-trip count and latency on a real remote host. |
| **P1-10** | Unified Timeout / Deadline | `IMPLEMENTED_UNVERIFIED` | `extractor/target_adapter.py:remaining_deadline_sec()`, `extractor/observation_budget.py` | Verify command -> recipe -> session deadline propagation on slow SSH links. |
| **P1-11** | Partial Failure Preservation | `DONE` | `extractor/target_adapter.py`, `extractor/runtime_evidence_provider.py` | Partial memory/recipe failures retain collected observations and emit `not_covered`. |
| **P1-12** | Parallel Collection Stability | `IMPLEMENTED_UNVERIFIED` | `extractor/remote_scheduler.py`, `extractor/target_adapter.py` | Transaction-scoped ContextVar isolation verified locally; stress-test multi-target parallel SSH runs. |
| **P1-13** | Collection Volume Accounting | `DONE` | `extractor/runtime_evidence_provider.py`, `extractor/target_adapter.py` | Physical bytes, estimated bytes, physical ops, remote commands, and cache reuse strictly separated. |
| **P1-14** | Real Embedded Target Validation | `OPEN` | `docs/EMBEDDED_BOARD_RUN.md`, `benchmarks/collection_impact/` | Execute on real embedded ARM64/x86_64 SSH target and archive performance + accuracy report. |
| **P1-15** | Recipe Registry Integration | `DONE` | `extractor/diagnostic_recipes.py` (21 recipes), `extractor/recipe_plugins/` (9 plugins), `tests/test_phase2_3_mcp_recipe_integration.py` | Verified consistent across CLI/MCP/Engine. |
| **P1-16** | Unified Verdict Path | `DONE` | `extractor/verdict_engine.py`, `tests/test_phase2_3_c1_mcp_boundary_and_consistency.py` | Verified consistent across entrypoints. |
| **P1-17** | MCP Workflow Integration | `DONE` | `scripts/mcp_server.py`, `extractor/agent_runtime.py`, `tests/test_phase2_4_4_mcp_e2e.py` | Verified in E2E suite. |
| **P1-18** | Playbook Tracking | `IMPLEMENTED_UNVERIFIED` | `extractor/diagnostic_playbooks.py`, `extractor/tracking_ledger.py`, `tests/test_playbook_router_and_loop.py` | Verify end-to-end Playbook Resume on real large targets. |
| **P1-19** | Deduplicate WatchSession vs Engine | `OPEN` | `extractor/watch_session.py`, `extractor/expert_diagnostic_engine.py` | Clarify unidirectional delegation boundary and eliminate overlapping diagnostic orchestration logic. |
| **P1-20** | C++ ABI Coverage (`libstdc++` / `libc++`) | `IMPLEMENTED_UNVERIFIED` | `extractor/target_abi.py`, `extractor/cpp_containers.py`, `extractor/cpp_decoder.py` | `libstdc++` well covered; expand and verify `libc++` container decoding matrix. |
| **P1-21** | STL Decoder | `DONE` | `extractor/cpp_containers.py`, `tests/test_phase2_2_stl_fixtures.py`, `tests/test_phase36_cpp_stl_and_shared_lib_dwarf.py` | Covered for `libstdc++`; track `libc++` gaps under P1-20. |
| **P1-22** | Allocator Pointer Integrity | `DONE` | `extractor/allocator_inspector.py`, `extractor/heap_walker.py`, `tests/test_phase2_2_allocator_pointer_integrity.py` | Supports glibc ptmalloc, jemalloc, tcmalloc. |
| **P1-23** | Object Lifetime & Reuse | `DONE` | `extractor/uaf_detection.py`, `extractor/reachability.py`, `extractor/temporal_investigation.py` | Implemented and tested. |
| **P1-24** | DWARF Edge Cases | `IMPLEMENTED_UNVERIFIED` | `extractor/dwarf_indexer.py`, `extractor/dwarf_evaluator.py`, `extractor/dwarf_loclists_binary.py`, `extractor/inspection/tls.py` | Re-open only reproducible defects found on real 100K+ LOC binaries. |
| **P1-25** | Partial Memory Read Safety | `DONE` | `extractor/capture_backend.py`, `tests/test_capture_safety_and_diff_accuracy.py` | Guard pages and partial reads verified. |
| **P1-26** | Canonical Report Consistency | `DONE` | `extractor/incident_report.py`, `extractor/human_report.py`, `extractor/diagnostic_report.py` | HTML, Markdown, and JSON share `result_from_session()` and separate live vs. companion Build IDs. |
| **P1-27** | Evidence Traceability | `DONE` | `extractor/evidence_ledger.py`, `extractor/static_location_candidates.py` | Conclusion -> Hypothesis -> Evidence -> Observation -> Source/DWARF linked. |
| **P1-28** | Investigation History | `DONE` | `extractor/investigation_progress.py`, `extractor/report_story.py` | Executed/excluded recipes and selection rationale persisted in reports. |
| **P1-29** | MCP Contract | `DONE` | `scripts/mcp_server.py`, `tests/test_phase2_4_1_mcp_protocol_transport.py` | Standardized inputs, errors, timeouts, and partial success responses. |
| **P1-30** | External MCP Client Validation | `IMPLEMENTED_UNVERIFIED` | `scripts/mcp_server.py`, `tests/test_phase2_4_4_mcp_e2e.py` | Verify against an external production MCP client. |
| **P1-31** | CLI / MCP Consistency | `DONE` | `extractor/cli.py`, `tests/test_mcp_cli_autonomous_loop.py` | Verified in autonomous loop tests. |

## P2. Reproducible Quality Gates

| ID | Task | Status | Code / Test Location | Remaining Completion Criteria |
|---|---|---|---|---|
| **P2-1** | Clean-Commit Benchmark | `OPEN` | `benchmarks/diagnosis_accuracy/`, `benchmarks/capture_benchmark.py` | Run benchmark on a clean tagged commit with zero dirty files and archive JSON results. |
| **P2-2** | Held-out Dataset | `OPEN` | `benchmarks/diagnosis_accuracy/ground_truth/` | Create independent held-out C/C++ fault & healthy fixtures never used during tuning. |
| **P2-3** | Generic Symptom Benchmark | `OPEN` | `benchmarks/diagnosis_accuracy/` | Quantify detection/recall under vague symptom prompts. |
| **P2-4** | Negative / Trap Tests | `IMPLEMENTED_UNVERIFIED` | `benchmarks/diagnosis_accuracy/ground_truth/ok_*.json` | Re-run and verify 0% false positives on clean commit. |
| **P2-5** | Repeatability | `OPEN` | `extractor/reproducibility.py` | Run multi-trial variance check on identical inputs. |
| **P2-6** | Separated Accuracy Metrics | `IMPLEMENTED_UNVERIFIED` | `tests/test_diagnosis_accuracy_benchmark.py` | Report Detection, Candidate Recall, Top-1, Exact Location, and FP separately on P2-1/P2-2. |
| **P2-7** | Cost Metrics | `IMPLEMENTED_UNVERIFIED` | `benchmarks/collection_impact_benchmark.py` | Report wall time, target impact, SSH call count, and measured bytes on P2-1/P2-2. |
| **P2-8** | Architecture Matrix (`x86_64`, `aarch64`) | `IMPLEMENTED_UNVERIFIED` | `.github/workflows/embedded-matrix.yml` | Confirm green CI run on latest HEAD. |
| **P2-9** | GDB 9.2 Compatibility | `IMPLEMENTED_UNVERIFIED` | `.github/workflows/gdb92.yml`, `tests/integration_gdb92.py` | Confirm green CI run on latest HEAD. |

## P3. Deferred Enhancements

| ID | Task | Priority | Status | Notes |
|---|---|---|---|---|
| **P3-1** | eBPF/uProbe Lifecycle & Event Loss | Low | `DEFERRED` | Optional path already implemented in `extractor/ebpf_tracer.py`. |
| **P3-2** | Additional Embedded Compiler / `libc++` ABI | Medium | `DEFERRED` | Expand after P1-1 and P1-20. |
| **P3-3** | Large-Scale 100K+ LOC Benchmark Suite | High | `DEFERRED` | Follow directly from P1-1 profiling work. |
| **P3-4** | Expert Playbook / Probe Pack Expansion | Medium | `DEFERRED` | Aligns with Product-Aware Phase 2/3 roadmap. |
| **P3-5** | HTML Report / Web UI UX Polish | Low | `DEFERRED` | Not on critical path for core diagnostic accuracy. |
| **P3-6** | Code Change History <-> Runtime Evidence | Medium | `DEFERRED` | Post-stabilization enhancement. |
