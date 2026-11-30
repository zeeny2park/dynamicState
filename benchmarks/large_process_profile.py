#!/usr/bin/env python3
"""Phase 1.3 Reproducible Large-Process (100K+ LOC) Benchmark & 11-Stage Profiler.

Builds real compiled C++ binaries (with DWARF -g -O0) for Scenarios A through H:
  A. Small process (~100 LOC, 2 threads)
  B. Medium process (~15K LOC, 8 threads)
  C. Large process (100K+ LOC, 4 threads)
  D. Large process with many threads (100K+ LOC, 48 threads, deep call stacks)
  E. Large process with memory-heavy workload (100K+ LOC, ~64 MiB heap + VMAs)
  F. Large process with a known fault (100K+ LOC, circular pthread_mutex deadlock)
  G. Large process with a healthy baseline (100K+ LOC, clean workers)
  H. Large process with intermittent collection failures + Resume / continue_investigation

Measures all 11 diagnostic lifecycle stages plus runtime complexity metrics.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any, Dict, List, Optional

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
BENCH_IMPORT_ROOT = os.path.abspath(os.environ.get("DYNAMICSTATE_BENCH_ROOT") or REPO_ROOT)
if BENCH_IMPORT_ROOT not in sys.path:
    sys.path.insert(0, BENCH_IMPORT_ROOT)

from extractor.expert_diagnostic_engine import ExpertDiagnosticEngine, diagnose
from extractor.target_adapter import LocalTargetAdapter


def _generate_cpp_program(out_dir: str, name: str, target_loc: int) -> str:
    """Generate a real multi-function, multi-struct C++ program of >= target_loc lines
    supporting runtime modes via argv[1]:
      healthy | many_threads | mem_heavy | deadlock
    """
    src_path = os.path.join(out_dir, f"{name}.cpp")
    # Each generated module block is ~25 lines (struct + 2 functions)
    header = """#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#include <vector>

struct GlobalState {
    uint64_t ticks;
    uint64_t alloc_count;
    void* rings[16];
};
GlobalState g_state = {0, 0, {nullptr}};
pthread_mutex_t g_mutex_a = PTHREAD_MUTEX_INITIALIZER;
pthread_mutex_t g_mutex_b = PTHREAD_MUTEX_INITIALIZER;
volatile int g_stop = 0;

"""
    blocks_needed = max(1, (target_loc - 120) // 25)
    lines: List[str] = [header]
    for i in range(blocks_needed):
        lines.append(
            f"struct DomainNode_{i} {{\n"
            f"    uint64_t id;\n"
            f"    uint64_t ts;\n"
            f"    int32_t state;\n"
            f"    int32_t flags;\n"
            f"    DomainNode_{i}* next;\n"
            f"    char tag[24];\n"
            f"}};\n"
            f"static DomainNode_{i} g_node_{i} = {{{i}ULL, 0ULL, 1, 0, nullptr, \"node_{i}\"}};\n"
            f"__attribute__((noinline)) uint64_t domain_step_{i}(DomainNode_{i}* n, uint64_t seed) {{\n"
            f"    uint64_t acc = seed ^ n->id;\n"
            f"    acc = (acc * 1103515245ULL + 12345ULL);\n"
            f"    if ((acc & 7ULL) == 0ULL) {{\n"
            f"        n->flags ^= 1;\n"
            f"    }}\n"
            f"    n->ts = acc;\n"
            f"    return acc + static_cast<uint64_t>(n->state);\n"
            f"}}\n"
            f"__attribute__((noinline)) uint64_t domain_check_{i}(uint64_t v) {{\n"
            f"    uint64_t r = domain_step_{i}(&g_node_{i}, v);\n"
            f"    if (r == 0ULL) {{\n"
            f"        return 1ULL;\n"
            f"    }}\n"
            f"    return r ^ {i}ULL;\n"
            f"}}\n"
        )

    # Keep references to a spread of functions so linker retains DWARF/code
    dispatch_stride = max(1, blocks_needed // 64)
    dispatch_calls = "\n".join(
        f"    acc ^= domain_check_{i}(acc);" for i in range(0, blocks_needed, dispatch_stride)
    )
    footer = f"""
__attribute__((noinline)) uint64_t run_domain_dispatch(uint64_t seed) {{
    uint64_t acc = seed;
{dispatch_calls}
    return acc;
}}

__attribute__((noinline)) void deep_stack_frame(int depth, int id) {{
    volatile uint64_t local_val = static_cast<uint64_t>(depth * 31 + id);
    if (depth > 0) {{
        deep_stack_frame(depth - 1, id);
    }} else {{
        while (!g_stop) {{
            local_val += 1;
            usleep(100000);
        }}
    }}
}}

static void* worker_sleep(void* arg) {{
    int id = static_cast<int>(reinterpret_cast<intptr_t>(arg));
    deep_stack_frame(8, id);
    return nullptr;
}}

static void* deadlock_t1(void*) {{
    pthread_mutex_lock(&g_mutex_a);
    usleep(150000);
    pthread_mutex_lock(&g_mutex_b);
    pthread_mutex_unlock(&g_mutex_b);
    pthread_mutex_unlock(&g_mutex_a);
    return nullptr;
}}

static void* deadlock_t2(void*) {{
    pthread_mutex_lock(&g_mutex_b);
    usleep(150000);
    pthread_mutex_lock(&g_mutex_a);
    pthread_mutex_unlock(&g_mutex_a);
    pthread_mutex_unlock(&g_mutex_b);
    return nullptr;
}}

int main(int argc, char** argv) {{
    const char* mode = (argc > 1) ? argv[1] : "healthy";
    int n_threads = (argc > 2) ? atoi(argv[2]) : 2;
    g_state.ticks = run_domain_dispatch(42ULL);

    std::vector<void*> allocs;
    std::vector<void*> vmas;
    if (strcmp(mode, "mem_heavy") == 0) {{
        // Allocate ~48 MiB across 4096 heap chunks + 64 separate mmap VMAs (~16 MiB)
        for (int i = 0; i < 4096; ++i) {{
            void* p = malloc(12288);
            if (p) {{
                memset(p, (i & 0xff), 12288);
                allocs.push_back(p);
            }}
        }}
        for (int i = 0; i < 64; ++i) {{
            void* m = mmap(nullptr, 262144, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (m != MAP_FAILED) {{
                memset(m, 0x5a, 4096);
                vmas.push_back(m);
            }}
        }}
        g_state.alloc_count = allocs.size();
        if (!allocs.empty()) g_state.rings[0] = allocs[0];
    }}

    std::vector<pthread_t> tids;
    if (strcmp(mode, "deadlock") == 0) {{
        pthread_t a, b;
        pthread_create(&a, nullptr, deadlock_t1, nullptr);
        pthread_create(&b, nullptr, deadlock_t2, nullptr);
        tids.push_back(a);
        tids.push_back(b);
    }}
    for (int i = 0; i < n_threads; ++i) {{
        pthread_t t;
        pthread_create(&t, nullptr, worker_sleep, reinterpret_cast<void*>(static_cast<intptr_t>(i)));
        tids.push_back(t);
    }}
    while (!g_stop) {{
        usleep(100000);
    }}
    return 0;
}}
"""
    lines.append(footer)
    full_src = "".join(lines)
    with open(src_path, "w", encoding="utf-8") as f:
        f.write(full_src)
    return src_path


def _compile_cpp(src_path: str, bin_path: str) -> Dict[str, Any]:
    loc = sum(1 for _ in open(src_path, "r", encoding="utf-8"))
    t0 = time.monotonic()
    subprocess.run(
        ["g++", "-g", "-O0", "-pthread", src_path, "-o", bin_path],
        check=True,
        capture_output=True,
    )
    return {
        "loc": loc,
        "compile_s": round(time.monotonic() - t0, 2),
        "binary_bytes": os.path.getsize(bin_path),
    }


def _runtime_complexity(pid: int) -> Dict[str, Any]:
    rss_kb = 0
    vsz_kb = 0
    threads = 0
    vmas = 0
    try:
        for line in open(f"/proc/{pid}/status", "r", encoding="utf-8"):
            if line.startswith("VmRSS:"):
                rss_kb = int(line.split()[1])
            elif line.startswith("VmSize:"):
                vsz_kb = int(line.split()[1])
            elif line.startswith("Threads:"):
                threads = int(line.split()[1])
    except Exception:
        pass
    try:
        with open(f"/proc/{pid}/maps", "r", encoding="utf-8") as f:
            vmas = sum(1 for _ in f)
    except Exception:
        pass
    return {"rss_kb": rss_kb, "vsize_kb": vsz_kb, "thread_count": threads, "vma_count": vmas}


def _percentile(sorted_vals: List[float], p: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return sorted_vals[0]
    k = (len(sorted_vals) - 1) * (p / 100.0)
    f = int(k)
    c = min(f + 1, len(sorted_vals) - 1)
    if f == c:
        return sorted_vals[f]
    return sorted_vals[f] + (sorted_vals[c] - sorted_vals[f]) * (k - f)


def _summarize_timings(samples: List[float]) -> Dict[str, float]:
    s = sorted(float(x) for x in samples)
    return {
        "runs": len(s),
        "min_s": round(s[0], 3) if s else 0.0,
        "median_s": round(_percentile(s, 50.0), 3),
        "p95_s": round(_percentile(s, 95.0), 3),
        "max_s": round(s[-1], 3) if s else 0.0,
    }


def _profile_one_scenario(
    label: str,
    bin_path: str,
    mode: str,
    n_threads: int,
    symptom: Optional[str],
    corpus_dir: str,
    time_limit_s: float = 20.0,
    inject_intermittent_failure: bool = False,
    test_resume: bool = False,
) -> Dict[str, Any]:
    import resource
    try:
        from extractor.inspection.threads import get_source_line_cache_stats, reset_source_line_cache
    except Exception:
        get_source_line_cache_stats = None  # type: ignore[assignment]
        reset_source_line_cache = None  # type: ignore[assignment]
    try:
        from extractor.dwarf_indexer import DwarfIndexer
    except Exception:
        DwarfIndexer = None  # type: ignore[assignment]

    if reset_source_line_cache is not None:
        reset_source_line_cache()

    proc = subprocess.Popen([bin_path, mode, str(n_threads)])
    time.sleep(0.5 if mode != "deadlock" else 0.7)
    try:
        rc = _runtime_complexity(proc.pid)
        engine = ExpertDiagnosticEngine(corpus_dir=corpus_dir)

        adapter = LocalTargetAdapter()
        if inject_intermittent_failure:
            orig_read = adapter.read_memory
            call_counter = {"n": 0}

            def _flaky_read(*args, **kwargs):
                call_counter["n"] += 1
                if call_counter["n"] in (3, 7):
                    raise OSError("Simulated intermittent EIO during memory read")
                return orig_read(*args, **kwargs)

            adapter.read_memory = _flaky_read  # type: ignore[method-assign]

        t0 = time.monotonic()
        cpu0 = time.process_time()
        res = diagnose(
            proc.pid,
            debug_image=bin_path,
            symptom=symptom,
            adapter=adapter,
            engine=engine,
            time_limit_s=time_limit_s,
            include_report=False,
        )
        wall_s = round(time.monotonic() - t0, 3)
        cpu_s = round(time.process_time() - cpu0, 3)
        peak_rss_kb = int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
        d = res.to_dict()
        perf = d.get("performance_metrics") or {}

        sess = engine.get_session(d["investigation_id"]) if d.get("investigation_id") else None
        ev_collected = len(sess.collected_evidence) if sess else 0
        ledger_recs = list(sess.ledger.records) if (sess and sess.ledger) else []
        ev_admitted = len(ledger_recs)
        ledger_rec_ids = {
            getattr(r, "evidence_id", None) or (r.get("evidence_id") if isinstance(r, dict) else None)
            for r in ledger_recs
        }
        ledger_rec_ids.discard(None)
        collected_ev_ids = {
            e.get("evidence_id")
            for e in (sess.collected_evidence if sess else [])
            if isinstance(e, dict) and e.get("evidence_id")
        }
        finding_ev_ids = [
            eid
            for f in (d.get("findings") or [])
            for eid in (f.get("evidence_ids") or [])
        ]
        linked_ev_ids = [eid for eid in finding_ev_ids if eid in ledger_rec_ids or eid in collected_ev_ids]
        unlinked_ev_ids = [eid for eid in finding_ev_ids if eid not in ledger_rec_ids and eid not in collected_ev_ids]

        hyps_active = len(sess.active_hypotheses) if sess else 0
        hyps_rejected = len(sess.rejected_hypotheses) if sess else 0
        planned_steps = len(sess.plan.steps) if (sess and sess.plan) else 0
        skipped_steps = sum(1 for s in (sess.plan.steps if (sess and sess.plan) else []) if s.status == "SKIPPED")
        failed_checks = sum(1 for c in (sess.checks if sess else []) if str(getattr(c.status, "value", c.status)) == "ERROR")

        src_cache_stats = get_source_line_cache_stats() if get_source_line_cache_stats is not None else {}
        dwarf_stats: Dict[str, int] = {}
        if DwarfIndexer is not None:
            try:
                idx = DwarfIndexer.get_index(bin_path)
                if idx is not None and hasattr(idx, "get_lookup_stats"):
                    dwarf_stats = idx.get_lookup_stats()
            except Exception:
                pass

        resume_info = None
        if test_resume and d.get("investigation_id"):
            t_r0 = time.monotonic()
            res2 = diagnose(
                proc.pid,
                debug_image=bin_path,
                symptom=symptom,
                adapter=LocalTargetAdapter(),
                engine=engine,
                time_limit_s=time_limit_s,
                resume_investigation_id=d["investigation_id"],
                include_report=False,
            )
            r2d = res2.to_dict()
            resume_info = {
                "resume_wall_s": round(time.monotonic() - t_r0, 3),
                "resume_verdict": r2d.get("verdict"),
                "resume_checks_run": len(r2d.get("checks_run") or []),
                "resume_stop_reason": r2d.get("stop_reason"),
            }

        return {
            "scenario": label,
            "runtime_complexity": rc,
            "wall_s": wall_s,
            "cpu_s": cpu_s,
            "peak_host_rss_kb": peak_rss_kb,
            "verdict": d.get("verdict"),
            "confidence": d.get("confidence"),
            "stop_reason": d.get("stop_reason"),
            "checks_run": len(d.get("checks_run") or []),
            "planned_steps": planned_steps,
            "skipped_steps": skipped_steps,
            "failed_checks": failed_checks,
            "evidence_collected": ev_collected,
            "evidence_admitted": ev_admitted,
            "evidence_linkage": {
                "findings_count": len(d.get("findings") or []),
                "finding_evidence_ids": len(finding_ev_ids),
                "linked_evidence_ids": len(linked_ev_ids),
                "unlinked_evidence_ids": len(unlinked_ev_ids),
            },
            "source_cache_stats": src_cache_stats,
            "dwarf_lookup_stats": dwarf_stats,
            "hypotheses_active": hyps_active,
            "hypotheses_rejected": hyps_rejected,
            "not_covered_count": len(d.get("not_covered") or []),
            "not_covered_kinds": [n.get("kind") for n in (d.get("not_covered") or [])[:8]],
            "stage_timings_ms": perf.get("stage_timings_ms") or {},
            "recipe_timings_ms": perf.get("recipe_timings_ms") or {},
            "budget_utilization": (d.get("collection_impact") or {}),
            "resume": resume_info,
        }
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except Exception:
            proc.kill()


def _collect_host_metadata() -> Dict[str, Any]:
    import platform
    compiler_ver = ""
    try:
        compiler_ver = subprocess.check_output(["g++", "--version"], text=True, stderr=subprocess.STDOUT).splitlines()[0].strip()
    except Exception:
        compiler_ver = "unknown"
    cpu_model = platform.processor() or ""
    if not cpu_model and os.path.isfile("/proc/cpuinfo"):
        try:
            for line in open("/proc/cpuinfo", "r", encoding="utf-8"):
                if line.lower().startswith("model name"):
                    cpu_model = line.split(":", 1)[1].strip()
                    break
        except Exception:
            pass
    return {
        "os": platform.platform(),
        "python_version": platform.python_version(),
        "cpu_model": cpu_model or "unknown",
        "cpu_count": os.cpu_count() or 1,
        "compiler": "g++",
        "compiler_version": compiler_ver,
    }


def _binary_fingerprint(bin_path: str) -> Dict[str, Any]:
    import hashlib
    h = hashlib.sha256()
    with open(bin_path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    build_id = None
    try:
        from extractor.target_adapter import inspect_elf
        build_id = getattr(inspect_elf(bin_path), "build_id", None)
    except Exception:
        pass
    return {"sha256": h.hexdigest(), "build_id": build_id}


def _profile_one_scenario_isolated(
    label: str,
    bin_path: str,
    mode: str,
    n_threads: int,
    symptom: Optional[str],
    corpus_dir: str,
    time_limit_s: float = 20.0,
    inject_intermittent_failure: bool = False,
    test_resume: bool = False,
    import_root: Optional[str] = None,
) -> Dict[str, Any]:
    """Run one scenario repetition in a fresh isolated Python subprocess so peak RSS
    is measured independently per run without inheriting earlier scenarios' high-water mark."""
    import resource
    spec_fd, spec_path = tempfile.mkstemp(prefix="ds_bench_spec_", suffix=".json")
    out_fd, out_path = tempfile.mkstemp(prefix="ds_bench_out_", suffix=".json")
    os.close(spec_fd)
    os.close(out_fd)
    try:
        spec = {
            "label": label,
            "bin_path": bin_path,
            "mode": mode,
            "n_threads": n_threads,
            "symptom": symptom,
            "corpus_dir": corpus_dir,
            "time_limit_s": time_limit_s,
            "inject_intermittent_failure": inject_intermittent_failure,
            "test_resume": test_resume,
            "out_path": out_path,
        }
        with open(spec_path, "w", encoding="utf-8") as f:
            json.dump(spec, f)
        env = dict(os.environ)
        eff_root = os.path.abspath(import_root or BENCH_IMPORT_ROOT)
        env["DYNAMICSTATE_BENCH_ROOT"] = eff_root
        env["PYTHONPATH"] = eff_root + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
        subprocess.run(
            [sys.executable, os.path.abspath(__file__), "--run-one-spec", spec_path],
            cwd=eff_root,
            env=env,
            check=True,
        )
        row = json.load(open(out_path, "r", encoding="utf-8"))
        row["diagnostic_peak_rss_kb"] = int(row.get("peak_host_rss_kb") or 0)
        row["harness_rss_kb"] = int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
        row["rss_unit"] = "KiB"
        row["isolated_subprocess"] = True
        return row
    finally:
        for p in (spec_path, out_path):
            try:
                os.unlink(p)
            except OSError:
                pass


def _run_suite_against_bins(
    bins: Dict[str, Dict[str, Any]],
    tmp_dir: str,
    *,
    repeats: int,
    time_limit_s: float,
    scenario_filter: Optional[List[str]] = None,
    isolated: bool = True,
    import_root: Optional[str] = None,
) -> List[Dict[str, Any]]:
    scenarios = [
        ("A_small_healthy", bins["small"]["bin_path"], "healthy", 2, None, False, False),
        ("B_medium_healthy", bins["medium"]["bin_path"], "healthy", 8, None, False, False),
        ("C_large_100k_base", bins["large"]["bin_path"], "healthy", 4, None, False, False),
        ("D_large_100k_48threads", bins["large"]["bin_path"], "many_threads", 48, None, False, False),
        ("E_large_100k_mem_heavy", bins["large"]["bin_path"], "mem_heavy", 4, "memory keeps growing", False, False),
        ("F_large_100k_known_deadlock", bins["large"]["bin_path"], "deadlock", 4, None, False, False),
        ("G_large_100k_healthy_baseline", bins["large"]["bin_path"], "healthy", 4, None, False, False),
        ("H_large_100k_intermittent_fail_resume", bins["large"]["bin_path"], "deadlock", 4, None, True, True),
    ]
    if scenario_filter:
        filt = set(scenario_filter)
        scenarios = [s for s in scenarios if s[0] in filt or s[0].split("_", 1)[0] in filt]

    aggregated: List[Dict[str, Any]] = []
    for idx, (label, bp, mode, nt, sym, flaky, do_resume) in enumerate(scenarios):
        runs: List[Dict[str, Any]] = []
        for r_i in range(max(1, repeats)):
            cdir = os.path.join(tmp_dir, f"corpus_{idx}_{label}_r{r_i}")
            if isolated:
                row = _profile_one_scenario_isolated(
                    label, bp, mode, nt, sym, cdir,
                    time_limit_s=time_limit_s,
                    inject_intermittent_failure=flaky,
                    test_resume=do_resume,
                    import_root=import_root,
                )
            else:
                row = _profile_one_scenario(
                    label, bp, mode, nt, sym, cdir,
                    time_limit_s=time_limit_s,
                    inject_intermittent_failure=flaky,
                    test_resume=do_resume,
                )
                row["diagnostic_peak_rss_kb"] = int(row.get("peak_host_rss_kb") or 0)
                row["harness_rss_kb"] = row["diagnostic_peak_rss_kb"]
                row["rss_unit"] = "KiB"
                row["isolated_subprocess"] = False
            runs.append(row)
        wall_stats = _summarize_timings([r["wall_s"] for r in runs])
        cpu_stats = _summarize_timings([r["cpu_s"] for r in runs])
        rss_vals = sorted(float(r["diagnostic_peak_rss_kb"]) for r in runs)
        rss_stats = {
            "unit": "KiB",
            "min_kb": int(rss_vals[0]) if rss_vals else 0,
            "median_kb": int(round(_percentile(rss_vals, 50.0))),
            "p95_kb": int(round(_percentile(rss_vals, 95.0))),
            "max_kb": int(rss_vals[-1]) if rss_vals else 0,
        }
        verdicts = [r["verdict"] for r in runs]
        stop_reasons = [r.get("stop_reason") for r in runs]
        last = runs[-1]
        summary_row = {
            **last,
            "repeats": len(runs),
            "wall_stats": wall_stats,
            "cpu_stats": cpu_stats,
            "rss_stats": rss_stats,
            "diagnostic_peak_rss_kb": rss_stats["max_kb"],
            "peak_host_rss_kb": rss_stats["max_kb"],
            "verdicts": verdicts,
            "stop_reasons": stop_reasons,
            "per_run_rss_kb": [int(r["diagnostic_peak_rss_kb"]) for r in runs],
        }
        aggregated.append(summary_row)
        print(
            f"[bench] {label} (n={len(runs)}, isolated={isolated}): "
            f"median={wall_stats['median_s']}s p95={wall_stats['p95_s']}s "
            f"min={wall_stats['min_s']}s max={wall_stats['max_s']}s "
            f"diag_rss_med={rss_stats['median_kb']}KiB (max={rss_stats['max_kb']}KiB) "
            f"harness_rss={last.get('harness_rss_kb', 0)}KiB "
            f"verdict={last['verdict']} checks={last['checks_run']}/{last['planned_steps']} "
            f"cache_hits={last['source_cache_stats'].get('hits', 0)}/{last['source_cache_stats'].get('misses', 0)} "
            f"dwarf_lookups={last['dwarf_lookup_stats'].get('code_lookups', 0)}",
            flush=True,
        )
    return aggregated



def evaluate_revision_comparison(
    base_payload: Dict[str, Any],
    cand_payload: Dict[str, Any],
) -> Dict[str, Any]:
    """Validate and compare two benchmark result payloads with strict integrity checks.

    Raises ``ValueError`` with a machine-readable prefix on:
    - ``INCOMPLETE_BENCHMARK_ARTIFACT``: missing SHA, empty scenarios, missing required stats/verdict
    - ``BINARY_FINGERPRINT_MISMATCH``: differing target binary sha256 or build_id
    - ``SCENARIO_SET_MISMATCH``: baseline and candidate executed different scenario sets

    Distinguishes:
    - ``performance_improvement``
    - ``verdict_improvement``
    - ``coverage_improvement``
    - ``correctness_regression``
    Never reports ``speedup_x`` when candidate timed out, failed, or regressed in correctness.
    """
    for tag, p in (("baseline", base_payload), ("candidate", cand_payload)):
        if not isinstance(p, dict):
            raise ValueError(f"INCOMPLETE_BENCHMARK_ARTIFACT: {tag} payload must be a dict")
        sha = str(p.get("git_sha") or "").strip()
        if len(sha) < 7:
            raise ValueError(f"INCOMPLETE_BENCHMARK_ARTIFACT: {tag} missing git_sha")
        scs = p.get("scenarios")
        if not isinstance(scs, list) or not scs:
            raise ValueError(f"INCOMPLETE_BENCHMARK_ARTIFACT: {tag} has no scenarios")
        for s in scs:
            if not isinstance(s, dict) or not s.get("scenario"):
                raise ValueError(f"INCOMPLETE_BENCHMARK_ARTIFACT: {tag} scenario missing name")
            ws = s.get("wall_stats")
            if not isinstance(ws, dict) or "median_s" not in ws or "p95_s" not in ws:
                raise ValueError(f"INCOMPLETE_BENCHMARK_ARTIFACT: {tag} scenario '{s.get('scenario')}' missing wall_stats")
            if not s.get("verdict"):
                raise ValueError(f"INCOMPLETE_BENCHMARK_ARTIFACT: {tag} scenario '{s.get('scenario')}' missing verdict")

    # Verify identical binary fingerprints when present in both payloads
    b_bins = base_payload.get("binaries") or {}
    c_bins = cand_payload.get("binaries") or {}
    for bk in sorted(set(b_bins.keys()) & set(c_bins.keys())):
        for fp_k in ("sha256", "build_id"):
            bv = (b_bins.get(bk) or {}).get(fp_k)
            cv = (c_bins.get(bk) or {}).get(fp_k)
            if bv and cv and str(bv) != str(cv):
                raise ValueError(
                    f"BINARY_FINGERPRINT_MISMATCH: binary '{bk}' {fp_k} differs (baseline={bv}, candidate={cv})"
                )

    base_map = {s["scenario"]: s for s in base_payload["scenarios"]}
    cand_map = {s["scenario"]: s for s in cand_payload["scenarios"]}
    missing_in_cand = sorted(set(base_map.keys()) - set(cand_map.keys()))
    missing_in_base = sorted(set(cand_map.keys()) - set(base_map.keys()))
    if missing_in_cand or missing_in_base:
        raise ValueError(
            f"SCENARIO_SET_MISMATCH: missing_in_candidate={missing_in_cand}, missing_in_baseline={missing_in_base}"
        )

    _DEF_VERDICTS = frozenset({"HEALTHY", "CONFIRMED_FAULT", "PROBABLE_FAULT", "FAULT"})
    deltas: List[Dict[str, Any]] = []
    for sc in sorted(base_map.keys()):
        b_row = base_map[sc]
        c_row = cand_map[sc]
        b_med = float(b_row["wall_stats"]["median_s"])
        c_med = float(c_row["wall_stats"]["median_s"])
        b_timed_out = any(sr == "BUDGET_EXHAUSTED" for sr in (b_row.get("stop_reasons") or [b_row.get("stop_reason")]))
        c_timed_out = any(sr == "BUDGET_EXHAUSTED" for sr in (c_row.get("stop_reasons") or [c_row.get("stop_reason")]))
        b_failed = bool(b_row.get("failed_checks", 0)) or b_row.get("verdict") == "ABORTED"
        c_failed = bool(c_row.get("failed_checks", 0)) or c_row.get("verdict") == "ABORTED"

        b_v = str(b_row["verdict"])
        c_v = str(c_row["verdict"])
        verdict_consistent = (b_v == c_v)
        verdict_improvement = (b_v in ("INCONCLUSIVE", "ABORTED") and c_v in _DEF_VERDICTS and not c_timed_out and not c_failed)
        correctness_regression = (
            c_timed_out
            or c_failed
            or (b_v in _DEF_VERDICTS and c_v in ("INCONCLUSIVE", "ABORTED"))
            or (b_v == "CONFIRMED_FAULT" and c_v == "HEALTHY")
            or (b_v == "HEALTHY" and c_v == "CONFIRMED_FAULT")
        )
        coverage_improvement = int(c_row.get("checks_run") or 0) > int(b_row.get("checks_run") or 0)

        if c_timed_out or c_failed:
            speedup = None
            note = "candidate_failed_or_timed_out"
        elif correctness_regression:
            speedup = None
            note = "correctness_regression"
        elif b_timed_out or b_failed:
            speedup = None
            note = "baseline_timed_out_or_failed_candidate_completed"
        else:
            speedup = round(b_med / c_med, 2) if c_med > 0 else None
            note = "both_completed"

        perf_improvement = bool(speedup is not None and speedup > 1.0 and not correctness_regression)
        deltas.append({
            "scenario": sc,
            "baseline_median_s": b_med,
            "candidate_median_s": c_med,
            "baseline_p95_s": float(b_row["wall_stats"]["p95_s"]),
            "candidate_p95_s": float(c_row["wall_stats"]["p95_s"]),
            "baseline_diag_rss_med_kb": (b_row.get("rss_stats") or {}).get("median_kb"),
            "candidate_diag_rss_med_kb": (c_row.get("rss_stats") or {}).get("median_kb"),
            "speedup_x": speedup,
            "comparison_note": note,
            "baseline_verdict": b_v,
            "candidate_verdict": c_v,
            "verdict_consistent": verdict_consistent,
            "performance_improvement": perf_improvement,
            "verdict_improvement": verdict_improvement,
            "coverage_improvement": coverage_improvement,
            "correctness_regression": correctness_regression,
        })

    return {
        "baseline_sha": base_payload["git_sha"],
        "candidate_sha": cand_payload["git_sha"],
        "missing_scenarios": {"missing_in_candidate": missing_in_cand, "missing_in_baseline": missing_in_base},
        "deltas": deltas,
    }


def _compare_two_revisions(
    rev_a: str,
    rev_b: str,
    *,
    repeats: int,
    time_limit_s: float,
    scenario_filter: Optional[List[str]],
    out_path: Optional[str],
    artifacts_dir: Optional[str] = None,
) -> None:
    """Run byte-identical compiled binaries against two Git revisions via isolated worktrees
    with strict SHA resolution, Build ID recording, scenario-set parity, and timeout-safe reporting."""
    sha_a = subprocess.check_output(["git", "rev-parse", "--verify", f"{rev_a}^{{commit}}"], cwd=REPO_ROOT, text=True).strip()
    sha_b = subprocess.check_output(["git", "rev-parse", "--verify", f"{rev_b}^{{commit}}"], cwd=REPO_ROOT, text=True).strip()

    tmp_dir = tempfile.mkdtemp(prefix="ds_phase13_cmp_")
    wt_a = os.path.join(tmp_dir, "wt_a")
    wt_b = os.path.join(tmp_dir, "wt_b")
    bins_dir = os.path.join(tmp_dir, "shared_bins")
    os.makedirs(bins_dir, exist_ok=True)
    keep_dir = artifacts_dir or (
        os.path.join(os.path.dirname(os.path.abspath(out_path)), os.path.splitext(os.path.basename(out_path))[0] + "_artifacts")
        if out_path
        else None
    )
    if keep_dir:
        os.makedirs(keep_dir, exist_ok=True)

    try:
        bins_meta: Dict[str, Dict[str, Any]] = {}
        for key, loc in (("small", 120), ("medium", 15000), ("large", 102000)):
            src = _generate_cpp_program(bins_dir, f"target_{key}", loc)
            bin_p = os.path.join(bins_dir, f"target_{key}")
            meta = _compile_cpp(src, bin_p)
            meta.update(_binary_fingerprint(bin_p))
            meta["bin_path"] = bin_p
            bins_meta[key] = meta
            print(
                f"[shared-build] {key}: {meta['loc']} LOC, {meta['binary_bytes'] / (1024*1024):.1f} MiB, "
                f"build_id={meta.get('build_id')}",
                flush=True,
            )

        bins_json = os.path.join(tmp_dir, "shared_bins.json")
        with open(bins_json, "w", encoding="utf-8") as f:
            json.dump(bins_meta, f, indent=2)

        results_by_rev: Dict[str, Any] = {}
        for tag, rev, sha, wt in (("baseline", rev_a, sha_a, wt_a), ("candidate", rev_b, sha_b, wt_b)):
            subprocess.run(["git", "worktree", "add", "--detach", wt, sha], cwd=REPO_ROOT, check=True, capture_output=True)
            actual_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=wt, text=True).strip()
            if actual_sha != sha:
                raise RuntimeError(f"Worktree SHA mismatch for {tag}: expected {sha}, got {actual_sha}")
            res_json = os.path.join(keep_dir or tmp_dir, f"res_{tag}_{sha[:10]}.json")
            env = {
                **os.environ,
                "PYTHONPATH": wt,
                "DYNAMICSTATE_BENCH_ROOT": wt,
                "DYNAMICSTATE_DWARF_CACHE_DIR": os.path.join(tmp_dir, f"dwarf_cache_{tag}_{sha[:10]}"),
            }
            cmd = [
                sys.executable,
                os.path.abspath(__file__),
                "--bins-json", bins_json,
                "--repeats", str(repeats),
                "--time-limit", str(time_limit_s),
                "--out", res_json,
            ]
            if scenario_filter:
                cmd.extend(["--scenarios", *scenario_filter])
            print(f"\n=== Running {tag} ({rev} -> {sha}) ===", flush=True)
            subprocess.run(cmd, cwd=wt, env=env, check=True)
            results_by_rev[tag] = {"rev": rev, "sha": sha, "artifact_path": res_json, "data": json.load(open(res_json, "r", encoding="utf-8"))}

        base_map = {s["scenario"]: s for s in results_by_rev["baseline"]["data"]["scenarios"]}
        cand_map = {s["scenario"]: s for s in results_by_rev["candidate"]["data"]["scenarios"]}
        missing_in_cand = sorted(set(base_map.keys()) - set(cand_map.keys()))
        missing_in_base = sorted(set(cand_map.keys()) - set(base_map.keys()))
        if missing_in_cand or missing_in_base:
            raise RuntimeError(
                f"Revision comparison scenario mismatch: missing_in_candidate={missing_in_cand}, "
                f"missing_in_baseline={missing_in_base}"
            )

        comparison = {
            "environment": {
                **_collect_host_metadata(),
                "repeats": repeats,
                "time_limit_s": time_limit_s,
                "baseline_sha": sha_a,
                "candidate_sha": sha_b,
                "shared_binaries": {k: {kk: vv for kk, vv in v.items() if kk != "bin_path"} for k, v in bins_meta.items()},
                "artifacts_dir": keep_dir,
            },
            "baseline": results_by_rev["baseline"],
            "candidate": results_by_rev["candidate"],
            "missing_scenarios": {"missing_in_candidate": missing_in_cand, "missing_in_baseline": missing_in_base},
            "deltas": [],
        }

        for sc in sorted(base_map.keys()):
            b_row = base_map[sc]
            c_row = cand_map[sc]
            b_med = b_row["wall_stats"]["median_s"]
            c_med = c_row["wall_stats"]["median_s"]
            b_timed_out = any(sr == "BUDGET_EXHAUSTED" for sr in (b_row.get("stop_reasons") or [b_row.get("stop_reason")]))
            c_timed_out = any(sr == "BUDGET_EXHAUSTED" for sr in (c_row.get("stop_reasons") or [c_row.get("stop_reason")]))
            b_failed = bool(b_row.get("failed_checks", 0)) or b_row.get("verdict") == "ABORTED"
            c_failed = bool(c_row.get("failed_checks", 0)) or c_row.get("verdict") == "ABORTED"
            # Never silently report speedup when candidate timed out or failed; annotate baseline timeout explicitly
            if c_timed_out or c_failed:
                speedup = None
                note = "candidate_failed_or_timed_out"
            elif b_timed_out or b_failed:
                speedup = None
                note = "baseline_timed_out_or_failed_candidate_completed"
            else:
                speedup = round(b_med / c_med, 2) if c_med > 0 else None
                note = "both_completed"
            comparison["deltas"].append({
                "scenario": sc,
                "baseline_median_s": b_med,
                "candidate_median_s": c_med,
                "baseline_p95_s": b_row["wall_stats"]["p95_s"],
                "candidate_p95_s": c_row["wall_stats"]["p95_s"],
                "baseline_diag_rss_med_kb": (b_row.get("rss_stats") or {}).get("median_kb"),
                "candidate_diag_rss_med_kb": (c_row.get("rss_stats") or {}).get("median_kb"),
                "speedup_x": speedup,
                "comparison_note": note,
                "baseline_verdict": b_row["verdict"],
                "candidate_verdict": c_row["verdict"],
                "verdict_consistent": b_row["verdict"] == c_row["verdict"],
            })

        if out_path:
            with open(out_path, "w", encoding="utf-8") as f:
                json.dump(comparison, f, indent=2)
        print("\n=== Revision Comparison Summary ===")
        for drow in comparison["deltas"]:
            sp_txt = f"{drow['speedup_x']}x" if drow["speedup_x"] is not None else drow["comparison_note"]
            print(
                f"  {drow['scenario']}: {drow['baseline_median_s']}s ({drow['baseline_verdict']}) -> "
                f"{drow['candidate_median_s']}s ({drow['candidate_verdict']}) [{sp_txt}] "
                f"rss={drow['baseline_diag_rss_med_kb']}KiB->{drow['candidate_diag_rss_med_kb']}KiB",
                flush=True,
            )
    finally:
        for wt in (wt_a, wt_b):
            subprocess.run(["git", "worktree", "remove", "--force", wt], cwd=REPO_ROOT, capture_output=True)
        shutil.rmtree(tmp_dir, ignore_errors=True)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=str, default=None, help="Optional JSON output path")
    parser.add_argument("--artifacts-dir", type=str, default=None, help="Directory to retain per-revision benchmark artifacts")
    parser.add_argument("--time-limit", type=float, default=20.0)
    parser.add_argument("--repeats", type=int, default=5, help="Repeated runs per scenario (default: 5)")
    parser.add_argument("--scenarios", nargs="*", default=None, help="Optional subset of scenario names/letters (e.g. D F)")
    parser.add_argument("--bins-json", type=str, default=None, help="Reuse prebuilt binaries from JSON manifest")
    parser.add_argument("--in-process", action="store_true", default=False, help="Disable isolated per-run subprocess RSS measurement")
    parser.add_argument("--run-one-spec", type=str, default=None, help="Internal worker flag: execute one scenario spec JSON")
    parser.add_argument("--compare-revisions", nargs=2, metavar=("REV_A", "REV_B"), default=None,
                        help="Compare two Git revisions against identical compiled binaries")
    args = parser.parse_args()

    if args.run_one_spec:
        spec = json.load(open(args.run_one_spec, "r", encoding="utf-8"))
        row = _profile_one_scenario(
            spec["label"],
            spec["bin_path"],
            spec["mode"],
            int(spec["n_threads"]),
            spec.get("symptom"),
            spec["corpus_dir"],
            time_limit_s=float(spec.get("time_limit_s", 20.0)),
            inject_intermittent_failure=bool(spec.get("inject_intermittent_failure", False)),
            test_resume=bool(spec.get("test_resume", False)),
        )
        with open(spec["out_path"], "w", encoding="utf-8") as f:
            json.dump(row, f)
        return

    if args.compare_revisions:
        _compare_two_revisions(
            args.compare_revisions[0],
            args.compare_revisions[1],
            repeats=args.repeats,
            time_limit_s=args.time_limit,
            scenario_filter=args.scenarios,
            out_path=args.out,
            artifacts_dir=args.artifacts_dir,
        )
        return

    tmp_dir = tempfile.mkdtemp(prefix="ds_phase13_bench_")
    try:
        if args.bins_json:
            bins = json.load(open(args.bins_json, "r", encoding="utf-8"))
        else:
            bins = {}
            for key, loc in (("small", 120), ("medium", 15000), ("large", 102000)):
                src = _generate_cpp_program(tmp_dir, f"target_{key}", loc)
                bin_p = os.path.join(tmp_dir, f"target_{key}")
                meta = _compile_cpp(src, bin_p)
                meta.update(_binary_fingerprint(bin_p))
                meta["bin_path"] = bin_p
                bins[key] = meta
                print(
                    f"[build] {key}: {meta['loc']} LOC, {meta['binary_bytes'] / (1024*1024):.1f} MiB, "
                    f"build_id={meta.get('build_id')}, compiled in {meta['compile_s']}s",
                    flush=True,
                )

        results = _run_suite_against_bins(
            bins, tmp_dir,
            repeats=args.repeats,
            time_limit_s=args.time_limit,
            scenario_filter=args.scenarios,
            isolated=not args.in_process,
        )
        payload = {
            "git_sha": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=BENCH_IMPORT_ROOT, text=True).strip(),
            "environment": _collect_host_metadata(),
            "repeats": args.repeats,
            "time_limit_s": args.time_limit,
            "isolated_rss": not args.in_process,
            "binaries": {k: {kk: vv for kk, vv in v.items() if kk != "bin_path"} for k, v in bins.items()},
            "scenarios": results,
        }
        if args.out:
            with open(args.out, "w", encoding="utf-8") as f:
                json.dump(payload, f, indent=2)
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    main()
