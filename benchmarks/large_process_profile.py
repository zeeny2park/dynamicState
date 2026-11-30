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


def _run_suite_against_bins(
    bins: Dict[str, Dict[str, Any]],
    tmp_dir: str,
    *,
    repeats: int,
    time_limit_s: float,
    scenario_filter: Optional[List[str]] = None,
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
            row = _profile_one_scenario(
                label, bp, mode, nt, sym, cdir,
                time_limit_s=time_limit_s,
                inject_intermittent_failure=flaky,
                test_resume=do_resume,
            )
            runs.append(row)
        wall_stats = _summarize_timings([r["wall_s"] for r in runs])
        cpu_stats = _summarize_timings([r["cpu_s"] for r in runs])
        verdicts = [r["verdict"] for r in runs]
        last = runs[-1]
        summary_row = {
            **last,
            "repeats": len(runs),
            "wall_stats": wall_stats,
            "cpu_stats": cpu_stats,
            "verdicts": verdicts,
            "peak_host_rss_kb": max(r["peak_host_rss_kb"] for r in runs),
        }
        aggregated.append(summary_row)
        print(
            f"[bench] {label} (n={len(runs)}): "
            f"median={wall_stats['median_s']}s p95={wall_stats['p95_s']}s "
            f"min={wall_stats['min_s']}s max={wall_stats['max_s']}s "
            f"rss={summary_row['peak_host_rss_kb']}KiB "
            f"verdict={last['verdict']} checks={last['checks_run']}/{last['planned_steps']} "
            f"cache_hits={last['source_cache_stats'].get('hits', 0)}/{last['source_cache_stats'].get('misses', 0)} "
            f"dwarf_lookups={last['dwarf_lookup_stats'].get('code_lookups', 0)}",
            flush=True,
        )
    return aggregated


def _compare_two_revisions(
    rev_a: str,
    rev_b: str,
    *,
    repeats: int,
    time_limit_s: float,
    scenario_filter: Optional[List[str]],
    out_path: Optional[str],
) -> None:
    """Run the exact same compiled binaries against two Git revisions via isolated worktrees."""
    import platform
    tmp_dir = tempfile.mkdtemp(prefix="ds_phase13_cmp_")
    wt_a = os.path.join(tmp_dir, "wt_a")
    wt_b = os.path.join(tmp_dir, "wt_b")
    bins_dir = os.path.join(tmp_dir, "shared_bins")
    os.makedirs(bins_dir, exist_ok=True)
    try:
        # Build shared binaries ONCE so both revisions inspect byte-identical targets
        bins_meta: Dict[str, Dict[str, Any]] = {}
        for key, loc in (("small", 120), ("medium", 15000), ("large", 102000)):
            src = _generate_cpp_program(bins_dir, f"target_{key}", loc)
            bin_p = os.path.join(bins_dir, f"target_{key}")
            meta = _compile_cpp(src, bin_p)
            meta["bin_path"] = bin_p
            bins_meta[key] = meta
            print(f"[shared-build] {key}: {meta['loc']} LOC, {meta['binary_bytes'] / (1024*1024):.1f} MiB", flush=True)

        bins_json = os.path.join(tmp_dir, "shared_bins.json")
        with open(bins_json, "w", encoding="utf-8") as f:
            json.dump(bins_meta, f)

        results_by_rev: Dict[str, Any] = {}
        for tag, rev, wt in (("baseline", rev_a, wt_a), ("candidate", rev_b, wt_b)):
            subprocess.run(["git", "worktree", "add", "--detach", wt, rev], cwd=REPO_ROOT, check=True, capture_output=True)
            sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=wt, text=True).strip()
            res_json = os.path.join(tmp_dir, f"res_{tag}.json")
            env = {
                **os.environ,
                "PYTHONPATH": wt,
                "DYNAMICSTATE_BENCH_ROOT": wt,
                "DYNAMICSTATE_DWARF_CACHE_DIR": os.path.join(tmp_dir, f"dwarf_cache_{tag}"),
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
            print(f"\n=== Running {tag} ({rev} -> {sha[:10]}) ===", flush=True)
            subprocess.run(cmd, cwd=wt, env=env, check=True)
            results_by_rev[tag] = {"rev": rev, "sha": sha, "data": json.load(open(res_json, "r", encoding="utf-8"))}

        comparison = {
            "environment": {
                "platform": platform.platform(),
                "python": platform.python_version(),
                "cpu_count": os.cpu_count(),
                "repeats": repeats,
                "time_limit_s": time_limit_s,
                "shared_binaries": {k: {kk: vv for kk, vv in v.items() if kk != "bin_path"} for k, v in bins_meta.items()},
            },
            "baseline": results_by_rev["baseline"],
            "candidate": results_by_rev["candidate"],
            "deltas": [],
        }
        base_map = {s["scenario"]: s for s in results_by_rev["baseline"]["data"]["scenarios"]}
        cand_map = {s["scenario"]: s for s in results_by_rev["candidate"]["data"]["scenarios"]}
        for sc in base_map:
            if sc in cand_map:
                b_med = base_map[sc]["wall_stats"]["median_s"]
                c_med = cand_map[sc]["wall_stats"]["median_s"]
                speedup = round(b_med / c_med, 2) if c_med > 0 else 0.0
                comparison["deltas"].append({
                    "scenario": sc,
                    "baseline_median_s": b_med,
                    "candidate_median_s": c_med,
                    "baseline_p95_s": base_map[sc]["wall_stats"]["p95_s"],
                    "candidate_p95_s": cand_map[sc]["wall_stats"]["p95_s"],
                    "speedup_x": speedup,
                    "baseline_verdict": base_map[sc]["verdict"],
                    "candidate_verdict": cand_map[sc]["verdict"],
                })
        if out_path:
            with open(out_path, "w", encoding="utf-8") as f:
                json.dump(comparison, f, indent=2)
        print("\n=== Revision Comparison Summary ===")
        for drow in comparison["deltas"]:
            print(
                f"  {drow['scenario']}: {drow['baseline_median_s']}s ({drow['baseline_verdict']}) -> "
                f"{drow['candidate_median_s']}s ({drow['candidate_verdict']}) [{drow['speedup_x']}x]",
                flush=True,
            )
    finally:
        for wt in (wt_a, wt_b):
            subprocess.run(["git", "worktree", "remove", "--force", wt], cwd=REPO_ROOT, capture_output=True)
        shutil.rmtree(tmp_dir, ignore_errors=True)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=str, default=None, help="Optional JSON output path")
    parser.add_argument("--time-limit", type=float, default=20.0)
    parser.add_argument("--repeats", type=int, default=5, help="Repeated runs per scenario (default: 5)")
    parser.add_argument("--scenarios", nargs="*", default=None, help="Optional subset of scenario names/letters (e.g. D F)")
    parser.add_argument("--bins-json", type=str, default=None, help="Reuse prebuilt binaries from JSON manifest")
    parser.add_argument("--compare-revisions", nargs=2, metavar=("REV_A", "REV_B"), default=None,
                        help="Compare two Git revisions against identical compiled binaries")
    args = parser.parse_args()

    if args.compare_revisions:
        _compare_two_revisions(
            args.compare_revisions[0],
            args.compare_revisions[1],
            repeats=args.repeats,
            time_limit_s=args.time_limit,
            scenario_filter=args.scenarios,
            out_path=args.out,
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
                meta["bin_path"] = bin_p
                bins[key] = meta
                print(f"[build] {key}: {meta['loc']} LOC, {meta['binary_bytes'] / (1024*1024):.1f} MiB, compiled in {meta['compile_s']}s", flush=True)

        results = _run_suite_against_bins(
            bins, tmp_dir,
            repeats=args.repeats,
            time_limit_s=args.time_limit,
            scenario_filter=args.scenarios,
        )
        payload = {
            "git_sha": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=REPO_ROOT, text=True).strip(),
            "repeats": args.repeats,
            "time_limit_s": args.time_limit,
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
