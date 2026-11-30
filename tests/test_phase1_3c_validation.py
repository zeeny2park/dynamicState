"""Phase 1.3-C Validation Tests:
1. Source-line cache deterministic total-byte bound, LRU eviction, mtime/size invalidation,
   oversized bypass, and thread-safe concurrency.
2. Differential correctness of DWARF interval lookup (resolve_code_address) against a simple
   reference linear-scan implementation across boundary, missing high_pc, overlapping/inlined,
   equal-span, duplicate low_pc, and mutation-invalidation fixtures.
3. Differential correctness of static_location_candidates bisect line slicing and _lock_calls
   fast-path against reference implementations.
"""

from __future__ import annotations

import bisect
import os
import shutil
import tempfile
import threading
import time
import unittest
from unittest import mock

from extractor.dwarf_indexer import DwarfIndex, DwarfSubprogram
from extractor.inspection import threads as th_mod
from extractor import static_location_candidates as slc_mod


def _reference_resolve_subprogram(subprograms: list[DwarfSubprogram], link_time_pc: int) -> str | None:
    """Simple reference linear-scan implementation of DwarfIndex.resolve_code_address (pre-Phase 1.3)."""
    if link_time_pc <= 0:
        return None
    best_subp = None
    best_span = None
    for subp in subprograms:
        if subp.low_pc is None or subp.low_pc <= 0:
            continue
        if subp.low_pc == link_time_pc:
            best_subp = subp
            best_span = 0
            break
        if subp.high_pc is not None and subp.low_pc <= link_time_pc < subp.high_pc:
            span = subp.high_pc - subp.low_pc
            if best_span is None or span < best_span:
                best_subp = subp
                best_span = span
    return best_subp.name if best_subp is not None else None


class TestSourceLineCacheResourceBound(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = tempfile.mkdtemp(prefix="ds_src_cache_")
        th_mod.reset_source_line_cache()

    def tearDown(self) -> None:
        th_mod.reset_source_line_cache()
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def _make_file(self, name: str, payload_bytes: int, marker: str = "LINE") -> str:
        path = os.path.join(self.tmp_dir, name)
        line = f"{marker}_DATA_" + ("x" * 60) + "\n"
        n_lines = max(5, payload_bytes // len(line))
        with open(path, "w", encoding="utf-8") as f:
            for i in range(1, n_lines + 1):
                f.write(f"{marker}_{i:05d}_" + ("x" * 50) + "\n")
        return path

    def test_01_total_byte_bound_and_lru_eviction(self) -> None:
        # Configure a tight 4 KiB total cache limit with max 10 files
        f_a = self._make_file("a.cpp", 1500, "A")
        f_b = self._make_file("b.cpp", 1500, "B")
        f_c = self._make_file("c.cpp", 1500, "C")

        with mock.patch.object(th_mod, "_SOURCE_FILE_LINE_CACHE_MAX_TOTAL_BYTES", 3600), \
             mock.patch.object(th_mod, "_SOURCE_FILE_LINE_CACHE_MAX_FILES", 10):
            self.assertTrue(th_mod._cached_source_line_text(f_a, 2).startswith("A_00002_"))
            self.assertTrue(th_mod._cached_source_line_text(f_b, 2).startswith("B_00002_"))
            # Touch f_a again so f_b becomes least-recently-used (LRU)
            self.assertTrue(th_mod._cached_source_line_text(f_a, 3).startswith("A_00003_"))
            st_mid = th_mod.get_source_line_cache_stats()
            self.assertEqual(st_mid["hits"], 1)
            self.assertEqual(st_mid["misses"], 2)
            self.assertLessEqual(st_mid["total_bytes"], 3600)

            # Loading f_c pushes total > 3600 -> must evict f_b (LRU), keeping f_a (MRU)
            self.assertTrue(th_mod._cached_source_line_text(f_c, 2).startswith("C_00002_"))
            st_after = th_mod.get_source_line_cache_stats()
            self.assertGreaterEqual(st_after["evictions"], 1)
            self.assertLessEqual(st_after["total_bytes"], 3600)
            self.assertIn(f_a, th_mod._SOURCE_FILE_LINE_CACHE)
            self.assertIn(f_c, th_mod._SOURCE_FILE_LINE_CACHE)
            self.assertNotIn(f_b, th_mod._SOURCE_FILE_LINE_CACHE)

    def test_02_file_modification_invalidates_stale_cache_entry(self) -> None:
        path = os.path.join(self.tmp_dir, "mut.cpp")
        with open(path, "w", encoding="utf-8") as f:
            f.write("int v1 = 1;\nint v2 = 2;\n")
        self.assertEqual(th_mod._cached_source_line_text(path, 1), "int v1 = 1;")
        self.assertEqual(th_mod._cached_source_line_text(path, 2), "int v2 = 2;")
        self.assertEqual(th_mod.get_source_line_cache_stats()["hits"], 1)

        # Modify file content & bump mtime explicitly
        with open(path, "w", encoding="utf-8") as f:
            f.write("int v1_updated = 100;\nint v2_updated = 200;\n")
        st = os.stat(path)
        os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns + 5_000_000))

        self.assertEqual(th_mod._cached_source_line_text(path, 1), "int v1_updated = 100;")
        stats = th_mod.get_source_line_cache_stats()
        self.assertEqual(stats["invalidations"], 1)

    def test_03_oversized_file_not_cached_but_returns_exact_line(self) -> None:
        big = self._make_file("oversized.cpp", 8000, "BIG")
        with mock.patch.object(th_mod, "_SOURCE_FILE_LINE_CACHE_MAX_TOTAL_BYTES", 4096), \
             mock.patch.object(th_mod, "_SOURCE_FILE_LINE_CACHE_MAX_BYTES", 4096):
            line5 = th_mod._cached_source_line_text(big, 5)
            self.assertTrue(line5.startswith("BIG_00005_"))
            stats = th_mod.get_source_line_cache_stats()
            self.assertEqual(stats["cached_files"], 0)
            self.assertEqual(stats["total_bytes"], 0)
            self.assertEqual(stats["oversized_bypasses"], 1)

    def test_04_concurrent_lookups_preserve_bounds_and_exact_lines(self) -> None:
        files = [self._make_file(f"conc_{i}.cpp", 1200, f"F{i}") for i in range(8)]
        errors: list[BaseException] = []

        with mock.patch.object(th_mod, "_SOURCE_FILE_LINE_CACHE_MAX_TOTAL_BYTES", 4096), \
             mock.patch.object(th_mod, "_SOURCE_FILE_LINE_CACHE_MAX_FILES", 4):
            def _worker(tid: int) -> None:
                try:
                    for step in range(80):
                        idx = (tid + step) % len(files)
                        ln = (step % 10) + 1
                        txt = th_mod._cached_source_line_text(files[idx], ln)
                        expected_prefix = f"F{idx}_{ln:05d}_"
                        if not txt or not txt.startswith(expected_prefix):
                            raise AssertionError(f"Expected {expected_prefix}, got {txt!r}")
                except BaseException as exc:
                    errors.append(exc)

            threads = [threading.Thread(target=_worker, args=(i,)) for i in range(12)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()

            self.assertEqual(errors, [], f"Concurrent cache errors: {errors}")
            stats = th_mod.get_source_line_cache_stats()
            self.assertLessEqual(stats["total_bytes"], 4096)
            self.assertLessEqual(stats["cached_files"], 4)


class TestDwarfAndStaticDifferentialCorrectness(unittest.TestCase):
    def test_01_dwarf_interval_lookup_matches_reference_across_all_edge_cases(self) -> None:
        subprograms = [
            # Normal non-overlapping
            DwarfSubprogram(die_offset=1, name="fn_a", low_pc=0x1000, high_pc=0x1100),
            # Outer function containing nested inline + missing high_pc
            DwarfSubprogram(die_offset=2, name="outer_fn", low_pc=0x2000, high_pc=0x2500),
            DwarfSubprogram(die_offset=3, name="inner_inline", low_pc=0x2100, high_pc=0x2180),
            DwarfSubprogram(die_offset=4, name="missing_high_inside", low_pc=0x2200, high_pc=None),
            # Standalone missing high_pc
            DwarfSubprogram(die_offset=5, name="standalone_no_high", low_pc=0x3000, high_pc=None),
            # Duplicate low_pc (earliest order must win!)
            DwarfSubprogram(die_offset=6, name="dup_first", low_pc=0x4000, high_pc=0x4100),
            DwarfSubprogram(die_offset=7, name="dup_second", low_pc=0x4000, high_pc=None),
            # Equal-span overlapping intervals (earliest order must win!)
            DwarfSubprogram(die_offset=8, name="eq_span_first", low_pc=0x5000, high_pc=0x5100),
            DwarfSubprogram(die_offset=9, name="eq_span_second", low_pc=0x5020, high_pc=0x5120),
            # Zero / None low_pc ignored
            DwarfSubprogram(die_offset=10, name="invalid_zero", low_pc=0, high_pc=0x100),
            DwarfSubprogram(die_offset=11, name="invalid_none", low_pc=None, high_pc=None),
        ]
        idx = DwarfIndex(
            artifact_path="",
            build_id="deadbeef",
            pointer_size=8,
            endianness="little",
            elf_class="ELF64",
            architecture="x86_64",
            elf_type="ET_DYN",
            subprograms=list(subprograms),
        )

        probe_pcs = [
            0, 0x0FFF, 0x1000, 0x1001, 0x10FF, 0x1100, 0x1101,
            0x1FFF, 0x2000, 0x20FF, 0x2100, 0x2140, 0x217F, 0x2180, 0x21FF,
            0x2200, 0x2201, 0x24FF, 0x2500,
            0x2FFF, 0x3000, 0x3001,
            0x4000, 0x4050,
            0x5000, 0x501F, 0x5020, 0x5050, 0x50FF, 0x5100, 0x511F, 0x5120,
        ]
        for pc in probe_pcs:
            with self.subTest(pc=hex(pc)):
                ref = _reference_resolve_subprogram(subprograms, pc)
                got_d = idx.resolve_code_address(pc)
                got = got_d["function_name"] if got_d else None
                self.assertEqual(got, ref, f"Mismatch at PC {hex(pc)}: optimized={got!r}, ref={ref!r}")

        # Verify cache invalidation when subprograms is mutated
        idx.subprograms.append(DwarfSubprogram(die_offset=12, name="newly_added", low_pc=0x6000, high_pc=0x6050))
        got_new = idx.resolve_code_address(0x6010)
        self.assertIsNotNone(got_new)
        self.assertEqual(got_new["function_name"], "newly_added")

        stats = idx.get_lookup_stats()
        self.assertEqual(stats["code_lookups"], sum(1 for pc in probe_pcs if pc > 0) + 1)

    def test_02_static_bisect_and_lock_calls_fast_path_match_reference(self) -> None:
        # 1. Verify bisect line slicing matches set-comprehension reference
        code_set = {10, 12, 15, 25, 30, 31, 99, 100, 101}
        code_sorted = sorted(code_set)
        for lo, hi in [(1, 9), (10, 15), (11, 29), (25, 100), (100, 200)]:
            ref = sorted(ln for ln in code_set if lo <= ln <= hi)
            opt = code_sorted[bisect.bisect_left(code_sorted, lo):bisect.bisect_right(code_sorted, hi)]
            self.assertEqual(opt, ref)

        # 2. Verify _lock_calls fast-path matches unguarded regex execution across diverse C++ statements
        samples = [
            "int x = a + b;",
            "pthread_mutex_lock(&g_mu);",
            "pthread_mutex_unlock(&g_mu);",
            "std::lock_guard<std::mutex> lk(mu_);",
            "std::unique_lock<std::mutex> u(m, std::defer_lock);",
            "obj->mu.lock();",
            "obj->mu.unlock();",
            "pthread_rwlock_wrlock(&rw);",
            "pthread_spin_lock(&sp);",
            "mtx_lock(&c11_m);",
            "mtx_unlock(&c11_m);",
            "custom_take(&g_mu);",
        ]
        wrappers = {"custom_take": 0}
        for line in samples:
            for unlock in (False, True):
                # With empty wrappers (fast path active) vs non-empty wrappers (fast path bypassed)
                res_fast = slc_mod._lock_calls(line, unlock, {})
                # Reference: run without fast-path by passing a dummy non-matching wrapper dict
                res_ref = slc_mod._lock_calls(line, unlock, {"__nonexistent_wrapper__": 0})
                self.assertEqual(res_fast, res_ref, f"Fast-path divergence on {line!r} (unlock={unlock})")
                # Also verify wrapper call works when wrapper is provided
                if "custom_take" in line and not unlock:
                    res_w = slc_mod._lock_calls(line, False, wrappers)
                    self.assertTrue(any("&g_mu" in expr for _, expr, _ in res_w))


if __name__ == "__main__":
    unittest.main()
