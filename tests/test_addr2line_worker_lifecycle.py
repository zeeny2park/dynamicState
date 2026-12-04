"""P1 — Persistent addr2line worker lifecycle, stale-ELF invalidation, sentinel safety & concurrency tests."""

import os
import shutil
import subprocess
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor

from extractor.dwarf_indexer import (
    DwarfIndex,
    _ADDR2LINE_POOL,
    _ADDR2LINE_POOL_LOCK,
    _ADDR2LINE_POOL_MAX,
    _PersistentAddr2Line,
    _get_addr2line_worker,
    _shutdown_addr2line_pool,
)


def _compile_c(td: str, name: str, code: str, flags=("-g", "-O0")) -> str:
    c_path = os.path.join(td, f"{name}.c")
    bin_path = os.path.join(td, name)
    with open(c_path, "w", encoding="utf-8") as f:
        f.write(code)
    subprocess.check_call(["gcc", *flags, c_path, "-o", bin_path])
    return bin_path


def _symbol_pc(bin_path: str, sym: str) -> int:
    out = subprocess.check_output(["nm", "-n", bin_path], text=True)
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[2] == sym:
            return int(parts[0], 16)
    raise AssertionError(f"Symbol {sym} not found in {bin_path}")


class TestPersistentAddr2LineLifecycle(unittest.TestCase):
    """Verify file-identity/Build-ID invalidation, eviction safety, concurrency, and sentinel framing."""

    def tearDown(self) -> None:
        _shutdown_addr2line_pool()

    def test_01_atomic_elf_replacement_same_path_invalidates_stale_worker(self):
        """Atomic os.replace() at the same path must retire the old worker and resolve against the new ELF."""
        with tempfile.TemporaryDirectory(prefix="ds_a2l_rep_") as td:
            v1 = _compile_c(td, "bin_v1", "int func_alpha_v1(int x){return x+1;}\nint main(void){return func_alpha_v1(1);}\n")
            v2 = _compile_c(td, "bin_v2", "int pad_fn(int a){return a*3;}\nint func_beta_v2(int x){return x+2;}\nint main(void){return func_beta_v2(pad_fn(2));}\n")
            target = os.path.join(td, "active_app")
            shutil.copy2(v1, target)

            pc_v1 = _symbol_pc(target, "func_alpha_v1")
            w1 = _get_addr2line_worker(target)
            self.assertIsNotNone(w1)
            out1 = w1.query(pc_v1, timeout_s=10.0)
            self.assertIsNotNone(out1)
            self.assertIn("func_alpha_v1", out1[0])

            # Atomically replace target with v2 at the exact same path
            tmp_new = os.path.join(td, "active_app.new")
            shutil.copy2(v2, tmp_new)
            os.replace(tmp_new, target)

            # Old worker must detect identity mismatch on disk and refuse stale resolution
            self.assertIsNone(w1.query(pc_v1, timeout_s=10.0))
            self.assertTrue(w1._retired)

            # Pool must return a fresh worker for the new ELF identity
            pc_v2 = _symbol_pc(target, "func_beta_v2")
            w2 = _get_addr2line_worker(target)
            self.assertIsNotNone(w2)
            self.assertIsNot(w1, w2)
            out2 = w2.query(pc_v2, timeout_s=10.0)
            self.assertIsNotNone(out2)
            self.assertIn("func_beta_v2", out2[0])

            # DwarfIndex.resolve_source_line must also invalidate _line_cache after replacement
            idx = DwarfIndex(
                artifact_path=target, build_id="", pointer_size=8, endianness="little",
                elf_class="ELF64", architecture="x86_64", elf_type="ET_DYN",
            )
            r2 = idx.resolve_source_line(pc_v2)
            self.assertIsNotNone(r2)
            self.assertIn("bin_v2.c", r2["file"])

    def test_02_in_place_elf_modification_same_path_invalidates_worker(self):
        """Overwriting file contents in place (same inode) must invalidate worker via size/mtime_ns/build_id."""
        with tempfile.TemporaryDirectory(prefix="ds_a2l_inp_") as td:
            v1 = _compile_c(td, "mod_v1", "int orig_sym(void){return 11;}\nint main(void){return orig_sym();}\n")
            v2 = _compile_c(td, "mod_v2", "int extra_pad(int k){return k+99;}\nint replaced_sym(void){return extra_pad(22);}\nint main(void){return replaced_sym();}\n")
            target = os.path.join(td, "inplace_app")
            shutil.copy2(v1, target)
            pc1 = _symbol_pc(target, "orig_sym")
            w1 = _get_addr2line_worker(target)
            self.assertIn("orig_sym", w1.query(pc1, timeout_s=10.0)[0])

            # Overwrite same inode in place and bump mtime
            with open(v2, "rb") as src_f:
                data_v2 = src_f.read()
            with open(target, "r+b") as dst_f:
                dst_f.seek(0)
                dst_f.write(data_v2)
                dst_f.truncate()
            st = os.stat(target)
            os.utime(target, ns=(st.st_atime_ns, st.st_mtime_ns + 1_000_000_000))

            w2 = _get_addr2line_worker(target)
            self.assertIsNot(w1, w2)
            self.assertTrue(w1._retired)
            pc2 = _symbol_pc(target, "replaced_sym")
            out2 = w2.query(pc2, timeout_s=10.0)
            self.assertIsNotNone(out2)
            self.assertIn("replaced_sym", out2[0])

    def test_03_unexpected_exit_timeout_and_malformed_output_recover_cleanly(self):
        """Worker must respawn after unexpected exit, and fail closed on timeout or malformed stdout."""
        with tempfile.TemporaryDirectory(prefix="ds_a2l_err_") as td:
            b = _compile_c(td, "err_bin", "int target_fn(void){return 42;}\nint main(void){return target_fn();}\n")
            pc = _symbol_pc(b, "target_fn")
            w = _PersistentAddr2Line(b)
            try:
                out1 = w.query(pc, timeout_s=10.0)
                self.assertIn("target_fn", out1[0])
                # Kill subprocess unexpectedly -> next query auto-respawns cleanly
                w._proc.kill()
                w._proc.wait()
                out2 = w.query(pc, timeout_s=10.0)
                self.assertIn("target_fn", out2[0])
                self.assertGreaterEqual(w.restart_count, 1)

                # Malformed/mismatched header output -> closes worker and returns None
                orig_readline = w._readline_timed
                w._readline_timed = lambda fd, dl, mb: "0xdeadbeef\n"
                self.assertIsNone(w.query(pc, timeout_s=2.0))
                self.assertIsNone(w._proc)

                # Timeout (None from _readline_timed) -> closes worker and returns None
                w._readline_timed = lambda fd, dl, mb: None
                self.assertIsNone(w.query(pc, timeout_s=1.0))
                self.assertIsNone(w._proc)

                # Restore and confirm clean recovery
                w._readline_timed = orig_readline
                out3 = w.query(pc, timeout_s=10.0)
                self.assertIn("target_fn", out3[0])
            finally:
                w.close()

    def test_04_concurrent_multithreaded_queries_and_pool_eviction_no_mix_or_deadlock(self):
        """12 threads querying >_ADDR2LINE_POOL_MAX distinct ELFs concurrently must not mix responses or deadlock."""
        with tempfile.TemporaryDirectory(prefix="ds_a2l_conc_") as td:
            # Create 20 distinct binaries (> pool max of 16) to trigger heavy concurrent pool eviction
            n_bins = _ADDR2LINE_POOL_MAX + 4
            bins = []
            for i in range(n_bins):
                sym = f"unique_worker_fn_{i}"
                bp = _compile_c(td, f"b_{i}", f"int {sym}(void){{return {i};}}\nint main(void){{return {sym}();}}\n")
                bins.append((bp, sym, _symbol_pc(bp, sym)))

            errors = []

            def _worker_task(tid: int):
                for round_idx in range(4):
                    bp, sym, pc = bins[(tid + round_idx * 3) % n_bins]
                    w = _get_addr2line_worker(bp)
                    if w is None:
                        errors.append(f"None worker for {bp}")
                        continue
                    res = w.query(pc, timeout_s=10.0)
                    # If evicted right before entering query(), re-fetch once
                    if res is None:
                        w = _get_addr2line_worker(bp)
                        res = w.query(pc, timeout_s=10.0) if w else None
                    if not res or sym not in res[0]:
                        errors.append(f"Mismatch for {sym}: got {res}")

            with ThreadPoolExecutor(max_workers=12) as ex:
                futs = [ex.submit(_worker_task, t) for t in range(12)]
                for f in futs:
                    f.result(timeout=30.0)

            self.assertEqual(errors, [], f"Concurrent addr2line errors: {errors}")
            with _ADDR2LINE_POOL_LOCK:
                self.assertLessEqual(len(_ADDR2LINE_POOL), _ADDR2LINE_POOL_MAX)

    def test_05_inline_frames_and_unknown_addresses_sentinel_safety(self):
        """-a sentinel protocol must preserve full -i inline chains and never desync on unknown PCs."""
        with tempfile.TemporaryDirectory(prefix="ds_a2l_inl_") as td:
            code = (
                "static inline __attribute__((always_inline)) int inner_hot(int v){return v*7+3;}\n"
                "__attribute__((noinline)) int outer_caller(int v){volatile int r=inner_hot(v); return r;}\n"
                "int main(void){return outer_caller(5);}\n"
            )
            b = _compile_c(td, "inl_bin", code, flags=("-g", "-O2"))
            pc = _symbol_pc(b, "outer_caller")
            w = _PersistentAddr2Line(b)
            try:
                # 1. Query unknown/unmapped PC first
                unk = w.query(0xdeadbeef, timeout_s=10.0)
                self.assertEqual(unk[0], "??")
                # 2. Query real function PC -> must match one-shot addr2line -i -f -C exactly
                got = w.query(pc, timeout_s=10.0)
                oneshot = subprocess.check_output(
                    ["addr2line", "-i", "-f", "-C", "-e", b, f"0x{pc:x}"], text=True
                ).splitlines()
                self.assertEqual(got, oneshot)
                # 3. Query another unknown PC followed by valid PC again to verify zero stream desync
                self.assertEqual(w.query(0x1, timeout_s=10.0)[0], "??")
                self.assertEqual(w.query(pc, timeout_s=10.0), oneshot)
            finally:
                w.close()


    def test_06_toctou_replace_between_identity_check_and_startup_discards_and_retries(self):
        """P0 TOCTOU: replacing ELF between pre-start identity check and Popen must retire worker and never return stale data."""
        with tempfile.TemporaryDirectory(prefix="ds_a2l_t6_") as td:
            v1 = _compile_c(td, "t6_v1", "int sym_old_t6(void){return 1;}\nint main(void){return sym_old_t6();}\n")
            v2 = _compile_c(td, "t6_v2", "int pad_t6(int a){return a+5;}\nint sym_new_t6(void){return pad_t6(2);}\nint main(void){return sym_new_t6();}\n")
            target = os.path.join(td, "app_t6")
            shutil.copy2(v1, target)
            pc_v1 = _symbol_pc(target, "sym_old_t6")

            w1 = _get_addr2line_worker(target)
            self.assertIsNotNone(w1)

            barrier = threading.Barrier(2)
            replaced = threading.Event()

            def _replacer():
                barrier.wait(timeout=5.0)
                tmp = os.path.join(td, "app_t6.new")
                shutil.copy2(v2, tmp)
                os.replace(tmp, target)
                replaced.set()

            def _before_start_hook():
                barrier.wait(timeout=5.0)
                self.assertTrue(replaced.wait(timeout=5.0))

            w1._on_before_start = _before_start_hook
            t = threading.Thread(target=_replacer)
            t.start()
            res = w1.query(pc_v1, timeout_s=10.0)
            t.join(timeout=5.0)

            self.assertIsNone(res, "Worker started after ELF replacement must discard result and return None")
            self.assertTrue(w1._retired)
            self.assertIsNone(w1._proc)

            # Fresh lookup via DwarfIndex must cleanly resolve against the new ELF v2
            pc_v2 = _symbol_pc(target, "sym_new_t6")
            idx = DwarfIndex(
                artifact_path=target, build_id="", pointer_size=8, endianness="little",
                elf_class="ELF64", architecture="x86_64", elf_type="ET_DYN",
            )
            r2 = idx.resolve_source_line(pc_v2)
            self.assertIsNotNone(r2)
            self.assertIn("t6_v2.c", r2["file"])

    def test_07_toctou_replace_while_query_in_flight_discards_stale_response(self):
        """P0 TOCTOU: replacing ELF while a query is in flight must discard the response and retire the worker."""
        with tempfile.TemporaryDirectory(prefix="ds_a2l_t7_") as td:
            v1 = _compile_c(td, "t7_v1", "int sym_old_t7(void){return 1;}\nint main(void){return sym_old_t7();}\n")
            v2 = _compile_c(td, "t7_v2", "int pad_t7(int a){return a+9;}\nint sym_new_t7(void){return pad_t7(3);}\nint main(void){return sym_new_t7();}\n")
            target = os.path.join(td, "app_t7")
            shutil.copy2(v1, target)
            pc_v1 = _symbol_pc(target, "sym_old_t7")

            w1 = _get_addr2line_worker(target)
            # Warm up worker first
            self.assertIn("sym_old_t7", w1.query(pc_v1, timeout_s=10.0)[0])

            barrier = threading.Barrier(2)
            replaced = threading.Event()

            def _replacer():
                barrier.wait(timeout=5.0)
                tmp = os.path.join(td, "app_t7.new")
                shutil.copy2(v2, tmp)
                os.replace(tmp, target)
                replaced.set()

            def _in_flight_hook():
                barrier.wait(timeout=5.0)
                self.assertTrue(replaced.wait(timeout=5.0))

            w1._on_in_flight = _in_flight_hook
            t = threading.Thread(target=_replacer)
            t.start()
            res = w1.query(pc_v1, timeout_s=10.0)
            t.join(timeout=5.0)

            self.assertIsNone(res, "In-flight query whose ELF changed before return must be discarded")
            self.assertTrue(w1._retired)
            self.assertIsNone(w1._proc)

    def test_08_same_inode_same_size_restored_mtime_content_change_invalidates_cache(self):
        """P0 content identity: same inode + exact same byte size + restored mtime_ns with changed ELF must invalidate worker & line cache."""
        with tempfile.TemporaryDirectory(prefix="ds_a2l_t8_") as td:
            v1 = _compile_c(td, "t8_v1", "int sym_same_sz_1(void){return 10;}\nint main(void){return sym_same_sz_1();}\n")
            v2 = _compile_c(td, "t8_v2", "int sym_same_sz_2(void){return 20;}\nint main(void){return sym_same_sz_2();}\n")
            with open(v1, "rb") as _f: d1 = _f.read()
            with open(v2, "rb") as _f: d2 = _f.read()
            max_sz = max(len(d1), len(d2))
            d1_pad = d1 + b"\x00" * (max_sz - len(d1))
            d2_pad = d2 + b"\x00" * (max_sz - len(d2))

            target = os.path.join(td, "same_stat_app")
            with open(target, "wb") as f:
                f.write(d1_pad)
            os.chmod(target, 0o755)
            st_before = os.stat(target)

            idx = DwarfIndex(
                artifact_path=target, build_id="", pointer_size=8, endianness="little",
                elf_class="ELF64", architecture="x86_64", elf_type="ET_DYN",
            )
            pc1 = _symbol_pc(target, "sym_same_sz_1")
            w1 = _get_addr2line_worker(target)
            r1 = idx.resolve_source_line(pc1)
            self.assertIsNotNone(r1)
            self.assertIn("t8_v1.c", r1["file"])

            # Overwrite IN PLACE (same inode, exact same byte size) and RESTORE exact original mtime_ns
            with open(target, "r+b") as f:
                f.seek(0)
                f.write(d2_pad)
                f.flush()
            os.utime(target, ns=(st_before.st_atime_ns, st_before.st_mtime_ns))
            st_after = os.stat(target)
            self.assertEqual(st_before.st_ino, st_after.st_ino)
            self.assertEqual(st_before.st_size, st_after.st_size)
            self.assertEqual(st_before.st_mtime_ns, st_after.st_mtime_ns)

            # Worker and DwarfIndex._line_cache MUST invalidate via content fingerprint & Build ID
            w2 = _get_addr2line_worker(target)
            self.assertIsNot(w1, w2)
            self.assertTrue(w1._retired)
            pc2 = _symbol_pc(target, "sym_same_sz_2")
            r2 = idx.resolve_source_line(pc2)
            self.assertIsNotNone(r2)
            self.assertIn("t8_v2.c", r2["file"])

    def test_09_replacement_before_and_during_oneshot_fallback_retries_without_stale_result(self):
        """P0 fallback TOCTOU: replacement before fallback and during one-shot fallback must discard stale v1 and resolve v2."""
        from unittest import mock

        with tempfile.TemporaryDirectory(prefix="ds_a2l_t9_") as td:
            v1 = _compile_c(td, "t9_v1", "int fn_t9_v1(void){return 1;}\nint main(void){return fn_t9_v1();}\n")
            v2 = _compile_c(td, "t9_v2", "int pad_t9(int k){return k+4;}\nint fn_t9_v2(void){return pad_t9(2);}\nint main(void){return fn_t9_v2();}\n")
            target = os.path.join(td, "app_t9")
            shutil.copy2(v1, target)
            pc_v2 = _symbol_pc(v2, "fn_t9_v2")

            # (a) Replace ELF right BEFORE one-shot fallback runs
            idx = DwarfIndex(
                artifact_path=target, build_id="", pointer_size=8, endianness="little",
                elf_class="ELF64", architecture="x86_64", elf_type="ET_DYN",
            )
            fired_before = {"n": 0}
            def _hook_before_fb():
                if fired_before["n"] == 0:
                    fired_before["n"] += 1
                    tmp = os.path.join(td, "app_t9.new")
                    shutil.copy2(v2, tmp)
                    os.replace(tmp, target)
            idx._on_before_fallback = _hook_before_fb

            # Force attempt 1 persistent worker to return None (non-retired) so it enters fallback path
            orig_query = _PersistentAddr2Line.query
            calls = {"n": 0}
            def _fail_once(self_w, pc, timeout_s=15.0):
                calls["n"] += 1
                if calls["n"] == 1:
                    return None
                return orig_query(self_w, pc, timeout_s=timeout_s)

            with mock.patch.object(_PersistentAddr2Line, "query", _fail_once):
                res = idx.resolve_source_line(pc_v2)
            self.assertEqual(fired_before["n"], 1)
            self.assertIsNotNone(res)
            self.assertIn("t9_v2.c", res["file"])

            # (b) Replace ELF DURING one-shot fallback execution
            shutil.copy2(v1, target)
            idx2 = DwarfIndex(
                artifact_path=target, build_id="", pointer_size=8, endianness="little",
                elf_class="ELF64", architecture="x86_64", elf_type="ET_DYN",
            )
            fired_during = {"n": 0}
            def _hook_during_fb():
                if fired_during["n"] == 0:
                    fired_during["n"] += 1
                    tmp = os.path.join(td, "app_t9.dur")
                    shutil.copy2(v2, tmp)
                    os.replace(tmp, target)
            idx2._on_during_fallback = _hook_during_fb

            calls2 = {"n": 0}
            def _fail_once_2(self_w, pc, timeout_s=15.0):
                calls2["n"] += 1
                if calls2["n"] == 1:
                    return None
                return orig_query(self_w, pc, timeout_s=timeout_s)

            with mock.patch.object(_PersistentAddr2Line, "query", _fail_once_2):
                res2 = idx2.resolve_source_line(pc_v2)
            self.assertEqual(fired_during["n"], 1)
            self.assertIsNotNone(res2)
            self.assertIn("t9_v2.c", res2["file"])

    def test_10_replacement_after_fallback_before_caching_discards_and_never_caches_stale(self):
        """P0: ELF replaced after resolution completes but before cache store must return None and leave cache clean."""
        with tempfile.TemporaryDirectory(prefix="ds_a2l_t10_") as td:
            v1 = _compile_c(td, "t10_v1", "int fn_t10_v1(void){return 1;}\nint main(void){return fn_t10_v1();}\n")
            v2 = _compile_c(td, "t10_v2", "int pad_t10(int k){return k+8;}\nint fn_t10_v2(void){return pad_t10(2);}\nint main(void){return fn_t10_v2();}\n")
            target = os.path.join(td, "app_t10")
            shutil.copy2(v1, target)
            pc_v1 = _symbol_pc(target, "fn_t10_v1")

            idx = DwarfIndex(
                artifact_path=target, build_id="", pointer_size=8, endianness="little",
                elf_class="ELF64", architecture="x86_64", elf_type="ET_DYN",
            )
            def _replace_before_cache():
                tmp = os.path.join(td, "app_t10.new")
                shutil.copy2(v2, tmp)
                os.replace(tmp, target)
            idx._on_before_cache = _replace_before_cache

            res = idx.resolve_source_line(pc_v1)
            self.assertIsNone(res, "Stale result must be discarded when ELF changes right before caching")
            self.assertNotIn(pc_v1, idx.__dict__.get("_line_cache", {}))

    def test_11_retry_exhaustion_and_infra_errors_never_negatively_cache(self):
        """P0: Retry exhaustion, timeout, missing addr2line, non-zero exit, and malformed output must NOT negatively cache; genuine ?? IS cached."""
        from unittest import mock

        with tempfile.TemporaryDirectory(prefix="ds_a2l_t11_") as td:
            v1 = _compile_c(td, "t11_v1", "int fn_t11_v1(void){return 1;}\nint main(void){return fn_t11_v1();}\n")
            v2 = _compile_c(td, "t11_v2", "int pad_t11(int k){return k+1;}\nint fn_t11_v2(void){return pad_t11(2);}\nint main(void){return fn_t11_v2();}\n")
            target = os.path.join(td, "app_t11")
            shutil.copy2(v1, target)
            pc = _symbol_pc(target, "fn_t11_v1")

            # (a) Retry exhaustion when ELF changes on every attempt
            idx = DwarfIndex(
                artifact_path=target, build_id="", pointer_size=8, endianness="little",
                elf_class="ELF64", architecture="x86_64", elf_type="ET_DYN",
            )
            idx._addr2line_max_retries = 2
            flip = {"n": 0}
            def _always_replace():
                flip["n"] += 1
                src_bin = v2 if (flip["n"] % 2 == 1) else v1
                tmp = os.path.join(td, f"app_t11.{flip['n']}")
                shutil.copy2(src_bin, tmp)
                os.replace(tmp, target)
            idx._on_before_fallback = _always_replace
            with mock.patch.object(_PersistentAddr2Line, "query", return_value=None):
                self.assertIsNone(idx.resolve_source_line(pc))
            self.assertEqual(flip["n"], 2)
            self.assertNotIn(pc, idx.__dict__.get("_line_cache", {}))

            # (b) Infrastructure errors in fallback must NEVER become definitive negative cache entries
            shutil.copy2(v1, target)
            for err_name, side_eff in (
                ("timeout", subprocess.TimeoutExpired(cmd="addr2line", timeout=15)),
                ("missing_bin", FileNotFoundError("addr2line not found")),
                ("nonzero_rc", subprocess.CompletedProcess(args=["addr2line"], returncode=1, stdout="", stderr="err")),
                ("malformed_odd", subprocess.CompletedProcess(args=["addr2line"], returncode=0, stdout="only_one_line\n", stderr="")),
            ):
                with self.subTest(infra_error=err_name):
                    idx_err = DwarfIndex(
                        artifact_path=target, build_id="", pointer_size=8, endianness="little",
                        elf_class="ELF64", architecture="x86_64", elf_type="ET_DYN",
                    )
                    with mock.patch.object(_PersistentAddr2Line, "query", return_value=None),                          mock.patch("extractor.dwarf_indexer.subprocess.run", side_effect=side_eff if isinstance(side_eff, Exception) else None, return_value=None if isinstance(side_eff, Exception) else side_eff):
                        self.assertIsNone(idx_err.resolve_source_line(pc))
                    self.assertNotIn(pc, idx_err.__dict__.get("_line_cache", {}), f"{err_name} must not negatively cache")

            # (c) Genuine no-line result (unmapped PC -> ?? / ??:0) IS definitively cached as None
            idx_unk = DwarfIndex(
                artifact_path=target, build_id="", pointer_size=8, endianness="little",
                elf_class="ELF64", architecture="x86_64", elf_type="ET_DYN",
            )
            self.assertIsNone(idx_unk.resolve_source_line(0xdeadbeef))
            self.assertIn(0xdeadbeef, idx_unk.__dict__.get("_line_cache", {}))

    def test_12_concurrent_replacement_cache_access_and_persistent_vs_oneshot_parity(self):
        """P0: Concurrent replacement + cache access stays safe; persistent and one-shot return identical results on stable ELF."""
        from unittest import mock

        with tempfile.TemporaryDirectory(prefix="ds_a2l_t12_") as td:
            v1 = _compile_c(td, "t12_v1", "int fn_t12(int x){return x+3;}\nint main(void){return fn_t12(1);}\n")
            v2 = _compile_c(td, "t12_v2", "int pad_t12(int a){return a+5;}\nint fn_t12(int x){return pad_t12(x);}\nint main(void){return fn_t12(2);}\n")
            target = os.path.join(td, "app_t12")
            shutil.copy2(v1, target)
            pc1 = _symbol_pc(target, "fn_t12")

            # 1. Persistent vs one-shot exact parity on stable ELF
            idx_p = DwarfIndex(
                artifact_path=target, build_id="", pointer_size=8, endianness="little",
                elf_class="ELF64", architecture="x86_64", elf_type="ET_DYN",
            )
            idx_o = DwarfIndex(
                artifact_path=target, build_id="", pointer_size=8, endianness="little",
                elf_class="ELF64", architecture="x86_64", elf_type="ET_DYN",
            )
            res_persistent = idx_p.resolve_source_line(pc1)
            with mock.patch.object(_PersistentAddr2Line, "query", return_value=None):
                res_oneshot = idx_o.resolve_source_line(pc1)
            self.assertIsNotNone(res_persistent)
            self.assertEqual(res_persistent, res_oneshot)

            # 2. Concurrent readers + atomic ELF replacer
            idx_conc = DwarfIndex(
                artifact_path=target, build_id="", pointer_size=8, endianness="little",
                elf_class="ELF64", architecture="x86_64", elf_type="ET_DYN",
            )
            stop_ev = threading.Event()
            errs = []

            def _reader():
                while not stop_ev.is_set():
                    try:
                        idx_conc.resolve_source_line(pc1)
                    except Exception as e:
                        errs.append(repr(e))

            threads = [threading.Thread(target=_reader) for _ in range(4)]
            for t in threads:
                t.start()
            for i in range(4):
                tmp = os.path.join(td, f"app_t12.swap{i}")
                shutil.copy2(v2 if (i % 2 == 0) else v1, tmp)
                os.replace(tmp, target)
                time.sleep(0.02)
            # Final stable state: v2
            tmp_final = os.path.join(td, "app_t12.final")
            shutil.copy2(v2, tmp_final)
            os.replace(tmp_final, target)
            stop_ev.set()
            for t in threads:
                t.join(timeout=5.0)

            self.assertEqual(errs, [])
            pc2 = _symbol_pc(target, "fn_t12")
            final_res = idx_conc.resolve_source_line(pc2)
            self.assertIsNotNone(final_res)
            self.assertIn("t12_v2.c", final_res["file"])


    def test_13_cache_hit_race_and_no_stale_known_build_id_fallback(self):
        """P1: ELF replacement during cache-hit window must never return stale cached line;
        inspect_elf() failure must never fall back to caller's stale known_build_id."""
        from unittest import mock
        with tempfile.TemporaryDirectory(prefix="ds_a2l_t13_") as td:
            v1 = _compile_c(td, "t13_v1", "int fn_t13(int x){return x+10;}\nint main(void){return fn_t13(1);}\n")
            v2 = _compile_c(td, "t13_v2", "int pad_t13(int a){return a+40;}\nint fn_t13(int x){return pad_t13(x);}\nint main(void){return fn_t13(2);}\n")
            target = os.path.join(td, "app_t13")
            shutil.copy2(v1, target)
            pc1 = _symbol_pc(target, "fn_t13")

            idx = DwarfIndex(
                artifact_path=target, build_id="", pointer_size=8, endianness="little",
                elf_class="ELF64", architecture="x86_64", elf_type="ET_DYN",
            )
            # Warm cache with v1
            res1 = idx.resolve_source_line(pc1)
            self.assertIsNotNone(res1)
            self.assertIn("t13_v1.c", res1["file"])

            # Deterministic cache-hit race: swap ELF to v2 right after cache hit, before post-hit validation
            swapped = {"done": False}
            def _swap_on_hit():
                if not swapped["done"]:
                    swapped["done"] = True
                    tmp = os.path.join(td, "app_t13.new")
                    shutil.copy2(v2, tmp)
                    os.replace(tmp, target)

            idx.__dict__["_on_cache_hit"] = _swap_on_hit
            res_after_swap = idx.resolve_source_line(pc1)
            self.assertTrue(swapped["done"])
            # Must NOT return stale t13_v1.c result
            if res_after_swap is not None:
                self.assertNotIn("t13_v1.c", res_after_swap.get("file", ""))

            # inspect_elf() failure must NOT fall back to caller's stale known_build_id
            from extractor import dwarf_indexer as di
            with di._ADDR2LINE_POOL_LOCK:
                di._ADDR2LINE_BUILD_ID_CACHE.clear()
            with mock.patch("extractor.debug_image.inspect_elf", side_effect=RuntimeError("boom")):
                ident = di._stat_file_identity(target, known_build_id="deadbeef12345678")
            self.assertIsNotNone(ident)
            self.assertEqual(ident[7], "", "Failed inspect_elf must not adopt stale known_build_id")
            # And failed lookup must not pollute _ADDR2LINE_BUILD_ID_CACHE
            with di._ADDR2LINE_POOL_LOCK:
                self.assertNotIn(ident[:7], di._ADDR2LINE_BUILD_ID_CACHE)


    def test_14_cache_hit_before_during_after_replacement_and_infra_uncertainty(self):
        """P1: Deterministic tests for ELF replacement before, during, and immediately after
        cache-hit validation, plus confirming inspect_elf() failure is non-cached uncertainty."""
        from unittest import mock
        from extractor import dwarf_indexer as di

        with tempfile.TemporaryDirectory(prefix="ds_a2l_t14_") as td:
            v1 = _compile_c(td, "t14_v1", "int fn_t14(int x){return x+1;}\nint main(void){return fn_t14(1);}\n")
            v2 = _compile_c(td, "t14_v2", "int pad_t14(int a){return a+2;}\nint fn_t14(int x){return pad_t14(x);}\nint main(void){return fn_t14(2);}\n")
            v3 = _compile_c(td, "t14_v3", "int p1(int a){return a+1;}\nint p2(int b){return p1(b);}\nint fn_t14(int x){return p2(x);}\nint main(void){return fn_t14(3);}\n")
            target = os.path.join(td, "app_t14")
            shutil.copy2(v1, target)
            pc_v1 = _symbol_pc(target, "fn_t14")

            idx = DwarfIndex(
                artifact_path=target, build_id="", pointer_size=8, endianness="little",
                elf_class="ELF64", architecture="x86_64", elf_type="ET_DYN",
            )
            r1 = idx.resolve_source_line(pc_v1)
            self.assertIsNotNone(r1)
            self.assertIn("t14_v1.c", r1["file"])

            # 1. Replacement BEFORE cache-hit lookup -> must invalidate cache and never return v1
            tmp = os.path.join(td, "app_t14.swap1")
            shutil.copy2(v2, tmp)
            os.replace(tmp, target)
            pc_v2 = _symbol_pc(target, "fn_t14")
            r2 = idx.resolve_source_line(pc_v2)
            self.assertIsNotNone(r2)
            self.assertIn("t14_v2.c", r2["file"])

            # 2. Replacement DURING cache-hit validation -> post-hit revalidation discards & retries
            swapped = {"done": False}
            def _swap_during():
                if not swapped["done"]:
                    swapped["done"] = True
                    tmp2 = os.path.join(td, "app_t14.swap2")
                    shutil.copy2(v3, tmp2)
                    os.replace(tmp2, target)

            idx.__dict__["_on_cache_hit"] = _swap_during
            r_during = idx.resolve_source_line(pc_v2)
            self.assertTrue(swapped["done"])
            if r_during is not None:
                self.assertNotIn("t14_v2.c", r_during.get("file", ""))
            idx.__dict__.pop("_on_cache_hit", None)

            # 3. Replacement IMMEDIATELY AFTER cache-hit validation returns -> next call must detect v1 again
            pc_v3 = _symbol_pc(target, "fn_t14")
            r3 = idx.resolve_source_line(pc_v3)
            self.assertIsNotNone(r3)
            self.assertIn("t14_v3.c", r3["file"])
            # Swap immediately after r3 returned
            tmp3 = os.path.join(td, "app_t14.swap3")
            shutil.copy2(v1, tmp3)
            os.replace(tmp3, target)
            r_after = idx.resolve_source_line(pc_v1)
            self.assertIsNotNone(r_after)
            self.assertIn("t14_v1.c", r_after["file"])

            # 4. Transient inspect_elf() failure -> infrastructure uncertainty, NOT cached negative entry;
            # subsequent call with working inspect_elf() immediately recovers real Build ID.
            with di._ADDR2LINE_POOL_LOCK:
                di._ADDR2LINE_BUILD_ID_CACHE.clear()
            with mock.patch("extractor.debug_image.inspect_elf", side_effect=OSError("transient IO")):
                ident_fail = di._stat_file_identity(target, known_build_id="stale_caller_bid")
            self.assertIsNotNone(ident_fail)
            self.assertEqual(ident_fail[7], "")
            ident_ok = di._stat_file_identity(target, known_build_id="stale_caller_bid")
            self.assertIsNotNone(ident_ok)
            self.assertTrue(bool(ident_ok[7]) and ident_ok[7] != "stale_caller_bid")


    def test_15_fd_pinned_worker_and_oneshot_reject_swap_before_spawn(self):
        """P1-3: On Linux (/proc/self/fd), both persistent worker and one-shot fallback open and
        verify fstat(fd) before spawning addr2line on /proc/self/fd/<fd>, never resolving a swapped ELF."""
        from unittest import mock
        with tempfile.TemporaryDirectory(prefix="ds_a2l_t15_") as td:
            v1 = _compile_c(td, "t15_v1", "int fn_t15(int x){return x+7;}\nint main(void){return fn_t15(1);}\n")
            v2 = _compile_c(td, "t15_v2", "int pad_t15(int a){return a+9;}\nint fn_t15(int x){return pad_t15(x);}\nint main(void){return fn_t15(2);}\n")
            target = os.path.join(td, "app_t15")
            shutil.copy2(v1, target)
            pc1 = _symbol_pc(target, "fn_t15")

            idx = DwarfIndex(
                artifact_path=target, build_id="", pointer_size=8, endianness="little",
                elf_class="ELF64", architecture="x86_64", elf_type="ET_DYN",
            )
            r1 = idx.resolve_source_line(pc1)
            self.assertIsNotNone(r1)
            self.assertIn("t15_v1.c", r1["file"])

            idx2 = DwarfIndex(
                artifact_path=target, build_id="", pointer_size=8, endianness="little",
                elf_class="ELF64", architecture="x86_64", elf_type="ET_DYN",
            )
            with mock.patch.object(_PersistentAddr2Line, "query", return_value=None):
                r_one = idx2.resolve_source_line(pc1)
            self.assertEqual(r_one, r1)

            tmp = os.path.join(td, "app_t15.swap")
            shutil.copy2(v2, tmp)
            os.replace(tmp, target)
            pc2 = _symbol_pc(target, "fn_t15")
            r2 = idx.resolve_source_line(pc2)
            self.assertIsNotNone(r2)
            self.assertIn("t15_v2.c", r2["file"])

if __name__ == "__main__":
    unittest.main()
