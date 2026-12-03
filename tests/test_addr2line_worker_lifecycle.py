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

if __name__ == "__main__":
    unittest.main()
