"""P0-B: Deterministic real-C++ glibc HeapWalker multi-arena, multi-heap & Tier-2 regression tests.

Covers:
1. Main arena + multiple non-main arenas with concurrent allocating/freeing threads.
2. First heap (heap_info + malloc_state + chunks) vs subsequent heap (prev != 0) in the same non-main arena.
3. Tcache, fastbin, regular-bin (unsorted/small/large), and top-chunk classification.
4. Allocator-internal chunks (tcache_perthread_struct) not misclassified as user corruption.
5. Fail-closed behavior on corrupt heap_info headers and unsupported allocator/glibc versions.
"""

import os
import struct
import subprocess
import tempfile
import time
import unittest

from extractor.target_adapter import LocalTargetAdapter
from extractor.heap_walker import (
    GlibcMallocLayout,
    HeapWalker,
    ST_FASTBIN,
    ST_FREE,
    ST_IN_USE,
    ST_TCACHE,
    ST_TOP,
    ST_INTERNAL,
    layout_for_version,
)


_CPP_MULTI_ARENA_SRC = r"""
#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <pthread.h>
#include <unistd.h>
#include <vector>

static std::atomic<int> g_ready{0};

// Thread 1: creates a non-main arena AND forces >70 MiB of sub-mmap-threshold allocations
// so glibc allocates a subsequent heap (prev != 0) in the SAME non-main arena.
static void* multi_heap_worker(void*) {
    std::vector<void*> kept;
    kept.reserve(1600);
    // 1400 * 60 KiB = ~84 MiB (each < 128 KiB default mmap threshold -> served from thread arena)
    for (int i = 0; i < 1400; ++i) {
        void* p = std::malloc(60 * 1024);
        if (p) {
            std::memset(p, 0xA5, 64);
            kept.push_back(p);
        }
    }
    // Also populate tcache (7 x 64B), fastbin (4 x 64B after tcache fills), and unsorted/regular bin (2 x 2048B)
    void* smalls[12];
    for (int i = 0; i < 12; ++i) {
        smalls[i] = std::malloc(64);
        std::memset(smalls[i], 0x5A, 64);
    }
    for (int i = 0; i < 11; ++i) std::free(smalls[i]); // 7 -> tcache, 4 -> fastbin

    void* med1 = std::malloc(2048);
    void* barrier = std::malloc(64);
    void* med2 = std::malloc(2048);
    void* barrier2 = std::malloc(64);
    std::memset(med1, 0x33, 64);
    std::memset(med2, 0x44, 64);
    std::free(med1); // tcache
    // Fill tcache for 2048B (7 slots) then free one more to land in unsorted/regular bin
    void* fills[8];
    for (int i = 0; i < 8; ++i) fills[i] = std::malloc(2048);
    void* guard = std::malloc(64);
    for (int i = 0; i < 8; ++i) std::free(fills[i]);
    (void)barrier; (void)barrier2; (void)guard;

    g_ready.fetch_add(1);
    while (true) {
        // Gentle concurrent alloc/free activity
        void* tmp = std::malloc(128);
        if (tmp) {
            std::memset(tmp, 0x11, 32);
            std::free(tmp);
        }
        usleep(20000);
    }
    return nullptr;
}

// Thread 2+: additional non-main arenas with concurrent alloc/free
static void* churn_worker(void*) {
    std::vector<void*> hold;
    for (int i = 0; i < 64; ++i) {
        void* p = std::malloc(256);
        if (p) {
            std::memset(p, 0x77, 64);
            hold.push_back(p);
        }
    }
    for (int i = 0; i < 10; ++i) {
        std::free(hold[i * 2]);
    }
    g_ready.fetch_add(1);
    while (true) {
        void* a = std::malloc(96);
        void* b = std::malloc(512);
        if (a) std::free(a);
        if (b) std::free(b);
        usleep(15000);
    }
    return nullptr;
}

int main() {
    // Main arena allocations: tcache + fastbin + regular bin
    void* ms[12];
    for (int i = 0; i < 12; ++i) {
        ms[i] = std::malloc(48);
        std::memset(ms[i], 0x22, 48);
    }
    for (int i = 0; i < 11; ++i) std::free(ms[i]);

    void* bigs[9];
    for (int i = 0; i < 9; ++i) bigs[i] = std::malloc(4096);
    void* main_guard = std::malloc(64);
    for (int i = 0; i < 8; ++i) std::free(bigs[i]);
    (void)main_guard;

    pthread_t t1, t2, t3;
    pthread_create(&t1, nullptr, multi_heap_worker, nullptr);
    pthread_create(&t2, nullptr, churn_worker, nullptr);
    pthread_create(&t3, nullptr, churn_worker, nullptr);

    while (g_ready.load() < 3) usleep(10000);
    std::printf("READY %d\n", (int)getpid());
    std::fflush(stdout);
    while (true) sleep(1);
    return 0;
}
"""


class _StubMemReader:
    def __init__(self, mem_map):
        self._mem = mem_map

    def read(self, addr, size):
        data = self._mem.get(addr)
        if data is None or len(data) < size:
            return None
        return data[:size]


class TestHeapWalkerArenaRegression(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._td = tempfile.TemporaryDirectory(prefix="ds_hw_reg_")
        src_path = os.path.join(cls._td.name, "multi_arena.cpp")
        cls.bin_path = os.path.join(cls._td.name, "multi_arena")
        with open(src_path, "w", encoding="utf-8") as f:
            f.write(_CPP_MULTI_ARENA_SRC)
        subprocess.run(
            ["g++", "-g", "-O0", "-pthread", src_path, "-o", cls.bin_path],
            check=True,
            capture_output=True,
            text=True,
        )

    @classmethod
    def tearDownClass(cls):
        cls._td.cleanup()

    def test_01_real_cpp_multi_arena_multi_heap_full_and_tier2_walk(self):
        """Real compiled C++ process: main arena + multiple non-main arenas + subsequent heap (prev != 0),
        tcache/fastbin/regular-bin/top classification, and zero false-positive corruption."""
        proc = subprocess.Popen(
            [self.bin_path],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
        )
        try:
            line = proc.stdout.readline().strip()
            self.assertTrue(line.startswith("READY"), f"Unexpected fixture output: {line!r}")
            time.sleep(0.2)

            # 1. Full walk
            walker_full = HeapWalker(LocalTargetAdapter(), proc.pid)
            full_res = walker_full.walk()
            self.assertTrue(full_res.ok, f"Expected supported glibc layout, got: {full_res.warnings}")
            self.assertGreaterEqual(len(full_res.arenas), 2, "Expected main arena + at least 1 non-main arena")

            # Verify at least one non-main arena has >= 2 heaps (first heap + subsequent heap)
            non_main = [a for a in full_res.arenas if not a.get("is_main")]
            self.assertTrue(non_main, "Expected at least one non-main arena")
            multi_heap_arenas = [a for a in non_main if len(a.get("segments", [])) >= 2]
            self.assertTrue(
                multi_heap_arenas,
                f"Expected a non-main arena with >=2 heaps (first + subsequent), got segment counts: "
                f"{[len(a.get('segments', [])) for a in non_main]}",
            )

            # Check glibc first-heap vs subsequent-heap first_chunk invariant on the multi-heap arena
            layout = full_res.layout
            self.assertIsNotNone(layout)
            mh_arena = multi_heap_arenas[0]
            arena_addr = int(mh_arena["address"], 16)
            segs = mh_arena["segments"]
            seg0_start = int(segs[0]["start"], 16)
            seg0_first = int(segs[0]["first_chunk"], 16)
            # First heap contains malloc_state immediately after heap_info
            self.assertTrue(
                seg0_start < arena_addr < seg0_start + layout.heap_max_size,
                f"First heap 0x{seg0_start:x} should contain malloc_state 0x{arena_addr:x}",
            )
            self.assertEqual(seg0_first, (arena_addr + layout.ms_size + 15) & ~15)

            # Subsequent heap has arena_addr outside [seg1_start, seg1_start + heap_max_size)
            seg1_start = int(segs[1]["start"], 16)
            seg1_first = int(segs[1]["first_chunk"], 16)
            self.assertFalse(seg1_start < arena_addr < seg1_start + layout.heap_max_size)
            self.assertEqual(seg1_first, (seg1_start + (layout.heap_info_size or 48) + 15) & ~15)

            # Verify chunk state classes observed: inuse, tcache, fastbin/free, top
            states_seen = set(full_res.chunks.states)
            self.assertIn(ST_IN_USE, states_seen)
            self.assertIn(ST_TCACHE, states_seen)
            self.assertIn(ST_TOP, states_seen)
            self.assertIn(ST_INTERNAL, states_seen, 'Allocator-internal tcache_perthread_struct must be classified ST_INTERNAL')
            self.assertTrue(
                (ST_FASTBIN in states_seen) or (ST_FREE in states_seen),
                f"Expected fastbin or regular-bin free chunks, saw states={states_seen}",
            )
            # Zero false-positive hard corruption on healthy multi-arena process
            self.assertEqual(
                full_res.inconsistencies,
                [],
                f"Unexpected corruption inconsistencies on healthy multi-arena process: {full_res.inconsistencies}",
            )

            # 2. Tier-2 bounded sampler on the exact same live process
            walker_t2 = HeapWalker(LocalTargetAdapter(), proc.pid)
            t2_res = walker_t2.walk_sampled()
            self.assertTrue(t2_res.ok)
            self.assertGreaterEqual(len(t2_res.arenas), 2)
            self.assertEqual(
                t2_res.inconsistencies,
                [],
                f"Tier-2 sampler reported false-positive inconsistencies: {t2_res.inconsistencies}",
            )
            # Confirm Tier-2 checked tcache_perthread_struct and did not flag it as invalid
            self.assertGreaterEqual(len(t2_res.tcache_structs) + int((t2_res.sampling_metadata or {}).get('tcache_structs_checked', 0)), 1)
        finally:
            proc.kill()
            proc.wait(timeout=5)

    def test_02_first_heap_vs_subsequent_heap_invariant_fail_closed(self):
        """Unit test of _non_main_heap_first_chunk() glibc invariant:
        - First heap (prev == 0, ar_ptr == arena, arena inside heap) -> (arena + ms_size + 15) & ~15.
        - Subsequent heap (prev != 0, ar_ptr == arena, arena outside heap) -> (hbase + heap_info_size + 15) & ~15.
        - Corrupt ar_ptr or prev != 0 on heap containing malloc_state -> fail-closed error."""
        layout = layout_for_version((2, 36))
        self.assertIsNotNone(layout)
        hbase1 = 0x7F0004000000
        arena = hbase1 + 32
        hbase2 = 0x7F0008000000
        hbase_bad_ar = 0x7F000C000000
        hbase_bad_prev = 0x7F0010000000

        mem = {
            hbase1: struct.pack("<QQQQ", arena, 0, 0x21000, 0x21000),
            hbase2: struct.pack("<QQQQ", arena, hbase1, 0x40000, 0x40000),
            hbase_bad_ar: struct.pack("<QQQQ", 0xDEADBEEF, 0, 0x21000, 0x21000),
            hbase_bad_prev: struct.pack("<QQQQ", hbase_bad_prev + 32, hbase1, 0x21000, 0x21000),
        }
        w = HeapWalker.__new__(HeapWalker)
        w.reader = _StubMemReader(mem)

        # First heap
        fc1, err1 = w._non_main_heap_first_chunk(hbase1, arena, layout, verify_header=True)
        self.assertIsNone(err1)
        self.assertEqual(fc1, (arena + layout.ms_size + 15) & ~15)

        # Subsequent heap
        fc2, err2 = w._non_main_heap_first_chunk(hbase2, arena, layout, verify_header=True)
        self.assertIsNone(err2)
        self.assertEqual(fc2, (hbase2 + 32 + 15) & ~15)

        # Corrupt ar_ptr -> fail closed
        fc_bad_ar, err_bad_ar = w._non_main_heap_first_chunk(hbase_bad_ar, arena, layout, verify_header=True)
        self.assertIsNone(fc_bad_ar)
        self.assertIsNotNone(err_bad_ar)
        self.assertIn("does not belong to arena", err_bad_ar)

        # Contradictory prev != 0 on heap containing malloc_state -> fail closed
        fc_bad_p, err_bad_p = w._non_main_heap_first_chunk(hbase_bad_prev, hbase_bad_prev + 32, layout, verify_header=True)
        self.assertIsNone(fc_bad_p)
        self.assertIsNotNone(err_bad_p)
        self.assertIn("inconsistent first heap", err_bad_p)

    def test_03_unsupported_allocator_or_glibc_version_fails_closed(self):
        """Unsupported glibc version or non-glibc allocator must remain fail-closed."""
        self.assertIsNone(layout_for_version((2, 17)))
        self.assertIsNone(layout_for_version((1, 0)))
        self.assertIsNone(layout_for_version((0, 0)))



    def test_04_unsupported_abi_pointer_size_or_endianness_fails_closed(self):
        """Non-LP64 or big-endian ABI must fail closed in _non_main_heap_first_chunk()."""
        from types import SimpleNamespace
        layout = layout_for_version((2, 36))
        w = HeapWalker.__new__(HeapWalker)
        w.reader = _StubMemReader({})
        w.abi = SimpleNamespace(arch="armv7l", pointer_size=4, endianness="little")
        fc, err = w._non_main_heap_first_chunk(0x7F0004000000, 0x7F0004000020, layout, verify_header=True)
        self.assertIsNone(fc)
        self.assertIsNotNone(err)
        self.assertIn("unsupported ABI", err)

if __name__ == "__main__":
    unittest.main()
