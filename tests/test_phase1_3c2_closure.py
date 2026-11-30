"""Phase 1.3-C2 Closure Tests:
- P0-1: Strict Evidence Authority Validation (7 negative & positive provenance cases)
- P0-2: Remote Batch Failure Isolation (7 batch failure/partial/truncated/mismatch modes)
- P1-1: Independent Non-Cumulative Isolated Peak RSS Measurement
- P1-3: Individual vs. Batched Remote Memory Reads Performance & Correctness Comparison
"""

from __future__ import annotations

import os
import shutil
import struct
import subprocess
import tempfile
import time
import unittest
from types import SimpleNamespace

from benchmarks.large_process_profile import (
    _compile_cpp,
    _generate_cpp_program,
    _profile_one_scenario_isolated,
)
from extractor.evidence_ledger import (
    EvidenceAdmissionState,
    EvidenceLedger,
    EvidenceRecord,
    validate_finding_evidence_authority,
)
from extractor.inspection.threads import inspect_thread_callstacks_and_locks
from extractor.watch_session import WatchSessionManager
from extractor.target_adapter import LocalTargetAdapter, inspect_elf
from tests.test_phase1_preflight_focus_selection import PHASE38_CPP_SRC


def _make_accepted_record(eid: str, *, parents: list[str] | None = None, state=EvidenceAdmissionState.ACCEPTED) -> EvidenceRecord:
    return EvidenceRecord(
        evidence_id=eid,
        source="runtime_collector",
        observation=f"obs {eid}",
        parent_evidence_ids=list(parents or []),
        admission_state=state,
    )


def _inject_record(ledger: EvidenceLedger, rec: EvidenceRecord) -> None:
    """Insert a controlled EvidenceRecord into ledger for unit-testing authority validation."""
    ledger._records.append(rec)
    if rec.evidence_id:
        ledger._by_id[rec.evidence_id] = rec


# =============================================================================
# P0-1: Strict Evidence Authority Validation
# =============================================================================
class TestP01StrictEvidenceAuthority(unittest.TestCase):
    def test_01_missing_evidence_id_rejected(self) -> None:
        ledger = EvidenceLedger(session_id="s_p01_1")
        ok, viols, _ = validate_finding_evidence_authority([{"category": "DEADLOCK", "evidence_ids": []}], [], ledger)
        self.assertFalse(ok)
        self.assertTrue(any(v["code"] == "MISSING_EVIDENCE_ID" for v in viols))

    def test_02_unknown_ledger_record_id_rejected(self) -> None:
        ledger = EvidenceLedger(session_id="s_p01_2")
        collected = [{"evidence_id": "EV_1", "ledger_admission_state": "ACCEPTED", "ledger_record_ids": ["REC_DOES_NOT_EXIST"]}]
        ok, viols, _ = validate_finding_evidence_authority([{"category": "DEADLOCK", "evidence_ids": ["EV_1"]}], collected, ledger)
        self.assertFalse(ok)
        self.assertTrue(any(v["code"] == "UNKNOWN_LEDGER_RECORD_ID" for v in viols))

    def test_03_missing_or_ambiguous_admission_state_rejected(self) -> None:
        ledger = EvidenceLedger(session_id="s_p01_3")
        # Record with explicit None admission_state (forced post-init)
        rec = _make_accepted_record("REC_NO_STATE")
        rec.admission_state = None
        _inject_record(ledger, rec)
        ok, viols, _ = validate_finding_evidence_authority([{"category": "DEADLOCK", "evidence_ids": ["REC_NO_STATE"]}], [], ledger)
        self.assertFalse(ok)
        self.assertTrue(any(v["code"] == "MISSING_ADMISSION_STATE" for v in viols))

        # Collected entry with missing admission state and no ledger record ID
        ok2, viols2, _ = validate_finding_evidence_authority(
            [{"category": "DEADLOCK", "evidence_ids": ["EV_UNLINKED"]}],
            [{"evidence_id": "EV_UNLINKED"}],
            ledger,
        )
        self.assertFalse(ok2)
        self.assertTrue(any(v["code"] == "MISSING_ADMISSION_STATE" for v in viols2))

    def test_04_rejected_quarantined_failed_evidence_rejected(self) -> None:
        ledger = EvidenceLedger(session_id="s_p01_4")
        for st in (EvidenceAdmissionState.REJECTED, EvidenceAdmissionState.QUARANTINED, EvidenceAdmissionState.NOT_COVERED):
            rid = f"REC_{st.value}"
            _inject_record(ledger, _make_accepted_record(rid, state=st))
            ok, viols, _ = validate_finding_evidence_authority([{"category": "DEADLOCK", "evidence_ids": [rid]}], [], ledger)
            self.assertFalse(ok)
            self.assertTrue(any(v["code"] == "NON_ADMITTED_EVIDENCE" for v in viols))

    def test_05_missing_parent_evidence_rejected(self) -> None:
        ledger = EvidenceLedger(session_id="s_p01_5")
        _inject_record(ledger, _make_accepted_record("REC_CHILD", parents=["REC_MISSING_PARENT"]))
        ok, viols, _ = validate_finding_evidence_authority([{"category": "DEADLOCK", "evidence_ids": ["REC_CHILD"]}], [], ledger)
        self.assertFalse(ok)
        self.assertTrue(any(v["code"] == "MISSING_PARENT_EVIDENCE" for v in viols))

    def test_06_cyclic_or_unadmitted_parent_chain_rejected(self) -> None:
        ledger = EvidenceLedger(session_id="s_p01_6")
        _inject_record(ledger, _make_accepted_record("REC_A", parents=["REC_B"]))
        _inject_record(ledger, _make_accepted_record("REC_B", parents=["REC_A"]))
        ok, viols, _ = validate_finding_evidence_authority([{"category": "DEADLOCK", "evidence_ids": ["REC_A"]}], [], ledger)
        self.assertFalse(ok)
        self.assertTrue(any(v["code"] == "INVALID_PARENT_CHAIN" for v in viols))

        # Non-admitted parent in chain
        _inject_record(ledger, _make_accepted_record("REC_BAD_PARENT", state=EvidenceAdmissionState.QUARANTINED))
        _inject_record(ledger, _make_accepted_record("REC_DERIVED", parents=["REC_BAD_PARENT"]))
        ok2, viols2, _ = validate_finding_evidence_authority([{"category": "DEADLOCK", "evidence_ids": ["REC_DERIVED"]}], [], ledger)
        self.assertFalse(ok2)
        self.assertTrue(any(v["code"] == "NON_ADMITTED_EVIDENCE" for v in viols2))

    def test_07_valid_multilevel_provenance_accepted(self) -> None:
        ledger = EvidenceLedger(session_id="s_p01_7")
        _inject_record(ledger, _make_accepted_record("REC_ROOT", parents=[]))
        _inject_record(ledger, _make_accepted_record("REC_MID", parents=["REC_ROOT"]))
        _inject_record(ledger, _make_accepted_record("REC_LEAF", parents=["REC_MID"]))
        collected = [{"evidence_id": "EV_FINDING", "ledger_admission_state": "ACCEPTED", "ledger_record_ids": ["REC_LEAF"]}]
        ok, viols, stats = validate_finding_evidence_authority(
            [{"category": "DEADLOCK_INDICATORS", "evidence_ids": ["EV_FINDING"]}],
            collected,
            ledger,
        )
        self.assertTrue(ok, f"Unexpected violations: {viols}")
        self.assertEqual(viols, [])
        self.assertEqual(stats["admitted_records_verified"], 3)
        self.assertEqual(stats["parent_links_verified"], 2)


# =============================================================================
# P0-2 & P1-3: Remote Batch Failure Isolation & Individual vs Batched Comparison
# =============================================================================
class _MockRemoteBatchAdapter:
    """Wraps LocalTargetAdapter to emulate a remote adapter with controllable read_memory_batch()
    modes, exact round-trip/command/byte accounting, and simulated per-RTT latency."""

    def __init__(
        self,
        local: LocalTargetAdapter,
        *,
        batch_mode: str = "success",
        enable_batch: bool = True,
        rtt_ms: float = 0.0,
    ):
        self._local = local
        self.batch_mode = batch_mode
        self._enable_batch = enable_batch
        self.rtt_ms = rtt_ms
        self.thread_samples_supported = True
        self.remote_commands = 0
        self.round_trips = 0
        self.individual_reads = 0
        self.batch_calls = 0
        self.bytes_transferred = 0
        self.successful_reads = 0
        self.failed_reads = 0

    def is_remote(self) -> bool:
        return True

    def target_host(self) -> str:
        return "mock-remote-target"

    def get_target_binary_identity(self, pid: int):
        return self._local.get_target_binary_identity(pid)

    def get_proc_maps(self, pid: int):
        return self._local.get_proc_maps(pid)

    def get_threads(self, pid: int):
        return self._local.get_threads(pid)

    def read_thread_samples(self, pid: int):
        return self._local.read_thread_samples(pid)

    def get_process_status(self, pid: int):
        return self._local.get_process_status(pid)

    def get_process_identity(self, pid: int, force: bool = False):
        return self._local.get_process_identity(pid)

    def check_liveness(self, pid: int) -> bool:
        return self._local.check_liveness(pid)

    def read_memory(self, pid: int, addr: int, size: int):
        if self.rtt_ms > 0:
            time.sleep(self.rtt_ms / 1000.0)
        self.round_trips += 1
        self.remote_commands += 1
        self.individual_reads += 1
        data, st, err = self._local.read_memory(pid, addr, size)
        if st == "OBSERVED" and data:
            self.bytes_transferred += len(data)
            self.successful_reads += 1
        else:
            self.failed_reads += 1
        return data, st, err

    def __getattr__(self, name: str):
        if name == "read_memory_batch" and not self._enable_batch:
            raise AttributeError("read_memory_batch disabled")
        return getattr(self._local, name)

    def _batch_impl(self, pid: int, slices: list[tuple[int, int]]):
        if self.rtt_ms > 0:
            time.sleep(self.rtt_ms / 1000.0)
        self.round_trips += 1
        self.remote_commands += 1
        self.batch_calls += 1

        if self.batch_mode == "exception":
            self.failed_reads += len(slices)
            raise TimeoutError("Simulated SSH batch read timeout")

        if self.batch_mode == "count_mismatch":
            return [(b"\x00" * slices[0][1], "OBSERVED", None)] if slices else []

        out = []
        for idx, (addr, sz) in enumerate(slices):
            if self.batch_mode == "partial_fail" and idx == 0:
                self.failed_reads += 1
                out.append((None, "UNAVAILABLE", f"Simulated partial read failure at 0x{addr:x}"))
                continue
            if self.batch_mode == "truncated_observed" and idx == 0:
                self.failed_reads += 1
                # Claims OBSERVED but returns fewer bytes than requested!
                out.append((b"\x01\x02", "OBSERVED", None))
                continue
            if self.batch_mode == "stack_page_fail" and sz >= 1024 and idx == len(slices) - 1:
                self.failed_reads += 1
                out.append((None, "UNAVAILABLE", f"Simulated stack page fault at 0x{addr:x}"))
                continue
            if self.batch_mode == "lock_fail" and sz <= 128:
                self.failed_reads += 1
                out.append((None, "UNAVAILABLE", f"Simulated lock read fault at 0x{addr:x}"))
                continue
            data, st, err = self._local.read_memory(pid, addr, sz)
            if st == "OBSERVED" and data:
                self.bytes_transferred += len(data)
                self.successful_reads += 1
            else:
                self.failed_reads += 1
            out.append((data, st, err))
        return out


class TestP02AndP13RemoteBatchIsolationAndPerf(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.tmp_dir = tempfile.mkdtemp(prefix="ds_p02_batch_")
        cls.src = _generate_cpp_program(cls.tmp_dir, "dl_batch", 200)
        cls.bin_path = os.path.join(cls.tmp_dir, "dl_batch")
        _compile_cpp(cls.src, cls.bin_path)
        cls.proc = subprocess.Popen([cls.bin_path, "deadlock", "4"])
        time.sleep(0.6)
        cls.local = LocalTargetAdapter()
        cls.mgr = WatchSessionManager(os.path.join(cls.tmp_dir, "corpus"))

    @classmethod
    def tearDownClass(cls) -> None:
        if getattr(cls, "proc", None) and cls.proc.poll() is None:
            cls.proc.terminate()
            try:
                cls.proc.wait(timeout=3)
            except Exception:
                cls.proc.kill()
        shutil.rmtree(cls.tmp_dir, ignore_errors=True)

    def _make_adapter(self, mode: str, *, enable_batch: bool = True, rtt_ms: float = 0.0):
        ad = _MockRemoteBatchAdapter(self.local, batch_mode=mode, enable_batch=enable_batch, rtt_ms=rtt_ms)
        if enable_batch:
            # Attach read_memory_batch on a dynamic subclass so hasattr() sees it while
            # read_memory stays on class (not __dict__, matching threads.py can_batch check)
            ad_cls = type("_BatchCapableMock", (_MockRemoteBatchAdapter,), {"read_memory_batch": _MockRemoteBatchAdapter._batch_impl})
            ad.__class__ = ad_cls
        return ad

    def test_01_all_seven_batch_failure_modes_isolated_safely(self) -> None:
        modes = [
            "success",
            "exception",
            "partial_fail",
            "count_mismatch",
            "truncated_observed",
            "stack_page_fail",
            "lock_fail",
        ]
        for mode in modes:
            with self.subTest(batch_mode=mode):
                ad = self._make_adapter(mode, enable_batch=True)
                res = inspect_thread_callstacks_and_locks(
                    self.mgr,
                    pid=self.proc.pid,
                    companion_elf_path=self.bin_path,
                    adapter=ad,
                )
                self.assertTrue(res.get("success", True))
                threads = res.get("threads") or []
                self.assertGreaterEqual(len(threads), 5, f"Thread inspection lost in mode={mode}")
                locks = res.get("locks") or []
                lims = " ".join(res.get("limitations") or [])
                lock_errs = res.get("lock_read_errors") or []

                if mode == "success":
                    self.assertGreaterEqual(ad.batch_calls, 1)
                    self.assertGreaterEqual(len(locks), 2)
                elif mode == "exception":
                    self.assertIn("Batched memory prefetch failed", lims)
                    self.assertGreaterEqual(len(locks), 2, "Fallback individual reads must still inspect locks")
                elif mode == "count_mismatch":
                    self.assertIn("mismatched result count", lims)
                    self.assertGreaterEqual(len(locks), 2, "Fallback individual reads must still inspect locks")
                elif mode == "partial_fail":
                    self.assertIn("unavailable, partial, or invalid", lims)
                    self.assertEqual(len(locks), 1, "One readable lock must be preserved while the failed lock is excluded")
                    self.assertIn("Failed to read mutex", lims)
                elif mode == "truncated_observed":
                    # Truncated data claiming OBSERVED MUST NOT be treated as valid memory!
                    self.assertIn("unavailable, partial, or invalid", lims)
                    self.assertEqual(len(locks), 1, "Truncated lock must be rejected rather than interpreted as valid memory")
                    self.assertIn("truncated", lims.lower())
                elif mode == "stack_page_fail":
                    # Other threads remain readable and inspected
                    self.assertGreaterEqual(len(threads), 5)
                elif mode == "lock_fail":
                    # Lock read failure must not cancel thread inspection
                    self.assertEqual(len(locks), 0)
                    self.assertIn("Failed to read mutex", lims)
                    self.assertGreaterEqual(len(threads), 5)

    def test_02_individual_vs_batched_remote_reads_perf_and_equivalence(self) -> None:
        ad_indiv = self._make_adapter("success", enable_batch=False, rtt_ms=15.0)
        t0 = time.monotonic()
        res_indiv = inspect_thread_callstacks_and_locks(
            self.mgr,
            pid=self.proc.pid,
            companion_elf_path=self.bin_path,
            adapter=ad_indiv,
        )
        t_indiv = time.monotonic() - t0

        ad_batch = self._make_adapter("success", enable_batch=True, rtt_ms=15.0)
        t1 = time.monotonic()
        res_batch = inspect_thread_callstacks_and_locks(
            self.mgr,
            pid=self.proc.pid,
            companion_elf_path=self.bin_path,
            adapter=ad_batch,
        )
        t_batch = time.monotonic() - t1

        # Batched uses strictly fewer SSH round-trips & remote commands than individual reads
        self.assertGreaterEqual(ad_batch.batch_calls, 1)
        self.assertLess(ad_batch.round_trips, ad_indiv.round_trips)
        self.assertLess(ad_batch.remote_commands, ad_indiv.remote_commands)
        self.assertLess(t_batch, t_indiv)

        # Diagnostic interpretation (lock owners, locked states, thread count) must be identical
        def _lock_sig(res):
            return sorted(
                (l.get("name"), l.get("is_locked"), l.get("owner_tid"))
                for l in (res.get("locks") or [])
            )

        self.assertEqual(_lock_sig(res_batch), _lock_sig(res_indiv))
        self.assertEqual(len(res_batch.get("threads") or []), len(res_indiv.get("threads") or []))


# =============================================================================
# P1-1: Independent Non-Cumulative Isolated Peak RSS Measurement
# =============================================================================
class TestP11IsolatedPeakRssNonCumulative(unittest.TestCase):
    def test_small_scenario_after_large_scenario_does_not_inherit_large_peak_rss(self) -> None:
        tmp_dir = tempfile.mkdtemp(prefix="ds_p11_rss_")
        try:
            src_lg = _generate_cpp_program(tmp_dir, "lg", 102000)
            bin_lg = os.path.join(tmp_dir, "lg")
            _compile_cpp(src_lg, bin_lg)

            src_sm = _generate_cpp_program(tmp_dir, "sm", 120)
            bin_sm = os.path.join(tmp_dir, "sm")
            _compile_cpp(src_sm, bin_sm)

            row_lg = _profile_one_scenario_isolated(
                "large_first", bin_lg, "healthy", 4, None, os.path.join(tmp_dir, "c_lg"), time_limit_s=20.0
            )
            row_sm = _profile_one_scenario_isolated(
                "small_second", bin_sm, "healthy", 2, None, os.path.join(tmp_dir, "c_sm"), time_limit_s=20.0
            )
            self.assertTrue(row_lg["isolated_subprocess"])
            self.assertTrue(row_sm["isolated_subprocess"])
            self.assertEqual(row_sm["rss_unit"], "KiB")
            self.assertGreater(row_lg["diagnostic_peak_rss_kb"], 0)
            self.assertGreater(row_sm["diagnostic_peak_rss_kb"], 0)
            # Independent subprocess measurement: small scenario run AFTER large scenario
            # must have strictly smaller diagnostic peak RSS than the 102K LOC scenario!
            self.assertLess(
                row_sm["diagnostic_peak_rss_kb"],
                row_lg["diagnostic_peak_rss_kb"],
                f"Small scenario RSS ({row_sm['diagnostic_peak_rss_kb']} KiB) inherited large scenario RSS ({row_lg['diagnostic_peak_rss_kb']} KiB)!",
            )
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
