"""Phase 1.2-B: Fail-Closed Target Identity, Transaction-Scoped Provenance,
Trust Store Permission Enforcement, and Real Restart-Level Resume Tests.
"""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
import tempfile
import threading
import time
import unittest
from unittest import mock

from extractor.agent_runtime import AgentRuntime
from extractor.expert_diagnostic_engine import ExpertDiagnosticEngine
from extractor.incident_report import export_incident_report, result_from_session, session_report_extras
from extractor.preflight_focus import (
    analyze_companion_elf_static,
    normalize_and_validate_focus_selection,
    verify_focus_target_identity,
)
from extractor.runtime_evidence_provider import RuntimeEvidenceRecord
from extractor.state_corpus import StateCorpus
from extractor.target_adapter import LocalTargetAdapter, RemoteSshTargetAdapter, inspect_elf
from extractor.trust_store import DurableTrustStore, SecurityViolationError, resolve_current_boot_id, resolve_machine_id

from tests.test_phase1_preflight_focus_selection import PHASE38_CPP_SRC


class TestPhase12BFailClosedIdentityAndProvenance(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.tmp_dir = tempfile.mkdtemp(prefix="ds_phase12b_")
        cls.src_path = os.path.join(cls.tmp_dir, "pool_target.cpp")
        cls.bin_path = os.path.join(cls.tmp_dir, "pool_target_nostrip")
        cls.other_bin = os.path.join(cls.tmp_dir, "other_target_nostrip")
        cls.other_src = os.path.join(cls.tmp_dir, "other_target.cpp")

        with open(cls.src_path, "w", encoding="utf-8") as f:
            f.write(PHASE38_CPP_SRC)
        with open(cls.other_src, "w", encoding="utf-8") as f:
            f.write("int g_other_only = 42; int main() { return g_other_only; }\n")

        subprocess.run(
            ["g++", "-g", "-O0", "-pthread", cls.src_path, "-o", cls.bin_path],
            check=True,
            capture_output=True,
        )
        subprocess.run(
            ["g++", "-g", "-O0", cls.other_src, "-o", cls.other_bin],
            check=True,
            capture_output=True,
        )

        cls.proc = subprocess.Popen([cls.bin_path])
        time.sleep(0.35)
        cls.bin_ident = inspect_elf(cls.bin_path)
        cls.other_ident = inspect_elf(cls.other_bin)

    @classmethod
    def tearDownClass(cls) -> None:
        if getattr(cls, "proc", None) and cls.proc.poll() is None:
            cls.proc.terminate()
            try:
                cls.proc.wait(timeout=3)
            except Exception:
                cls.proc.kill()
        shutil.rmtree(cls.tmp_dir, ignore_errors=True)

    def _live_focus_for_proc(self, proc: subprocess.Popen, *, buffers=None, threads=None):
        adapter = LocalTargetAdapter()
        pi = adapter.get_process_identity(proc.pid)
        raw = {
            "schema_version": "1.0",
            "target": {
                "host": "localhost",
                "transport": "local",
                "pid": proc.pid,
                "process_identity": {
                    "host_identity": resolve_machine_id(),
                    "boot_id": pi.get("boot_id") or resolve_current_boot_id(),
                    "pid": proc.pid,
                    "process_start_time": pi.get("start_time"),
                    "executable": self.bin_path,
                    "process_name": "pool_target_nostrip",
                },
            },
            "debug_image": {
                "companion_elf": self.bin_path,
                "build_id": self.bin_ident.build_id,
                "arch": self.bin_ident.architecture,
            },
            "buffers": buffers
            if buffers is not None
            else [
                {
                    "expression": "gpMem->buffers[9]",
                    "symbol_path": "gpMem->buffers[9]",
                    "type_name": "BufferSlot",
                    "pool_expression": "*gpMem",
                    "slot_index": 9,
                    "evidence_basis": "POOL_SCAN",
                }
            ],
            "threads": threads or [],
            "selection_origin": "web_ui_preflight",
        }
        return normalize_and_validate_focus_selection(raw)

    def _start_session(self, tag: str, focus, *, proc=None, companion_elf=None):
        p = proc or self.proc
        eng = ExpertDiagnosticEngine(corpus_dir=os.path.join(self.tmp_dir, f"corpus_{tag}"))
        sess = eng.start_investigation(
            problem_statement="general health check",
            pid=p.pid,
            companion_elf=companion_elf or self.bin_path,
            focus_selection=focus,
        )
        sess._step_classify()
        sess._step_assess()
        sess._step_plan()
        return eng, sess

    # ------------------------------------------------------------------
    # P0: Fail-Closed Target Identity Verification (Tests 1–7)
    # ------------------------------------------------------------------

    def test_01_selection_build_id_present_live_target_build_id_missing_fails_closed(self) -> None:
        focus = self._live_focus_for_proc(self.proc)
        _, sess = self._start_session("t01_no_live_bid", focus)

        orig_get_pi = sess.adapter.get_process_identity

        def _pi_without_build_id(pid: int, force: bool = False):
            d = dict(orig_get_pi(pid, force=force))
            d["build_id"] = None
            return d

        with mock.patch.object(sess.adapter, "get_process_identity", side_effect=_pi_without_build_id):
            sess._execute_focus_collection()

        pt = sess.focus_application["provenance_trust"]
        self.assertFalse(pt["has_production_receipt"])
        self.assertIsNone(pt["receipt_id"])
        self.assertEqual(pt["receipt_rejection_reason"], "missing_live_target_build_id")
        self.assertEqual(pt["authoritative_ids"], [])
        self.assertGreaterEqual(len(pt["unverified_ids"]), 1)
        # Observation is preserved as IMPORTED_UNVERIFIED (never dropped, never authoritative)
        ev_id = sess.focus_application["inspected_buffers"][0]["evidence_ids"][0]
        self.assertEqual(sess.ledger.get_record(ev_id).provenance.get("provenance_class"), "IMPORTED_UNVERIFIED")

    def test_02_live_target_build_id_present_selection_build_id_missing_fails_closed(self) -> None:
        focus = self._live_focus_for_proc(self.proc)
        focus.pop("selection_digest", None)
        focus["debug_image"]["build_id"] = ""
        focus = normalize_and_validate_focus_selection(focus)

        _, sess = self._start_session("t02_no_sel_bid", focus)
        sess._execute_focus_collection()

        pt = sess.focus_application["provenance_trust"]
        self.assertFalse(pt["has_production_receipt"])
        self.assertEqual(pt["receipt_rejection_reason"], "missing_selection_build_id")
        self.assertEqual(pt["authoritative_ids"], [])
        self.assertGreaterEqual(len(pt["unverified_ids"]), 1)

    def test_03_pid_matches_but_process_start_time_differs_fails_closed(self) -> None:
        focus = self._live_focus_for_proc(self.proc)
        focus.pop("selection_digest", None)
        focus["target"]["process_identity"]["process_start_time"] = "999999999"
        focus = normalize_and_validate_focus_selection(focus)

        _, sess = self._start_session("t03_start_time", focus)
        sess._execute_focus_collection()

        pt = sess.focus_application["provenance_trust"]
        self.assertFalse(pt["has_production_receipt"])
        self.assertTrue(str(pt["receipt_rejection_reason"]).startswith("process_start_time_mismatch"))
        self.assertEqual(pt["authoritative_ids"], [])
        self.assertGreaterEqual(len(pt["unverified_ids"]), 1)

    def test_04_pid_and_start_time_match_but_boot_id_differs_fails_closed(self) -> None:
        focus = self._live_focus_for_proc(self.proc)
        focus.pop("selection_digest", None)
        focus["target"]["process_identity"]["boot_id"] = "00000000-0000-0000-0000-000000000000"
        focus = normalize_and_validate_focus_selection(focus)

        _, sess = self._start_session("t04_boot_id", focus)
        sess._execute_focus_collection()

        pt = sess.focus_application["provenance_trust"]
        self.assertFalse(pt["has_production_receipt"])
        self.assertTrue(str(pt["receipt_rejection_reason"]).startswith("boot_id_mismatch"))
        self.assertEqual(pt["authoritative_ids"], [])
        self.assertGreaterEqual(len(pt["unverified_ids"]), 1)

    def test_05_host_identity_mismatch_fails_closed(self) -> None:
        focus = self._live_focus_for_proc(self.proc)
        focus.pop("selection_digest", None)
        focus["target"]["process_identity"]["host_identity"] = "other-host-identity-xyz"
        focus = normalize_and_validate_focus_selection(focus)

        _, sess = self._start_session("t05_host_id", focus)
        sess._execute_focus_collection()

        pt = sess.focus_application["provenance_trust"]
        self.assertFalse(pt["has_production_receipt"])
        self.assertTrue(str(pt["receipt_rejection_reason"]).startswith("host_identity_mismatch"))
        self.assertEqual(pt["authoritative_ids"], [])
        self.assertGreaterEqual(len(pt["unverified_ids"]), 1)

    def test_06_companion_elf_build_id_differs_from_live_target_fails_closed(self) -> None:
        focus = self._live_focus_for_proc(self.proc)
        _, sess = self._start_session("t06_comp_bid", focus, companion_elf=self.other_bin)
        sess._execute_focus_collection()

        pt = sess.focus_application["provenance_trust"]
        self.assertFalse(pt["has_production_receipt"])
        self.assertTrue(str(pt["receipt_rejection_reason"]).startswith("build_id_mismatch:companion="))
        self.assertEqual(pt["authoritative_ids"], [])

    def test_07_target_restart_between_preflight_and_capture_or_at_tx_boundary_fails_closed(self) -> None:
        # 7a. Real second target process started after preflight for proc1 -> PID/start_time mismatch
        proc2 = subprocess.Popen([self.bin_path])
        try:
            time.sleep(0.35)
            stale_focus = self._live_focus_for_proc(self.proc)
            # Point session at restarted process while carrying stale preflight selection from proc1
            _, sess = self._start_session("t07a_restart", stale_focus, proc=proc2)
            sess._execute_focus_collection()
            pt = sess.focus_application["provenance_trust"]
            self.assertFalse(pt["has_production_receipt"])
            self.assertTrue(str(pt["receipt_rejection_reason"]).startswith("target_pid_mismatch"))
            self.assertEqual(pt["authoritative_ids"], [])
        finally:
            proc2.terminate()
            proc2.wait(timeout=3)

        # 7b. Mid-capture identity change at the transaction commit boundary (preflight check passes,
        #     then process start_time changes before transaction commit!)
        live_focus = self._live_focus_for_proc(self.proc)
        _, sess_b = self._start_session("t07b_tx_boundary", live_focus)
        orig_get_pi = sess_b.adapter.get_process_identity
        call_counter = {"n": 0}

        def _flip_on_commit(pid: int, force: bool = False):
            call_counter["n"] += 1
            d = dict(orig_get_pi(pid, force=force))
            if call_counter["n"] >= 2:
                d["start_time"] = "777777777"
            return d

        with mock.patch.object(sess_b.adapter, "get_process_identity", side_effect=_flip_on_commit):
            sess_b._execute_focus_collection()

        pt_b = sess_b.focus_application["provenance_trust"]
        self.assertFalse(pt_b["has_production_receipt"])
        self.assertTrue(str(pt_b["receipt_rejection_reason"]).startswith("process_start_time_mismatch"))
        self.assertEqual(pt_b["authoritative_ids"], [])
        # Stale cache must have been invalidated
        self.assertEqual(len(sess_b.evidence_provider._focus_epoch_cache), 0)

    # ------------------------------------------------------------------
    # P0: Transaction-Scoped Per-Record Provenance (Tests 8–10)
    # ------------------------------------------------------------------

    def test_08_concurrent_adapter_reads_do_not_contaminate_per_record_counters(self) -> None:
        focus = self._live_focus_for_proc(self.proc)
        _, sess = self._start_session("t08_concurrent", focus)

        # Baseline single-threaded measured bytes for gpMem->buffers[9]
        _, sess_ref = self._start_session("t08_ref", focus)
        sess_ref._execute_focus_collection()
        ref_buf = sess_ref.focus_application["inspected_buffers"][0]
        ref_bytes = ref_buf["measured_bytes_read"]
        ref_ops = ref_buf["physical_read_operations"]
        self.assertGreater(ref_bytes, 0)
        self.assertGreater(ref_ops, 0)

        # Now run a concurrent thread hammering adapter._record_physical_read() outside the Focus transaction
        stop_ev = threading.Event()
        concurrent_reads_done = {"n": 0}

        def _noisy_neighbor():
            while not stop_ev.is_set():
                sess.adapter._record_physical_read(4096, 1, pid=self.proc.pid, requested_size=4096, status="OBSERVED")
                concurrent_reads_done["n"] += 1
                time.sleep(0.001)

        th = threading.Thread(target=_noisy_neighbor, daemon=True)
        th.start()
        try:
            time.sleep(0.01)
            sess._execute_focus_collection()
        finally:
            stop_ev.set()
            th.join(timeout=2)

        self.assertGreater(concurrent_reads_done["n"], 0)
        got_buf = sess.focus_application["inspected_buffers"][0]
        # Transaction-scoped accounting MUST match the exact single-threaded reads, unaffected by concurrent thread!
        self.assertEqual(got_buf["measured_bytes_read"], ref_bytes)
        self.assertEqual(got_buf["physical_read_operations"], ref_ops)
        self.assertTrue(sess.focus_application["provenance_trust"]["has_production_receipt"])

    def test_09_multiple_records_from_one_transaction_have_explicit_provenance_mapping(self) -> None:
        focus = self._live_focus_for_proc(self.proc)
        _, sess = self._start_session("t09_multi_rec", focus)

        orig_eval = sess.evidence_provider.evaluate_dwarf_expression

        def _eval_returning_two_records(pid, elf, expr, **kwargs):
            val_item, recs = orig_eval(pid, elf, expr, **kwargs)
            secondary = RuntimeEvidenceRecord(
                evidence_id="ev_secondary_raw",
                collection_method="dwarf_expression_eval_field",
                target_pid=pid,
                source_variable=f"{expr}.size",
                observed_value=1280,
                collection_scope="FOCUSED_BUFFER",
                collection_status="SUCCESS",
            )
            return val_item, [*recs, secondary]

        with mock.patch.object(sess.evidence_provider, "evaluate_dwarf_expression", side_effect=_eval_returning_two_records):
            sess._execute_focus_collection()

        fa = sess.focus_application
        la = fa["ledger_admission"]
        pt = fa["provenance_trust"]
        self.assertEqual(la["rejected_ids"], [])
        self.assertEqual(fa["status"], "applied")
        self.assertTrue(pt["has_production_receipt"])
        ev_ids = fa["inspected_buffers"][0]["evidence_ids"]
        self.assertEqual(len(ev_ids), 2)

        primary_rec = sess.ledger.get_record(ev_ids[0])
        secondary_rec = sess.ledger.get_record(ev_ids[1])
        self.assertIsNotNone(primary_rec)
        self.assertIsNotNone(secondary_rec)
        # Primary carries full measured bytes & ops; secondary is derived with 0 bytes (no double-count)
        self.assertEqual(primary_rec.provenance.get("provenance_class"), "LIVE_RUNTIME_CAPTURE")
        self.assertEqual(secondary_rec.provenance.get("provenance_class"), "LIVE_RUNTIME_CAPTURE")
        self.assertGreater(primary_rec.details.get("measured_bytes_read", 0), 0)
        self.assertEqual(secondary_rec.details.get("measured_bytes_read", -1), 0)
        self.assertEqual(str(secondary_rec.nature).lower(), "inference")
        self.assertEqual(secondary_rec.parent_evidence_ids, [ev_ids[0]])
        p_rcpt = primary_rec.provenance.get("live_capture_receipt") or {}
        s_rcpt = secondary_rec.provenance.get("live_capture_receipt") or {}
        self.assertTrue(bool(p_rcpt.get("operation_id")))
        self.assertEqual(s_rcpt.get("operation_id"), p_rcpt.get("operation_id"))

    def test_10_cached_and_fresh_records_retain_distinct_provenance_and_full_authoritative_links(self) -> None:
        buf9 = {
            "expression": "gpMem->buffers[9]",
            "symbol_path": "gpMem->buffers[9]",
            "type_name": "BufferSlot",
            "pool_expression": "*gpMem",
            "slot_index": 9,
            "evidence_basis": "POOL_SCAN",
        }
        buf14 = {
            "expression": "gpMem->buffers[14]",
            "symbol_path": "gpMem->buffers[14]",
            "type_name": "BufferSlot",
            "pool_expression": "*gpMem",
            "slot_index": 14,
            "evidence_basis": "POOL_SCAN",
        }
        mixed_focus = self._live_focus_for_proc(self.proc, buffers=[buf9, buf14])
        _, sess = self._start_session("t10_mixed", mixed_focus)

        # Pre-warm only buf9 in epoch 1
        warm_focus = self._live_focus_for_proc(self.proc, buffers=[buf9])
        sess.evidence_provider.collect_focus_observations(
            self.proc.pid, self.bin_path, warm_focus, epoch_id=1, session_id=sess.investigation_id
        )

        sess._execute_focus_collection()
        by_expr = {b["expression"]: b for b in sess.focus_application["inspected_buffers"]}
        ev9_id = by_expr["gpMem->buffers[9]"]["evidence_ids"][0]
        ev14_id = by_expr["gpMem->buffers[14]"]["evidence_ids"][0]

        rec9 = sess.ledger.get_record(ev9_id)
        rec14 = sess.ledger.get_record(ev14_id)
        # Cached record: unverified, no receipt, 0 measured bytes
        self.assertEqual(rec9.provenance.get("provenance_class"), "IMPORTED_UNVERIFIED")
        self.assertIsNone(rec9.provenance.get("live_capture_receipt"))
        self.assertEqual(rec9.details.get("measured_bytes_read"), 0)

        # Fresh record: authoritative with all mandatory provenance links (tx, bytes, ops, identity, epoch, receipt)
        self.assertEqual(rec14.provenance.get("provenance_class"), "LIVE_RUNTIME_CAPTURE")
        rcpt14 = rec14.provenance.get("live_capture_receipt") or {}
        self.assertTrue(bool(rcpt14.get("operation_id")))
        self.assertTrue(bool(rcpt14.get("receipt_id")))
        self.assertGreater(rcpt14.get("physical_bytes_read", 0), 0)
        self.assertGreater(rcpt14.get("physical_reads_count", 0), 0)
        self.assertGreater(rec14.details.get("measured_bytes_read", 0), 0)
        self.assertIn("_ep1_", str(rcpt14.get("snapshot_binding") or ""))
        ti = rec14.target_identity or {}
        self.assertEqual(ti.get("pid"), self.proc.pid)
        self.assertTrue(bool(ti.get("process_identity")))
        self.assertEqual(ti.get("build_id"), self.bin_ident.build_id)

    # ------------------------------------------------------------------
    # P1: Real Restart-Level Resume Verification (Test 11)
    # ------------------------------------------------------------------

    def test_11_real_restart_resume_across_all_four_interruption_points_and_identity_change(self) -> None:
        focus = self._live_focus_for_proc(self.proc)

        # 11a. Interruption AFTER physical reads, BEFORE transaction commit
        corpus_a = os.path.join(self.tmp_dir, "corpus_res_a")
        eng_a = ExpertDiagnosticEngine(corpus_dir=corpus_a)
        sess_a = eng_a.start_investigation(
            problem_statement="general health check",
            pid=self.proc.pid,
            companion_elf=self.bin_path,
            focus_selection=focus,
        )
        sess_a._step_classify()
        sess_a._step_assess()
        sess_a._step_plan()
        with mock.patch.object(sess_a.adapter, "commit_capture_transaction", side_effect=RuntimeError("simulated crash before commit")):
            sess_a._execute_focus_collection()
        self.assertFalse(sess_a.focus_application["provenance_trust"]["has_production_receipt"])
        sess_a._save_to_disk()
        inv_a = sess_a.investigation_id

        # Brand-new Engine + Adapter after restart
        eng_a2 = ExpertDiagnosticEngine(corpus_dir=corpus_a)
        res_a = eng_a2.continue_investigation(inv_a, collected_only=True, focus_selection=focus)
        self.assertFalse(res_a.focus_application["provenance_trust"]["has_production_receipt"])
        ev_a = res_a.focus_application["inspected_buffers"][0]["evidence_ids"][0]
        self.assertEqual(res_a.ledger.get_record(ev_a).provenance.get("provenance_class"), "IMPORTED_UNVERIFIED")

        # 11b. Interruption AFTER transaction commit & record capture, BEFORE ledger admission
        corpus_b = os.path.join(self.tmp_dir, "corpus_res_b")
        eng_b = ExpertDiagnosticEngine(corpus_dir=corpus_b)
        sess_b = eng_b.start_investigation(
            problem_statement="general health check",
            pid=self.proc.pid,
            companion_elf=self.bin_path,
            focus_selection=focus,
        )
        sess_b._step_classify()
        sess_b._step_assess()
        sess_b._step_plan()
        f_obs, f_recs = sess_b.evidence_provider.collect_focus_observations(
            self.proc.pid,
            self.bin_path,
            focus,
            epoch_id=1,
            session_id=sess_b.investigation_id,
            ledger_session_id=sess_b.ledger.session_id,
            companion_build_id=self.bin_ident.build_id,
            allow_receipts=True,
        )
        # Crash before ledger admission: records exist in persisted session, ledger has 0 focus records
        sess_b.collected_evidence_records.extend(f_recs)
        sess_b.focus_application["inspected_buffers"] = list(f_obs.get("inspected_buffers") or [])
        sess_b._save_to_disk()
        inv_b = sess_b.investigation_id
        ev_b = f_recs[0].evidence_id
        self.assertFalse(sess_b.ledger.has(ev_b))

        # Brand-new Engine + Adapter recovers records idempotently as IMPORTED_UNVERIFIED (no fabricated receipt)
        eng_b2 = ExpertDiagnosticEngine(corpus_dir=corpus_b)
        res_b = eng_b2.continue_investigation(inv_b, collected_only=True, focus_selection=focus)
        self.assertTrue(res_b.ledger.has(ev_b))
        self.assertEqual(res_b.ledger.get_record(ev_b).provenance.get("provenance_class"), "IMPORTED_UNVERIFIED")
        count_after_first = len(res_b.ledger.records)
        # Second restart must be strictly idempotent
        res_b._save_to_disk()
        eng_b3 = ExpertDiagnosticEngine(corpus_dir=corpus_b)
        res_b2 = eng_b3.continue_investigation(inv_b, collected_only=True, focus_selection=focus)
        self.assertEqual(len(res_b2.ledger.records), count_after_first)

        # 11c. Interruption AFTER ledger admission, BEFORE session persistence (_focus_collected still False on disk)
        corpus_c = os.path.join(self.tmp_dir, "corpus_res_c")
        eng_c = ExpertDiagnosticEngine(corpus_dir=corpus_c)
        sess_c = eng_c.start_investigation(
            problem_statement="general health check",
            pid=self.proc.pid,
            companion_elf=self.bin_path,
            focus_selection=focus,
        )
        sess_c._step_classify()
        sess_c._step_assess()
        sess_c._step_plan()
        sess_c._execute_focus_collection()
        ev_c = sess_c.focus_application["inspected_buffers"][0]["evidence_ids"][0]
        count_c = len(sess_c.ledger.records)
        # Simulate crash where ledger persisted but _focus_collected flag was not yet flipped to True
        sess_c._focus_collected = False
        sess_c._save_to_disk()
        inv_c = sess_c.investigation_id

        eng_c2 = ExpertDiagnosticEngine(corpus_dir=corpus_c)
        res_c = eng_c2.continue_investigation(inv_c, collected_only=True, focus_selection=focus)
        self.assertTrue(res_c.ledger.has(ev_c))
        self.assertEqual(len(res_c.ledger.records), count_c)

        # 11d. Interruption AFTER session persistence, BEFORE final report generation
        corpus_d = os.path.join(self.tmp_dir, "corpus_res_d")
        eng_d = ExpertDiagnosticEngine(corpus_dir=corpus_d)
        sess_d = eng_d.start_investigation(
            problem_statement="general health check",
            pid=self.proc.pid,
            companion_elf=self.bin_path,
            focus_selection=focus,
        )
        sess_d._step_classify()
        sess_d._step_assess()
        sess_d._step_plan()
        sess_d._execute_focus_collection()
        sess_d._save_to_disk()
        inv_d = sess_d.investigation_id

        eng_d2 = ExpertDiagnosticEngine(corpus_dir=corpus_d)
        res_d = eng_d2.continue_investigation(inv_d, collected_only=True, focus_selection=focus)
        self.assertEqual(res_d.focus_application["status"], "applied")
        dr = result_from_session(res_d)
        md_text = res_d.export_report("markdown")
        ev_d = res_d.focus_application["inspected_buffers"][0]["evidence_ids"][0]
        self.assertIn(ev_d, md_text)
        self.assertEqual(dr["target"]["focus_selection"]["status"], "applied")
        self.assertEqual(dr["target"]["focus_selection"]["inspected_buffers"][0]["expression"], "gpMem->buffers[9]")

        # 11e. Target identity change across restart invalidates stale Focus state
        eng_d3 = ExpertDiagnosticEngine(corpus_dir=corpus_d)
        changed_adapter = LocalTargetAdapter()
        orig_pi = changed_adapter.get_process_identity
        with mock.patch.object(
            changed_adapter,
            "get_process_identity",
            side_effect=lambda pid, force=False: {**orig_pi(pid, force=force), "start_time": "123456789"},
        ):
            res_stale = eng_d3.continue_investigation(inv_d, collected_only=True, focus_selection=focus, adapter=changed_adapter)
        self.assertTrue(res_stale.focus_application.get("stale_identity_invalidated"))
        self.assertTrue(str(res_stale.focus_application.get("stale_identity_reason")).startswith("process_start_time_mismatch"))

    # ------------------------------------------------------------------
    # P1: Trust Store Permission Enforcement (Test 12)
    # ------------------------------------------------------------------

    def test_12_trust_store_permission_enforcement_and_test_mode_preservation(self) -> None:
        # 12a. Production mode fails closed with SecurityViolationError when chmod fails on insecure dir
        bad_dir = os.path.join(self.tmp_dir, "insecure_ts_dir")
        os.makedirs(bad_dir, mode=0o755, exist_ok=True)
        os.chmod(bad_dir, 0o755)
        with mock.patch("os.chmod", side_effect=PermissionError("chmod blocked")):
            with self.assertRaises(SecurityViolationError):
                AgentRuntime(corpus_dir=bad_dir, allow_non_durable_trust=False)

        # 12b. Production mode verifies actual post-chmod mode bits on trust_store.json
        ok_dir = os.path.join(self.tmp_dir, "secure_ts_dir")
        rt = AgentRuntime(corpus_dir=ok_dir, allow_non_durable_trust=False)
        self.assertEqual(stat.S_IMODE(os.lstat(ok_dir).st_mode) & 0o077, 0)
        ts_file = os.path.join(ok_dir, "trust_store.json")
        if os.path.exists(ts_file):
            self.assertEqual(stat.S_IMODE(os.lstat(ts_file).st_mode) & 0o077, 0)
        # Simulate filesystem where chmod silently no-ops leaving 0o644 on trust_store.json
        with open(ts_file, "a", encoding="utf-8"):
            pass
        os.chmod(ts_file, 0o644)
        with mock.patch("os.chmod", return_value=None):
            with self.assertRaises(SecurityViolationError):
                rt.trust_store._verify_path_security(ts_file, operation="access")
        os.chmod(ts_file, 0o600)

        # 12c. Explicit non-production test mode preserves allow_non_durable_trust=True
        test_dir = os.path.join(self.tmp_dir, "nonprod_ts_dir")
        os.makedirs(test_dir, mode=0o755, exist_ok=True)
        os.chmod(test_dir, 0o755)
        with mock.patch("os.chmod", side_effect=PermissionError("chmod blocked in test")):
            rt_test = AgentRuntime(corpus_dir=test_dir, allow_non_durable_trust=True, trust_store=mock.MagicMock(is_durable=False, store_path=None))
            self.assertTrue(rt_test.allow_non_durable_trust)

        # 12d. StateCorpus does not mutate unrelated existing corpus directory permissions or delete data
        existing_corpus = os.path.join(self.tmp_dir, "existing_corpus_keep_perms")
        os.makedirs(existing_corpus, mode=0o750, exist_ok=True)
        os.chmod(existing_corpus, 0o750)
        sentinel = os.path.join(existing_corpus, "keep_me.txt")
        with open(sentinel, "w", encoding="utf-8") as f:
            f.write("do-not-delete")
        _ = StateCorpus(existing_corpus)
        self.assertEqual(stat.S_IMODE(os.lstat(existing_corpus).st_mode), 0o750)
        self.assertTrue(os.path.exists(sentinel))

    # ------------------------------------------------------------------
    # SSH Command Separation & Static Preflight Compatibility (Tests 13–14)
    # ------------------------------------------------------------------

    def test_13_ssh_command_count_stays_separate_from_physical_target_reads(self) -> None:
        def fake_runner(args, timeout=None, input_bytes=None):
            return 0, "ok-no-memory-read", ""

        adapter = RemoteSshTargetAdapter(host="127.0.0.1", user="tester", command_runner=fake_runner)
        rc, out, _ = adapter.run_ssh("echo ping")
        self.assertEqual(rc, 0)
        self.assertEqual(out, "ok-no-memory-read")
        # SSH command executed, but ZERO physical target memory reads occurred!
        self.assertEqual(adapter.remote_command_count, 1)
        self.assertEqual(adapter.physical_reads_count, 0)
        self.assertEqual(adapter.physical_bytes_read, 0)

    def test_14_offline_static_preflight_remains_available_without_live_identity(self) -> None:
        manifest = analyze_companion_elf_static(self.bin_path)
        self.assertTrue(manifest["success"])
        self.assertEqual(manifest["elf_identity"]["build_id"], self.bin_ident.build_id)
        ok, reason, _ = verify_focus_target_identity(None, 0, {}, self.bin_path)
        self.assertFalse(ok)
        self.assertEqual(reason, "invalid_session_pid")


if __name__ == "__main__":
    unittest.main()
