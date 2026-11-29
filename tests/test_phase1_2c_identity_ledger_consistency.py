"""Phase 1.2-C: Canonical Identity-to-Ledger Consistency, Real Target Binary Verification,
Malformed Input Hardening, Stale Resume Lifecycle, and Report Consistency Tests.
"""

from __future__ import annotations

import base64
import os
import shutil
import subprocess
import tempfile
import time
import unittest
from unittest import mock

from extractor.evidence_ledger import EvidenceLedger, EvidenceRecord
from extractor.expert_diagnostic_engine import ExpertDiagnosticEngine
from extractor.human_report import render_human_report
from extractor.incident_report import export_incident_report, result_from_session
from extractor.preflight_focus import (
    CANONICAL_TARGET_IDENTITY_SCHEMA_VERSION,
    build_canonical_target_identity,
    normalize_and_validate_focus_selection,
    verify_focus_target_identity,
)
from extractor.target_adapter import LocalTargetAdapter, RemoteSshTargetAdapter, inspect_elf
from extractor.trust_store import resolve_current_boot_id, resolve_machine_id

from tests.test_phase1_preflight_focus_selection import PHASE38_CPP_SRC


class TestPhase12CIdentityLedgerConsistency(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.tmp_dir = tempfile.mkdtemp(prefix="ds_phase12c_")
        cls.src_path = os.path.join(cls.tmp_dir, "pool_target.cpp")
        cls.bin_path = os.path.join(cls.tmp_dir, "pool_target_nostrip")
        cls.nobid_bin = os.path.join(cls.tmp_dir, "pool_target_nobid")
        cls.other_src = os.path.join(cls.tmp_dir, "other_target.cpp")
        cls.other_bin = os.path.join(cls.tmp_dir, "other_target_nostrip")

        with open(cls.src_path, "w", encoding="utf-8") as f:
            f.write(PHASE38_CPP_SRC)
        with open(cls.other_src, "w", encoding="utf-8") as f:
            f.write("int g_other_only = 99; int main() { return g_other_only; }\n")

        subprocess.run(
            ["g++", "-g", "-O0", "-pthread", cls.src_path, "-o", cls.bin_path],
            check=True,
            capture_output=True,
        )
        # Real binary compiled WITHOUT a GNU Build ID note
        subprocess.run(
            ["g++", "-g", "-O0", "-pthread", "-Wl,--build-id=none", cls.src_path, "-o", cls.nobid_bin],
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
        cls.nobid_ident = inspect_elf(cls.nobid_bin)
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

    def _live_focus_for_proc(self, proc: subprocess.Popen, *, bin_path=None, build_id=None):
        eff_bin = bin_path or self.bin_path
        eff_bid = build_id if build_id is not None else self.bin_ident.build_id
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
                    "executable": eff_bin,
                    "process_name": os.path.basename(eff_bin),
                },
            },
            "debug_image": {
                "companion_elf": eff_bin,
                "build_id": eff_bid or "",
                "arch": self.bin_ident.architecture,
            },
            "buffers": [
                {
                    "expression": "gpMem->buffers[9]",
                    "symbol_path": "gpMem->buffers[9]",
                    "type_name": "BufferSlot",
                    "pool_expression": "*gpMem",
                    "slot_index": 9,
                    "evidence_basis": "POOL_SCAN",
                }
            ],
            "threads": [],
            "selection_origin": "web_ui_preflight",
        }
        return normalize_and_validate_focus_selection(raw)

    # ------------------------------------------------------------------
    # 1. Matching real target & companion Build IDs + Ledger round-trip
    # ------------------------------------------------------------------

    def test_01_matching_real_binary_preserves_canonical_identity_across_ledger_receipt_and_reports(self) -> None:
        focus = self._live_focus_for_proc(self.proc)
        eng = ExpertDiagnosticEngine(corpus_dir=os.path.join(self.tmp_dir, "c_match"))
        sess = eng.start_investigation(
            problem_statement="general health check",
            pid=self.proc.pid,
            companion_elf=self.bin_path,
            focus_selection=focus,
        )
        sess._step_classify()
        sess._step_assess()
        sess._step_plan()
        sess._execute_focus_collection()

        fa = sess.focus_application
        self.assertTrue(fa["identity_verified"])
        self.assertFalse(fa["stale_identity_invalidated"])
        self.assertEqual(fa["observation_breakdown"]["fresh"], 1)
        self.assertEqual(fa["observation_breakdown"]["cached"], 0)
        self.assertEqual(fa["observation_breakdown"]["historical"], 0)

        ev_id = fa["inspected_buffers"][0]["evidence_ids"][0]
        rec = sess.ledger.get_record(ev_id)
        self.assertIsNotNone(rec)
        ti = rec.target_identity
        self.assertEqual(ti.get("schema_version"), CANONICAL_TARGET_IDENTITY_SCHEMA_VERSION)
        self.assertEqual(ti.get("pid"), self.proc.pid)
        self.assertEqual(ti.get("host_identity"), resolve_machine_id())
        self.assertEqual(ti.get("boot_id"), resolve_current_boot_id())
        self.assertTrue(str(ti.get("process_start_time")).isdigit())
        self.assertEqual(ti.get("live_build_id"), self.bin_ident.build_id)
        self.assertEqual(ti.get("companion_build_id"), self.bin_ident.build_id)
        self.assertEqual(ti.get("build_id"), self.bin_ident.build_id)
        self.assertEqual(ti.get("executable_path"), self.bin_path)
        self.assertTrue(bool(ti.get("executable_identity")))
        self.assertEqual(ti.get("selection_build_id"), self.bin_ident.build_id)
        self.assertEqual(ti.get("capture_epoch"), 1)

        # Receipt matches the exact same live Build ID & transaction
        rcpt = rec.provenance.get("live_capture_receipt") or {}
        self.assertEqual(rcpt.get("build_id"), self.bin_ident.build_id)
        self.assertIn(rcpt.get("receipt_id"), fa["receipt_ids"])
        self.assertIn(rcpt.get("operation_id"), fa["transaction_ids"])

        # Ledger serialization / deserialization preserves all canonical identity fields
        ledger_dict = sess.ledger.to_dict()
        restored = EvidenceLedger.from_dict(ledger_dict)
        rec_rt = restored.get_record(ev_id)
        self.assertEqual(rec_rt.target_identity, rec.target_identity)

        # Human & incident reports display live and companion Build IDs separately
        dr = result_from_session(sess)
        human_md = render_human_report(dr)
        self.assertIn("VERIFIED", human_md)
        self.assertIn(f"live_build_id=`{self.bin_ident.build_id}`", human_md)
        self.assertIn(f"companion_build_id=`{self.bin_ident.build_id}`", human_md)

    # ------------------------------------------------------------------
    # 2. Different real companion ELF Build ID
    # ------------------------------------------------------------------

    def test_02_different_real_companion_elf_build_id_fails_closed_and_separates_ids_in_report(self) -> None:
        focus = self._live_focus_for_proc(self.proc)
        eng = ExpertDiagnosticEngine(corpus_dir=os.path.join(self.tmp_dir, "c_diff_comp"))
        sess = eng.start_investigation(
            problem_statement="general health check",
            pid=self.proc.pid,
            companion_elf=self.other_bin,
            focus_selection=focus,
        )
        sess._step_classify()
        sess._step_assess()
        sess._step_plan()
        sess._execute_focus_collection()

        fa = sess.focus_application
        self.assertFalse(fa["identity_verified"])
        self.assertFalse(fa["provenance_trust"]["has_production_receipt"])
        self.assertTrue(str(fa["provenance_trust"]["receipt_rejection_reason"]).startswith("build_id_mismatch:companion="))
        self.assertEqual(fa["target_identity"]["live_build_id"], self.bin_ident.build_id)
        self.assertEqual(fa["target_identity"]["companion_build_id"], self.other_ident.build_id)

        dr = result_from_session(sess)
        human_md = render_human_report(dr)
        self.assertIn("UNVERIFIED", human_md)
        self.assertIn(f"live_build_id=`{self.bin_ident.build_id}`", human_md)
        self.assertIn(f"companion_build_id=`{self.other_ident.build_id}`", human_md)

    # ------------------------------------------------------------------
    # 3. Target executable replacement on disk while running
    # ------------------------------------------------------------------

    def test_03_target_executable_replacement_reads_actual_running_proc_exe_build_id(self) -> None:
        repl_path = os.path.join(self.tmp_dir, "replaceable_target")
        shutil.copy2(self.bin_path, repl_path)
        proc_r = subprocess.Popen([repl_path])
        try:
            time.sleep(0.3)
            # Replace the executable file on disk while proc_r is STILL running the original binary!
            shutil.copy2(self.other_bin, repl_path + ".new")
            os.replace(repl_path + ".new", repl_path)

            adapter = LocalTargetAdapter()
            pi = adapter.get_process_identity(proc_r.pid, force=True)
            # Must read /proc/<pid>/exe directly -> original running binary's Build ID, NOT other_bin's!
            self.assertEqual(pi["live_build_id"], self.bin_ident.build_id)
            self.assertNotEqual(pi["live_build_id"], self.other_ident.build_id)

            # A Focus selection claiming the replaced binary's Build ID must fail closed!
            bad_focus = self._live_focus_for_proc(proc_r, bin_path=repl_path, build_id=self.other_ident.build_id)
            ok, reason, snap = verify_focus_target_identity(
                adapter, proc_r.pid, bad_focus, repl_path, capture_epoch=1, force_live=True
            )
            self.assertFalse(ok)
            self.assertTrue(str(reason).startswith("build_id_mismatch:"))
            self.assertEqual(snap["live_build_id"], self.bin_ident.build_id)
            self.assertEqual(snap["companion_build_id"], self.other_ident.build_id)
        finally:
            proc_r.terminate()
            proc_r.wait(timeout=3)

    # ------------------------------------------------------------------
    # 4. Real binary compiled WITHOUT GNU Build ID (missing live Build ID)
    # ------------------------------------------------------------------

    def test_04_real_binary_without_build_id_never_substitutes_companion_build_id(self) -> None:
        self.assertFalse(self.nobid_ident.build_id)
        proc_nb = subprocess.Popen([self.nobid_bin])
        try:
            time.sleep(0.35)
            # Selection carries companion ELF Build ID from bin_path, while live process has NO Build ID
            focus = self._live_focus_for_proc(proc_nb, bin_path=self.bin_path, build_id=self.bin_ident.build_id)
            eng = ExpertDiagnosticEngine(corpus_dir=os.path.join(self.tmp_dir, "c_nobid"))
            sess = eng.start_investigation(
                problem_statement="general health check",
                pid=proc_nb.pid,
                companion_elf=self.bin_path,
                focus_selection=focus,
            )
            sess._step_classify()
            sess._step_assess()
            sess._step_plan()
            sess._execute_focus_collection()

            fa = sess.focus_application
            self.assertFalse(fa["identity_verified"])
            self.assertFalse(fa["provenance_trust"]["has_production_receipt"])
            self.assertEqual(fa["provenance_trust"]["receipt_rejection_reason"], "missing_live_target_build_id")
            self.assertIsNone(fa["target_identity"]["live_build_id"])
            self.assertEqual(fa["target_identity"]["companion_build_id"], self.bin_ident.build_id)
            # Preserved observation is IMPORTED_UNVERIFIED and its ledger target_identity has live_build_id=None
            ev_id = fa["inspected_buffers"][0]["evidence_ids"][0]
            rec = sess.ledger.get_record(ev_id)
            self.assertEqual(rec.provenance.get("provenance_class"), "IMPORTED_UNVERIFIED")
            self.assertIsNone((rec.target_identity or {}).get("live_build_id"))
        finally:
            proc_nb.terminate()
            proc_nb.wait(timeout=3)

    # ------------------------------------------------------------------
    # 5. Target process exit during identity inspection & PID reuse
    # ------------------------------------------------------------------

    def test_05_process_exit_during_inspection_and_reused_pid_fail_closed_without_raising(self) -> None:
        proc_tmp = subprocess.Popen([self.bin_path])
        time.sleep(0.25)
        focus = self._live_focus_for_proc(proc_tmp)
        proc_tmp.terminate()
        proc_tmp.wait(timeout=3)

        adapter = LocalTargetAdapter()
        ok, reason, snap = verify_focus_target_identity(
            adapter, proc_tmp.pid, focus, self.bin_path, capture_epoch=1, force_live=True
        )
        self.assertFalse(ok)
        self.assertTrue(bool(reason))
        self.assertIsNone(snap["live_build_id"])

        # Simulate reused PID (same PID, new process_start_time)
        ok_reuse, reason_reuse, _ = verify_focus_target_identity(
            adapter,
            self.proc.pid,
            self._live_focus_for_proc(self.proc),
            self.bin_path,
            live_identity={
                "pid": self.proc.pid,
                "host_identity": resolve_machine_id(),
                "boot_id": resolve_current_boot_id(),
                "process_start_time": "987654321",
                "build_id": self.bin_ident.build_id,
            },
            capture_epoch=1,
        )
        self.assertFalse(ok_reuse)
        self.assertTrue(str(reason_reuse).startswith("process_start_time_mismatch"))

    # ------------------------------------------------------------------
    # 6. P0-3: Total malformed identity hardening (never raises)
    # ------------------------------------------------------------------

    def test_06_malformed_identity_inputs_return_rejection_without_raising(self) -> None:
        valid_focus = self._live_focus_for_proc(self.proc)
        valid_live = {
            "pid": self.proc.pid,
            "host_identity": resolve_machine_id(),
            "boot_id": resolve_current_boot_id(),
            "process_start_time": valid_focus["target"]["process_identity"]["process_start_time"],
            "build_id": self.bin_ident.build_id,
        }

        cases = [
            ("boolean_session_pid", None, True, valid_focus, valid_live, "invalid_session_pid"),
            ("non_numeric_live_pid", None, self.proc.pid, valid_focus, {**valid_live, "pid": "not-a-pid"}, "malformed_live_pid"),
            ("boolean_live_pid", None, self.proc.pid, valid_focus, {**valid_live, "pid": True}, "malformed_live_pid"),
            ("malformed_live_start", None, self.proc.pid, valid_focus, {**valid_live, "process_start_time": "abc"}, "malformed_live_process_start_time"),
            ("empty_live_host", None, self.proc.pid, valid_focus, {**valid_live, "host_identity": "   "}, "missing_live_host_identity"),
            ("empty_live_boot", None, self.proc.pid, valid_focus, {**valid_live, "boot_id": ""}, "missing_live_boot_id"),
            ("invalid_build_id_chars", None, self.proc.pid, valid_focus, {**valid_live, "build_id": "zzzzzzzzzzzz"}, "malformed_live_target_build_id"),
            ("short_build_id", None, self.proc.pid, valid_focus, {**valid_live, "build_id": "dead"}, "malformed_live_target_build_id"),
            ("missing_selection_fields", None, self.proc.pid, {}, valid_live, "missing_selection_pid"),
        ]
        for label, adp, p_id, fs, live_d, exp_prefix in cases:
            with self.subTest(case=label):
                ok, reason, snap = verify_focus_target_identity(
                    adp, p_id, fs, self.bin_path, live_identity=live_d, capture_epoch=1
                )
                self.assertFalse(ok)
                self.assertTrue(str(reason).startswith(exp_prefix), f"{label}: got {reason}")
                self.assertIsInstance(snap, dict)

        # Adapter raising an unexpected exception must be caught cleanly
        bad_adapter = mock.MagicMock()
        bad_adapter.is_remote.return_value = False
        bad_adapter.get_process_identity.side_effect = RuntimeError("proc vanished mid-read")
        ok_exc, reason_exc, _ = verify_focus_target_identity(
            bad_adapter, self.proc.pid, valid_focus, self.bin_path, capture_epoch=1
        )
        self.assertFalse(ok_exc)
        self.assertTrue(bool(reason_exc))

    # ------------------------------------------------------------------
    # 7. Remote SSH live Build ID retrieval without target-side Python/GDB
    # ------------------------------------------------------------------

    def test_07_ssh_adapter_retrieves_live_build_id_for_requested_pid_without_counting_as_memory_read(self) -> None:
        with open(self.bin_path, "rb") as f:
            hdr_bytes = f.read(8192)
        b64_hdr = base64.b64encode(hdr_bytes).decode("ascii")
        ident_out = (
            f"@@EXE\n{self.bin_path}\n"
            "@@FP\n12345:65536:1700000000\n"
            "@@BOOT\naaaa-bbbb-cccc-dddd\n"
            "@@STAT\n4321 (pool_target) S 1 1 1 0 -1 4194304 0 0 0 0 1 1 0 0 20 0 1 0 55555 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n"
            "@@MACH\nx86_64\n"
            f"@@HDR\n{b64_hdr}\n"
            "@@END\n"
        )

        def fake_ssh_runner(args, timeout=None, input_bytes=None):
            return 0, ident_out, ""

        ssh_adp = RemoteSshTargetAdapter(host="board.example", user="root", command_runner=fake_ssh_runner)
        ssh_adp.collector_path = None
        pi = ssh_adp.get_process_identity(4321, force=True)
        self.assertEqual(pi["pid"], 4321)
        self.assertEqual(pi["build_id"], self.bin_ident.build_id)
        self.assertEqual(pi["boot_id"], "aaaa-bbbb-cccc-dddd")
        self.assertEqual(pi["start_time"], "55555")
        self.assertGreaterEqual(ssh_adp.remote_command_count, 1)
        # Identity probe over SSH must NOT be counted as target physical memory reads!
        self.assertEqual(ssh_adp.physical_reads_count, 0)
        self.assertEqual(ssh_adp.physical_bytes_read, 0)

    # ------------------------------------------------------------------
    # 8. Receipt validation rejects identity substitution in EvidenceLedger
    # ------------------------------------------------------------------

    def test_08_ledger_rejects_identity_substitution_conflict(self) -> None:
        focus = self._live_focus_for_proc(self.proc)
        eng = ExpertDiagnosticEngine(corpus_dir=os.path.join(self.tmp_dir, "c_subst"))
        sess = eng.start_investigation(
            problem_statement="general health check",
            pid=self.proc.pid,
            companion_elf=self.bin_path,
            focus_selection=focus,
        )
        sess._step_classify()
        sess._step_assess()
        sess._step_plan()
        sess._execute_focus_collection()

        ev_id = sess.focus_application["inspected_buffers"][0]["evidence_ids"][0]
        valid_rec = sess.ledger.get_record(ev_id)
        # Attempt to admit a tampered copy where companion_build_id != live_build_id into a fresh ledger
        tampered = EvidenceRecord.from_dict(valid_rec.to_dict())
        tampered.evidence_id = "ev_tampered_subst"
        tampered.target_identity = dict(valid_rec.target_identity)
        tampered.target_identity["companion_build_id"] = self.other_ident.build_id

        fresh_ledger = EvidenceLedger(session_id=sess.ledger.session_id)
        with self.assertRaises(ValueError) as ctx:
            fresh_ledger.add_record(tampered)
        self.assertIn("Target identity conflict", str(ctx.exception))

    # ------------------------------------------------------------------
    # 9. Complete Resume Stale Identity Lifecycle + Idempotence + Reports
    # ------------------------------------------------------------------

    def test_09_resume_stale_identity_lifecycle_retains_history_blocks_authority_and_is_idempotent(self) -> None:
        corpus = os.path.join(self.tmp_dir, "c_stale_life")
        focus = self._live_focus_for_proc(self.proc)
        eng1 = ExpertDiagnosticEngine(corpus_dir=corpus)
        sess1 = eng1.start_investigation(
            problem_statement="general health check",
            pid=self.proc.pid,
            companion_elf=self.bin_path,
            focus_selection=focus,
        )
        sess1._step_classify()
        sess1._step_assess()
        sess1._step_plan()
        sess1._execute_focus_collection()
        self.assertEqual(sess1.focus_application["status"], "applied")
        self.assertTrue(sess1.focus_application["identity_verified"])
        ev_id = sess1.focus_application["inspected_buffers"][0]["evidence_ids"][0]
        orig_ledger_count = len(sess1.ledger.records)
        sess1._save_to_disk()
        inv_id = sess1.investigation_id

        # Restart Engine & Adapter with changed live target identity (different Build ID / start_time)
        def _resume_with_changed_target():
            eng_r = ExpertDiagnosticEngine(corpus_dir=corpus)
            adp_r = LocalTargetAdapter()
            orig_pi = adp_r.get_process_identity
            with mock.patch.object(
                adp_r,
                "get_process_identity",
                side_effect=lambda pid, force=False: {
                    **orig_pi(pid, force=force),
                    "build_id": self.other_ident.build_id,
                    "live_build_id": self.other_ident.build_id,
                },
            ):
                return eng_r.continue_investigation(inv_id, collected_only=True, focus_selection=focus, adapter=adp_r)

        res1 = _resume_with_changed_target()
        fa1 = res1.focus_application
        self.assertTrue(fa1["stale_identity_invalidated"])
        self.assertFalse(fa1["identity_verified"])
        self.assertTrue(fa1["requires_new_capture_epoch"])
        self.assertEqual(fa1["status"], "stale_identity")
        # Historical evidence is retained without deleting it, but NOT authoritative for current target
        self.assertTrue(res1.ledger.has(ev_id))
        self.assertEqual(len(res1.ledger.records), orig_ledger_count)
        self.assertEqual(fa1["provenance_trust"]["authoritative_ids"], [])
        self.assertFalse(fa1["provenance_trust"]["has_production_receipt"])
        self.assertIn(ev_id, fa1["provenance_trust"]["historical_unverified_ids"])
        self.assertGreaterEqual(fa1["observation_breakdown"]["historical"], 1)
        self.assertEqual(len(res1.evidence_provider._focus_epoch_cache), 0)

        # Report explicitly reflects stale identity invalidation, unverified status, and never claims HEALTHY
        dr1 = result_from_session(res1)
        self.assertNotEqual(dr1.get("verdict"), "HEALTHY")
        human_md = render_human_report(dr1)
        self.assertIn("UNVERIFIED", human_md)
        self.assertIn("stale_invalidated=`True`", human_md)

        # Persist and resume a SECOND time -> strictly idempotent!
        res1._save_to_disk()
        res2 = _resume_with_changed_target()
        self.assertEqual(len(res2.ledger.records), orig_ledger_count)
        self.assertEqual(
            res2.focus_application["provenance_trust"]["historical_unverified_ids"],
            fa1["provenance_trust"]["historical_unverified_ids"],
        )
        self.assertEqual(res2.focus_application["provenance_trust"]["authoritative_ids"], [])



    # ------------------------------------------------------------------
    # 10. Real POSIX-sh RemoteSshTargetAdapter live Build ID & force refresh (NO mock output!)
    # ------------------------------------------------------------------

    def test_10_real_posix_sh_remote_ssh_adapter_extracts_live_build_id_from_running_binary(self) -> None:
        # Execute the real POSIX-sh remote identity script generated by RemoteSshTargetAdapter
        # against the actual live compiled C++ process (zero Python/GDB on target).
        def real_local_sh_runner(args, timeout=None, input_bytes=None):
            remote_cmd = args[-1]
            cp = subprocess.run(
                ["/bin/sh", "-c", remote_cmd],
                input=input_bytes,
                capture_output=True,
                timeout=timeout or 10.0,
            )
            return cp.returncode, cp.stdout.decode("utf-8", errors="replace"), cp.stderr.decode("utf-8", errors="replace")

        ssh_adp = RemoteSshTargetAdapter(host="localhost", user="tester", command_runner=real_local_sh_runner)
        ssh_adp.collector_path = None
        pi = ssh_adp.get_process_identity(self.proc.pid, force=True)
        self.assertEqual(pi["pid"], self.proc.pid)
        self.assertEqual(pi["executable"], self.bin_path)
        self.assertEqual(pi["build_id"], self.bin_ident.build_id)
        self.assertTrue(str(pi["start_time"]).isdigit())
        self.assertEqual(pi["boot_id"], resolve_current_boot_id())
        self.assertGreaterEqual(ssh_adp.remote_command_count, 1)
        self.assertEqual(ssh_adp.physical_reads_count, 0)
        self.assertEqual(ssh_adp.physical_bytes_read, 0)

        # Forced refresh bypasses _last_identity_cache and re-queries the live target
        cmds_before = ssh_adp.remote_command_count
        pi_cached = ssh_adp.get_process_identity(self.proc.pid, force=False)
        self.assertEqual(ssh_adp.remote_command_count, cmds_before)
        self.assertEqual(pi_cached["build_id"], self.bin_ident.build_id)
        pi_forced = ssh_adp.get_process_identity(self.proc.pid, force=True)
        self.assertGreater(ssh_adp.remote_command_count, cmds_before)
        self.assertEqual(pi_forced["build_id"], self.bin_ident.build_id)

    # ------------------------------------------------------------------
    # 11. Adapter TimeoutError + legacy target_identity migration
    # ------------------------------------------------------------------

    def test_11_adapter_timeout_and_legacy_identity_migration(self) -> None:
        from extractor.preflight_focus import migrate_target_identity

        valid_focus = self._live_focus_for_proc(self.proc)
        timeout_adapter = mock.MagicMock()
        timeout_adapter.is_remote.return_value = True
        timeout_adapter.get_process_identity.side_effect = TimeoutError("ssh identity probe timed out")
        ok, reason, snap = verify_focus_target_identity(
            timeout_adapter, self.proc.pid, valid_focus, self.bin_path, capture_epoch=1
        )
        self.assertFalse(ok)
        self.assertIn("TimeoutError", str(reason))
        self.assertIsNone(snap["live_build_id"])

        # Explicit versioned migration for legacy persisted target_identity without fabricating missing fields
        legacy = {
            "pid": 1234,
            "executable_identity": "/usr/bin/app:999",
            "build_id": "abcdef0123456789",
        }
        migrated = migrate_target_identity(legacy)
        self.assertEqual(migrated["schema_version"], CANONICAL_TARGET_IDENTITY_SCHEMA_VERSION)
        # P0-1: ambiguous legacy build_id must NEVER be promoted into live_build_id
        self.assertIsNone(migrated["live_build_id"])
        self.assertEqual(migrated["legacy_unverified_build_id"], "abcdef0123456789")
        self.assertTrue(migrated["legacy_identity_migrated"])
        self.assertIsNone(migrated["companion_build_id"])
        self.assertIsNone(migrated["selection_build_id"])
        self.assertEqual(migrated["executable_path"], "/usr/bin/app")

    # ------------------------------------------------------------------
    # 12. New Capture Epoch collection after stale-identity Resume
    # ------------------------------------------------------------------

    def test_12_new_capture_epoch_after_stale_resume_preserves_history_and_issues_fresh_receipt(self) -> None:
        # P0-3: Full Capture Epoch Lifecycle with REAL target change:
        # Epoch 1 (proc1) -> persist -> target changes (real proc2!) -> Resume isolates Epoch 1 as stale/historical
        # -> update focus to proc2 -> force_new_epoch=True collects Epoch 2 with a brand-new LiveCaptureReceipt!
        corpus = os.path.join(self.tmp_dir, "c_new_epoch")
        focus1 = self._live_focus_for_proc(self.proc)
        eng1 = ExpertDiagnosticEngine(corpus_dir=corpus)
        sess1 = eng1.start_investigation(
            problem_statement="general health check",
            pid=self.proc.pid,
            companion_elf=self.bin_path,
            focus_selection=focus1,
        )
        sess1._step_classify()
        sess1._step_assess()
        sess1._step_plan()
        sess1._execute_focus_collection()
        ev_ep1 = sess1.focus_application["inspected_buffers"][0]["evidence_ids"][0]
        rcpt_ep1 = sess1.focus_application["provenance_trust"]["receipt_id"]
        self.assertTrue(bool(rcpt_ep1))
        sess1._save_to_disk()
        inv_id = sess1.investigation_id

        # Spawn a genuinely different target process (new PID + new process_start_time)
        proc2 = subprocess.Popen([self.bin_path])
        try:
            time.sleep(0.35)
            # Step 1: Resume against changed target (simulate same PID reused with proc2's start_time)
            eng2 = ExpertDiagnosticEngine(corpus_dir=corpus)
            adp_changed = LocalTargetAdapter()
            pi2 = adp_changed.get_process_identity(proc2.pid, force=True)
            orig_pi1 = adp_changed.get_process_identity
            with mock.patch.object(
                adp_changed,
                "get_process_identity",
                side_effect=lambda p, force=False: {**orig_pi1(p, force=force), "start_time": pi2["start_time"]},
            ):
                resumed = eng2.continue_investigation(inv_id, collected_only=True, focus_selection=focus1, adapter=adp_changed)

            # Historical Epoch 1 evidence is preserved in ledger, isolated as stale/historical, cache cleared
            self.assertTrue(resumed.focus_application["stale_identity_invalidated"])
            self.assertEqual(resumed.focus_application["status"], "stale_identity")
            self.assertEqual(resumed.focus_application["provenance_trust"]["authoritative_ids"], [])
            self.assertIn(ev_ep1, resumed.focus_application["provenance_trust"]["historical_unverified_ids"])
            self.assertTrue(resumed.ledger.has(ev_ep1))

            # Step 2: Re-target to real proc2 with fresh Focus selection and collect under a NEW Capture Epoch (2)
            focus2 = self._live_focus_for_proc(proc2)
            resumed.pid = proc2.pid
            resumed.focus_selection = focus2
            resumed._execute_focus_collection(force_new_epoch=True)
            self.assertEqual(resumed.focus_application["capture_epoch"], 2)
            self.assertTrue(resumed.focus_application["identity_verified"])
            self.assertFalse(resumed.focus_application["stale_identity_invalidated"])
            ev_ep2 = resumed.focus_application["inspected_buffers"][0]["evidence_ids"][0]
            rcpt_ep2 = resumed.focus_application["provenance_trust"]["receipt_id"]
            self.assertNotEqual(ev_ep1, ev_ep2)
            self.assertTrue(bool(rcpt_ep2))
            self.assertNotEqual(rcpt_ep2, rcpt_ep1)
            # Both Epoch 1 (historical) and Epoch 2 (fresh authoritative) coexist cleanly in ledger
            self.assertTrue(resumed.ledger.has(ev_ep1))
            self.assertTrue(resumed.ledger.has(ev_ep2))
            self.assertEqual(resumed.ledger.get_record(ev_ep2).target_identity.get("pid"), proc2.pid)
            self.assertEqual(resumed.ledger.get_record(ev_ep2).target_identity.get("capture_epoch"), 2)
            self.assertEqual(resumed.ledger.get_record(ev_ep2).provenance.get("provenance_class"), "LIVE_RUNTIME_CAPTURE")
        finally:
            proc2.terminate()
            proc2.wait(timeout=3)

    # ------------------------------------------------------------------
    # 13. Trust Store & Corpus permission failure does NOT corrupt existing persisted data
    # ------------------------------------------------------------------

    def test_13_permission_failure_does_not_corrupt_existing_persisted_session_or_trust_store(self) -> None:
        from extractor.agent_runtime import AgentRuntime
        from extractor.trust_store import SecurityViolationError

        corpus = os.path.join(self.tmp_dir, "c_perm_safe")
        rt_ok = AgentRuntime(corpus_dir=corpus, allow_non_durable_trust=False)
        ts_path = os.path.join(corpus, "trust_store.json")
        # Persist a real session in this corpus
        focus = self._live_focus_for_proc(self.proc)
        sess = rt_ok.expert_diagnostic_engine.start_investigation(
            problem_statement="general health check",
            pid=self.proc.pid,
            companion_elf=self.bin_path,
            focus_selection=focus,
        )
        sess._step_classify()
        sess._step_assess()
        sess._step_plan()
        sess._execute_focus_collection()
        sess._save_to_disk()
        inv_id = sess.investigation_id

        # Snapshot existing trust store bytes (if written) and session JSON bytes
        sess_json_path = os.path.join(corpus, "investigations", f"{inv_id}.json")
        self.assertTrue(os.path.exists(sess_json_path))
        before_sess_bytes = open(sess_json_path, "rb").read()
        before_ts_bytes = open(ts_path, "rb").read() if os.path.exists(ts_path) else None

        # Simulate insecure directory + blocked chmod -> must fail closed WITHOUT touching persisted data!
        os.chmod(corpus, 0o755)
        try:
            with mock.patch("os.chmod", side_effect=PermissionError("simulated chmod denied")):
                with self.assertRaises(SecurityViolationError):
                    AgentRuntime(corpus_dir=corpus, allow_non_durable_trust=False)
        finally:
            os.chmod(corpus, 0o700)

        # Persisted session and trust store data remain byte-for-byte intact!
        self.assertEqual(open(sess_json_path, "rb").read(), before_sess_bytes)
        if before_ts_bytes is not None:
            self.assertEqual(open(ts_path, "rb").read(), before_ts_bytes)


    # ------------------------------------------------------------------
    # 14. P0-2: Resume fails closed on missing adapter, timeout, exception, and guards HEALTHY verdict
    # ------------------------------------------------------------------

    def test_14_resume_fail_closed_on_missing_adapter_timeout_and_exception(self) -> None:
        corpus = os.path.join(self.tmp_dir, "c_p02_fail_closed")
        focus = self._live_focus_for_proc(self.proc)
        eng1 = ExpertDiagnosticEngine(corpus_dir=corpus)
        sess1 = eng1.start_investigation(
            problem_statement="general health check",
            pid=self.proc.pid,
            companion_elf=self.bin_path,
            focus_selection=focus,
        )
        sess1._step_classify()
        sess1._step_assess()
        sess1._step_plan()
        sess1._execute_focus_collection()
        ev_id = sess1.focus_application["inspected_buffers"][0]["evidence_ids"][0]
        sess1._save_to_disk()
        inv_id = sess1.investigation_id

        # 14a. Missing adapter on resume -> MUST fail closed (never skip identity check!)
        eng_none = ExpertDiagnosticEngine(corpus_dir=corpus)
        res_none = eng_none.continue_investigation(inv_id, collected_only=True, focus_selection=focus)
        res_none.adapter = None
        res_none._reconcile_focus_ledger_on_resume(new_focus_epoch=False)
        self.assertTrue(res_none.focus_application["stale_identity_invalidated"])
        self.assertEqual(res_none.focus_application["stale_identity_reason"], "missing_adapter_on_resume")
        self.assertEqual(res_none.focus_application["status"], "stale_identity")
        self.assertEqual(res_none.focus_application["provenance_trust"]["authoritative_ids"], [])
        self.assertIn(ev_id, res_none.focus_application["provenance_trust"]["historical_unverified_ids"])

        # 14b. TimeoutError raised during resume identity check -> MUST fail closed!
        eng_to = ExpertDiagnosticEngine(corpus_dir=corpus)
        with mock.patch("extractor.preflight_focus.verify_focus_target_identity", side_effect=TimeoutError("ssh timeout")):
            res_to = eng_to.continue_investigation(inv_id, collected_only=True, focus_selection=focus)
        self.assertTrue(res_to.focus_application["stale_identity_invalidated"])
        self.assertEqual(res_to.focus_application["stale_identity_reason"], "resume_identity_check_error:TimeoutError")
        self.assertEqual(res_to.focus_application["provenance_trust"]["authoritative_ids"], [])

        # 14c. Stale Focus scope must NEVER emit an unqualified HEALTHY verdict in result_from_session
        res_to.final_verdict = "HEALTHY"
        dr = result_from_session(res_to)
        self.assertNotEqual(dr.get("verdict"), "HEALTHY")

if __name__ == "__main__":
    unittest.main()
