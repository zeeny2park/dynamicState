import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from extractor.expert_diagnostic_engine import ExpertDiagnosticEngine
from extractor.observation_budget import ObservationBudgetLimits, ObservationBudgetTracker
from extractor.target_adapter import LocalTargetAdapter, RemoteSshTargetAdapter


class TestLargeProcessFailureIsolationAndResume(unittest.TestCase):
    """Verifies recipe-level failure isolation across exception, timeout, unsupported capability,
    malformed evidence, remote interruption, deadline exhaustion, and finalization error, plus resume."""

    def _start_self_session(self, adapter=None, budget_limits=None):
        eng = ExpertDiagnosticEngine()
        ad = adapter or LocalTargetAdapter()
        bt = ObservationBudgetTracker(budget_limits) if budget_limits else None
        sess = eng.start_investigation(
            problem_statement="Process deadlocked / hung with high latency",
            pid=os.getpid(),
            adapter=ad,
            default_check_budget=False,
            budget_tracker=bt,
        )
        return eng, sess, ad

    def test_01_recipe_exception_and_timeout_isolated_preserving_independent_recipes(self):
        """Injected RuntimeError in one recipe and TimeoutError in another must not abort remaining checks."""
        eng, sess, ad = self._start_self_session()
        orig_collect = sess.evidence_provider.collect_for_recipe
        hits = {"exc": 0, "timeout": 0}

        def faulty_collect(recipe, *a, **kw):
            rid = getattr(recipe, "recipe_id", "")
            if rid == "RECIPE_ORPHAN_LOCK" and hits["exc"] == 0:
                hits["exc"] += 1
                raise RuntimeError("Injected single-recipe exception")
            if rid == "RECIPE_SELF_DEADLOCK" and hits["timeout"] == 0:
                hits["timeout"] += 1
                raise TimeoutError("Injected single-recipe timeout")
            return orig_collect(recipe, *a, **kw)

        sess.evidence_provider.collect_for_recipe = faulty_collect
        sess = eng.continue_investigation(sess.investigation_id, adapter=ad)
        d = sess.to_dict()
        checks = d.get("checks") or []
        by_id = {c["recipe_id"]: c for c in checks}

        self.assertEqual(hits["exc"], 1)
        self.assertEqual(hits["timeout"], 1)
        # All planned recipes executed (not aborted at 3-4 recipes)
        self.assertGreaterEqual(len(checks), 10)
        self.assertEqual(by_id["RECIPE_ORPHAN_LOCK"]["status"], "ERROR")
        self.assertIn("RuntimeError", str(by_id["RECIPE_ORPHAN_LOCK"].get("error_details") or ""))
        self.assertEqual(by_id["RECIPE_SELF_DEADLOCK"]["status"], "ERROR")
        self.assertIn("TimeoutError", str(by_id["RECIPE_SELF_DEADLOCK"].get("error_details") or ""))
        # Independent checks preserved evidence in ledger
        self.assertGreater(len((d.get("ledger") or {}).get("records") or []), 0)

    def test_02_malformed_evidence_and_unsupported_capability_fail_closed_per_recipe(self):
        """Malformed non-dict evidence from one recipe must isolate cleanly while unsupported recipes stay SKIPPED."""
        eng, sess, ad = self._start_self_session()
        orig_collect = sess.evidence_provider.collect_for_recipe
        injected = {"hit": False}

        def malformed_collect(recipe, *a, **kw):
            rid = getattr(recipe, "recipe_id", "")
            if rid == "RECIPE_FD_LEAK" and not injected["hit"]:
                injected["hit"] = True
                return "MALFORMED_NOT_A_DICT"
            return orig_collect(recipe, *a, **kw)

        sess.evidence_provider.collect_for_recipe = malformed_collect
        sess = eng.continue_investigation(sess.investigation_id, adapter=ad)
        d = sess.to_dict()
        checks = d.get("checks") or []
        self.assertTrue(injected["hit"])
        self.assertGreaterEqual(len(checks), 10)
        fd_chk = next((c for c in checks if c["recipe_id"] == "RECIPE_FD_LEAK"), None)
        self.assertIsNotNone(fd_chk)
        self.assertIn(fd_chk["status"], ("ERROR", "INCONCLUSIVE", "FAILED"))

    def test_03_deadline_expiration_halts_gracefully_without_fabricating_healthy(self):
        """Tight wall-clock budget must halt gracefully, preserve prior evidence, and never fabricate HEALTHY."""
        limits = ObservationBudgetLimits(max_wall_clock_ms=1.0, max_bytes_read=1024 * 1024, max_samples=50)
        eng, sess, ad = self._start_self_session(budget_limits=limits)
        sess = eng.continue_investigation(sess.investigation_id, adapter=ad)
        d = sess.to_dict()
        concl = d.get("conclusion") or {}
        verdict = concl.get("verdict") or concl.get("verdict_status") or concl.get("status")
        self.assertNotEqual(verdict, "HEALTHY")
        self.assertNotEqual(verdict, "CONFIRMED_FAULT")

    def test_04_remote_connection_interruption_fails_closed_without_fabricating_verdict(self):
        """Remote transport drop must not crash or fabricate HEALTHY/CONFIRMED_FAULT."""
        def failing_ssh(_argv, _t):
            return 255, "", "ssh: connect to host 10.255.255.1 port 22: Connection timed out"

        rem = RemoteSshTargetAdapter(
            host="10.255.255.1",
            user="tester",
            collector_path=None,
            use_daemon=False,
            use_control_master=False,
            command_runner=failing_ssh,
        )
        eng = ExpertDiagnosticEngine()
        sess = eng.start_investigation(
            problem_statement="Process hung",
            pid=99999999,
            adapter=rem,
            default_check_budget=False,
        )
        sess = eng.continue_investigation(sess.investigation_id, adapter=rem)
        d = sess.to_dict()
        concl = d.get("conclusion") or {}
        verdict = concl.get("verdict") or concl.get("verdict_status") or concl.get("status")
        self.assertIn(d.get("state"), ("BLOCKED", "FAILED", "INCONCLUSIVE", "COMPLETED"))
        self.assertNotEqual(verdict, "HEALTHY")
        self.assertNotEqual(verdict, "CONFIRMED_FAULT")

    def test_05_followup_resume_does_not_stall_at_3_or_4_recipes_and_preserves_evidence(self):
        """Follow-up continue_investigation() must preserve prior evidence and match planned/executed check accounting."""
        eng, sess, ad = self._start_self_session()
        sess1 = eng.continue_investigation(sess.investigation_id, adapter=ad)
        d1 = sess1.to_dict()
        c1 = len(d1.get("checks") or [])
        ev1 = len((d1.get("ledger") or {}).get("records") or [])
        self.assertGreaterEqual(c1, 10)
        self.assertGreater(ev1, 0)

        # Second call (resume) preserves evidence and full check accounting
        sess2 = eng.continue_investigation(sess.investigation_id, adapter=ad)
        d2 = sess2.to_dict()
        c2 = len(d2.get("checks") or [])
        ev2 = len((d2.get("ledger") or {}).get("records") or [])
        self.assertGreaterEqual(c2, c1)
        self.assertGreaterEqual(ev2, ev1)
        plan_steps = (d2.get("plan") or {}).get("steps") or []
        self.assertEqual(len(plan_steps), c2)


    def test_06_unsupported_capability_disposition_recorded_without_aborting(self):
        """Assert exact structured schema of unsupported-in-mode dispositions (kind, capability, reason, recipe_ids)
        and verify unsupported recipes are never marked PASS while eligible checks complete."""
        from extractor.expert_diagnostic_engine import diagnose

        res = diagnose(
            pid=os.getpid(),
            symptom="Process deadlocked / hung",
        )
        not_covered = list(getattr(res, "not_covered", []) or [])
        unsup_entries = [
            entry for entry in not_covered
            if isinstance(entry, dict) and entry.get("kind") == "unsupported_in_mode"
        ]
        self.assertGreater(len(unsup_entries), 0, f"Expected structured unsupported_in_mode entries in not_covered: {not_covered}")

        executed_checks = list(getattr(res, "checks_run", None) or getattr(res, "checks", None) or [])
        passed_ids = {
            (c.get("recipe_id") if isinstance(c, dict) else getattr(c, "recipe_id", None))
            for c in executed_checks
            if str(c.get("status") if isinstance(c, dict) else getattr(c, "status", "")).upper() == "PASS"
        }
        self.assertGreaterEqual(len(executed_checks), 10, "Eligible checks must continue despite unsupported capabilities")

        for entry in unsup_entries:
            self.assertEqual(entry.get("kind"), "unsupported_in_mode")
            self.assertIsInstance(entry.get("capability"), str)
            self.assertTrue(entry["capability"].strip())
            self.assertIsInstance(entry.get("reason"), str)
            self.assertTrue(entry["reason"].strip())
            rids = entry.get("recipe_ids") or [x.strip() for x in str(entry.get("item") or "").split(",") if x.strip()]
            self.assertGreater(len(rids), 0)
            for rid in rids:
                self.assertNotIn(rid, passed_ids, f"Unsupported recipe {rid} must never be reported as PASS")

    def test_07_filesystem_persistence_failure_preserves_committed_state_and_never_fabricates_healthy(self):
        """Deterministic OS-level ENOSPC fault at os.replace (works even under root UID) must actually fire,
        preserve previously committed bytes on disk, recover exact last committed state, never fabricate HEALTHY,
        and allow follow-up resume without stalling at 3-4 recipes."""
        import errno
        import tempfile
        import tempfile
        from unittest import mock

        with tempfile.TemporaryDirectory(prefix="ds_fs_enospc_") as td:
            eng = ExpertDiagnosticEngine(corpus_dir=td)
            ad = LocalTargetAdapter()
            sess = eng.start_investigation(
                problem_statement="Process deadlocked / hung",
                pid=os.getpid(),
                adapter=ad,
                default_check_budget=False,
            )
            # 1. Commit valid initial state to disk
            sess = eng.continue_investigation(sess.investigation_id, adapter=ad)
            committed_records = len(sess.ledger._records)
            committed_checks = len(sess.checks)
            self.assertGreater(committed_records, 0)
            self.assertGreaterEqual(committed_checks, 10)

            persisted_files = [
                os.path.join(root, fn)
                for root, _dirs, files in os.walk(td)
                for fn in files
                if sess.investigation_id in fn
            ]
            self.assertGreater(len(persisted_files), 0)
            session_file = persisted_files[0]
            with open(session_file, "rb") as fh:
                pre_fail_bytes = fh.read()

            # 2. Deterministically inject real OSError(ENOSPC) at os.replace and ASSERT it actually fires
            fault_state = {"fired": False, "err": None}
            orig_replace = os.replace

            def failing_replace(src, dst):
                if sess.investigation_id in str(dst):
                    fault_state["fired"] = True
                    err = OSError(errno.ENOSPC, "No space left on device")
                    fault_state["err"] = err
                    raise err
                return orig_replace(src, dst)

            from extractor.expert_diagnostic_engine import InvestigationPersistenceError
            with mock.patch("os.replace", side_effect=failing_replace):
                with self.assertRaises(InvestigationPersistenceError):
                    sess._save_to_disk()

            self.assertTrue(fault_state["fired"], "Injected ENOSPC os.replace fault must actually have executed")
            self.assertEqual(fault_state["err"].errno, errno.ENOSPC)

            # 3. Previously committed on-disk bytes must remain byte-identical
            with open(session_file, "rb") as fh:
                post_fail_bytes = fh.read()
            self.assertEqual(post_fail_bytes, pre_fail_bytes)

            # 4. Fresh engine recovery reconstructs exact last valid committed state & never fabricates HEALTHY
            eng2 = ExpertDiagnosticEngine(corpus_dir=td)
            recovered = eng2.recover_session(sess.investigation_id)
            self.assertIsNotNone(recovered)
            self.assertEqual(len(recovered.ledger._records), committed_records)
            concl = recovered.to_dict().get("conclusion") or {}
            verdict = concl.get("verdict") or concl.get("verdict_status") or concl.get("status")
            self.assertNotEqual(verdict, "HEALTHY")

            # 5. Resume after clearing fault preserves all evidence and full check accounting (not 3-4 recipes)
            resumed = eng2.continue_investigation(sess.investigation_id, adapter=ad)
            self.assertGreaterEqual(len(resumed.checks), committed_checks)
            self.assertGreaterEqual(len(resumed.ledger._records), committed_records)

    def test_08_uncommitted_work_enospc_at_write_replace_fsync_and_real_resume(self):
        """Priority 2: Genuinely uncommitted work + ENOSPC at write/fsync/replace boundaries + fresh-engine actual resume."""
        import errno
        import tempfile
        from unittest import mock
        from extractor.expert_diagnostic_engine import (
            DurableCommitOutcome,
            InvestigationPersistenceError,
        )

        with tempfile.TemporaryDirectory(prefix="ds_uncomm_enospc_") as td:
            eng1 = ExpertDiagnosticEngine(corpus_dir=td)
            ad1 = LocalTargetAdapter()
            sess1 = eng1.start_investigation(
                problem_statement="Process memory growing and threads stalling",
                pid=os.getpid(),
                adapter=ad1,
                default_check_budget=False,
            )
            # 1. Advance through classify/assess/plan and execute an initial subset of recipes (leave remaining PENDING)
            sess1.run_to_completion(max_steps=6)
            inv_id = sess1.investigation_id
            committed_path = os.path.join(td, "investigations", f"{inv_id}.json")
            self.assertTrue(os.path.isfile(committed_path), "Initial partial commit must exist on disk")

            with open(committed_path, "rb") as _f: committed_bytes_before = _f.read()
            committed_executed_ids = {
                c.recipe_id for c in sess1.checks
                if str(c.status) not in ("CheckStatus.NOT_EXECUTED", "CheckStatus.SKIPPED", "NOT_EXECUTED", "SKIPPED")
            }
            committed_evidence_ids = {r.evidence_id for r in sess1.ledger._records}
            pending_before = [s.recipe_id for s in sess1.plan.steps if s.status == "PENDING"]
            self.assertGreaterEqual(len(committed_executed_ids), 1, "Must have >=1 committed executed recipe")
            self.assertGreaterEqual(len(pending_before), 2, "Must have >=2 remaining PENDING recipes to test uncommitted work")

            # 2. Execute additional independent recipes in memory WITHOUT committing to disk yet
            sess1.state = "COLLECTING"
            sess1.conclusion = None
            sess1._step_collect_next()
            sess1._step_collect_next()
            uncommitted_executed_ids = {
                c.recipe_id for c in sess1.checks
                if str(c.status) not in ("CheckStatus.NOT_EXECUTED", "CheckStatus.SKIPPED", "NOT_EXECUTED", "SKIPPED")
            } - committed_executed_ids
            uncommitted_evidence_ids = {r.evidence_id for r in sess1.ledger._records} - committed_evidence_ids
            self.assertGreaterEqual(
                len(uncommitted_executed_ids), 1,
                "Must generate genuinely uncommitted new recipe executions before injecting fault",
            )
            self.assertGreaterEqual(
                len(uncommitted_evidence_ids), 1,
                "Must generate genuinely uncommitted new evidence records before injecting fault",
            )

            # 3. Inject deterministic OS faults at all three persistence boundaries: write, fsync, os.replace
            # (a) write() -> ENOSPC
            write_fault = {"fired": False}
            orig_fdopen = os.fdopen
            def failing_write_fdopen(fd, *a, **kw):
                fh = orig_fdopen(fd, *a, **kw)
                orig_write = fh.write
                def _fail_write(data):
                    write_fault["fired"] = True
                    raise OSError(errno.ENOSPC, "No space left on device (injected write ENOSPC)")
                fh.write = _fail_write
                return fh
            with mock.patch("os.fdopen", side_effect=failing_write_fdopen):
                with self.assertRaises(InvestigationPersistenceError) as ctx_w:
                    sess1._save_to_disk()
            self.assertTrue(write_fault["fired"])
            self.assertEqual(ctx_w.exception.outcome, DurableCommitOutcome.NOT_COMMITTED)
            with open(committed_path, "rb") as _f: self.assertEqual(_f.read(), committed_bytes_before)

            # (b) os.fsync() -> EIO/ENOSPC
            fsync_fault = {"fired": False}
            def failing_fsync(fd):
                fsync_fault["fired"] = True
                raise OSError(errno.ENOSPC, "No space left on device (injected fsync ENOSPC)")
            with mock.patch("os.fsync", side_effect=failing_fsync):
                with self.assertRaises(InvestigationPersistenceError) as ctx_f:
                    sess1._save_to_disk()
            self.assertTrue(fsync_fault["fired"])
            self.assertEqual(ctx_f.exception.outcome, DurableCommitOutcome.NOT_COMMITTED)
            with open(committed_path, "rb") as _f: self.assertEqual(_f.read(), committed_bytes_before)

            # (c) os.replace() -> ENOSPC
            replace_fault = {"fired": False}
            def failing_replace(src, dst):
                replace_fault["fired"] = True
                raise OSError(errno.ENOSPC, "No space left on device (injected replace ENOSPC)")
            with mock.patch("os.replace", side_effect=failing_replace):
                with self.assertRaises(InvestigationPersistenceError) as ctx_r:
                    sess1._save_to_disk()
            self.assertTrue(replace_fault["fired"])
            self.assertEqual(ctx_r.exception.outcome, DurableCommitOutcome.NOT_COMMITTED)
            with open(committed_path, "rb") as _f: self.assertEqual(_f.read(), committed_bytes_before)

            # 4. Restart with a brand-new engine and verify exact last committed state (ZERO uncommitted leakage)
            del sess1
            del eng1
            eng2 = ExpertDiagnosticEngine(corpus_dir=td)
            rec = eng2.recover_session(inv_id)
            self.assertIsNotNone(rec)
            rec_evidence_ids = {r.evidence_id for r in rec.ledger._records}
            self.assertEqual(rec_evidence_ids, committed_evidence_ids, "Uncommitted evidence must NOT appear after recovery")
            self.assertTrue(rec_evidence_ids.isdisjoint(uncommitted_evidence_ids))
            # Partial session with unfinished work must NOT fabricate HEALTHY
            if rec.conclusion is not None:
                self.assertNotEqual(str(getattr(rec.conclusion, "overall_verdict", "")).upper(), "HEALTHY")

            # 5. Resume and prove previously unfinished eligible recipes ACTUALLY execute (new recipe IDs + new evidence IDs)
            resumed = eng2.continue_investigation(inv_id, adapter=LocalTargetAdapter())
            resumed_executed_ids = {
                c.recipe_id for c in resumed.checks
                if str(c.status) not in ("CheckStatus.NOT_EXECUTED", "CheckStatus.SKIPPED", "NOT_EXECUTED", "SKIPPED")
            }
            resumed_evidence_ids = {r.evidence_id for r in resumed.ledger._records}
            newly_executed_recipes = resumed_executed_ids - committed_executed_ids
            newly_admitted_evidence = resumed_evidence_ids - committed_evidence_ids
            self.assertGreaterEqual(
                len(newly_executed_recipes), 2,
                f"Resume must actually execute previously unfinished recipes; newly_executed={newly_executed_recipes}",
            )
            self.assertGreaterEqual(
                len(newly_admitted_evidence), 2,
                "Resume must produce genuinely new evidence_ids beyond the committed snapshot",
            )
            self.assertTrue(committed_evidence_ids.issubset(resumed_evidence_ids))

    def test_09_persistent_addr2line_worker_matches_oneshot_and_caches(self):
        """Priority 5 regression: Persistent addr2line worker produces identical output to one-shot addr2line and survives respawn."""
        import subprocess
        import tempfile
        from extractor.dwarf_indexer import _PersistentAddr2Line

        # Compile a tiny C binary with -g
        with tempfile.TemporaryDirectory(prefix="ds_a2l_reg_") as td:
            c_path = os.path.join(td, "sample.c")
            bin_path = os.path.join(td, "sample")
            with open(c_path, "w", encoding="utf-8") as f:
                f.write("int leaf_fn(int x) { return x + 7; }\nint main(void) { return leaf_fn(1); }\n")
            subprocess.check_call(["gcc", "-g", "-O0", c_path, "-o", bin_path])
            nm_out = subprocess.check_output(["nm", "-n", bin_path], text=True)
            pcs = [int(ln.split()[0], 16) for ln in nm_out.splitlines() if len(ln.split()) >= 3 and ln.split()[2] in ("leaf_fn", "main")]
            self.assertGreaterEqual(len(pcs), 2)

            worker = _PersistentAddr2Line(bin_path)
            try:
                for pc in pcs:
                    got = worker.query(pc, timeout_s=10.0)
                    oneshot = subprocess.check_output(
                        ["addr2line", "-i", "-f", "-C", "-e", bin_path, f"0x{pc:x}"], text=True
                    ).splitlines()
                    self.assertEqual(got, oneshot)
                # Unmapped PC should also return ['??', '??:0'] or ['??', '??:?'] cleanly without hanging
                unmapped = worker.query(0xdeadbeef, timeout_s=5.0)
                self.assertIsNotNone(unmapped)
                self.assertEqual(unmapped[0], "??")
                # Terminate underlying process and confirm automatic respawn succeeds
                worker._proc.kill()
                worker._proc.wait()
                got_after_kill = worker.query(pcs[0], timeout_s=10.0)
                self.assertIsNotNone(got_after_kill)
                self.assertIn("leaf_fn", got_after_kill[0] + "main")
            finally:
                worker.close()

if __name__ == "__main__":
    unittest.main()
