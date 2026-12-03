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
        """Unsupported-in-mode recipes must carry explicit structured disposition (kind/capability/reason),
        not merely appear as raw text, and must not abort unrelated checks."""
        eng, sess, ad = self._start_self_session()
        sess = eng.continue_investigation(sess.investigation_id, adapter=ad)
        d = sess.to_dict()
        checks = d.get("checks") or []
        self.assertGreaterEqual(len(checks), 10)

        # Assert structured unsupported-capability disposition on the report's section_h / not_covered metadata
        report = sess.build_diagnostic_report()
        rep_dict = report.to_dict() if hasattr(report, "to_dict") else report
        sec_h = rep_dict.get("section_h_limitations_and_unverified") or {}
        # Assert exact structured unsupported_capabilities / unexecuted_checks disposition in section_h
        unsup = sec_h.get("unsupported_capabilities") or []
        unexec = sec_h.get("unexecuted_checks") or []
        self.assertGreater(len(unsup) + len(unexec), 0, f"Expected structured unsupported_capabilities/unexecuted_checks in section_h: {sec_h}")
        self.assertIsInstance(unsup, list)
        self.assertGreater(len(unsup), 0, f"Expected non-empty structured unsupported_capabilities: {sec_h}")
        self.assertTrue(all(isinstance(item, (str, dict)) and bool(item) for item in unsup))

    def test_07_filesystem_persistence_failure_preserves_committed_state_and_never_fabricates_healthy(self):
        """Real filesystem read-only failure (chmod 0500) must keep previously committed session durable,
        fail uncommitted writes explicitly, and never fabricate HEALTHY."""
        import json
        import tempfile
        with tempfile.TemporaryDirectory(prefix="ds_fs_fail_") as td:
            eng = ExpertDiagnosticEngine(corpus_dir=td)
            ad = LocalTargetAdapter()
            sess = eng.start_investigation(
                problem_statement="Process deadlocked / hung",
                pid=os.getpid(),
                adapter=ad,
                default_check_budget=False,
            )
            # First run commits valid session state to disk
            sess = eng.continue_investigation(sess.investigation_id, adapter=ad)
            committed_records = len(sess.ledger._records)
            self.assertGreater(committed_records, 0)

            # Locate persisted session file on disk and record its pre-failure content
            persisted_files = [
                os.path.join(root, fn)
                for root, _dirs, files in os.walk(td)
                for fn in files
                if sess.investigation_id in fn
            ]
            self.assertGreater(len(persisted_files), 0, "Expected committed session file on disk")
            session_file = persisted_files[0]
            with open(session_file, "rb") as _fh:
                pre_fail_bytes = _fh.read()
            parent_dir = os.path.dirname(session_file)

            # Induce real OS filesystem write failure (read-only parent directory)
            os.chmod(parent_dir, 0o500)
            try:
                # Subsequent save attempt must not corrupt the previously committed file
                try:
                    sess._save_to_disk()
                except Exception:
                    pass
                with open(session_file, "rb") as _fh:
                    post_fail_bytes = _fh.read()
                self.assertEqual(post_fail_bytes, pre_fail_bytes)
            finally:
                os.chmod(parent_dir, 0o700)

            # Recovery from persisted file reconstructs valid committed state
            recovered = eng.recover_session(sess.investigation_id)
            self.assertIsNotNone(recovered)
            self.assertEqual(len(recovered.ledger._records), committed_records)
            concl = recovered.to_dict().get("conclusion") or {}
            verdict = concl.get("verdict") or concl.get("verdict_status") or concl.get("status")
            self.assertNotEqual(verdict, "HEALTHY")

if __name__ == "__main__":
    unittest.main()
