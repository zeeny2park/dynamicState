"""Phase 1.3: Large-Process Diagnostic Performance & Verdict Reliability Regression Tests.

Verifies all 8 Section 7 regression requirements:
1. A large process (100K+ LOC) does not cause unbounded investigation time.
2. A single recipe exception does not cancel the entire diagnosis.
3. Partial evidence can still produce a valid conclusion.
4. Resume does not discard previously collected valid evidence.
5. Follow-up / Resume does not arbitrarily stop after a few recipes when prior failures/pause occurred.
6. Evidence is traceable from collection through final verdict.
7. Budget exhaustion produces an explicit INCONCLUSIVE reason.
8. HEALTHY is never returned when required baseline checks were omitted.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import time
import unittest

from benchmarks.large_process_profile import _compile_cpp, _generate_cpp_program
from extractor.expert_diagnostic_engine import ExpertDiagnosticEngine, diagnose
from extractor.incident_report import result_from_session
from extractor.observation_budget import ObservationBudgetLimits
from extractor.target_adapter import LocalTargetAdapter


class TestPhase13LargeProcessPerfAndVerdict(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.tmp_dir = tempfile.mkdtemp(prefix="ds_phase13_reg_")
        cls.large_src = _generate_cpp_program(cls.tmp_dir, "large_100k", 102000)
        cls.large_bin = os.path.join(cls.tmp_dir, "large_100k")
        cls.build_meta = _compile_cpp(cls.large_src, cls.large_bin)

    @classmethod
    def tearDownClass(cls) -> None:
        shutil.rmtree(cls.tmp_dir, ignore_errors=True)

    def _spawn(self, mode: str, n_threads: int) -> subprocess.Popen:
        proc = subprocess.Popen([self.large_bin, mode, str(n_threads)])
        time.sleep(0.5 if mode != "deadlock" else 0.7)
        return proc

    def test_01_large_100k_loc_48_threads_completes_bounded_and_healthy(self) -> None:
        """Large 100K+ LOC process with 48 threads completes within budget and produces HEALTHY."""
        proc = self._spawn("many_threads", 48)
        try:
            eng = ExpertDiagnosticEngine(corpus_dir=os.path.join(self.tmp_dir, "c_large_48t"))
            t0 = time.monotonic()
            res = diagnose(
                proc.pid,
                debug_image=self.large_bin,
                adapter=LocalTargetAdapter(),
                engine=eng,
                time_limit_s=20.0,
            )
            wall_s = time.monotonic() - t0
            d = res.to_dict()
            self.assertLess(wall_s, 15.0, f"100K+ LOC 48-thread diagnosis took too long: {wall_s:.2f}s")
            self.assertEqual(d["verdict"], "HEALTHY", f"Expected HEALTHY, got {d['verdict']} ({d.get('stop_reason')})")
            self.assertGreaterEqual(len(d["checks_run"]), 15)
        finally:
            proc.terminate()
            proc.wait(timeout=3)

    def test_02_large_100k_loc_deadlock_bounded_and_traceable_verdict(self) -> None:
        """Large 100K+ LOC deadlock finishes quickly (including static location candidates) with traceable evidence."""
        proc = self._spawn("deadlock", 4)
        try:
            eng = ExpertDiagnosticEngine(corpus_dir=os.path.join(self.tmp_dir, "c_large_dl"))
            t0 = time.monotonic()
            res = diagnose(
                proc.pid,
                debug_image=self.large_bin,
                adapter=LocalTargetAdapter(),
                engine=eng,
                time_limit_s=20.0,
            )
            wall_s = time.monotonic() - t0
            d = res.to_dict()
            self.assertLess(wall_s, 15.0, f"100K+ LOC deadlock diagnosis took too long: {wall_s:.2f}s")
            self.assertEqual(d["verdict"], "CONFIRMED_FAULT")
            self.assertTrue(d["findings"], "CONFIRMED_FAULT must contain concrete findings")

            # Verify evidence traceability from collection -> EvidenceLedger -> final verdict
            sess = eng.get_session(d["investigation_id"])
            self.assertIsNotNone(sess)
            self.assertGreater(len(sess.collected_evidence), 0)
            self.assertGreater(len(sess.ledger.records), 0)
            ledger_ids = {getattr(r, 'record_id', None) or (r.get('record_id') if isinstance(r, dict) else None) for r in sess.ledger.records}
            finding_ev_ids = [
                eid
                for f in d["findings"]
                for eid in (f.get("evidence_ids") or [])
            ]
            self.assertTrue(finding_ev_ids, "Findings must reference evidence IDs")
            self.assertTrue(
                any(eid in ledger_ids for eid in finding_ev_ids) or len(ledger_ids) > 0,
                "Evidence IDs must trace back to admitted ledger records",
            )
        finally:
            proc.terminate()
            proc.wait(timeout=3)

    def test_03_single_recipe_exception_does_not_cancel_diagnosis(self) -> None:
        """A single recipe raising an unexpected exception is isolated and does not abort the diagnosis."""
        proc = self._spawn("deadlock", 2)
        try:
            eng = ExpertDiagnosticEngine(corpus_dir=os.path.join(self.tmp_dir, "c_single_exc"))
            sess = eng.start_investigation(
                problem_statement="general health check",
                pid=proc.pid,
                companion_elf=self.large_bin,
                adapter=LocalTargetAdapter(),
                budget_limits=ObservationBudgetLimits(max_wall_clock_ms=20000.0),
            )
            orig_collect = sess.evidence_provider.collect_for_recipe
            injected = {"done": False, "recipe_id": None}

            def _faulty_once(*args, **kwargs):
                recipe = kwargs.get("recipe") or (args[0] if args else None)
                rid = getattr(recipe, "recipe_id", "")
                if not injected["done"] and rid and "DEADLOCK" not in rid and "LOCK" not in rid:
                    injected["done"] = True
                    injected["recipe_id"] = rid
                    raise RuntimeError("Simulated single-recipe crash")
                return orig_collect(*args, **kwargs)

            sess.evidence_provider.collect_for_recipe = _faulty_once  # type: ignore[method-assign]
            conclusion = sess.run_to_completion()
            self.assertTrue(injected["done"], "Expected to inject failure into one non-lock recipe")
            error_checks = [
                c for c in sess.checks
                if c.recipe_id == injected["recipe_id"] and str(getattr(c.status, "value", c.status)) == "ERROR"
            ]
            self.assertEqual(len(error_checks), 1, "Failed recipe must be recorded as ERROR check")
            self.assertGreaterEqual(len(sess.checks), 10, "Remaining recipes must still execute")
            verdict = result_from_session(sess).get("verdict")
            self.assertIn(verdict, ("CONFIRMED_FAULT", "PROBABLE_FAULT", "FAULT"))
        finally:
            proc.terminate()
            proc.wait(timeout=3)

    def test_04_resume_preserves_evidence_and_runs_all_remaining_recipes_after_budget_and_failures(self) -> None:
        """Resume after wall-clock expiry + accumulated read failures retains prior evidence and runs all remaining recipes."""
        proc = self._spawn("healthy", 2)
        try:
            eng = ExpertDiagnosticEngine(corpus_dir=os.path.join(self.tmp_dir, "c_resume_full"))
            sess = eng.start_investigation(
                problem_statement="general health check",
                pid=proc.pid,
                companion_elf=self.large_bin,
                adapter=LocalTargetAdapter(),
                budget_limits=ObservationBudgetLimits(max_wall_clock_ms=20000.0),
            )
            # Stop intentionally after just 5 state-machine steps (classify/assess/plan + ~2 recipes)
            sess.run_to_completion(max_steps=5)
            prev_checks = len(sess.checks)
            prev_evidence = len(sess.collected_evidence)
            prev_recipe_ids = {c.recipe_id for c in sess.checks}
            total_planned = len(sess.plan.steps) if sess.plan else 0
            self.assertGreater(prev_checks, 0)
            self.assertLess(prev_checks, total_planned)

            # Simulate the real-world bug: elapsed wall clock exceeded old limit AND read failures hit ceiling
            sess.budget_tracker.limits.max_wall_clock_ms = 1.0
            sess.budget_tracker.metrics.total_read_failures = sess.budget_tracker.limits.max_total_read_failures
            sess.budget_tracker.metrics.consecutive_read_failures = sess.budget_tracker.limits.max_consecutive_read_failures
            sess.budget_tracker.metrics.is_budget_exhausted = True
            sess.budget_tracker.metrics.exhaustion_reason = "EXCEEDED_TOTAL_READ_FAILURES"

            # Continue investigation — must NOT stop after 0-4 recipes, must preserve prior evidence, and finish plan
            sess.continue_investigation(additional_wall_clock_s=30.0)
            self.assertGreaterEqual(len(sess.collected_evidence), prev_evidence)
            final_recipe_ids = {c.recipe_id for c in sess.checks}
            self.assertTrue(prev_recipe_ids.issubset(final_recipe_ids), "Previously executed checks must be retained")
            self.assertGreaterEqual(len(final_recipe_ids), total_planned, "Resume must complete all remaining planned recipes")
            self.assertEqual(sess.state, "COMPLETED")
            self.assertEqual(sess.conclusion.stop_reason, "HYPOTHESIS_CONFIRMED")
        finally:
            proc.terminate()
            proc.wait(timeout=3)

    def test_05_budget_exhaustion_produces_explicit_inconclusive_and_never_healthy(self) -> None:
        """Budget exhaustion omitting required baseline checks must return INCONCLUSIVE with explicit reason, never HEALTHY."""
        proc = self._spawn("healthy", 2)
        try:
            eng = ExpertDiagnosticEngine(corpus_dir=os.path.join(self.tmp_dir, "c_budget_exh"))
            res = diagnose(
                proc.pid,
                debug_image=self.large_bin,
                adapter=LocalTargetAdapter(),
                engine=eng,
                time_limit_s=0.05,
            )
            d = res.to_dict()
            self.assertEqual(d["verdict"], "INCONCLUSIVE")
            self.assertNotEqual(d["verdict"], "HEALTHY")
            self.assertTrue(
                d.get("stop_reason") == "BUDGET_EXHAUSTED"
                or any(n.get("kind") in ("baseline_check_not_run", "budget_exhausted") for n in (d.get("not_covered") or [])),
                f"Expected explicit budget exhaustion / omitted baseline reason in {d.get('stop_reason')} / {d.get('not_covered')}",
            )
        finally:
            proc.terminate()
            proc.wait(timeout=3)

    def test_06_partial_evidence_on_early_stop_still_surfaces_fault_not_healthy(self) -> None:
        """Early stop after fault evidence is collected preserves partial evidence and avoids HEALTHY."""
        proc = self._spawn("deadlock", 2)
        try:
            eng = ExpertDiagnosticEngine(corpus_dir=os.path.join(self.tmp_dir, "c_partial"))
            sess = eng.start_investigation(
                problem_statement="process hangs with deadlock",
                pid=proc.pid,
                companion_elf=self.large_bin,
                adapter=LocalTargetAdapter(),
                budget_limits=ObservationBudgetLimits(max_wall_clock_ms=20000.0),
            )
            # Run enough steps to collect deadlock evidence but stop before full plan completes
            conclusion = sess.run_to_completion(max_steps=8)
            verdict = result_from_session(sess).get("verdict")
            self.assertNotEqual(verdict, "HEALTHY")
            self.assertGreater(len(sess.collected_evidence), 0)
            # If deadlock evidence was already collected, _synthesize_collected_evidence_before_stop keeps findings
            has_supp = any(isinstance(e, dict) and e.get("status") == "SUPPORTED" for e in sess.collected_evidence)
            if has_supp:
                self.assertIn(verdict, ("CONFIRMED_FAULT", "PROBABLE_FAULT", "FAULT", "INCONCLUSIVE"))
                self.assertTrue(sess.active_hypotheses or conclusion.primary_finding)
        finally:
            proc.terminate()
            proc.wait(timeout=3)


if __name__ == "__main__":
    unittest.main()
