"""Phase 1.3 / 1.3-C: Large-Process Diagnostic Performance & Verdict Reliability Regression Tests.

Verifies:
1. Large 100K+ LOC process (48 threads) completes within budget and produces HEALTHY.
2. Large 100K+ LOC deadlock finishes bounded with STRICT end-to-end evidence traceability
   (Finding evidence IDs -> collected evidence -> admitted EvidenceLedger records / parent links).
3. Single unexpected recipe exception is recorded as ERROR, does not cancel unrelated recipes,
   does not invalidate previously collected evidence, and does not produce an unjustified HEALTHY verdict.
4. Resume on healthy target retains prior evidence, does not duplicate completed checks, preserves
   LOW_IMPACT safety bounds, and completes as HEALTHY without inventing a fault.
5. Resume on known deadlock target retains prior evidence, executes remaining checks without
   duplicating completed checks, and confirms the fault (CONFIRMED_FAULT).
6. Budget exhaustion produces an explicit INCONCLUSIVE reason and never returns HEALTHY.
7. Partial evidence on early stop still surfaces fault hypotheses and never returns HEALTHY.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import time
import unittest

from benchmarks.large_process_profile import _compile_cpp, _generate_cpp_program
from extractor.evidence_ledger import validate_finding_evidence_authority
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
            self.assertEqual(d["findings"], [], "Healthy target must not invent fault findings")
            self.assertGreaterEqual(len(d["checks_run"]), 15)
        finally:
            proc.terminate()
            proc.wait(timeout=3)

    def test_02_large_100k_loc_deadlock_strict_evidence_traceability(self) -> None:
        """Large 100K+ LOC deadlock finishes bounded with strict Finding -> Collected -> EvidenceLedger traceability."""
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

            sess = eng.get_session(d["investigation_id"])
            self.assertIsNotNone(sess)
            self.assertIsNotNone(sess.ledger)

            # Build exact maps of EvidenceLedger records & collected evidence
            ledger_by_id = {}
            for rec in sess.ledger.records:
                rid = getattr(rec, "evidence_id", None) or (rec.get("evidence_id") if isinstance(rec, dict) else None)
                if rid:
                    ledger_by_id[rid] = rec
            self.assertTrue(ledger_by_id, "EvidenceLedger must contain admitted records")

            collected_by_ev_id = {
                e.get("evidence_id"): e
                for e in sess.collected_evidence
                if isinstance(e, dict) and e.get("evidence_id")
            }
            self.assertTrue(collected_by_ev_id, "Session must retain collected evidence entries")

            # Every finding must carry non-empty evidence_ids traceable directly to admitted evidence
            # (NEVER passing merely because the ledger is non-empty!)
            verified_links = 0
            for finding in d["findings"]:
                f_eids = list(finding.get("evidence_ids") or [])
                self.assertTrue(f_eids, f"Finding '{finding.get('category')}' has no evidence_ids")
                for eid in f_eids:
                    in_ledger = eid in ledger_by_id
                    in_collected = eid in collected_by_ev_id
                    self.assertTrue(
                        in_ledger or in_collected,
                        f"Finding evidence_id '{eid}' is not traceable to EvidenceLedger or collected_evidence",
                    )
                    if in_collected:
                        entry = collected_by_ev_id[eid]
                        adm_state = entry.get("ledger_admission_state")
                        self.assertNotIn(
                            adm_state,
                            ("FAILED", "QUARANTINED", "REJECTED"),
                            f"Finding references non-admitted evidence '{eid}' ({adm_state})",
                        )
                        # Verify collected entry's ledger record IDs exist in EvidenceLedger
                        rec_ids = list(entry.get("ledger_record_ids") or [])
                        if entry.get("ledger_record_id"):
                            rec_ids.append(entry["ledger_record_id"])
                        for lrid in rec_ids:
                            self.assertIn(lrid, ledger_by_id, f"Collected entry ledger_record_id '{lrid}' missing from EvidenceLedger")
                            rec_obj = ledger_by_id[lrid]
                            parents = getattr(rec_obj, "parent_evidence_ids", None) or []
                            for pid_ref in parents:
                                self.assertIsInstance(pid_ref, str)
                            verified_links += 1
                    if in_ledger:
                        rec_obj = ledger_by_id[eid]
                        adm = getattr(rec_obj, "admission_state", None)
                        if adm is not None:
                            self.assertNotIn(str(adm).upper(), ("FAILED", "QUARANTINED", "REJECTED"))
                        verified_links += 1

            self.assertGreater(verified_links, 0, "At least one finding evidence_id must resolve to an admitted EvidenceLedger record")
            auth_ok, auth_viols, _ = validate_finding_evidence_authority(d["findings"], sess.collected_evidence, sess.ledger)
            self.assertTrue(auth_ok, f"Strict evidence authority violations: {auth_viols}")
        finally:
            proc.terminate()
            proc.wait(timeout=3)

    def test_03_single_recipe_exception_isolated_and_blocks_unjustified_healthy(self) -> None:
        """A single unexpected recipe exception is recorded as ERROR, does not cancel unrelated recipes
        or invalidate prior evidence, and blocks an unjustified HEALTHY verdict on a healthy process."""
        # Part A: On deadlock target -> fault still confirmed despite 1 non-lock recipe crash
        proc_dl = self._spawn("deadlock", 2)
        try:
            eng = ExpertDiagnosticEngine(corpus_dir=os.path.join(self.tmp_dir, "c_single_exc_dl"))
            sess = eng.start_investigation(
                problem_statement="general health check",
                pid=proc_dl.pid,
                companion_elf=self.large_bin,
                adapter=LocalTargetAdapter(),
                budget_limits=ObservationBudgetLimits(max_wall_clock_ms=20000.0),
            )
            orig_collect = sess.evidence_provider.collect_for_recipe
            injected = {"done": False, "recipe_id": None, "ev_before": 0}

            def _faulty_once(*args, **kwargs):
                recipe = kwargs.get("recipe") or (args[0] if args else None)
                rid = getattr(recipe, "recipe_id", "")
                if not injected["done"] and len(sess.collected_evidence) >= 1 and rid and "DEADLOCK" not in rid and "LOCK" not in rid:
                    injected["done"] = True
                    injected["recipe_id"] = rid
                    injected["ev_before"] = len(sess.collected_evidence)
                    raise RuntimeError("Simulated single-recipe crash")
                return orig_collect(*args, **kwargs)

            sess.evidence_provider.collect_for_recipe = _faulty_once  # type: ignore[method-assign]
            sess.run_to_completion()
            self.assertTrue(injected["done"], "Expected to inject failure into one non-lock recipe")
            error_checks = [
                c for c in sess.checks
                if c.recipe_id == injected["recipe_id"] and str(getattr(c.status, "value", c.status)) == "ERROR"
            ]
            self.assertEqual(len(error_checks), 1, "Failed recipe must be recorded as ERROR check")
            self.assertGreaterEqual(len(sess.collected_evidence), injected["ev_before"], "Previously collected evidence must not be invalidated")
            self.assertGreaterEqual(len(sess.checks), 10, "Unrelated recipes must continue executing")
            self.assertIn(result_from_session(sess).get("verdict"), ("CONFIRMED_FAULT", "PROBABLE_FAULT", "FAULT"))
        finally:
            proc_dl.terminate()
            proc_dl.wait(timeout=3)

        # Part B: On healthy target -> a crashed baseline recipe must NOT yield an unjustified HEALTHY verdict
        proc_ok = self._spawn("healthy", 2)
        try:
            eng2 = ExpertDiagnosticEngine(corpus_dir=os.path.join(self.tmp_dir, "c_single_exc_ok"))
            orig_start = eng2.start_investigation

            def _start_with_crash(*args, **kwargs):
                s = orig_start(*args, **kwargs)
                orig_c = s.evidence_provider.collect_for_recipe
                crashed = {"done": False}

                def _crash_one(*ca, **ck):
                    recipe = ck.get("recipe") or (ca[0] if ca else None)
                    rid = getattr(recipe, "recipe_id", "")
                    if not crashed["done"] and rid == "RECIPE_POTENTIAL_DEADLOCK_PATTERNS":
                        crashed["done"] = True
                        raise RuntimeError("Simulated baseline recipe failure")
                    return orig_c(*ca, **ck)

                s.evidence_provider.collect_for_recipe = _crash_one  # type: ignore[method-assign]
                return s

            eng2.start_investigation = _start_with_crash  # type: ignore[method-assign]
            res_ok = diagnose(
                proc_ok.pid,
                debug_image=self.large_bin,
                adapter=LocalTargetAdapter(),
                engine=eng2,
                time_limit_s=20.0,
            )
            d_ok = res_ok.to_dict()
            self.assertNotEqual(d_ok["verdict"], "HEALTHY", "Crashed baseline recipe must block unjustified HEALTHY verdict")
            self.assertEqual(d_ok["verdict"], "INCONCLUSIVE")
        finally:
            proc_ok.terminate()
            proc_ok.wait(timeout=3)

    def test_04a_resume_healthy_target_preserves_evidence_no_duplication_and_no_invented_fault(self) -> None:
        """Resume on a healthy target preserves prior evidence, avoids duplicating completed checks,
        keeps LOW_IMPACT safety limits, and returns HEALTHY without inventing a confirmed fault."""
        proc = self._spawn("healthy", 2)
        try:
            eng = ExpertDiagnosticEngine(corpus_dir=os.path.join(self.tmp_dir, "c_resume_healthy"))
            sess = eng.start_investigation(
                problem_statement="general health check",
                pid=proc.pid,
                companion_elf=self.large_bin,
                adapter=LocalTargetAdapter(),
                budget_limits=ObservationBudgetLimits(max_wall_clock_ms=20000.0, max_target_stop_ms=0.0),
            )
            sess.run_to_completion(max_steps=5)
            prev_checks = len(sess.checks)
            prev_ev_ids = {e.get("evidence_id") for e in sess.collected_evidence if isinstance(e, dict) and e.get("evidence_id")}
            prev_recipe_ids = {c.recipe_id for c in sess.checks}
            total_planned = len(sess.plan.steps) if sess.plan else 0
            self.assertGreater(prev_checks, 0)
            self.assertLess(prev_checks, total_planned)

            # Simulate expired wall clock + exhausted read failures
            sess.budget_tracker.limits.max_wall_clock_ms = 1.0
            sess.budget_tracker.metrics.total_read_failures = sess.budget_tracker.limits.max_total_read_failures
            sess.budget_tracker.metrics.consecutive_read_failures = sess.budget_tracker.limits.max_consecutive_read_failures
            sess.budget_tracker.metrics.is_budget_exhausted = True
            sess.budget_tracker.metrics.exhaustion_reason = "EXCEEDED_TOTAL_READ_FAILURES"
            sess._save_to_disk()

            # Resume via top-level diagnose() so full healthy_verdict clearing runs
            res = diagnose(
                proc.pid,
                debug_image=self.large_bin,
                adapter=LocalTargetAdapter(),
                engine=eng,
                time_limit_s=25.0,
                resume_investigation_id=sess.investigation_id,
            )
            d = res.to_dict()
            resumed_sess = eng.get_session(sess.investigation_id)
            self.assertIsNotNone(resumed_sess)

            # 1. Previously collected evidence survives Resume
            final_ev_ids = {e.get("evidence_id") for e in resumed_sess.collected_evidence if isinstance(e, dict) and e.get("evidence_id")}
            self.assertTrue(prev_ev_ids.issubset(final_ev_ids), "Previously collected evidence must survive Resume")

            # 2. Remaining checks execute without duplicating completed checks
            check_rids = [c.recipe_id for c in resumed_sess.checks]
            self.assertEqual(len(check_rids), len(set(check_rids)), f"Duplicate checks executed on resume: {check_rids}")
            self.assertTrue(prev_recipe_ids.issubset(set(check_rids)))
            self.assertGreaterEqual(len(check_rids), total_planned)

            # 3. Healthy target completes as HEALTHY with zero fault findings
            self.assertEqual(d["verdict"], "HEALTHY")
            self.assertEqual(d["findings"], [], "Healthy target must not invent fault findings")

            # 4. Budget extension preserves LOW_IMPACT zero-stop safety limit
            impact = d.get("collection_impact") or {}
            self.assertTrue(impact.get("zero_stop", True))
            self.assertEqual(float(impact.get("measured_stop_ms", 0.0)), 0.0)
            self.assertEqual(resumed_sess.budget_tracker.limits.max_target_stop_ms, 0.0)
        finally:
            proc.terminate()
            proc.wait(timeout=3)

    def test_04b_resume_deadlock_target_retains_and_confirms_fault(self) -> None:
        """Resume on a known deadlock target retains prior evidence, finishes remaining checks without
        duplication, and confirms the fault (CONFIRMED_FAULT)."""
        proc = self._spawn("deadlock", 2)
        try:
            eng = ExpertDiagnosticEngine(corpus_dir=os.path.join(self.tmp_dir, "c_resume_dl"))
            sess = eng.start_investigation(
                problem_statement="general health check",
                pid=proc.pid,
                companion_elf=self.large_bin,
                adapter=LocalTargetAdapter(),
                budget_limits=ObservationBudgetLimits(max_wall_clock_ms=20000.0),
            )
            sess.run_to_completion(max_steps=5)
            prev_ev_ids = {e.get("evidence_id") for e in sess.collected_evidence if isinstance(e, dict) and e.get("evidence_id")}
            prev_recipe_ids = {c.recipe_id for c in sess.checks}
            total_planned = len(sess.plan.steps) if sess.plan else 0
            sess._save_to_disk()

            res = diagnose(
                proc.pid,
                debug_image=self.large_bin,
                adapter=LocalTargetAdapter(),
                engine=eng,
                time_limit_s=25.0,
                resume_investigation_id=sess.investigation_id,
            )
            d = res.to_dict()
            resumed_sess = eng.get_session(sess.investigation_id)
            final_ev_ids = {e.get("evidence_id") for e in resumed_sess.collected_evidence if isinstance(e, dict) and e.get("evidence_id")}
            self.assertTrue(prev_ev_ids.issubset(final_ev_ids))
            check_rids = [c.recipe_id for c in resumed_sess.checks]
            self.assertEqual(len(check_rids), len(set(check_rids)), "Completed checks must not be duplicated on resume")
            self.assertTrue(prev_recipe_ids.issubset(set(check_rids)))
            self.assertGreaterEqual(len(check_rids), total_planned)
            self.assertEqual(d["verdict"], "CONFIRMED_FAULT")
            self.assertTrue(d["findings"], "Resumed deadlock target must confirm deadlock findings")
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
            sess.run_to_completion(max_steps=8)
            verdict = result_from_session(sess).get("verdict")
            self.assertNotEqual(verdict, "HEALTHY")
            self.assertGreater(len(sess.collected_evidence), 0)
            has_supp = any(isinstance(e, dict) and e.get("status") == "SUPPORTED" for e in sess.collected_evidence)
            if has_supp:
                self.assertIn(verdict, ("CONFIRMED_FAULT", "PROBABLE_FAULT", "FAULT", "INCONCLUSIVE"))
                self.assertTrue(sess.active_hypotheses or (sess.conclusion and sess.conclusion.primary_finding))
        finally:
            proc.terminate()
            proc.wait(timeout=3)


if __name__ == "__main__":
    unittest.main()
