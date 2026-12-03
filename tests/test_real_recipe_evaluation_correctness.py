"""Priority 1 — Un-mocked real C++ recipe evaluation & diagnostic correctness tests.

Validates the real ExpertDiagnosticEngine + DiagnosticRecipeRegistry + EvidenceAdapter +
EvidenceLedger + DiagnosticReport pipeline against a real compiled C++ fixture with
deterministic runtime behavior and matching DWARF symbols — with ZERO monkey-patching of:
  - recipe evaluation
  - supporting facts
  - finding generation
  - causal correlation
  - evidence admission decisions.
"""

import json
import os
import subprocess
import tempfile
import time
import unittest

from extractor.expert_diagnostic_engine import ExpertDiagnosticEngine, diagnose
from extractor.evidence_ledger import EvidenceAdmissionState
from extractor.target_adapter import LocalTargetAdapter


_FIXTURE_CPP = r"""
#include <atomic>
#include <pthread.h>
#include <string>
#include <unistd.h>

static pthread_mutex_t g_mutex_x = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_mutex_y = PTHREAD_MUTEX_INITIALIZER;
static std::atomic<int> g_stage{0};

__attribute__((noinline)) void* worker_alpha(void*) {
    pthread_mutex_lock(&g_mutex_x);
    g_stage.fetch_add(1);
    while (g_stage.load() < 2) usleep(1000);
    pthread_mutex_lock(&g_mutex_y);
    pthread_mutex_unlock(&g_mutex_y);
    pthread_mutex_unlock(&g_mutex_x);
    return nullptr;
}

__attribute__((noinline)) void* worker_beta(void*) {
    pthread_mutex_lock(&g_mutex_y);
    g_stage.fetch_add(1);
    while (g_stage.load() < 2) usleep(1000);
    pthread_mutex_lock(&g_mutex_x);
    pthread_mutex_unlock(&g_mutex_x);
    pthread_mutex_unlock(&g_mutex_y);
    return nullptr;
}

__attribute__((noinline)) void* healthy_worker(void*) {
    while (true) {
        usleep(50000);
    }
    return nullptr;
}

int main(int argc, char** argv) {
    std::string mode = (argc > 1) ? argv[1] : "healthy";
    pthread_t t1, t2;
    if (mode == "deadlock") {
        pthread_create(&t1, nullptr, worker_alpha, nullptr);
        pthread_create(&t2, nullptr, worker_beta, nullptr);
    } else {
        pthread_create(&t1, nullptr, healthy_worker, nullptr);
        pthread_create(&t2, nullptr, healthy_worker, nullptr);
    }
    pthread_join(t1, nullptr);
    pthread_join(t2, nullptr);
    return 0;
}
"""


class TestRealRecipeEvaluationCorrectness(unittest.TestCase):
    """Un-mocked real C++ diagnostic correctness: positive, negative, and inconclusive controls."""

    @classmethod
    def setUpClass(cls) -> None:
        cls._tmpdir = tempfile.TemporaryDirectory(prefix="ds_real_cpp_fix_")
        src = os.path.join(cls._tmpdir.name, "fixture.cpp")
        cls.bin_path = os.path.join(cls._tmpdir.name, "fixture_bin")
        with open(src, "w", encoding="utf-8") as f:
            f.write(_FIXTURE_CPP)
        subprocess.check_call(["g++", "-g", "-O0", "-pthread", "-std=c++17", src, "-o", cls.bin_path])

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmpdir.cleanup()

    def test_01_positive_control_real_deadlock_evaluation_lineage_and_report_parity(self):
        """Real C++ AB-BA mutex deadlock produces verified findings, intact lineage, and ledger/report parity."""
        proc = subprocess.Popen([self.bin_path, "deadlock"])
        try:
            time.sleep(0.35)  # allow worker_alpha & worker_beta to enter deterministic deadlock
            with tempfile.TemporaryDirectory(prefix="ds_pos_ctrl_") as cdir:
                eng = ExpertDiagnosticEngine(corpus_dir=cdir)
                adapter = LocalTargetAdapter()
                res = diagnose(
                    proc.pid,
                    debug_image=self.bin_path,
                    symptom="Process hung / deadlocked across worker threads",
                    adapter=adapter,
                    corpus_dir=cdir,
                    engine=eng,
                    time_limit_s=30.0,
                    include_report=True,
                )

                # 1. Real evaluator produces CONFIRMED_FAULT or PROBABLE_FAULT with DEADLOCK_INDICATORS
                self.assertIn(
                    res.verdict,
                    ("CONFIRMED_FAULT", "PROBABLE_FAULT"),
                    f"Expected deadlock fault verdict, got {res.verdict}: {res.summary}",
                )
                self.assertGreaterEqual(float(res.confidence or 0.0), 0.7)
                categories = {f.get("category") for f in (res.findings or []) if isinstance(f, dict)}
                self.assertIn(
                    "DEADLOCK_INDICATORS",
                    categories,
                    f"Expected DEADLOCK_INDICATORS finding, got {res.findings}",
                )

                # 2. Inspect actual session, ledger, and report for parity and lineage integrity
                sess = eng.get_session(res.investigation_id)
                self.assertIsNotNone(sess)
                sess.ledger.validate_evidence_references()

                # Verify every admitted ledger record has valid provenance & distinct identity
                seen_ids = set()
                by_id = {r.evidence_id: r for r in sess.ledger._records}
                for rec in sess.ledger._records:
                    self.assertNotIn(rec.evidence_id, seen_ids)
                    seen_ids.add(rec.evidence_id)
                    self.assertTrue(rec.source)
                    self.assertEqual(rec.session_id, sess.ledger.session_id)
                    # Every parent_evidence_id must point to an existing ACCEPTED record in this session
                    for pid_ref in (rec.parent_evidence_ids or []):
                        self.assertIn(pid_ref, by_id, f"Dangling parent_evidence_id {pid_ref}")
                        parent = by_id[pid_ref]
                        self.assertEqual(parent.admission_state, EvidenceAdmissionState.ACCEPTED)
                        self.assertEqual(parent.session_id, rec.session_id)
                        # Derived finding must retain its own distinct observation text
                        if rec.source == parent.source and "_ref_evidence_id" in json.dumps(rec.details, default=str):
                            self.assertNotEqual(rec.evidence_id, parent.evidence_id)

                # 3. Compare evaluator checks against report checks & verdict
                report = sess.build_diagnostic_report()
                rep_dict = report.to_dict()
                self.assertEqual(rep_dict["section_a_executive_summary"]["overall_result"], res.verdict)
                sec_d = rep_dict.get("section_d_detailed_inspection_results", {})
                checks_list = sec_d.get("checks") or sec_d.get("checks_performed") or sec_d.get("executed_checks") or []
                self.assertGreaterEqual(len(checks_list), len(res.checks_run))
                # No raw _ref_evidence_id markers leaked into user-facing report observations
                sec_g = rep_dict["section_g_evidence_and_provenance"]
                ev_entries = sec_g.get("evidence_entries") or sec_g.get("evidence_items") or sec_g.get("evidence_records") or []
                for entry in ev_entries:
                    self.assertNotIn("_ref_evidence_id", str(entry.get("observation", "")))
        finally:
            proc.kill()
            proc.wait()

    def test_02_negative_control_healthy_process_produces_no_false_positive_deadlock(self):
        """Real healthy C++ process must NOT produce false-positive deadlock or memory fault verdicts."""
        proc = subprocess.Popen([self.bin_path, "healthy"])
        try:
            time.sleep(0.25)
            with tempfile.TemporaryDirectory(prefix="ds_neg_ctrl_") as cdir:
                res = diagnose(
                    proc.pid,
                    debug_image=self.bin_path,
                    symptom="Process hung / deadlocked across worker threads",
                    adapter=LocalTargetAdapter(),
                    corpus_dir=cdir,
                    time_limit_s=30.0,
                )
                self.assertNotIn(
                    res.verdict,
                    ("CONFIRMED_FAULT", "PROBABLE_FAULT", "FAULT"),
                    f"Healthy negative control must not report a fault: {res.verdict} / {res.findings}",
                )
                categories = {f.get("category") for f in (res.findings or []) if isinstance(f, dict)}
                self.assertNotIn("DEADLOCK_INDICATORS", categories)
        finally:
            proc.kill()
            proc.wait()

    def test_03_missing_evidence_or_debug_image_returns_explicit_inconclusive(self):
        """Missing debug image or non-existent PID must return explicit INCONCLUSIVE, never fabricated HEALTHY."""
        with tempfile.TemporaryDirectory(prefix="ds_inc_ctrl_") as cdir:
            res_missing_dbg = diagnose(
                os.getpid(),
                debug_image=os.path.join(cdir, "does_not_exist.debug"),
                symptom="Process hung / deadlocked",
                adapter=LocalTargetAdapter(),
                corpus_dir=cdir,
                time_limit_s=10.0,
            )
            self.assertEqual(res_missing_dbg.verdict, "INCONCLUSIVE")
            kinds = {nc.get("kind") for nc in (res_missing_dbg.not_covered or []) if isinstance(nc, dict)}
            self.assertIn("missing_debug_image", kinds)

            res_bad_pid = diagnose(
                99999999,
                debug_image=self.bin_path,
                symptom="Process hung / deadlocked",
                adapter=LocalTargetAdapter(),
                corpus_dir=cdir,
                time_limit_s=10.0,
            )
            self.assertEqual(res_bad_pid.verdict, "INCONCLUSIVE")
            bad_kinds = {nc.get("kind") for nc in (res_bad_pid.not_covered or []) if isinstance(nc, dict)}
            self.assertIn("target_unreadable", bad_kinds)


if __name__ == "__main__":
    unittest.main()
