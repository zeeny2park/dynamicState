"""Phase 1.3-C3 Release Readiness Tests:
1. Evidence Authority Collision & Integrity (8 required cases).
2. Benchmark & Revision Comparison Integrity (8 required cases).
3. Real-Project Validation Procedure CLI flag parity & script syntax check.
"""

from __future__ import annotations

import os
import subprocess
import unittest

from benchmarks.large_process_profile import evaluate_revision_comparison
from extractor.evidence_ledger import (
    EvidenceAdmissionState,
    EvidenceLedger,
    EvidenceRecord,
    validate_finding_evidence_authority,
)


def _rec(eid, *, parents=None, state=EvidenceAdmissionState.ACCEPTED) -> EvidenceRecord:
    return EvidenceRecord(
        evidence_id=eid,
        source="runtime_collector",
        observation=f"obs {eid}",
        parent_evidence_ids=list(parents or []),
        admission_state=state,
    )


def _push(ledger: EvidenceLedger, rec: EvidenceRecord) -> None:
    ledger._records.append(rec)
    if isinstance(rec.evidence_id, str) and rec.evidence_id:
        ledger._by_id[rec.evidence_id] = rec


def _make_payload(
    sha: str,
    scenarios: list[dict],
    *,
    bin_sha: str = "a" * 64,
    build_id: str = "b" * 40,
) -> dict:
    return {
        "git_sha": sha,
        "binaries": {"large": {"sha256": bin_sha, "build_id": build_id}},
        "scenarios": scenarios,
    }


def _sc(
    name: str,
    *,
    median_s: float = 4.0,
    p95_s: float = 4.5,
    verdict: str = "HEALTHY",
    stop_reason: str = "HYPOTHESIS_CONFIRMED",
    checks_run: int = 17,
    planned_steps: int = 17,
    failed_checks: int = 0,
    rss_kb: int = 200000,
) -> dict:
    return {
        "scenario": name,
        "wall_stats": {"min_s": median_s, "median_s": median_s, "p95_s": p95_s, "max_s": p95_s},
        "rss_stats": {"unit": "KiB", "median_kb": rss_kb, "max_kb": rss_kb},
        "verdict": verdict,
        "stop_reason": stop_reason,
        "stop_reasons": [stop_reason],
        "checks_run": checks_run,
        "planned_steps": planned_steps,
        "failed_checks": failed_checks,
    }


# =============================================================================
# Section 2: Evidence Authority Collision & Integrity (8 cases)
# =============================================================================
class TestEvidenceAuthorityCollisionsAndIntegrity(unittest.TestCase):
    def test_01_duplicate_ledger_ids_rejected(self) -> None:
        ledger = EvidenceLedger(session_id="s_dup_1")
        _push(ledger, _rec("REC_DUP"))
        _push(ledger, _rec("REC_DUP"))
        ok, viols, _ = validate_finding_evidence_authority(
            [{"category": "DEADLOCK", "evidence_ids": ["REC_DUP"]}], [], ledger
        )
        self.assertFalse(ok)
        codes = {v["code"] for v in viols}
        self.assertIn("DUPLICATE_LEDGER_EVIDENCE_ID", codes)
        self.assertIn("AMBIGUOUS_EVIDENCE_IDENTITY", codes)

    def test_02_duplicate_collected_evidence_ids_rejected(self) -> None:
        ledger = EvidenceLedger(session_id="s_dup_2")
        _push(ledger, _rec("REC_OK"))
        collected = [
            {"evidence_id": "EV_DUP", "ledger_admission_state": "ACCEPTED", "ledger_record_ids": ["REC_OK"]},
            {"evidence_id": "EV_DUP", "ledger_admission_state": "ACCEPTED", "ledger_record_ids": ["REC_OK"]},
        ]
        ok, viols, _ = validate_finding_evidence_authority(
            [{"category": "DEADLOCK", "evidence_ids": ["EV_DUP"]}], collected, ledger
        )
        self.assertFalse(ok)
        codes = {v["code"] for v in viols}
        self.assertIn("DUPLICATE_COLLECTED_EVIDENCE_ID", codes)
        self.assertIn("AMBIGUOUS_EVIDENCE_IDENTITY", codes)

    def test_03_conflicting_admission_states_for_same_id_rejected(self) -> None:
        # Earlier REJECTED record followed by later ACCEPTED record with same ID MUST NOT silently overwrite
        ledger = EvidenceLedger(session_id="s_dup_3")
        _push(ledger, _rec("REC_CONFLICT", state=EvidenceAdmissionState.REJECTED))
        _push(ledger, _rec("REC_CONFLICT", state=EvidenceAdmissionState.ACCEPTED))
        ok, viols, _ = validate_finding_evidence_authority(
            [{"category": "DEADLOCK", "evidence_ids": ["REC_CONFLICT"]}], [], ledger
        )
        self.assertFalse(ok)
        codes = {v["code"] for v in viols}
        self.assertIn("DUPLICATE_LEDGER_EVIDENCE_ID", codes)
        self.assertIn("CONFLICTING_ADMISSION_STATE", codes)

    def test_04_duplicate_parent_references_on_same_record_rejected(self) -> None:
        ledger = EvidenceLedger(session_id="s_dup_4")
        _push(ledger, _rec("REC_P"))
        _push(ledger, _rec("REC_CHILD", parents=["REC_P", "REC_P"]))
        ok, viols, _ = validate_finding_evidence_authority(
            [{"category": "DEADLOCK", "evidence_ids": ["REC_CHILD"]}], [], ledger
        )
        self.assertFalse(ok)
        self.assertTrue(any(v["code"] == "DUPLICATE_PARENT_REFERENCE" for v in viols))

    def test_05_valid_multiple_independent_parents_and_shared_parent_dag_accepted(self) -> None:
        # Diamond DAG: ROOT -> P1 and ROOT -> P2; CHILD_A -> (P1, P2); CHILD_B -> (P2)
        ledger = EvidenceLedger(session_id="s_dag_5")
        _push(ledger, _rec("REC_ROOT"))
        _push(ledger, _rec("REC_P1", parents=["REC_ROOT"]))
        _push(ledger, _rec("REC_P2", parents=["REC_ROOT"]))
        _push(ledger, _rec("REC_CHILD_A", parents=["REC_P1", "REC_P2"]))
        _push(ledger, _rec("REC_CHILD_B", parents=["REC_P2"]))
        ok, viols, stats = validate_finding_evidence_authority(
            [
                {"category": "DEADLOCK", "evidence_ids": ["REC_CHILD_A"]},
                {"category": "LOCK_WAIT", "evidence_ids": ["REC_CHILD_B"]},
            ],
            [],
            ledger,
        )
        self.assertTrue(ok, f"Valid shared-parent DAG unexpectedly rejected: {viols}")
        self.assertGreaterEqual(stats["parent_links_verified"], 5)

    def test_06_valid_derived_evidence_accepted(self) -> None:
        ledger = EvidenceLedger(session_id="s_der_6")
        _push(ledger, _rec("REC_RAW"))
        _push(ledger, _rec("REC_DERIVED", parents=["REC_RAW"]))
        collected = [{"evidence_id": "EV_DER", "ledger_admission_state": "ACCEPTED", "ledger_record_ids": ["REC_DERIVED"]}]
        ok, viols, stats = validate_finding_evidence_authority(
            [{"category": "DEADLOCK", "evidence_ids": ["EV_DER"]}], collected, ledger
        )
        self.assertTrue(ok, f"Unexpected violations: {viols}")
        self.assertEqual(stats["admitted_records_verified"], 2)
        self.assertEqual(stats["parent_links_verified"], 1)

    def test_07_invalid_parent_chain_rejected(self) -> None:
        ledger = EvidenceLedger(session_id="s_inv_7")
        _push(ledger, _rec("REC_X", parents=["REC_Y"]))
        _push(ledger, _rec("REC_Y", parents=["REC_X"]))
        ok, viols, _ = validate_finding_evidence_authority(
            [{"category": "DEADLOCK", "evidence_ids": ["REC_X"]}], [], ledger
        )
        self.assertFalse(ok)
        self.assertTrue(any(v["code"] == "INVALID_PARENT_CHAIN" for v in viols))

    def test_08_empty_and_malformed_evidence_ids_rejected(self) -> None:
        ledger = EvidenceLedger(session_id="s_mal_8")
        bad_r = _rec("REC_TMP")
        bad_r.evidence_id = "   "
        _push(ledger, bad_r)
        ok, viols, _ = validate_finding_evidence_authority(
            [{"category": "DEADLOCK", "evidence_ids": ["", 12345]}],
            [{"evidence_id": "   "}],
            ledger,
        )
        self.assertFalse(ok)
        codes = {v["code"] for v in viols}
        self.assertIn("MALFORMED_EVIDENCE_ID", codes)
        self.assertIn("MISSING_EVIDENCE_ID", codes)


# =============================================================================
# Section 5: Benchmark & Revision Comparison Integrity (8 cases)
# =============================================================================
class TestBenchmarkComparisonIntegrity(unittest.TestCase):
    def test_01_verdict_changes_classified_properly(self) -> None:
        base = _make_payload("1" * 40, [_sc("F_deadlock", median_s=10.0, verdict="CONFIRMED_FAULT")])
        cand = _make_payload("2" * 40, [_sc("F_deadlock", median_s=2.0, verdict="HEALTHY")])
        res = evaluate_revision_comparison(base, cand)
        d = res["deltas"][0]
        self.assertFalse(d["verdict_consistent"])
        self.assertTrue(d["correctness_regression"])
        self.assertIsNone(d["speedup_x"])
        self.assertFalse(d["performance_improvement"])

    def test_02_candidate_timeout_suppresses_speedup_and_flags_regression(self) -> None:
        base = _make_payload("1" * 40, [_sc("D_48t", median_s=15.0, verdict="HEALTHY")])
        cand = _make_payload("2" * 40, [_sc("D_48t", median_s=20.1, verdict="INCONCLUSIVE", stop_reason="BUDGET_EXHAUSTED")])
        res = evaluate_revision_comparison(base, cand)
        d = res["deltas"][0]
        self.assertIsNone(d["speedup_x"])
        self.assertEqual(d["comparison_note"], "candidate_failed_or_timed_out")
        self.assertTrue(d["correctness_regression"])

    def test_03_baseline_timeout_candidate_completed_flags_verdict_improvement(self) -> None:
        base = _make_payload("1" * 40, [_sc("D_48t", median_s=23.7, verdict="INCONCLUSIVE", stop_reason="BUDGET_EXHAUSTED", checks_run=16)])
        cand = _make_payload("2" * 40, [_sc("D_48t", median_s=5.2, verdict="HEALTHY", stop_reason="HYPOTHESIS_CONFIRMED", checks_run=17)])
        res = evaluate_revision_comparison(base, cand)
        d = res["deltas"][0]
        self.assertIsNone(d["speedup_x"])
        self.assertEqual(d["comparison_note"], "baseline_timed_out_or_failed_candidate_completed")
        self.assertTrue(d["verdict_improvement"])
        self.assertTrue(d["coverage_improvement"])
        self.assertFalse(d["correctness_regression"])

    def test_04_missing_scenario_fails_comparison(self) -> None:
        base = _make_payload("1" * 40, [_sc("D_48t"), _sc("F_deadlock")])
        cand = _make_payload("2" * 40, [_sc("D_48t")])
        with self.assertRaises(ValueError) as ctx:
            evaluate_revision_comparison(base, cand)
        self.assertIn("SCENARIO_SET_MISMATCH", str(ctx.exception))

    def test_05_different_binary_fingerprint_fails_comparison(self) -> None:
        base = _make_payload("1" * 40, [_sc("D_48t")], bin_sha="a" * 64, build_id="1" * 40)
        cand = _make_payload("2" * 40, [_sc("D_48t")], bin_sha="f" * 64, build_id="1" * 40)
        with self.assertRaises(ValueError) as ctx:
            evaluate_revision_comparison(base, cand)
        self.assertIn("BINARY_FINGERPRINT_MISMATCH", str(ctx.exception))

    def test_06_failed_run_suppresses_speedup(self) -> None:
        base = _make_payload("1" * 40, [_sc("F_deadlock", median_s=12.0, verdict="CONFIRMED_FAULT")])
        cand = _make_payload("2" * 40, [_sc("F_deadlock", median_s=1.0, verdict="CONFIRMED_FAULT", failed_checks=1)])
        res = evaluate_revision_comparison(base, cand)
        d = res["deltas"][0]
        self.assertIsNone(d["speedup_x"])
        self.assertTrue(d["correctness_regression"])
        self.assertEqual(d["comparison_note"], "candidate_failed_or_timed_out")

    def test_07_incomplete_benchmark_artifact_rejected(self) -> None:
        bad_artifacts = [
            {"git_sha": "", "scenarios": [_sc("D_48t")]},
            {"git_sha": "1" * 40, "scenarios": []},
            {"git_sha": "1" * 40, "scenarios": [{"scenario": "D_48t", "verdict": "HEALTHY"}]},
        ]
        good = _make_payload("2" * 40, [_sc("D_48t")])
        for bad in bad_artifacts:
            with self.assertRaises(ValueError) as ctx:
                evaluate_revision_comparison(bad, good)
            self.assertIn("INCOMPLETE_BENCHMARK_ARTIFACT", str(ctx.exception))

    def test_08_repeated_run_reproducibility_and_clean_speedup(self) -> None:
        base = _make_payload("1" * 40, [_sc("F_deadlock", median_s=18.75, verdict="CONFIRMED_FAULT")])
        cand = _make_payload("2" * 40, [_sc("F_deadlock", median_s=5.0, verdict="CONFIRMED_FAULT")])
        r1 = evaluate_revision_comparison(base, cand)
        r2 = evaluate_revision_comparison(base, cand)
        self.assertEqual(r1, r2)
        d = r1["deltas"][0]
        self.assertEqual(d["speedup_x"], 3.75)
        self.assertTrue(d["performance_improvement"])
        self.assertTrue(d["verdict_consistent"])
        self.assertFalse(d["correctness_regression"])


# =============================================================================
# Section 6: Real-Project Validation Procedure CLI Parity & Script Check
# =============================================================================
class TestValidationProcedureCliParity(unittest.TestCase):
    def test_documented_cli_flags_and_helper_script_valid(self) -> None:
        from extractor.cli import build_parser

        parser = build_parser()
        # Local invocation documented in docs/REAL_PROJECT_VALIDATION_PROCEDURE.md
        ns_local = parser.parse_args([
            "diagnose", "-p", "1234", "-d", "/opt/app.debug", "--corpus", "/tmp/c1", "--json"
        ])
        self.assertEqual(ns_local.pid, 1234)
        self.assertEqual(ns_local.debug_image, "/opt/app.debug")
        self.assertTrue(ns_local.json)

        # Remote SSH invocation documented in docs/REAL_PROJECT_VALIDATION_PROCEDURE.md
        ns_remote = parser.parse_args([
            "diagnose", "-p", "1234", "-d", "/opt/app.debug",
            "--host", "192.0.2.10", "--user", "root", "--identity", "/tmp/k",
            "--auto-deploy-collector", "--corpus", "/tmp/c2", "--json",
        ])
        self.assertEqual(ns_remote.remote_host, "192.0.2.10")
        self.assertEqual(ns_remote.ssh_user, "root")
        self.assertTrue(ns_remote.auto_deploy_collector)

        # Helper script bash syntax check
        repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
        script = os.path.join(repo_root, "scripts", "run_real_product_validation.sh")
        self.assertTrue(os.path.isfile(script))
        res = subprocess.run(["bash", "-n", script], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr)


if __name__ == "__main__":
    unittest.main()
