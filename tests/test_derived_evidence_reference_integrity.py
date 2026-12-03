import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from extractor.evidence_ledger import (
    EvidenceAdmissionState,
    EVIDENCE_TYPE_DIAGNOSTIC,
    NATURE_OBSERVATION,
    EvidenceLedger,
    EvidenceRecord,
    is_evidence_reference,
    resolve_evidence_reference,
    resolve_nested_evidence_references,
)


class TestDerivedEvidenceReferenceIntegrity(unittest.TestCase):
    def _build_large_obs(self):
        return {
            "recipe_id": "RECIPE_LONG_RUNNING_BLOCKED_THREADS",
            "threads": [{"tid": 1000 + i, "state": "S", "syscall": "futex"} for i in range(20)],
            "callstacks_info": {"status": "ANOMALIES_DETECTED", "threads_inspected": 20},
            "blocked_threads": [{"tid": 1001, "waiting_on": "m1"}, {"tid": 1002, "waiting_on": "m2"}],
            "deadlock_detected": True,
            "k5": 5, "k6": 6, "k7": 7, "k8": 8, "k9": 9,
        }

    def test_01_differential_pre_vs_post_deduplication_reconstructs_identical_payload(self):
        """Resolving derived _ref_evidence_id markers must reconstruct the exact pre-deduplication payload."""
        big_obs = self._build_large_obs()
        ledger = EvidenceLedger(session_id="sess_ref_01")

        primary = EvidenceRecord(
            evidence_id="ev_primary_001",
            evidence_type=EVIDENCE_TYPE_DIAGNOSTIC,
            nature=NATURE_OBSERVATION,
            source="RECIPE_LONG_RUNNING_BLOCKED_THREADS",
            session_id="sess_ref_01",
            observation="Primary deadlock finding",
            provenance={"provenance_class": "LIVE_RUNTIME_CAPTURE"},
            details={
                "raw_observation": big_obs,
                "observed_value": big_obs,
                "normalized_observation": big_obs,
                "correlation": {"correlated": True, "value": big_obs},
                "finding": "Thread 1001 blocked on m1",
            },
            admission_state=EvidenceAdmissionState.ACCEPTED,
        )
        # Pre-dedup secondary record (full copy)
        derived_full = EvidenceRecord(
            evidence_id="ev_derived_002",
            evidence_type=EVIDENCE_TYPE_DIAGNOSTIC,
            nature=NATURE_OBSERVATION,
            source="RECIPE_LONG_RUNNING_BLOCKED_THREADS",
            session_id="sess_ref_01",
            parent_evidence_ids=["ev_primary_001"],
            observation="Secondary blocked thread finding",
            provenance={"provenance_class": "LIVE_RUNTIME_CAPTURE"},
            details={
                "derived_from": "ev_primary_001",
                "raw_observation": big_obs,
                "observed_value": big_obs,
                "normalized_observation": big_obs,
                "correlation": {"correlated": True, "value": big_obs},
                "finding": "Thread 1002 blocked on m2",
            },
            admission_state=EvidenceAdmissionState.ACCEPTED,
        )
        # Post-dedup secondary record (compact references)
        derived_dedup = EvidenceRecord(
            evidence_id="ev_derived_002",
            evidence_type=EVIDENCE_TYPE_DIAGNOSTIC,
            nature=NATURE_OBSERVATION,
            source="RECIPE_LONG_RUNNING_BLOCKED_THREADS",
            session_id="sess_ref_01",
            parent_evidence_ids=["ev_primary_001"],
            observation="Secondary blocked thread finding",
            provenance={"provenance_class": "LIVE_RUNTIME_CAPTURE"},
            details={
                "derived_from": "ev_primary_001",
                "raw_observation": {"_ref_evidence_id": "ev_primary_001", "_ref_field": "raw_observation"},
                "observed_value": {"_ref_evidence_id": "ev_primary_001", "_ref_field": "observed_value"},
                "normalized_observation": {"_ref_evidence_id": "ev_primary_001", "_ref_field": "normalized_observation"},
                "correlation": {
                    "correlated": True,
                    "value": {"_ref_evidence_id": "ev_primary_001", "_ref_field": "observed_value"},
                },
                "finding": "Thread 1002 blocked on m2",
            },
            admission_state=EvidenceAdmissionState.ACCEPTED,
        )
        ledger._records.extend([primary, derived_dedup])

        # Validate references pass cleanly
        ledger.validate_evidence_references()

        # Reconstructed post-dedup record must match pre-dedup record semantically (ignoring timestamp)
        reconstructed = ledger.resolve_record_references("ev_derived_002")
        expected = derived_full.to_dict()
        reconstructed.pop("timestamp", None)
        expected.pop("timestamp", None)
        self.assertEqual(reconstructed, expected)

        # Confirm serialized dedup record is substantially smaller than full record
        self.assertLess(len(json.dumps(derived_dedup.to_dict())), len(json.dumps(derived_full.to_dict())) // 3)

    def test_02_missing_cyclic_cross_session_and_unadmitted_references_fail_closed(self):
        """Missing, cyclic, cross-session, and rejected/stale evidence references must raise explicit ValueError."""
        ledger = EvidenceLedger(session_id="sess_A")
        p_ok = EvidenceRecord(
            evidence_id="ev_ok",
            evidence_type=EVIDENCE_TYPE_DIAGNOSTIC,
            nature=NATURE_OBSERVATION,
            source="test",
            session_id="sess_A",
            observation="ok",
            details={"raw_observation": {"v": 1}},
            admission_state=EvidenceAdmissionState.ACCEPTED,
        )
        p_cross = EvidenceRecord(
            evidence_id="ev_other_sess",
            evidence_type=EVIDENCE_TYPE_DIAGNOSTIC,
            nature=NATURE_OBSERVATION,
            source="test",
            session_id="sess_B",
            observation="other",
            details={"raw_observation": {"v": 2}},
            admission_state=EvidenceAdmissionState.ACCEPTED,
        )
        p_rej = EvidenceRecord(
            evidence_id="ev_rejected",
            evidence_type=EVIDENCE_TYPE_DIAGNOSTIC,
            nature=NATURE_OBSERVATION,
            source="test",
            session_id="sess_A",
            observation="rejected",
            details={"raw_observation": {"v": 3}},
            admission_state=EvidenceAdmissionState.REJECTED,
        )
        p_cyc1 = EvidenceRecord(
            evidence_id="ev_cyc_1",
            evidence_type=EVIDENCE_TYPE_DIAGNOSTIC,
            nature=NATURE_OBSERVATION,
            source="test",
            session_id="sess_A",
            observation="c1",
            details={"raw_observation": {"_ref_evidence_id": "ev_cyc_2", "_ref_field": "raw_observation"}},
            admission_state=EvidenceAdmissionState.ACCEPTED,
        )
        p_cyc2 = EvidenceRecord(
            evidence_id="ev_cyc_2",
            evidence_type=EVIDENCE_TYPE_DIAGNOSTIC,
            nature=NATURE_OBSERVATION,
            source="test",
            session_id="sess_A",
            observation="c2",
            details={"raw_observation": {"_ref_evidence_id": "ev_cyc_1", "_ref_field": "raw_observation"}},
            admission_state=EvidenceAdmissionState.ACCEPTED,
        )
        ledger._records.extend([p_ok, p_cross, p_rej, p_cyc1, p_cyc2])

        # 1. Missing target
        with self.assertRaisesRegex(ValueError, "UNRESOLVED_EVIDENCE_REFERENCE"):
            resolve_evidence_reference({"_ref_evidence_id": "ev_nonexistent"}, ledger, expected_session_id="sess_A")

        # 2. Cross-session target
        with self.assertRaisesRegex(ValueError, "CROSS_SESSION_EVIDENCE_REFERENCE"):
            resolve_evidence_reference({"_ref_evidence_id": "ev_other_sess"}, ledger, expected_session_id="sess_A")

        # 3. Rejected / stale target
        with self.assertRaisesRegex(ValueError, "STALE_OR_UNADMITTED_EVIDENCE_REFERENCE"):
            resolve_evidence_reference({"_ref_evidence_id": "ev_rejected"}, ledger, expected_session_id="sess_A")

        # 4. Cyclic reference
        with self.assertRaisesRegex(ValueError, "CYCLIC_EVIDENCE_REFERENCE"):
            resolve_evidence_reference(
                {"_ref_evidence_id": "ev_cyc_1", "_ref_field": "raw_observation"},
                ledger,
                expected_session_id="sess_A",
            )

    def test_03_ledger_recovery_from_dict_rejects_dangling_reference(self):
        """EvidenceLedger.from_dict() must fail closed when a recovered record contains a dangling _ref_evidence_id."""
        ledger = EvidenceLedger(session_id="sess_rec_01")
        dangling = EvidenceRecord(
            evidence_id="ev_dangling_001",
            evidence_type=EVIDENCE_TYPE_DIAGNOSTIC,
            nature=NATURE_OBSERVATION,
            source="test",
            session_id="sess_rec_01",
            observation="dangling",
            details={"raw_observation": {"_ref_evidence_id": "ev_missing_parent", "_ref_field": "raw_observation"}},
            admission_state=EvidenceAdmissionState.ACCEPTED,
        )
        ledger._records.append(dangling)
        serialized = ledger.to_dict()
        with self.assertRaisesRegex(ValueError, "UNRESOLVED_EVIDENCE_REFERENCE"):
            EvidenceLedger.from_dict(serialized)


    def test_04_missing_session_id_and_missing_admission_state_fail_closed_with_narrow_legacy_policy(self):
        """Missing session_id or missing admission_state must fail closed on modern records,
        and only pass under explicit legacy migration flags on schema_version < 2.0."""
        # Modern record missing session_id
        rec_no_sid = EvidenceRecord(
            evidence_id="ev_no_sid",
            evidence_type=EVIDENCE_TYPE_DIAGNOSTIC,
            nature=NATURE_OBSERVATION,
            source="test",
            session_id=None,
            schema_version="2.0",
            observation="obs",
            details={"raw_observation": {"k": 1}},
            admission_state=EvidenceAdmissionState.ACCEPTED,
        )
        with self.assertRaisesRegex(ValueError, "CROSS_SESSION_EVIDENCE_REFERENCE"):
            resolve_evidence_reference(
                {"_ref_evidence_id": "ev_no_sid", "_ref_field": "raw_observation"},
                {"ev_no_sid": rec_no_sid},
                expected_session_id="sess_live",
            )
        # Even with legacy flag, modern schema_version 2.0 must still fail closed
        with self.assertRaisesRegex(ValueError, "CROSS_SESSION_EVIDENCE_REFERENCE"):
            resolve_evidence_reference(
                {"_ref_evidence_id": "ev_no_sid", "_ref_field": "raw_observation"},
                {"ev_no_sid": rec_no_sid},
                expected_session_id="sess_live",
                allow_legacy_missing_session=True,
            )

        # Legacy 1.0 record missing session_id & admission_state
        legacy_rec = EvidenceRecord(
            evidence_id="ev_legacy",
            evidence_type=EVIDENCE_TYPE_DIAGNOSTIC,
            nature=NATURE_OBSERVATION,
            source="test",
            session_id=None,
            schema_version="1.0",
            observation="obs",
            details={"raw_observation": {"legacy": True}},
            admission_state=None,
        )
        legacy_rec.admission_state = None
        # Without explicit legacy flags -> fails closed
        with self.assertRaisesRegex(ValueError, "CROSS_SESSION_EVIDENCE_REFERENCE"):
            resolve_evidence_reference(
                {"_ref_evidence_id": "ev_legacy", "_ref_field": "raw_observation"},
                {"ev_legacy": legacy_rec},
                expected_session_id="sess_live",
            )
        with self.assertRaisesRegex(ValueError, "STALE_OR_UNADMITTED_EVIDENCE_REFERENCE"):
            resolve_evidence_reference(
                {"_ref_evidence_id": "ev_legacy", "_ref_field": "raw_observation"},
                {"ev_legacy": legacy_rec},
                expected_session_id="sess_live",
                allow_legacy_missing_session=True,
                allow_legacy_missing_admission=False,
            )
        # With explicit narrow legacy flags on 1.0 schema -> resolves cleanly
        resolved = resolve_evidence_reference(
            {"_ref_evidence_id": "ev_legacy", "_ref_field": "raw_observation"},
            {"ev_legacy": legacy_rec},
            expected_session_id="sess_live",
            allow_legacy_missing_session=True,
            allow_legacy_missing_admission=True,
        )
        self.assertEqual(resolved, {"legacy": True})

    def test_05_every_admission_state_explicitly_tested_on_record_and_dict(self):
        """Only ACCEPTED may be referenced; REJECTED, QUARANTINED, NOT_COVERED, PARTIAL, and None must fail closed
        identically for EvidenceRecord and dict-backed records."""
        for state in list(EvidenceAdmissionState) + [None]:
            for as_dict in (False, True):
                with self.subTest(state=state, as_dict=as_dict):
                    if as_dict:
                        rec = {
                            "evidence_id": "ev_state_test",
                            "session_id": "sess_s",
                            "schema_version": "2.0",
                            "admission_state": state.value if state is not None else None,
                            "details": {"raw_observation": {"ok": 1}},
                        }
                    else:
                        rec = EvidenceRecord(
                            evidence_id="ev_state_test",
                            evidence_type=EVIDENCE_TYPE_DIAGNOSTIC,
                            nature=NATURE_OBSERVATION,
                            source="test",
                            session_id="sess_s",
                            schema_version="2.0",
                            observation="obs",
                            details={"raw_observation": {"ok": 1}},
                            admission_state=state,
                        )
                    ref = {"_ref_evidence_id": "ev_state_test", "_ref_field": "raw_observation"}
                    if state == EvidenceAdmissionState.ACCEPTED:
                        self.assertEqual(
                            resolve_evidence_reference(ref, {"ev_state_test": rec}, expected_session_id="sess_s"),
                            {"ok": 1},
                        )
                    else:
                        with self.assertRaisesRegex(ValueError, "STALE_OR_UNADMITTED_EVIDENCE_REFERENCE"):
                            resolve_evidence_reference(ref, {"ev_state_test": rec}, expected_session_id="sess_s")

    def test_06_malformed_whitespace_duplicate_multilevel_cycle_and_depth_bounds(self):
        """Malformed/whitespace IDs, duplicate target IDs, multi-level cycles, and excessive depth must fail closed."""
        base = EvidenceRecord(
            evidence_id="ev_a",
            evidence_type=EVIDENCE_TYPE_DIAGNOSTIC,
            nature=NATURE_OBSERVATION,
            source="test",
            session_id="sess_x",
            observation="a",
            details={"raw_observation": {"val": 42}},
            admission_state=EvidenceAdmissionState.ACCEPTED,
        )
        # 1. Malformed / whitespace IDs
        for bad_id in ("", "   ", " ev_a", "ev_a ", "ev a", 123, None):
            with self.subTest(bad_id=bad_id):
                with self.assertRaisesRegex(ValueError, "MALFORMED_EVIDENCE_REFERENCE"):
                    resolve_evidence_reference({"_ref_evidence_id": bad_id}, {"ev_a": base}, expected_session_id="sess_x")

        # 2. Duplicate target evidence_id in list/ledger
        with self.assertRaisesRegex(ValueError, "DUPLICATE_EVIDENCE_REFERENCE_TARGET"):
            resolve_evidence_reference({"_ref_evidence_id": "ev_a"}, [base, base], expected_session_id="sess_x")

        # 3. Multi-level valid chain (C -> B -> A) + nested dict/list/tuple resolution
        rec_b = EvidenceRecord(
            evidence_id="ev_b",
            evidence_type=EVIDENCE_TYPE_DIAGNOSTIC,
            nature=NATURE_OBSERVATION,
            source="test",
            session_id="sess_x",
            observation="b",
            details={"raw_observation": {"_ref_evidence_id": "ev_a", "_ref_field": "raw_observation"}},
            admission_state=EvidenceAdmissionState.ACCEPTED,
        )
        rec_c = EvidenceRecord(
            evidence_id="ev_c",
            evidence_type=EVIDENCE_TYPE_DIAGNOSTIC,
            nature=NATURE_OBSERVATION,
            source="test",
            session_id="sess_x",
            observation="c",
            details={
                "nested": [
                    ({"_ref_evidence_id": "ev_b", "_ref_field": "raw_observation"},),
                ]
            },
            admission_state=EvidenceAdmissionState.ACCEPTED,
        )
        led = EvidenceLedger(session_id="sess_x")
        led._records.extend([base, rec_b, rec_c])
        resolved_c = led.resolve_record_references("ev_c")
        self.assertEqual(resolved_c["details"]["nested"], [({"val": 42},)])

        # 4. 3-node cycle (X -> Y -> Z -> X)
        r1 = EvidenceRecord(evidence_id="x", evidence_type=EVIDENCE_TYPE_DIAGNOSTIC, nature=NATURE_OBSERVATION, source="t", session_id="s", details={"raw_observation": {"_ref_evidence_id": "y", "_ref_field": "raw_observation"}}, admission_state=EvidenceAdmissionState.ACCEPTED)
        r2 = EvidenceRecord(evidence_id="y", evidence_type=EVIDENCE_TYPE_DIAGNOSTIC, nature=NATURE_OBSERVATION, source="t", session_id="s", details={"raw_observation": {"_ref_evidence_id": "z", "_ref_field": "raw_observation"}}, admission_state=EvidenceAdmissionState.ACCEPTED)
        r3 = EvidenceRecord(evidence_id="z", evidence_type=EVIDENCE_TYPE_DIAGNOSTIC, nature=NATURE_OBSERVATION, source="t", session_id="s", details={"raw_observation": {"_ref_evidence_id": "x", "_ref_field": "raw_observation"}}, admission_state=EvidenceAdmissionState.ACCEPTED)
        with self.assertRaisesRegex(ValueError, "CYCLIC_EVIDENCE_REFERENCE"):
            resolve_evidence_reference({"_ref_evidence_id": "x", "_ref_field": "raw_observation"}, [r1, r2, r3], expected_session_id="s")

        # 5. Depth limit on deep nested payload
        deep: dict = {"leaf": 1}
        for _ in range(10):
            deep = {"child": deep}
        with self.assertRaisesRegex(ValueError, "MAX_REFERENCE_DEPTH_EXCEEDED"):
            resolve_nested_evidence_references(deep, led, expected_session_id="sess_x", max_depth=5)

    def test_07_real_engine_to_ledger_integration_recovery_and_report_consumer(self):
        """End-to-end engine -> RuntimeEvidenceRecord -> EvidenceAdapter -> EvidenceLedger -> JSON -> recovery -> report."""
        from extractor.expert_diagnostic_engine import ExpertDiagnosticEngine
        from extractor.target_adapter import LocalTargetAdapter

        eng = ExpertDiagnosticEngine()
        ad = LocalTargetAdapter()
        sess = eng.start_investigation(
            problem_statement="Process deadlocked / hung with multiple blocked threads",
            pid=os.getpid(),
            adapter=ad,
            default_check_budget=False,
        )
        sess = eng.continue_investigation(sess.investigation_id, adapter=ad)

        # Validate every reference in the live ledger produced by the real engine
        sess.ledger.validate_evidence_references()
        self.assertGreater(len(sess.ledger._records), 0)

        # Verify every derived record's references resolve cleanly via resolve_record_references()
        for rec in sess.ledger._records:
            reconstructed = sess.ledger.resolve_record_references(rec.evidence_id)
            self.assertEqual(reconstructed["evidence_id"], rec.evidence_id)
            self.assertEqual(reconstructed["source"], rec.source)
            self.assertEqual(reconstructed["observation"], rec.observation)
            # No unresolved _ref_evidence_id markers remain after consumer reconstruction
            self.assertNotIn("_ref_evidence_id", json.dumps(reconstructed, default=str))

        # JSON round-trip & report generation consumer check
        raw_json = sess.ledger.to_json(indent=None)
        parsed = json.loads(raw_json)
        self.assertEqual(parsed["record_count"], len(sess.ledger._records))
        report = sess.build_diagnostic_report()
        rep_dict = report.to_dict() if hasattr(report, "to_dict") else report
        self.assertIn("section_g_evidence_and_provenance", rep_dict)

if __name__ == "__main__":
    unittest.main()
