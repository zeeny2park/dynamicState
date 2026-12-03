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


if __name__ == "__main__":
    unittest.main()
