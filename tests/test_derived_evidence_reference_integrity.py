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
            "recipe_id": "RECIPE_POTENTIAL_DEADLOCK_PATTERNS",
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
            source="RECIPE_POTENTIAL_DEADLOCK_PATTERNS",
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
            source="RECIPE_POTENTIAL_DEADLOCK_PATTERNS",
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
            source="RECIPE_POTENTIAL_DEADLOCK_PATTERNS",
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
        """Real engine -> multi-fact recipe -> RuntimeEvidenceRecord -> EvidenceAdapter -> EvidenceLedger
        -> disk persistence -> destroy engine -> fresh engine recover_session() & from_dict() ->
        resolve_record_references() -> report/JSON consumer -> rejected-primary fail-closed."""
        import tempfile
        from extractor.diagnostic_recipes import RecipeEvaluationResult
        from extractor.expert_diagnostic_engine import ExpertDiagnosticEngine
        from extractor.target_adapter import LocalTargetAdapter

        large_obs = {
            "recipe_id": "RECIPE_POTENTIAL_DEADLOCK_PATTERNS",
            "deadlock_detected": True,
            "address": "0x55555555a010",
            "variable_name": "g_mutex_pair",
            "threads": [{"tid": 2000 + i, "name": f"w_{i}", "state": "S", "syscall": "futex"} for i in range(16)],
            "callstacks_info": {"status": "ANOMALIES_DETECTED", "threads_inspected": 16},
            "blocked_threads": [{"tid": 2001, "waiting_on": "m1"}, {"tid": 2002, "waiting_on": "m2"}],
            "k1": 1, "k2": 2, "k3": 3, "k4": 4, "k5": 5, "k6": 6,
        }

        with tempfile.TemporaryDirectory(prefix="ds_real_recov_") as td:
            eng1 = ExpertDiagnosticEngine(corpus_dir=td)
            ad1 = LocalTargetAdapter()
            sess1 = eng1.start_investigation(
                problem_statement="Process deadlocked / hung across worker threads",
                pid=os.getpid(),
                adapter=ad1,
                default_check_budget=False,
            )

            # Force ONE recipe (RECIPE_POTENTIAL_DEADLOCK_PATTERNS) to emit 3 distinct supporting facts
            # with a large observation through the REAL engine/adapter/ledger/persistence pipeline.
            orig_collect = sess1.evidence_provider.collect_for_recipe
            orig_eval_recipe = sess1.recipe_registry.get_recipe

            def multi_fact_collect(recipe, *a, **kw):
                res = orig_collect(recipe, *a, **kw)
                if getattr(recipe, "recipe_id", "") == "RECIPE_POTENTIAL_DEADLOCK_PATTERNS":
                    if isinstance(res, tuple) and len(res) >= 1 and isinstance(res[0], dict):
                        merged = dict(res[0])
                        merged.update(large_obs)
                        return (merged,) + res[1:]
                    if isinstance(res, dict):
                        merged = dict(res)
                        merged.update(large_obs)
                        return merged
                return res

            sess1.evidence_provider.collect_for_recipe = multi_fact_collect
            # Patch recipe evaluation on the engine's recipe_registry so 3 distinct supporting facts are admitted
            orig_eval = sess1.recipe_registry.evaluate_recipe
            def multi_fact_eval(recipe, obs, *a, **kw):
                if getattr(recipe, "recipe_id", "") == "RECIPE_POTENTIAL_DEADLOCK_PATTERNS":
                    return RecipeEvaluationResult(
                        recipe_id=recipe.recipe_id,
                        status="FAIL",
                        confidence=0.92,
                        confidence_basis="MULTI_THREAD_DEADLOCK_OBSERVED",
                        supporting_facts=[
                            "Thread w_1 (tid 2001) blocked on mutex m1",
                            "Thread w_2 (tid 2002) blocked on mutex m2",
                            "Thread w_3 (tid 2003) stalled waiting on futex",
                        ],
                        contradicting_facts=[],
                        details={"finding_category": "DEADLOCK_INDICATORS", "blocked_count": 3},
                    )
                return orig_eval(recipe, obs, *a, **kw)

            sess1.recipe_registry.evaluate_recipe = multi_fact_eval
            sess1 = eng1.continue_investigation(sess1.investigation_id, adapter=ad1)
            inv_id = sess1.investigation_id

            # 1. Prove that at least one real derived evidence record with _ref_evidence_id was generated
            lrbt_recs = [r for r in sess1.ledger._records if r.source == "RECIPE_POTENTIAL_DEADLOCK_PATTERNS"]
            self.assertGreaterEqual(len(lrbt_recs), 3, "Expected >=3 supporting records from real engine pipeline")
            derived_with_refs = [
                r for r in lrbt_recs
                if r.parent_evidence_ids and "_ref_evidence_id" in json.dumps(r.details, default=str)
            ]
            self.assertGreaterEqual(
                len(derived_with_refs),
                2,
                "Engine pipeline must generate real derived records with compact _ref_evidence_id markers",
            )
            primary_rec = lrbt_recs[0]
            for drec in derived_with_refs:
                self.assertIn(primary_rec.evidence_id, drec.parent_evidence_ids)
                self.assertNotEqual(drec.observation, primary_rec.observation)

            # 2. Destroy original engine/session and recover from disk in a brand-new engine instance
            del sess1
            del eng1
            eng2 = ExpertDiagnosticEngine(corpus_dir=td)
            recovered = eng2.recover_session(inv_id)
            self.assertIsNotNone(recovered, "recover_session() must reconstruct persisted session from disk")
            recovered.ledger.validate_evidence_references()

            # Also verify direct EvidenceLedger.from_dict() round-trip on recovered ledger
            ledger_roundtrip = EvidenceLedger.from_dict(recovered.ledger.to_dict())
            ledger_roundtrip.validate_evidence_references()

            # 3. Reconstruct every derived record and verify exact semantic parity with primary's full payload
            rec_primary = ledger_roundtrip.resolve_record_references(primary_rec.evidence_id)
            for drec in derived_with_refs:
                reconstructed = ledger_roundtrip.resolve_record_references(drec.evidence_id)
                self.assertEqual(reconstructed["evidence_id"], drec.evidence_id)
                self.assertEqual(reconstructed["observation"], drec.observation)
                self.assertEqual(
                    reconstructed["details"]["raw_observation"],
                    rec_primary["details"]["raw_observation"],
                )
                self.assertNotIn("_ref_evidence_id", json.dumps(reconstructed, default=str))

            # 4. Report & JSON export succeed cleanly on recovered session
            report = recovered.build_diagnostic_report()
            rep_dict = report.to_dict() if hasattr(report, "to_dict") else report
            self.assertIn("section_g_evidence_and_provenance", rep_dict)

            # 5. Inject rejected primary record -> consumer/report validation MUST fail closed
            target_in_rec = next(r for r in recovered.ledger._records if r.evidence_id == primary_rec.evidence_id)
            target_in_rec.admission_state = EvidenceAdmissionState.REJECTED
            with self.assertRaisesRegex(ValueError, "STALE_OR_UNADMITTED_EVIDENCE_REFERENCE"):
                recovered.ledger.validate_evidence_references()
            with self.assertRaisesRegex(ValueError, "STALE_OR_UNADMITTED_EVIDENCE_REFERENCE"):
                recovered.ledger.resolve_record_references(derived_with_refs[0].evidence_id)
            with self.assertRaisesRegex(
                ValueError, "(STALE_OR_UNADMITTED_EVIDENCE_REFERENCE|missing or unaccepted evidence)"
            ):
                recovered.build_diagnostic_report()

    def test_08_invalid_max_depth_malformed_legacy_schema_and_dict_key_alias_rejected(self):
        """Adversarial resolver checks: invalid max_depth, malformed legacy schema versions, dict key aliasing, wide/deep payloads."""
        rec_a = EvidenceRecord(
            evidence_id="ev_a",
            evidence_type=EVIDENCE_TYPE_DIAGNOSTIC,
            nature=NATURE_OBSERVATION,
            source="test",
            session_id="sess_z",
            schema_version="2.0",
            observation="a",
            details={"raw_observation": {"val": 1}},
            admission_state=EvidenceAdmissionState.ACCEPTED,
        )
        ref = {"_ref_evidence_id": "ev_a", "_ref_field": "raw_observation"}

        # 1. Invalid max_depth values rejected explicitly
        for bad_depth in (0, -5, True, False, "10", 2.5, None):
            with self.subTest(bad_depth=bad_depth):
                with self.assertRaisesRegex(ValueError, "INVALID_MAX_DEPTH"):
                    resolve_evidence_reference(ref, {"ev_a": rec_a}, expected_session_id="sess_z", max_depth=bad_depth)

        # 2. Malformed legacy schema versions ('1.abc', '1.0-forged', '0.evil') must NOT qualify as legacy
        for bad_sv in ("1.abc", "1.0-forged", "0.evil", "1.", "0.0"):
            with self.subTest(bad_sv=bad_sv):
                forged = {
                    "evidence_id": "ev_forged",
                    "session_id": None,
                    "schema_version": bad_sv,
                    "admission_state": None,
                    "details": {"raw_observation": {"x": 1}},
                }
                with self.assertRaisesRegex(ValueError, "CROSS_SESSION_EVIDENCE_REFERENCE"):
                    resolve_evidence_reference(
                        {"_ref_evidence_id": "ev_forged", "_ref_field": "raw_observation"},
                        {"ev_forged": forged},
                        expected_session_id="sess_z",
                        allow_legacy_missing_session=True,
                        allow_legacy_missing_admission=True,
                    )

        # 3. Dict-backed key/ID alias mismatch rejected
        with self.assertRaisesRegex(ValueError, "DUPLICATE_EVIDENCE_REFERENCE_TARGET"):
            resolve_evidence_reference(
                {"_ref_evidence_id": "alias_key", "_ref_field": "raw_observation"},
                {"alias_key": rec_a},
                expected_session_id="sess_z",
            )

        # 4. Wide payload (1,000 keys) resolves cleanly without RecursionError
        wide = {f"k_{i}": (ref if i == 999 else i) for i in range(1000)}
        resolved_wide = resolve_nested_evidence_references(wide, {"ev_a": rec_a}, expected_session_id="sess_z")
        self.assertEqual(resolved_wide["k_999"], {"val": 1})

    def test_09_mcp_report_json_and_followup_consumers_after_fresh_recovery(self):
        """Priority 3: End-to-end MCP, report, JSON, and follow-up consumer checks after fresh recovery."""
        import tempfile
        import scripts.mcp_server as mcp_server
        from extractor.diagnostic_recipes import RecipeEvaluationResult
        from extractor.expert_diagnostic_engine import ExpertDiagnosticEngine
        from extractor.target_adapter import LocalTargetAdapter

        large_obs = {
            "threads": [{"tid": 3000 + i, "stack": [f"f_{i}_{j}" for j in range(8)]} for i in range(50)],
            "snapshot_tag": "mcp_consumer_parity_check",
        }
        with tempfile.TemporaryDirectory(prefix="ds_mcp_cons_") as td:
            eng1 = ExpertDiagnosticEngine(corpus_dir=td)
            ad1 = LocalTargetAdapter()
            sess1 = eng1.start_investigation(
                problem_statement="Process deadlocked / hung across worker threads",
                pid=os.getpid(),
                adapter=ad1,
                default_check_budget=False,
            )
            orig_collect = sess1.evidence_provider.collect_for_recipe
            def multi_collect(recipe, *a, **kw):
                res = orig_collect(recipe, *a, **kw)
                if getattr(recipe, "recipe_id", "") == "RECIPE_POTENTIAL_DEADLOCK_PATTERNS":
                    if isinstance(res, tuple) and len(res) >= 1 and isinstance(res[0], dict):
                        m = dict(res[0]); m.update(large_obs)
                        return (m,) + res[1:]
                return res
            sess1.evidence_provider.collect_for_recipe = multi_collect

            orig_eval = sess1.recipe_registry.evaluate_recipe
            def multi_eval(recipe, obs, *a, **kw):
                if getattr(recipe, "recipe_id", "") == "RECIPE_POTENTIAL_DEADLOCK_PATTERNS":
                    return RecipeEvaluationResult(
                        recipe_id=recipe.recipe_id,
                        status="FAIL",
                        confidence=0.92,
                        confidence_basis="DEADLOCK_CYCLE_VERIFIED",
                        supporting_facts=[
                            "Thread alpha (tid 3001) blocked on g_mtx_a",
                            "Thread beta (tid 3002) blocked on g_mtx_b",
                            "Thread gamma (tid 3003) waiting on gate",
                        ],
                        contradicting_facts=[],
                        details={"finding_category": "DEADLOCK_INDICATORS", "blocked_count": 3},
                    )
                return orig_eval(recipe, obs, *a, **kw)
            sess1.recipe_registry.evaluate_recipe = multi_eval
            sess1 = eng1.continue_investigation(sess1.investigation_id, adapter=ad1)
            inv_id = sess1.investigation_id
            primary_id = next(
                r.evidence_id for r in sess1.ledger._records
                if r.source == "RECIPE_POTENTIAL_DEADLOCK_PATTERNS" and not r.parent_evidence_ids
            )
            hyp_id = sess1.active_hypotheses[0].hypothesis_id if sess1.active_hypotheses else None
            self.assertIsNotNone(hyp_id)

            # Destroy engine and bind a fresh recovered engine to MCP runtime
            del sess1, eng1
            eng2 = ExpertDiagnosticEngine(corpus_dir=td)
            rec = eng2.recover_session(inv_id)
            self.assertIsNotNone(rec)

            orig_rt_eng = mcp_server.runtime.expert_diagnostic_engine
            mcp_server.runtime.expert_diagnostic_engine = eng2
            try:
                # 1. MCP JSON report, Markdown report, conclusion, hypothesis evidence, inspect
                rep_json_out = json.loads(mcp_server.runtime_get_investigation_report(inv_id, format="json"))
                rep_md_out = json.loads(mcp_server.runtime_get_investigation_report(inv_id, format="markdown"))
                concl_out = json.loads(mcp_server.runtime_get_investigation_conclusion(inv_id))
                hyp_out = json.loads(mcp_server.runtime_get_hypothesis_evidence(inv_id, hyp_id))
                insp_out = json.loads(mcp_server.runtime_inspect_investigation(inv_id))

                self.assertTrue(rep_json_out["success"])
                self.assertTrue(rep_md_out["success"])
                self.assertTrue(concl_out["success"])
                self.assertTrue(hyp_out["success"])
                self.assertTrue(insp_out["success"])

                # No unresolved _ref_evidence_id markers leaked into user-facing markdown or report observations
                self.assertNotIn("_ref_evidence_id", str(rep_md_out["report"]))
                for ev in rep_json_out["report"]["section_g_evidence_and_provenance"].get("evidence_entries") or rep_json_out["report"]["section_g_evidence_and_provenance"].get("evidence_items") or []:
                    self.assertNotIn("_ref_evidence_id", str(ev.get("observation", "")))
                self.assertNotIn("_ref_evidence_id", json.dumps(hyp_out.get("supporting_evidence", [])))

                # Report and MCP conclusion agree on verdict/sufficiency
                self.assertEqual(
                    rep_json_out["report"]["section_a_executive_summary"]["overall_result"],
                    concl_out["conclusion"]["overall_verdict"],
                )

                # Follow-up continue_investigation after recovery succeeds cleanly
                followup_sess = eng2.continue_investigation(inv_id, adapter=LocalTargetAdapter())
                followup_sess.ledger.validate_evidence_references()

                # 2. Mutate primary parent record to REJECTED -> ALL MCP consumers MUST fail closed!
                primary_rec = next(r for r in followup_sess.ledger._records if r.evidence_id == primary_id)
                primary_rec.admission_state = EvidenceAdmissionState.REJECTED

                rep_fail = json.loads(mcp_server.runtime_get_investigation_report(inv_id, format="json"))
                concl_fail = json.loads(mcp_server.runtime_get_investigation_conclusion(inv_id))
                hyp_fail = json.loads(mcp_server.runtime_get_hypothesis_evidence(inv_id, hyp_id))

                self.assertFalse(rep_fail["success"], "MCP report must fail closed on REJECTED parent evidence")
                self.assertFalse(concl_fail["success"], "MCP conclusion must fail closed on REJECTED parent evidence")
                self.assertFalse(hyp_fail["success"], "MCP hypothesis evidence must fail closed on REJECTED parent evidence")
                self.assertIn("STALE_OR_UNADMITTED_EVIDENCE_REFERENCE", concl_fail.get("error", ""))
                self.assertIn("STALE_OR_UNADMITTED_EVIDENCE_REFERENCE", hyp_fail.get("error", ""))
            finally:
                mcp_server.runtime.expert_diagnostic_engine = orig_rt_eng

    def test_10_competing_hypotheses_section_f_and_verify_hypothesis_parity_after_recovery(self):
        """P1: Active, rejected, and competing hypotheses return equivalent resolved evidence before/after recovery with zero marker leaks."""
        import tempfile
        from extractor.diagnostic_recipes import RecipeEvaluationResult
        from extractor.expert_diagnostic_engine import ExpertDiagnosticEngine
        from extractor.target_adapter import LocalTargetAdapter

        large_obs = {
            "threads": [{"tid": 4000 + i, "stack": [f"frame_{i}_{j}" for j in range(10)]} for i in range(60)],
            "marker_tag": "competing_hyp_section_f_parity",
        }
        with tempfile.TemporaryDirectory(prefix="ds_comp_f_") as td:
            eng1 = ExpertDiagnosticEngine(corpus_dir=td)
            ad1 = LocalTargetAdapter()
            sess1 = eng1.start_investigation(
                problem_statement="Process deadlocked / hung across worker threads",
                pid=os.getpid(),
                adapter=ad1,
                default_check_budget=False,
            )
            orig_collect = sess1.evidence_provider.collect_for_recipe
            def multi_collect(recipe, *a, **kw):
                res = orig_collect(recipe, *a, **kw)
                if getattr(recipe, "recipe_id", "") == "RECIPE_POTENTIAL_DEADLOCK_PATTERNS":
                    if isinstance(res, tuple) and len(res) >= 1 and isinstance(res[0], dict):
                        m = dict(res[0]); m.update(large_obs)
                        return (m,) + res[1:]
                return res
            sess1.evidence_provider.collect_for_recipe = multi_collect

            orig_eval = sess1.recipe_registry.evaluate_recipe
            def multi_eval(recipe, obs, *a, **kw):
                if getattr(recipe, "recipe_id", "") == "RECIPE_POTENTIAL_DEADLOCK_PATTERNS":
                    return RecipeEvaluationResult(
                        recipe_id=recipe.recipe_id,
                        status="FAIL",
                        confidence=0.92,
                        confidence_basis="DEADLOCK_CYCLE_VERIFIED",
                        supporting_facts=[
                            "Thread alpha (tid 4001) blocked on mtx_1",
                            "Thread beta (tid 4002) blocked on mtx_2",
                        ],
                        contradicting_facts=[],
                        details={"finding_category": "DEADLOCK_INDICATORS", "blocked_count": 2},
                    )
                return orig_eval(recipe, obs, *a, **kw)
            sess1.recipe_registry.evaluate_recipe = multi_eval
            sess1 = eng1.continue_investigation(sess1.investigation_id, adapter=ad1)
            inv_id = sess1.investigation_id

            # Snapshot pre-recovery outputs for active, rejected, competing hypotheses and Section F/G
            all_h_ids = [h.hypothesis_id for h in (sess1.active_hypotheses + sess1.rejected_hypotheses)]
            comp_ids = [ch.hypothesis_id for ch in sess1.competing_hypotheses]
            self.assertTrue(all_h_ids, "Expected active/rejected hypotheses")
            self.assertTrue(comp_ids, "Expected competing hypotheses")

            pre_ghe = {hid: sess1.get_hypothesis_evidence(hid) for hid in (all_h_ids[:2] + comp_ids[:2])}
            pre_vf = {cid: sess1.verify_hypothesis(cid) for cid in comp_ids[:2]}
            pre_rep = sess1.build_diagnostic_report().to_dict()
            # Assert ZERO raw _ref_evidence_id markers anywhere in report JSON (Section E, F, G)
            self.assertNotIn("_ref_evidence_id", json.dumps(pre_rep, default=str))
            self.assertNotIn("_ref_evidence_id", json.dumps(pre_ghe, default=str))
            self.assertNotIn("_ref_evidence_id", json.dumps(pre_vf, default=str))

            # Destroy engine and recover in a brand-new engine
            primary_id = next(
                r.evidence_id for r in sess1.ledger._records
                if r.source == "RECIPE_POTENTIAL_DEADLOCK_PATTERNS" and not r.parent_evidence_ids
            )
            del sess1, eng1
            eng2 = ExpertDiagnosticEngine(corpus_dir=td)
            rec = eng2.recover_session(inv_id)
            self.assertIsNotNone(rec)

            post_ghe = {hid: rec.get_hypothesis_evidence(hid) for hid in (all_h_ids[:2] + comp_ids[:2])}
            post_vf = {cid: rec.verify_hypothesis(cid) for cid in comp_ids[:2]}
            post_rep = rec.build_diagnostic_report().to_dict()

            self.assertNotIn("_ref_evidence_id", json.dumps(post_rep, default=str))
            self.assertNotIn("_ref_evidence_id", json.dumps(post_ghe, default=str))
            self.assertNotIn("_ref_evidence_id", json.dumps(post_vf, default=str))

            # Verify pre/post recovery parity on hypothesis statuses and supporting evidence IDs
            for hid in pre_ghe:
                self.assertEqual(pre_ghe[hid].get("status"), post_ghe[hid].get("status"))
                self.assertEqual(
                    pre_ghe[hid].get("supporting_evidence_ids"),
                    post_ghe[hid].get("supporting_evidence_ids"),
                )
            for cid in pre_vf:
                self.assertEqual(pre_vf[cid].get("status"), post_vf[cid].get("status"))

            # Mutating primary record to REJECTED must fail closed in verify_hypothesis & get_hypothesis_evidence (competing)
            prim = next(r for r in rec.ledger._records if r.evidence_id == primary_id)
            prim.admission_state = EvidenceAdmissionState.REJECTED
            with self.assertRaisesRegex(ValueError, "STALE_OR_UNADMITTED_EVIDENCE_REFERENCE"):
                rec.get_hypothesis_evidence(comp_ids[0])
            with self.assertRaisesRegex(ValueError, "STALE_OR_UNADMITTED_EVIDENCE_REFERENCE"):
                rec.verify_hypothesis(comp_ids[0])

    def test_11_mcp_active_rejected_competing_and_compare_hypotheses_parity_and_fail_closed(self):
        """P1: End-to-end MCP tool parity (active, rejected, competing, compare_hypotheses) before/after recovery and fail-closed on REJECTED parent."""
        import tempfile
        import scripts.mcp_server as mcp_server
        from extractor.diagnostic_recipes import RecipeEvaluationResult
        from extractor.expert_diagnostic_engine import ExpertDiagnosticEngine
        from extractor.target_adapter import LocalTargetAdapter

        large_obs = {
            "threads": [{"tid": 5000 + i, "stack": [f"mcp_f_{i}_{j}" for j in range(8)]} for i in range(50)],
            "tag": "mcp_full_hypothesis_parity",
        }
        with tempfile.TemporaryDirectory(prefix="ds_mcp_hyp_") as td:
            eng1 = ExpertDiagnosticEngine(corpus_dir=td)
            ad1 = LocalTargetAdapter()
            sess1 = eng1.start_investigation(
                problem_statement="Process deadlocked / hung across worker threads",
                pid=os.getpid(),
                adapter=ad1,
                default_check_budget=False,
            )
            orig_collect = sess1.evidence_provider.collect_for_recipe
            def multi_collect(recipe, *a, **kw):
                res = orig_collect(recipe, *a, **kw)
                if getattr(recipe, "recipe_id", "") == "RECIPE_POTENTIAL_DEADLOCK_PATTERNS":
                    if isinstance(res, tuple) and len(res) >= 1 and isinstance(res[0], dict):
                        m = dict(res[0]); m.update(large_obs)
                        return (m,) + res[1:]
                return res
            sess1.evidence_provider.collect_for_recipe = multi_collect

            orig_eval = sess1.recipe_registry.evaluate_recipe
            def multi_eval(recipe, obs, *a, **kw):
                if getattr(recipe, "recipe_id", "") == "RECIPE_POTENTIAL_DEADLOCK_PATTERNS":
                    return RecipeEvaluationResult(
                        recipe_id=recipe.recipe_id,
                        status="FAIL",
                        confidence=0.92,
                        confidence_basis="DEADLOCK_CYCLE_VERIFIED",
                        supporting_facts=[
                            "Thread alpha (tid 5001) blocked on m_a",
                            "Thread beta (tid 5002) blocked on m_b",
                        ],
                        contradicting_facts=[],
                        details={"finding_category": "DEADLOCK_INDICATORS", "blocked_count": 2},
                    )
                return orig_eval(recipe, obs, *a, **kw)
            sess1.recipe_registry.evaluate_recipe = multi_eval
            sess1 = eng1.continue_investigation(sess1.investigation_id, adapter=ad1)
            inv_id = sess1.investigation_id

            active_id = sess1.active_hypotheses[0].hypothesis_id
            rejected_id = sess1.rejected_hypotheses[0].hypothesis_id if sess1.rejected_hypotheses else None
            comp_id = sess1.competing_hypotheses[0].hypothesis_id
            primary_id = next(
                r.evidence_id for r in sess1.ledger._records
                if r.source == "RECIPE_POTENTIAL_DEADLOCK_PATTERNS" and not r.parent_evidence_ids
            )

            orig_rt = mcp_server.runtime.expert_diagnostic_engine
            try:
                # 1. Query through actual MCP tools BEFORE recovery
                mcp_server.runtime.expert_diagnostic_engine = eng1
                pre_active = json.loads(mcp_server.runtime_get_hypothesis_evidence(inv_id, active_id))
                pre_comp = json.loads(mcp_server.runtime_get_hypothesis_evidence(inv_id, comp_id))
                pre_rej = json.loads(mcp_server.runtime_get_hypothesis_evidence(inv_id, rejected_id)) if rejected_id else None
                pre_cmp_act = json.loads(mcp_server.runtime_compare_hypotheses(inv_id, [active_id] + ([rejected_id] if rejected_id else [])))
                pre_cmp_comp = json.loads(mcp_server.runtime_compare_hypotheses(inv_id, [comp_id]))

                for obj in (pre_active, pre_comp, pre_cmp_act, pre_cmp_comp):
                    self.assertTrue(obj["success"])
                    self.assertNotIn("_ref_evidence_id", json.dumps(obj))

                # 2. Destroy engine and recover in a brand-new engine, then re-query through MCP tools
                del sess1, eng1
                eng2 = ExpertDiagnosticEngine(corpus_dir=td)
                rec = eng2.recover_session(inv_id)
                self.assertIsNotNone(rec)
                mcp_server.runtime.expert_diagnostic_engine = eng2

                post_active = json.loads(mcp_server.runtime_get_hypothesis_evidence(inv_id, active_id))
                post_comp = json.loads(mcp_server.runtime_get_hypothesis_evidence(inv_id, comp_id))
                post_rej = json.loads(mcp_server.runtime_get_hypothesis_evidence(inv_id, rejected_id)) if rejected_id else None
                post_cmp_act = json.loads(mcp_server.runtime_compare_hypotheses(inv_id, [active_id] + ([rejected_id] if rejected_id else [])))
                post_cmp_comp = json.loads(mcp_server.runtime_compare_hypotheses(inv_id, [comp_id]))

                for obj in (post_active, post_comp, post_cmp_act, post_cmp_comp):
                    self.assertTrue(obj["success"])
                    self.assertNotIn("_ref_evidence_id", json.dumps(obj))

                # Exact pre vs post recovery parity across active, rejected, competing, and compare
                for pre_o, post_o in ((pre_active, post_active), (pre_comp, post_comp)):
                    self.assertEqual(pre_o["status"], post_o["status"])
                    self.assertEqual(pre_o["confidence"], post_o["confidence"])
                    self.assertEqual(pre_o["supporting_evidence_ids"], post_o["supporting_evidence_ids"])
                    self.assertEqual(pre_o["contradicting_evidence_ids"], post_o["contradicting_evidence_ids"])
                if pre_rej and post_rej:
                    self.assertEqual(pre_rej["status"], post_rej["status"])
                    self.assertNotIn("_ref_evidence_id", json.dumps(post_rej))
                self.assertEqual(pre_cmp_act["compared_count"], post_cmp_act["compared_count"])
                self.assertEqual(pre_cmp_comp["compared_count"], post_cmp_comp["compared_count"])

                # 3. Mutate primary parent evidence to REJECTED -> ALL MCP hypothesis & compare tools MUST fail closed!
                prim = next(r for r in rec.ledger._records if r.evidence_id == primary_id)
                prim.admission_state = EvidenceAdmissionState.REJECTED

                for fail_call in (
                    mcp_server.runtime_get_hypothesis_evidence(inv_id, active_id),
                    mcp_server.runtime_get_hypothesis_evidence(inv_id, comp_id),
                    mcp_server.runtime_compare_hypotheses(inv_id, [active_id]),
                    mcp_server.runtime_compare_hypotheses(inv_id, [comp_id]),
                    mcp_server.runtime_get_investigation_conclusion(inv_id),
                    mcp_server.runtime_get_investigation_report(inv_id, format="json"),
                ):
                    parsed = json.loads(fail_call)
                    self.assertFalse(parsed["success"], f"MCP consumer failed to reject REJECTED parent: {parsed}")
            finally:
                mcp_server.runtime.expert_diagnostic_engine = orig_rt

    def test_12_mcp_full_semantic_parity_ranked_hypotheses_rationale_and_rejected_fail_closed(self):
        """P1: Compare full ranked hypotheses, evidence, verification_results, decision_trace, and rationale pre/post recovery, plus explicit rejected-hypothesis fail-closed."""
        import tempfile
        import scripts.mcp_server as mcp_server
        from extractor.diagnostic_recipes import RecipeEvaluationResult
        from extractor.expert_diagnostic_engine import ExpertDiagnosticEngine
        from extractor.target_adapter import LocalTargetAdapter

        large_obs = {
            "threads": [{"tid": 6000 + i, "stack": [f"sem_f_{i}_{j}" for j in range(6)]} for i in range(40)],
            "tag": "mcp_full_semantic_parity",
        }
        with tempfile.TemporaryDirectory(prefix="ds_mcp_sem_") as td:
            eng1 = ExpertDiagnosticEngine(corpus_dir=td)
            ad1 = LocalTargetAdapter()
            sess1 = eng1.start_investigation(
                problem_statement="Process deadlocked / hung across worker threads",
                pid=os.getpid(),
                adapter=ad1,
                default_check_budget=False,
            )
            orig_collect = sess1.evidence_provider.collect_for_recipe
            def multi_collect(recipe, *a, **kw):
                res = orig_collect(recipe, *a, **kw)
                if getattr(recipe, "recipe_id", "") == "RECIPE_POTENTIAL_DEADLOCK_PATTERNS":
                    if isinstance(res, tuple) and len(res) >= 1 and isinstance(res[0], dict):
                        m = dict(res[0]); m.update(large_obs)
                        return (m,) + res[1:]
                return res
            sess1.evidence_provider.collect_for_recipe = multi_collect

            orig_eval = sess1.recipe_registry.evaluate_recipe
            def multi_eval(recipe, obs, *a, **kw):
                if getattr(recipe, "recipe_id", "") == "RECIPE_POTENTIAL_DEADLOCK_PATTERNS":
                    return RecipeEvaluationResult(
                        recipe_id=recipe.recipe_id,
                        status="FAIL",
                        confidence=0.92,
                        confidence_basis="DEADLOCK_CYCLE_VERIFIED",
                        supporting_facts=[
                            "Thread alpha (tid 6001) blocked on mtx_x",
                            "Thread beta (tid 6002) blocked on mtx_y",
                        ],
                        contradicting_facts=[],
                        details={"finding_category": "DEADLOCK_INDICATORS", "blocked_count": 2},
                    )
                return orig_eval(recipe, obs, *a, **kw)
            sess1.recipe_registry.evaluate_recipe = multi_eval
            sess1 = eng1.continue_investigation(sess1.investigation_id, adapter=ad1)
            inv_id = sess1.investigation_id

            active_id = sess1.active_hypotheses[0].hypothesis_id
            rejected_id = sess1.rejected_hypotheses[0].hypothesis_id if sess1.rejected_hypotheses else None
            comp_ids = [ch.hypothesis_id for ch in sess1.competing_hypotheses[:2]]
            primary_id = next(
                r.evidence_id for r in sess1.ledger._records
                if r.source == "RECIPE_POTENTIAL_DEADLOCK_PATTERNS" and not r.parent_evidence_ids
            )

            orig_rt = mcp_server.runtime.expert_diagnostic_engine
            try:
                mcp_server.runtime.expert_diagnostic_engine = eng1
                pre_cmp_comp = json.loads(mcp_server.runtime_compare_hypotheses(inv_id, comp_ids))
                pre_cmp_act = json.loads(mcp_server.runtime_compare_hypotheses(inv_id, [active_id] + ([rejected_id] if rejected_id else [])))
                pre_comp_ev = json.loads(mcp_server.runtime_get_hypothesis_evidence(inv_id, comp_ids[0]))
                pre_rej_ev = json.loads(mcp_server.runtime_get_hypothesis_evidence(inv_id, rejected_id)) if rejected_id else None
                pre_concl = json.loads(mcp_server.runtime_get_investigation_conclusion(inv_id))

                self.assertTrue(pre_cmp_comp["success"])
                self.assertTrue(pre_cmp_act["success"])
                self.assertTrue(pre_comp_ev["success"])
                if pre_rej_ev is not None:
                    self.assertTrue(pre_rej_ev["success"], "Rejected hypothesis MCP call must succeed while ledger is valid")

                del sess1, eng1
                eng2 = ExpertDiagnosticEngine(corpus_dir=td)
                rec = eng2.recover_session(inv_id)
                self.assertIsNotNone(rec)
                mcp_server.runtime.expert_diagnostic_engine = eng2

                post_cmp_comp = json.loads(mcp_server.runtime_compare_hypotheses(inv_id, comp_ids))
                post_cmp_act = json.loads(mcp_server.runtime_compare_hypotheses(inv_id, [active_id] + ([rejected_id] if rejected_id else [])))
                post_comp_ev = json.loads(mcp_server.runtime_get_hypothesis_evidence(inv_id, comp_ids[0]))
                post_rej_ev = json.loads(mcp_server.runtime_get_hypothesis_evidence(inv_id, rejected_id)) if rejected_id else None
                post_concl = json.loads(mcp_server.runtime_get_investigation_conclusion(inv_id))

                # Full semantic parity beyond compared_count: ranked hypotheses, rationale, evidence, verification_results, decision_trace
                self.assertEqual(pre_cmp_comp.get("leading_hypothesis_id"), post_cmp_comp.get("leading_hypothesis_id"))
                self.assertEqual(pre_cmp_comp.get("discrimination_rationale"), post_cmp_comp.get("discrimination_rationale"))
                self.assertEqual(pre_cmp_comp.get("hypotheses"), post_cmp_comp.get("hypotheses"))
                self.assertEqual(pre_cmp_act.get("hypotheses"), post_cmp_act.get("hypotheses"))
                self.assertEqual(pre_comp_ev.get("decision_trace"), post_comp_ev.get("decision_trace"))
                self.assertEqual(pre_comp_ev.get("supporting_evidence"), post_comp_ev.get("supporting_evidence"))
                self.assertEqual(pre_comp_ev.get("contradicting_evidence"), post_comp_ev.get("contradicting_evidence"))
                if pre_rej_ev is not None and post_rej_ev is not None:
                    self.assertTrue(post_rej_ev["success"])
                    self.assertEqual(pre_rej_ev.get("status"), post_rej_ev.get("status"))
                    self.assertEqual(pre_rej_ev.get("supporting_evidence_ids"), post_rej_ev.get("supporting_evidence_ids"))
                    self.assertEqual(pre_rej_ev.get("contradicting_evidence_ids"), post_rej_ev.get("contradicting_evidence_ids"))
                    self.assertEqual(pre_rej_ev.get("verification_results"), post_rej_ev.get("verification_results"))

                # Full conclusion pre/post semantic parity
                self.assertTrue(pre_concl["success"])
                self.assertTrue(post_concl["success"])
                self.assertEqual(pre_concl.get("conclusion"), post_concl.get("conclusion"))

                for payload in (post_cmp_comp, post_cmp_act, post_comp_ev, post_rej_ev, post_concl):
                    if payload is not None:
                        self.assertNotIn("_ref_evidence_id", json.dumps(payload))

                # Mutate primary parent evidence to REJECTED -> rejected-hypothesis MCP call and all other consumers MUST fail closed!
                prim = next(r for r in rec.ledger._records if r.evidence_id == primary_id)
                prim.admission_state = EvidenceAdmissionState.REJECTED
                if rejected_id:
                    fail_rej = json.loads(mcp_server.runtime_get_hypothesis_evidence(inv_id, rejected_id))
                    self.assertFalse(fail_rej["success"], "Rejected hypothesis MCP call must fail closed when parent is REJECTED")
                fail_cmp = json.loads(mcp_server.runtime_compare_hypotheses(inv_id, comp_ids))
                self.assertFalse(fail_cmp["success"])
                fail_concl = json.loads(mcp_server.runtime_get_investigation_conclusion(inv_id))
                self.assertFalse(fail_concl["success"], "Conclusion MCP call must fail closed when parent is REJECTED")
            finally:
                mcp_server.runtime.expert_diagnostic_engine = orig_rt

if __name__ == "__main__":
    unittest.main()
