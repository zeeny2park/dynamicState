import collections
import json
import os
import sys
import unittest
from typing import Any

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from extractor.evidence_adapter import (
    VOLATILE_PAYLOAD_KEYS,
    compute_payload_digest,
    strip_volatile_fields,
)
from extractor.evidence_ledger import (
    EVIDENCE_TYPE_DIAGNOSTIC,
    NATURE_OBSERVATION,
    SENSITIVE_SECRET_FIELD_NAMES,
    EvidenceLedger,
    EvidenceRecord,
    strip_sensitive_session_secrets,
)


def _reference_strip_secrets(obj: Any) -> Any:
    """Exact pre-optimization reference implementation of strip_sensitive_session_secrets."""
    if isinstance(obj, dict):
        cleaned = {}
        for k, v in obj.items():
            if isinstance(k, str) and k.strip().lower() in SENSITIVE_SECRET_FIELD_NAMES:
                continue
            cleaned[k] = _reference_strip_secrets(v)
        return cleaned
    elif isinstance(obj, list):
        return [_reference_strip_secrets(elem) for elem in obj]
    elif isinstance(obj, tuple):
        return tuple(_reference_strip_secrets(elem) for elem in obj)
    return obj


def _reference_strip_volatile(data: Any) -> Any:
    """Exact pre-optimization reference implementation of strip_volatile_fields."""
    if isinstance(data, dict):
        return {
            str(k): _reference_strip_volatile(v)
            for k, v in sorted(data.items(), key=lambda x: str(x[0]))
            if str(k) not in VOLATILE_PAYLOAD_KEYS
        }
    if isinstance(data, (list, tuple)):
        return [_reference_strip_volatile(x) for x in data]
    return data


class _SubDict(dict):
    pass


class _SubList(list):
    pass


class _SubTuple(tuple):
    pass


class _SubStr(str):
    pass


class _FakeReceipt:
    def to_dict(self):
        return {
            "receipt_id": "rcpt_001",
            "receipt_signature": "sig_valid_keep",
            "token_sig": "tsig_keep",
            "token": "LEAKED_RECEIPT_TOKEN",
            "nested": {"  Bearer_Token\t": "LEAKED_BEARER", "shared_secret_id": "kid_keep"},
        }


class TestEvidenceLedgerSerializationDifferential(unittest.TestCase):
    def test_01_differential_strip_secrets_nested_casing_whitespace_subclasses_malformed(self):
        """Optimized strip_sensitive_session_secrets must match reference output across all edge cases."""
        cases = [
            # Nested dict/list/tuple with mixed secret casing & whitespace padding
            {
                "session_secret": "s1",
                "Session_Secret": "s2",
                "  CAPABILITY_KEY  ": "s3",
                "\tbearer_token\n": "s4",
                "Raw_Token": "s5",
                "auth_token": "s6",
                "token": "s7",
                "token_sig": "keep_sig",
                "receipt_signature": "keep_rsig",
                "shared_secret_id": "keep_kid",
                "secret_sauce": "keep_sauce",
                "nested_list": [
                    1,
                    "plain",
                    None,
                    True,
                    {"SECRET_KEY": "drop", "ok": 42},
                    ("tuple_elem", {"  token ": "drop", "keep": "yes"}),
                ],
                "nested_tuple": ({"_capability_key": "drop", "v": [1, 2, 3]}, 99),
            },
            # Subclasses: OrderedDict, _SubDict, _SubList, _SubTuple, _SubStr
            _SubDict(
                [
                    (_SubStr("  Session_Secret "), "drop_sub"),
                    (_SubStr("token_sig"), "keep_sub_sig"),
                    (
                        "od",
                        collections.OrderedDict(
                            [
                                ("raw_capability_key", "drop_od"),
                                ("items", _SubList([_SubTuple(({"AUTH_TOKEN": "drop_tup", "x": 1},))])),
                            ]
                        ),
                    ),
                ]
            ),
            # Malformed / non-string keys and scalar inputs
            {123: "int_key", (1, 2): {"token": "drop_under_tuple_key", "ok": True}, None: "none_key"},
            None,
            42,
            3.14,
            "raw_string",
            [],
            (),
            {},
        ]

        for idx, sample in enumerate(cases):
            with self.subTest(case=idx):
                expected = _reference_strip_secrets(sample)
                actual = strip_sensitive_session_secrets(sample)
                self.assertEqual(actual, expected)
                # Confirm no secret values survive anywhere in JSON form
                dumped = repr(actual)
                for forbidden in ("drop_sub", "drop_od", "drop_tup", "drop_under_tuple_key", "s1", "s2", "s3", "s4", "s5", "s6", "s7"):
                    self.assertNotIn(forbidden, dumped)

        # Confirm legitimate fields survived in case 0
        res0 = strip_sensitive_session_secrets(cases[0])
        self.assertEqual(res0["token_sig"], "keep_sig")
        self.assertEqual(res0["receipt_signature"], "keep_rsig")
        self.assertEqual(res0["shared_secret_id"], "keep_kid")
        self.assertEqual(res0["secret_sauce"], "keep_sauce")

    def test_02_differential_strip_volatile_fields_and_semantic_hash(self):
        """Optimized strip_volatile_fields and compute_payload_digest must match reference semantics identically."""
        payload = _SubDict(
            {
                "timestamp": "2026-12-03T00:00:00Z",
                "elapsed_ms": 123.4,
                "wall_clock_elapsed_ms": 456.7,
                "stable_metric": 99,
                "nested": _SubList(
                    [
                        1,
                        "abc",
                        {"latency_us": 55, "value": "keep"},
                        _SubTuple(({"observation_latency_us": 77, "k": [1, 2, 3]},)),
                    ]
                ),
                10: "non_str_key",
            }
        )
        self.assertEqual(strip_volatile_fields(payload), _reference_strip_volatile(payload))
        d1, s1 = compute_payload_digest(payload)
        payload_mutated_volatile = dict(payload, elapsed_ms=9999.9, timestamp="2099-01-01T00:00:00Z")
        d2, s2 = compute_payload_digest(payload_mutated_volatile)
        self.assertEqual(d1, d2)
        self.assertEqual(s1, s2)

    def test_03_evidence_record_and_ledger_to_dict_strips_all_fields_including_tuple_and_optional_metadata(self):
        """Secrets in observation tuple, live_capture_receipt.to_dict(), target_identity, and metadata must be stripped."""
        ledger = EvidenceLedger(session_id="sess_diff_01")
        ledger.target_identity = {
            "pid": 1234,
            "  SESSION_SECRET ": "LEAK_LEDGER_TI",
            "shared_secret_id": "keep_ledger_kid",
        }
        rec = EvidenceRecord(
            evidence_id="ev_diff_001",
            evidence_type=EVIDENCE_TYPE_DIAGNOSTIC,
            nature=NATURE_OBSERVATION,
            source="unit_test",
            observation=({"token": "LEAK_TUPLE_OBS", "ok": "keep_obs"}, "scalar_elem"),
            provenance={
                "capability_key": "LEAK_PROV",
                "token_sig": "keep_prov_sig",
                "live_capture_receipt": _FakeReceipt(),
            },
            details={
                "  Auth_Token\t": "LEAK_DET",
                "receipt_signature": "keep_det_sig",
                "live_capture_receipt": _FakeReceipt(),
            },
            target_identity={"pid": 1234, "Bearer_Token": "LEAK_REC_TI"},
            capture_quality={"raw_token": "LEAK_CQ", "quality": "EXACT"},
            uncertainty={"secret_key": "LEAK_UNC", "level": "LOW"},
        )
        ledger._records.append(rec)

        serialized = ledger.to_dict()
        # Differential check: applying reference full-tree strip again must produce IDENTICAL output
        self.assertEqual(serialized, _reference_strip_secrets(serialized))

        dumped = ledger.to_json(indent=None)
        for leaked in (
            "LEAK_LEDGER_TI",
            "LEAK_TUPLE_OBS",
            "LEAK_PROV",
            "LEAK_DET",
            "LEAK_REC_TI",
            "LEAK_CQ",
            "LEAK_UNC",
            "LEAKED_RECEIPT_TOKEN",
            "LEAKED_BEARER",
        ):
            self.assertNotIn(leaked, dumped)

        # Legitimate fields preserved
        for kept in ("keep_ledger_kid", "keep_obs", "keep_prov_sig", "keep_det_sig", "sig_valid_keep", "tsig_keep", "kid_keep"):
            self.assertIn(kept, dumped)

        # JSON round-trip recovers record cleanly
        parsed = json.loads(dumped)
        self.assertEqual(parsed["record_count"], 1)
        self.assertEqual(parsed["records"][0]["evidence_id"], "ev_diff_001")
        recovered_rec = EvidenceRecord.from_dict(parsed["records"][0])
        self.assertEqual(recovered_rec.evidence_id, "ev_diff_001")
        self.assertEqual(recovered_rec.provenance["token_sig"], "keep_prov_sig")
        self.assertEqual(recovered_rec.details["receipt_signature"], "keep_det_sig")


if __name__ == "__main__":
    unittest.main()
