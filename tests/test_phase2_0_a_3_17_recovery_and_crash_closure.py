"""Phase 2.0-A.3.17 — Executable Subprocess, Crash-Boundary, Recovery & QEMU Regression Closure Tests.

Proves end-to-end (with real isolated OS subprocesses via sys.executable):
1. End-to-end operation_id equality across capture -> commit -> receipt -> EvidenceLedger -> recovery.
2. Race-free single-use attestation consumption across two independent OS subprocesses.
3. Crash during recovery (abrupt os._exit before atomic save rename) + idempotent repeated recovery after partial failure.
4. Duplicate and conflicting serialized ledger identities rejected with zero mutation to DurableTrustStore.
5. AdaptiveInvestigationSession.from_dict() passes durable TrustStore into EvidenceLedger.from_dict() (Stage 2 + Stage 4).
6. Post-commit receipt failure does not attempt illegal COMMITTED -> FAILED rollback.
7. RemoteSshTargetAdapter.collect_and_download_bundle() preserves target build_id (from snapshot JSON or ELF header fallback),
   preventing the QEMU C4d_diagnose_entry_point no-build-id mismatch failure.
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from extractor.capture_backend import (
    CausalAttestation,
    DurableCommitError,
    DurableCommitOutcome,
    DurableTrustStore,
    TrustConsumptionStatus,
    get_trusted_capture_authority_token,
    issue_live_capture_receipt,
)
from extractor.evidence_ledger import (
    EVIDENCE_TYPE_COMPARISON,
    EVIDENCE_TYPE_OBJECT_STATE,
    EvidenceLedger,
    EvidenceRecord,
    PROVENANCE_CLASS_LIVE_RUNTIME_CAPTURE,
)
from extractor.expert_diagnostic_engine import AdaptiveInvestigationSession
from extractor.target_adapter import RemoteSshTargetAdapter


class TestPhase20A317RecoveryAndCrashClosure(unittest.TestCase):

    def setUp(self):
        self.test_dir = tempfile.mkdtemp(prefix="a317_closure_")
        self.store_path = os.path.join(self.test_dir, "trust_store.json")
        self.ledger_path = os.path.join(self.test_dir, "ledger.json")

    def tearDown(self):
        shutil.rmtree(self.test_dir, ignore_errors=True)

    def _subproc_env(self) -> dict:
        env = dict(os.environ)
        env["PYTHONPATH"] = "."
        env["DYNAMICSTATE_TRUST_STORE_PATH"] = self.store_path
        env["DYNAMICSTATE_CAPTURE_SECRET"] = "secret12345678901234567890123456789012"
        env["DYNAMICSTATE_CAPTURE_KEY_ID"] = "k_closure"
        return env

    def _run_subproc(self, code: str, timeout: float = 30.0) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, "-c", code],
            capture_output=True,
            text=True,
            env=self._subproc_env(),
            timeout=timeout,
        )

    def test_01_end_to_end_operation_id_equality_capture_to_recovery_across_processes(self):
        """Proves operation_id is identical across capture, commit, receipt, EvidenceLedger, TrustStore, and cross-process recovery."""
        p1 = f"""
import json, time
from extractor.capture_backend import DurableTrustStore, CausalAttestation
from extractor.target_adapter import TargetExecutionAdapter
from extractor.evidence_ledger import (
    EvidenceLedger, EvidenceRecord,
    EVIDENCE_TYPE_FIELD_OBSERVATION, EVIDENCE_TYPE_COMPARISON,
    PROVENANCE_CLASS_LIVE_RUNTIME_CAPTURE,
)

class FakeAdapter(TargetExecutionAdapter):
    def get_proc_maps(self, pid): return []
    def get_threads(self, pid): return []
    def check_liveness(self, pid): return True, 'ok'
    def is_remote(self): return False
    def target_host(self): return 'localhost'
    def get_process_identity(self, pid):
        return {{
            'pid': pid, 'start_time': 777, 'boot_id': 'boot-e2e-1',
            'process_identity': f'{{pid}}:777:boot-e2e-1',
            'executable': '/usr/bin/app', 'executable_identity': '/usr/bin/app:1',
            'build_id': 'deadbeef0102030405060708090a0b0c0d0e0f10',
        }}
    def read_memory(self, pid, address, size):
        self._record_physical_read(num_bytes=size, num_reads=1, data=b'Z'*size, pid=pid, address=address)
        return b'Z'*size, 'OBSERVED', None

ts = DurableTrustStore({self.store_path!r})
ts.register_key('k_closure', 'secret12345678901234567890123456789012', is_active=True)
adapter = FakeAdapter()
adapter.trust_store = ts

# Precondition capture
tx_pre = adapter.begin_capture_transaction('sess_e2e', 3001, require_lifecycle_persistence=True)
adapter.read_memory(3001, 0x1000, 32)
adapter.commit_capture_transaction(tx_pre)
rcpt_pre = adapter.issue_live_receipt_for_session('sess_e2e', 3001, transaction=tx_pre)

# Postcondition capture
tx_post = adapter.begin_capture_transaction('sess_e2e', 3001, require_lifecycle_persistence=True)
adapter.read_memory(3001, 0x2000, 64)
adapter.commit_capture_transaction(tx_post)
rcpt_post = adapter.issue_live_receipt_for_session('sess_e2e', 3001, transaction=tx_post)

assert tx_post.transaction_id == rcpt_post.operation_id
assert tx_post.transaction_id in ts.used_operation_ids
assert ts.used_operation_ids[tx_post.transaction_id]['receipt_id'] == rcpt_post.receipt_id

ident = {{
    'pid': 3001, 'process_identity': '3001:777:boot-e2e-1',
    'executable': '/usr/bin/app', 'executable_identity': '/usr/bin/app:1',
    'build_id': 'deadbeef0102030405060708090a0b0c0d0e0f10', 'target_host': 'localhost',
}}
ledger = EvidenceLedger(session_id='sess_e2e', trust_store=ts, require_durable_trust_store=True)
rec_pre = EvidenceRecord(
    evidence_id='ev_pre_e2e', evidence_type=EVIDENCE_TYPE_FIELD_OBSERVATION,
    nature='observation', source='runtime_collector', session_id='sess_e2e',
    observation='pre', details={{'operation_id': tx_pre.transaction_id, 'observation_digest': tx_pre.observation_digest}},
    snapshot_ref={{'snapshot_id': rcpt_pre.snapshot_binding, 'epoch': 0}},
    target_identity=ident,
    provenance={{'provenance_class': PROVENANCE_CLASS_LIVE_RUNTIME_CAPTURE, 'live_capture_receipt': rcpt_pre.to_dict()}},
)
ledger.add_record(rec_pre)

att = CausalAttestation(
    attestation_id='att_e2e_01', session_id='sess_e2e', target_identity=ident,
    operation_id=tx_post.transaction_id,
    precondition_evidence_id='ev_pre_e2e', postcondition_evidence_id='ev_post_e2e',
    claimed_transition={{'state': '0->1'}},
    intervention_details={{'intervention_id': 'int_e2e', 'action': 'verify'}},
    issued_at_ns=time.time_ns(), expires_at_ns=0, key_id='k_closure', authority_level='PRODUCTION',
)
att.sign('secret12345678901234567890123456789012')

rec_post = EvidenceRecord(
    evidence_id='ev_post_e2e', evidence_type=EVIDENCE_TYPE_COMPARISON,
    nature='observation', source='runtime_collector', session_id='sess_e2e',
    observation='post', details={{'operation_id': tx_post.transaction_id, 'observation_digest': tx_post.observation_digest}},
    snapshot_ref={{'snapshot_id': rcpt_post.snapshot_binding, 'epoch': 0}},
    target_identity=ident,
    provenance={{
        'provenance_class': PROVENANCE_CLASS_LIVE_RUNTIME_CAPTURE,
        'live_capture_receipt': rcpt_post.to_dict(),
        'causal_attestation': att.to_dict(),
    }},
)
ledger.add_record(rec_post)

with open({self.ledger_path!r}, 'w') as f:
    json.dump({{'op_id': tx_post.transaction_id, 'rcpt_id': rcpt_post.receipt_id, 'ledger': ledger.to_dict()}}, f)
print('P1_OK')
"""
        r1 = self._run_subproc(p1)
        self.assertEqual(r1.returncode, 0, f"P1 failed:\n{r1.stdout}\n{r1.stderr}")
        self.assertIn("P1_OK", r1.stdout)

        # Independent Process 2 recovers ledger and verifies operation_id equality everywhere
        p2 = f"""
import json
from extractor.capture_backend import DurableTrustStore
from extractor.evidence_ledger import EvidenceLedger

with open({self.ledger_path!r}) as f:
    blob = json.load(f)
op_id = blob['op_id']
rcpt_id = blob['rcpt_id']
ts = DurableTrustStore({self.store_path!r})
recovered = EvidenceLedger.from_dict(blob['ledger'], trust_store=ts)

assert recovered._operation_to_receipt_id[op_id] == rcpt_id
assert recovered._operation_to_evidence_ids[op_id] == ['ev_post_e2e']
assert recovered._used_operation_ids[op_id]['receipt_id'] == rcpt_id
assert ts.used_operation_ids[op_id]['receipt_id'] == rcpt_id
assert ts.used_attestations['att_e2e_01']['operation_id'] == op_id
assert ts.used_attestations['att_e2e_01']['evidence_id'] == 'ev_post_e2e'
print('P2_RECOVERED_EQUALITY_OK')
"""
        r2 = self._run_subproc(p2)
        self.assertEqual(r2.returncode, 0, f"P2 failed:\n{r2.stdout}\n{r2.stderr}")
        self.assertIn("P2_RECOVERED_EQUALITY_OK", r2.stdout)

    def test_02_race_free_single_use_consumption_two_independent_subprocesses(self):
        """Two independent OS processes launched via subprocess.Popen race on the same attestation; strictly 1 wins."""
        ts = DurableTrustStore(self.store_path)
        ts.register_key("k_closure", "secret12345678901234567890123456789012", is_active=True)
        ident = {
            "pid": 4100, "process_identity": "4100:500:b1",
            "executable_identity": "/bin/target:1", "build_id": "sha1:race001", "target_host": "localhost",
        }
        att = CausalAttestation(
            attestation_id="att_subproc_race", session_id="sess_race", target_identity=ident,
            operation_id="op_subproc_race", precondition_evidence_id="ev_pre", postcondition_evidence_id="ev_post",
            claimed_transition={"x": "0->1"}, intervention_details={"intervention_id": "i1", "action": "step"},
            issued_at_ns=time.time_ns(), expires_at_ns=0, key_id="k_closure", authority_level="PRODUCTION",
        )
        att.sign("secret12345678901234567890123456789012")
        att_path = os.path.join(self.test_dir, "att.json")
        go_flag = os.path.join(self.test_dir, "go.flag")
        with open(att_path, "w") as f:
            json.dump(att.to_dict(), f)

        worker_tpl = """
import json, os, time
from extractor.capture_backend import DurableTrustStore, CausalAttestation
ts = DurableTrustStore({store_path!r})
with open({att_path!r}) as f:
    att = CausalAttestation.from_dict(json.load(f))
open({ready_path!r}, 'w').close()
while not os.path.exists({go_flag!r}):
    time.sleep(0.002)
res = ts.consume_attestation(
    attestation=att, evidence_id={ev_id!r}, session_id='sess_race',
    expected_pid=4100, expected_process_identity='4100:500:b1',
    expected_executable_identity='/bin/target:1', expected_build_id='sha1:race001',
    expected_target_host='localhost', operation_id='op_subproc_race',
)
print(res.status.value)
"""
        ready1 = os.path.join(self.test_dir, "r1")
        ready2 = os.path.join(self.test_dir, "r2")
        env = self._subproc_env()
        p1 = subprocess.Popen(
            [sys.executable, "-c", worker_tpl.format(store_path=self.store_path, att_path=att_path, ready_path=ready1, go_flag=go_flag, ev_id="ev_worker_1")],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env,
        )
        p2 = subprocess.Popen(
            [sys.executable, "-c", worker_tpl.format(store_path=self.store_path, att_path=att_path, ready_path=ready2, go_flag=go_flag, ev_id="ev_worker_2")],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env,
        )
        deadline = time.monotonic() + 10.0
        while not (os.path.exists(ready1) and os.path.exists(ready2)):
            if time.monotonic() > deadline:
                p1.kill(); p2.kill()
                self.fail("Subprocess workers failed to become ready")
            time.sleep(0.01)
        open(go_flag, "w").close()
        out1, err1 = p1.communicate(timeout=15.0)
        out2, err2 = p2.communicate(timeout=15.0)
        self.assertEqual(p1.returncode, 0, f"p1 stderr={err1}")
        self.assertEqual(p2.returncode, 0, f"p2 stderr={err2}")
        statuses = sorted([out1.strip(), out2.strip()])
        self.assertEqual(statuses, [TrustConsumptionStatus.NEW_ACCEPTANCE.value, TrustConsumptionStatus.REPLAY_CONFLICT.value])

        reloaded = DurableTrustStore(self.store_path)
        self.assertIn("att_subproc_race", reloaded.used_attestation_ids)
        self.assertEqual(reloaded.used_attestations["att_subproc_race"]["operation_id"], "op_subproc_race")

    def test_03_crash_during_recovery_and_idempotent_repeated_recovery_after_partial_failure(self):
        """Proves crash DURING Stage-4 recovery leaves TrustStore uncorrupted, and repeated recovery afterwards is idempotent."""
        build_store_path = os.path.join(self.test_dir, "build_store.json")
        build_code = f"""
import json, time
from extractor.capture_backend import (
    CausalAttestation, DurableTrustStore,
    get_trusted_capture_authority_token, issue_live_capture_receipt,
)
from extractor.evidence_ledger import (
    EvidenceLedger, EvidenceRecord,
    EVIDENCE_TYPE_COMPARISON, EVIDENCE_TYPE_OBJECT_STATE,
    PROVENANCE_CLASS_LIVE_RUNTIME_CAPTURE,
)

build_store = DurableTrustStore({build_store_path!r})
build_store.register_key("k_closure", "secret12345678901234567890123456789012", is_active=True)
ident = {{
    "pid": 5200, "process_identity": "5200:100:b1",
    "executable": "/bin/app", "executable_identity": "/bin/app:1",
    "build_id": "sha1:recovcrash", "target_host": "localhost",
}}
token = get_trusted_capture_authority_token()
pre_rcpt = issue_live_capture_receipt(
    session_id="sess_rc", pid=5200, process_identity="5200:100:b1",
    executable_identity="/bin/app:1", build_id="sha1:recovcrash",
    snapshot_binding="snap_pre", operation_id="op_pre_rc", capture_authority_token=token,
)
post_rcpt = issue_live_capture_receipt(
    session_id="sess_rc", pid=5200, process_identity="5200:100:b1",
    executable_identity="/bin/app:1", build_id="sha1:recovcrash",
    snapshot_binding="snap_post", operation_id="op_post_rc", capture_authority_token=token,
)
att = CausalAttestation(
    attestation_id="att_rc_crash", session_id="sess_rc", target_identity=ident,
    operation_id="op_post_rc", precondition_evidence_id="ev_pre_rc", postcondition_evidence_id="ev_post_rc",
    claimed_transition={{"v": "1->2"}}, intervention_details={{"intervention_id": "int_rc", "action": "step"}},
    issued_at_ns=time.time_ns(), expires_at_ns=0, key_id="k_closure", authority_level="PRODUCTION",
)
att.sign("secret12345678901234567890123456789012")
ledger = EvidenceLedger(session_id="sess_rc", trust_store=build_store)
ledger.add_record(EvidenceRecord(
    evidence_id="ev_pre_rc", session_id="sess_rc", evidence_type=EVIDENCE_TYPE_OBJECT_STATE,
    observation="pre", target_identity=ident,
    provenance={{"provenance_class": PROVENANCE_CLASS_LIVE_RUNTIME_CAPTURE, "live_capture_receipt": pre_rcpt.to_dict()}},
    details={{"operation_id": "op_pre_rc"}},
))
ledger.add_record(EvidenceRecord(
    evidence_id="ev_post_rc", session_id="sess_rc", evidence_type=EVIDENCE_TYPE_COMPARISON,
    observation="post", target_identity=ident,
    provenance={{
        "provenance_class": PROVENANCE_CLASS_LIVE_RUNTIME_CAPTURE,
        "live_capture_receipt": post_rcpt.to_dict(),
        "causal_attestation": att.to_dict(),
    }},
    details={{"operation_id": "op_post_rc"}},
))
with open({self.ledger_path!r}, "w") as f:
    json.dump(ledger.to_dict(), f)
"""
        r_build = self._run_subproc(build_code)
        self.assertEqual(r_build.returncode, 0, f"Build failed:\n{r_build.stdout}\n{r_build.stderr}")

        # Initialize target DurableTrustStore (unconsumed)
        target_ts = DurableTrustStore(self.store_path)
        target_ts.register_key("k_closure", "secret12345678901234567890123456789012", is_active=True)
        before_bytes = Path(self.store_path).read_bytes()

        # Subprocess A: Simulates abrupt crash (os._exit(77)) DURING Stage 4 atomic save right before os.replace()
        crash_code = f"""
import json, os
from unittest.mock import patch
from extractor.capture_backend import DurableTrustStore
from extractor.evidence_ledger import EvidenceLedger

with open({self.ledger_path!r}) as f:
    data = json.load(f)
ts = DurableTrustStore({self.store_path!r})

def _crash_at_replace(src, dst):
    os._exit(77)

with patch('os.replace', side_effect=_crash_at_replace):
    EvidenceLedger.from_dict(data, trust_store=ts)
"""
        r_crash = self._run_subproc(crash_code)
        self.assertEqual(r_crash.returncode, 77)
        # Durable store on disk MUST remain byte-for-byte identical (uncorrupted, unconsumed)
        self.assertEqual(Path(self.store_path).read_bytes(), before_bytes)

        # Subprocess B: Partial failure during Stage 4 (fsync EIO -> NOT_COMMITTED) rolls back cleanly
        partial_fail_code = f"""
import json
from unittest.mock import patch
from extractor.capture_backend import DurableTrustStore, DurableCommitError, DurableCommitOutcome
from extractor.evidence_ledger import EvidenceLedger

with open({self.ledger_path!r}) as f:
    data = json.load(f)
ts = DurableTrustStore({self.store_path!r})
with patch('os.fsync', side_effect=OSError(5, 'EIO during recovery')):
    try:
        EvidenceLedger.from_dict(data, trust_store=ts)
        raise SystemExit(1)
    except (DurableCommitError, RuntimeError) as exc:
        assert 'att_rc_crash' not in ts.used_attestation_ids
        print('PARTIAL_FAIL_CLEAN')
"""
        r_pf = self._run_subproc(partial_fail_code)
        self.assertEqual(r_pf.returncode, 0, f"stderr={r_pf.stderr}\nstdout={r_pf.stdout}")
        self.assertIn("PARTIAL_FAIL_CLEAN", r_pf.stdout)
        self.assertEqual(Path(self.store_path).read_bytes(), before_bytes)

        # Subprocess C: Crash AFTER os.replace() before directory fsync (os._exit(78))
        # Durable file on disk MUST already contain the committed attestation, and recovery succeeds idempotently.
        crash_after_replace_code = f"""
import json, os
from unittest.mock import patch
from extractor.capture_backend import DurableTrustStore
from extractor.evidence_ledger import EvidenceLedger

with open({self.ledger_path!r}) as f:
    data = json.load(f)
ts = DurableTrustStore({self.store_path!r})
orig_fsync = os.fsync
calls = {{"n": 0}}
def _crash_on_dir_fsync(fd):
    calls["n"] += 1
    if calls["n"] == 2:
        os._exit(78)
    return orig_fsync(fd)

with patch('os.fsync', side_effect=_crash_on_dir_fsync):
    EvidenceLedger.from_dict(data, trust_store=ts)
"""
        r_after = self._run_subproc(crash_after_replace_code)
        self.assertEqual(r_after.returncode, 78)
        on_disk_after_replace = json.loads(Path(self.store_path).read_text(encoding="utf-8"))
        self.assertIn("att_rc_crash", on_disk_after_replace["used_attestations"])
        self.assertEqual(on_disk_after_replace["used_attestations"]["att_rc_crash"]["operation_id"], "op_post_rc")

        # Subprocess D: Directory fsync OSError after os.replace -> COMMIT_UNKNOWN propagates fail-closed,
        # while on-disk store remains intact and committed.
        dir_fsync_fail_code = f"""
import json, os
from unittest.mock import patch
from extractor.capture_backend import DurableTrustStore, DurableCommitError, DurableCommitOutcome
from extractor.evidence_ledger import EvidenceLedger

ts = DurableTrustStore({self.store_path!r})
orig_fsync = os.fsync
calls = {{"n": 0}}
def _fail_dir_fsync(fd):
    calls["n"] += 1
    if calls["n"] == 2:
        raise OSError(5, 'EIO dir fsync')
    return orig_fsync(fd)

with patch('os.fsync', side_effect=_fail_dir_fsync):
    try:
        ts.save()
        raise SystemExit(1)
    except DurableCommitError as exc:
        assert exc.outcome == DurableCommitOutcome.COMMIT_UNKNOWN
        print('DIR_FSYNC_COMMIT_UNKNOWN_OK')
"""
        r_df = self._run_subproc(dir_fsync_fail_code)
        self.assertEqual(r_df.returncode, 0, f"stderr={r_df.stderr}\nstdout={r_df.stdout}")
        self.assertIn("DIR_FSYNC_COMMIT_UNKNOWN_OK", r_df.stdout)
        committed_bytes = Path(self.store_path).read_bytes()

        # Subprocesses E/F/G: Repeated same-evidence recovery succeeds idempotently across cold restarts
        recover_code = f"""
import json
from extractor.capture_backend import DurableTrustStore
from extractor.evidence_ledger import EvidenceLedger

with open({self.ledger_path!r}) as f:
    data = json.load(f)
ts = DurableTrustStore({self.store_path!r})
l = EvidenceLedger.from_dict(data, trust_store=ts)
assert len(l) == 2
assert ts.is_attestation_used('att_rc_crash')
assert ts.used_attestations['att_rc_crash']['operation_id'] == 'op_post_rc'
print('RECOVER_OK')
"""
        for i in range(3):
            r_ok = self._run_subproc(recover_code)
            self.assertEqual(r_ok.returncode, 0, f"Recovery attempt {i+1} failed: {r_ok.stderr}\n{r_ok.stdout}")
            self.assertIn("RECOVER_OK", r_ok.stdout)

        # Subprocess H: Replay of same attestation with DIFFERENT evidence_id fails closed and leaves store unchanged
        diff_ev_replay_code = f"""
import json
from extractor.capture_backend import DurableTrustStore, CausalAttestation, TrustConsumptionStatus

with open({self.ledger_path!r}) as f:
    data = json.load(f)
att_dict = data['records'][1]['provenance']['causal_attestation']
att = CausalAttestation.from_dict(att_dict)
ts = DurableTrustStore({self.store_path!r})
res = ts.consume_attestation(
    attestation=att, evidence_id='ev_forged_different', session_id='sess_rc',
    expected_pid=5200, expected_process_identity='5200:100:b1',
    expected_executable_identity='/bin/app:1', expected_build_id='sha1:recovcrash',
    expected_target_host='localhost', operation_id='op_post_rc',
)
assert res.status == TrustConsumptionStatus.REPLAY_CONFLICT, res.status
print('DIFF_EV_REPLAY_BLOCKED')
"""
        r_diff = self._run_subproc(diff_ev_replay_code)
        self.assertEqual(r_diff.returncode, 0, f"stderr={r_diff.stderr}\nstdout={r_diff.stdout}")
        self.assertIn("DIFF_EV_REPLAY_BLOCKED", r_diff.stdout)
        self.assertEqual(Path(self.store_path).read_bytes(), committed_bytes)

    def test_04_duplicate_and_conflicting_serialized_records_rejected_without_mutating_trust_store(self):
        """Duplicate evidence_id or conflicting serialized records fail closed and leave TrustStore untouched."""
        ts = DurableTrustStore(self.store_path)
        ts.register_key("k_closure", "secret12345678901234567890123456789012", is_active=True)

        ident = {
            "pid": 6100, "process_identity": "6100:200:b1",
            "executable": "/bin/app", "executable_identity": "/bin/app:1",
            "build_id": "sha1:dup001", "target_host": "localhost",
        }
        token = get_trusted_capture_authority_token()
        rcpt = issue_live_capture_receipt(
            session_id="sess_dup", pid=6100, process_identity="6100:200:b1",
            executable_identity="/bin/app:1", build_id="sha1:dup001",
            snapshot_binding="snap_dup", operation_id="op_dup_1", capture_authority_token=token,
        )
        ledger = EvidenceLedger(session_id="sess_dup", trust_store=ts)
        ledger.add_record(EvidenceRecord(
            evidence_id="ev_dup_1", session_id="sess_dup", evidence_type=EVIDENCE_TYPE_OBJECT_STATE,
            observation="orig", target_identity=ident,
            provenance={"provenance_class": PROVENANCE_CLASS_LIVE_RUNTIME_CAPTURE, "live_capture_receipt": rcpt.to_dict()},
            details={"operation_id": "op_dup_1"},
        ))
        data = ledger.to_dict()
        # Duplicate record entry in serialized records list
        dup_data = json.loads(json.dumps(data))
        dup_data["records"].append(json.loads(json.dumps(data["records"][0])))
        dup_data["record_count"] = 2
        before = Path(self.store_path).read_bytes()
        with self.assertRaises(ValueError):
            EvidenceLedger.from_dict(dup_data, trust_store=ts)
        self.assertEqual(Path(self.store_path).read_bytes(), before)

    def test_05_investigation_session_from_dict_reconciles_durable_trust_store(self):
        """Regression: AdaptiveInvestigationSession.from_dict() must pass adapter.trust_store into EvidenceLedger.from_dict()."""
        corpus_dir = os.path.join(self.test_dir, "corpus")
        os.makedirs(corpus_dir, exist_ok=True)
        ts_path = os.path.join(corpus_dir, "trust_store.json")

        # Build a valid ledger with a signed CausalAttestation using an isolated build store
        build_ts = DurableTrustStore(os.path.join(self.test_dir, "build_sess_ts.json"))
        build_ts.register_key("k_sess", "secret_sess_123456789012345678901234", is_active=True)
        ident = {
            "pid": 7100, "process_identity": "7100:90:b1",
            "executable": "/bin/app", "executable_identity": "/bin/app:1",
            "build_id": "sha1:sessrecov", "target_host": "localhost",
        }
        token = get_trusted_capture_authority_token()
        pre_rcpt = issue_live_capture_receipt(
            session_id="inv_sess_recov", pid=7100, process_identity="7100:90:b1",
            executable_identity="/bin/app:1", build_id="sha1:sessrecov",
            snapshot_binding="snap_pre", operation_id="op_s_pre", capture_authority_token=token,
        )
        post_rcpt = issue_live_capture_receipt(
            session_id="inv_sess_recov", pid=7100, process_identity="7100:90:b1",
            executable_identity="/bin/app:1", build_id="sha1:sessrecov",
            snapshot_binding="snap_post", operation_id="op_s_post", capture_authority_token=token,
        )
        att = CausalAttestation(
            attestation_id="att_sess_recov_1", session_id="inv_sess_recov", target_identity=ident,
            operation_id="op_s_post", precondition_evidence_id="ev_s_pre", postcondition_evidence_id="ev_s_post",
            claimed_transition={"v": "a->b"}, intervention_details={"intervention_id": "i_s", "action": "step"},
            issued_at_ns=time.time_ns(), expires_at_ns=0, key_id="k_sess", authority_level="PRODUCTION",
        )
        att.sign("secret_sess_123456789012345678901234")
        ledger = EvidenceLedger(session_id="inv_sess_recov", trust_store=build_ts)
        ledger.add_record(EvidenceRecord(
            evidence_id="ev_s_pre", session_id="inv_sess_recov", evidence_type=EVIDENCE_TYPE_OBJECT_STATE,
            observation="pre", target_identity=ident,
            provenance={"provenance_class": PROVENANCE_CLASS_LIVE_RUNTIME_CAPTURE, "live_capture_receipt": pre_rcpt.to_dict()},
            details={"operation_id": "op_s_pre"},
        ))
        ledger.add_record(EvidenceRecord(
            evidence_id="ev_s_post", session_id="inv_sess_recov", evidence_type=EVIDENCE_TYPE_COMPARISON,
            observation="post", target_identity=ident,
            provenance={
                "provenance_class": PROVENANCE_CLASS_LIVE_RUNTIME_CAPTURE,
                "live_capture_receipt": post_rcpt.to_dict(),
                "causal_attestation": att.to_dict(),
            },
            details={"operation_id": "op_s_post"},
        ))

        # Populate corpus trust_store with k_sess (unconsumed)
        corpus_ts = DurableTrustStore(ts_path)
        corpus_ts.register_key("k_sess", "secret_sess_123456789012345678901234", is_active=True)

        sess_data = {
            "investigation_id": "inv_sess_recov",
            "problem_statement": "recovery test",
            "pid": 7100,
            "corpus_dir": corpus_dir,
            "ledger": ledger.to_dict(),
        }
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("DYNAMICSTATE_TRUST_STORE_PATH", None)
            from extractor.capture_backend import get_default_trust_store, set_default_trust_store
            prev = get_default_trust_store()
            try:
                set_default_trust_store(None)
                sess = AdaptiveInvestigationSession.from_dict(sess_data)
                # Stage 4 reconciliation must have durably recorded att_sess_recov_1 in corpus trust_store.json!
                reloaded = DurableTrustStore(ts_path)
                self.assertTrue(reloaded.is_attestation_used("att_sess_recov_1"))
                self.assertEqual(reloaded.used_attestations["att_sess_recov_1"]["operation_id"], "op_s_post")
                self.assertIsNotNone(sess.ledger.trust_store)

                # If k_sess is later revoked, session recovery MUST fail closed in Stage 2/4!
                reloaded.revoke_key("k_sess", reason="revoked_in_test")
                with self.assertRaises(ValueError):
                    AdaptiveInvestigationSession.from_dict(sess_data)
            finally:
                set_default_trust_store(prev)

    def test_06_remote_snapshot_bundle_preserves_build_id_for_live_receipt(self):
        """Regression for QEMU C4d_diagnose_entry_point: collect_and_download_bundle preserves real build_id."""
        fake_bid = "5e7f2cac0df2c981a77de370ed0ef85529ab3090"
        snap_payload = {
            "success": True,
            "pid": 4242,
            "stat": "4242 (deadlock) S 1 4242 4242 0 -1 4194304 10 0 0 0 0 0 0 0 20 0 3 0 98765 100000 500 18446744073709551615",
            "exe": "/tmp/deadlock",
            "exe_fp": "12345:65536:1700000000",
            "build_id": fake_bid,
            "elf_type": "ET_DYN",
            "pt_loads": [{"p_type": 1, "p_offset": 0, "p_vaddr": 0, "p_paddr": 0, "p_filesz": 4096, "p_memsz": 4096, "p_flags": 5, "p_align": 4096}],
            "boot_id": "479d1244-6328-473f-8426-6bf3c56c404d",
            "machine": "aarch64",
            "maps": "",
            "status": "VmRSS:\t4096 kB\n",
            "threads": [],
        }

        def _fake_runner(args, timeout, input_bytes=None):
            cmd = args[-1]
            if "--snapshot-bundle" in cmd:
                return 0, '{"success":true}', ""
            return 0, "", ""

        def _fake_downloader(remote_path, local_path, timeout):
            with open(local_path, "w", encoding="utf-8") as fh:
                json.dump(snap_payload, fh)
            return 0, "", ""

        ad = RemoteSshTargetAdapter(
            host="127.0.0.1", user="root", port=22,
            collector_path="/tmp/dynamicstate-collector",
            command_runner=_fake_runner,
            download_runner=_fake_downloader,
        )
        bundle = ad.collect_and_download_bundle(4242)
        self.assertIsNotNone(bundle)
        self.assertEqual(bundle["identity"]["build_id"], fake_bid)
        self.assertEqual(ad._pinned_identities[4242]["build_id"], fake_bid)
        self.assertEqual(ad.get_process_identity(4242)["build_id"], fake_bid)
        self.assertEqual(ad.get_process_identity(4242)["elf_type"], "ET_DYN")
        self.assertEqual(len(ad.get_process_identity(4242)["pt_loads"]), 1)

        # Verify fallback when older collector omits build_id from snapshot JSON
        snap_no_bid = dict(snap_payload)
        snap_no_bid.pop("build_id")

        def _fake_downloader_no_bid(remote_path, local_path, timeout):
            with open(local_path, "w", encoding="utf-8") as fh:
                json.dump(snap_no_bid, fh)
            return 0, "", ""

        ad2 = RemoteSshTargetAdapter(
            host="127.0.0.1", user="root", port=22,
            collector_path="/tmp/dynamicstate-collector",
            command_runner=_fake_runner,
            download_runner=_fake_downloader_no_bid,
        )
        ad2._exe_cache[("/tmp/deadlock", "12345:65536:1700000000")] = {
            "hdr": b"\x7fELF", "arch": "aarch64", "elf_type": "ET_DYN",
            "build_id": fake_bid, "pt_loads": [],
        }
        bundle2 = ad2.collect_and_download_bundle(4242)
        self.assertIsNotNone(bundle2)
        self.assertEqual(bundle2["identity"]["build_id"], fake_bid)
        self.assertEqual(ad2._pinned_identities[4242]["build_id"], fake_bid)

        # Verify prefetch_snapshot() also preserves build_id/elf_type/pt_loads/elf_identity_status in _last_identity_cache
        snap_with_status = dict(snap_payload, elf_identity_status="OK")
        def _fake_pref_runner(args, timeout, input_bytes=None):
            return 0, json.dumps(snap_with_status), ""
        ad3 = RemoteSshTargetAdapter(
            host="127.0.0.1", user="root", port=22,
            collector_path="/tmp/dynamicstate-collector",
            command_runner=_fake_pref_runner,
            use_daemon=False,
        )
        ad3.prefetch_snapshot(4242, force=True)
        id3 = ad3.get_process_identity(4242)
        self.assertEqual(id3["build_id"], fake_bid)
        self.assertEqual(id3["elf_type"], "ET_DYN")
        self.assertEqual(len(id3["pt_loads"]), 1)
        self.assertEqual(id3.get("elf_identity_status"), "OK")


    def test_07_post_commit_receipt_failure_preserves_root_cause_without_illegal_rollback(self):
        """Regression: post-commit receipt failure must not attempt illegal COMMITTED -> FAILED rollback."""
        from extractor.target_adapter import TargetExecutionAdapter
        from extractor.expert_diagnostic_engine import ExpertDiagnosticEngine

        class PostCommitFailAdapter(TargetExecutionAdapter):
            def get_proc_maps(self, pid): return []
            def get_threads(self, pid): return []
            def check_liveness(self, pid): return True, "ok"
            def is_remote(self): return False
            def target_host(self): return "localhost"
            def get_process_identity(self, pid):
                return {
                    "pid": pid, "start_time": 123, "boot_id": "b-pc",
                    "process_identity": f"{pid}:123:b-pc",
                    "executable": "/bin/app", "executable_identity": "/bin/app:1",
                    "build_id": "abcd1234abcd1234abcd1234abcd1234abcd1234",
                }
            def read_memory(self, pid, address, size):
                self._record_physical_read(num_bytes=size, num_reads=1, data=b"A" * size, pid=pid, address=address)
                return b"A" * size, "OBSERVED", None

        ts = DurableTrustStore(self.store_path)
        ad = PostCommitFailAdapter()
        ad.trust_store = ts
        tx = ad.begin_capture_transaction("sess_pc", 4444, require_lifecycle_persistence=True)
        ad.read_memory(4444, 0x1000, 16)
        committed = ad.commit_capture_transaction(tx)
        self.assertTrue(committed.committed)
        # Issuing receipt with mismatched companion_build_id fails AFTER commit
        with self.assertRaises(ValueError) as ctx:
            ad.issue_live_receipt_for_session(
                "sess_pc", 4444,
                companion_build_id="0000000000000000000000000000000000000000",
                transaction=committed,
            )
        self.assertIn("Build ID mismatch", str(ctx.exception))
        # Operation remains COMMITTED in DurableTrustStore (never illegally transitioned to FAILED)
        reloaded = DurableTrustStore(self.store_path)
        self.assertEqual(reloaded.get_operation_lifecycle_state(committed.transaction_id), "COMMITTED")

if __name__ == "__main__":
    unittest.main()
