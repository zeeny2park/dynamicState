"""Phase 1 — Web UI Static Preflight & Runtime Focus Selection End-to-End Tests.

Covers all required Phase 1 scenarios:
1. Static preflight on a real nostrip C++ fixture (including async StaticPreflightJobManager).
2. Missing DWARF (stripped ELF), malformed ELF, architecture mismatch, and Build ID mismatch.
3. Phase 38 pool fixture (gpMem, 32 slots, 7 allocated, slot 9, buf9_worker owner-thread discovery)
   exercised over real authenticated HTTP routes.
4. HTTP route exposure and session-token authentication enforcement.
5. Buffer-only selection reaching AdaptiveInvestigationSession and influencing plan while preserving baseline checks.
6. Thread-only selection reaching AdaptiveInvestigationSession.
7. Combined buffer + owner-thread selection reaching AdaptiveInvestigationSession.
8. Stale PID / changed process_start_time / Build ID mismatch / raw hex address / STATIC_ONLY rejection.
9. Resume preserving original focus_digest and rejecting mismatched focus_selection.
10. Partial X-Ray / Pool / Thread error isolation without cancelling workflow.
11. Local and SSH target behavior (host-side static analysis never touches remote target).
"""

import http.client
import json
import os
import shutil
import subprocess
import tempfile
import threading
import time
import unittest
from unittest import mock

from extractor.agent_runtime import AgentRuntime
from extractor.expert_diagnostic_engine import ExpertDiagnosticEngine, diagnose
from extractor.preflight_focus import (
    FocusSelectionError,
    StaticPreflightJobManager,
    analyze_companion_elf_static,
    compute_focus_digest,
    normalize_and_validate_focus_selection,
    revalidate_focus_selection_against_target,
    validate_companion_elf_binding,
)
from extractor.target_adapter import LocalTargetAdapter
from extractor.web.server import WebApiAdapter, run_server
from tests.support.fixture_process import fixture_popen

PHASE38_CPP_SRC = r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <pthread.h>
#include <sys/syscall.h>

struct BufferSlot {
    int32_t in_use;
    int32_t size;
    int32_t owner_tid;
    int32_t seq;
    char* data_ptr;
};

struct MemPool {
    int32_t total_buffers;
    int32_t active_buffers;
    BufferSlot buffers[32];
};

struct WorkerContext {
    int32_t worker_id;
    int32_t tid;
    BufferSlot* active_buf;
};

MemPool g_pool_storage;
MemPool* gpMem = &g_pool_storage;
WorkerContext g_workers[4];
volatile int g_ready = 0;

__attribute__((noinline)) void hold_buffer_on_stack(BufferSlot* volatile* stack_slot_holder) {
    while (true) {
        if ((*stack_slot_holder)->in_use == 999999) {
            break;
        }
        usleep(50000);
    }
}

void* worker_thread_func(void* arg) {
    (void)arg;
    pthread_setname_np(pthread_self(), "buf9_worker");
    pid_t my_tid = (pid_t)syscall(SYS_gettid);

    g_workers[1].worker_id = 1;
    g_workers[1].tid = (int32_t)my_tid;
    g_workers[1].active_buf = &gpMem->buffers[14];

    BufferSlot* volatile local_buf_ptr = &gpMem->buffers[9];
    g_ready = 1;
    hold_buffer_on_stack(&local_buf_ptr);
    return NULL;
}

int main() {
    memset(&g_pool_storage, 0, sizeof(g_pool_storage));
    memset(g_workers, 0, sizeof(g_workers));
    gpMem->total_buffers = 32;
    gpMem->active_buffers = 7;

    int allocated[] = {0, 2, 5, 9, 14, 21, 30};
    for (int i = 0; i < 7; ++i) {
        int idx = allocated[i];
        gpMem->buffers[idx].in_use = 1;
        gpMem->buffers[idx].size = (idx + 1) * 128;
        gpMem->buffers[idx].seq = 100 + idx;
        gpMem->buffers[idx].data_ptr = (char*)malloc(64);
    }

    gpMem->buffers[5].owner_tid = (int32_t)syscall(SYS_gettid);

    pthread_t th;
    pthread_create(&th, NULL, worker_thread_func, NULL);

    while (!g_ready) {
        usleep(10000);
    }
    while (true) {
        usleep(50000);
    }
    return 0;
}
"""


class TestPhase1PreflightAndFocusSelection(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.tmp_dir = tempfile.mkdtemp(prefix="ds_phase1_pf_")
        cls.src_path = os.path.join(cls.tmp_dir, "pool_target.cpp")
        cls.bin_path = os.path.join(cls.tmp_dir, "pool_target_nostrip")
        cls.stripped_path = os.path.join(cls.tmp_dir, "pool_target_stripped")
        cls.other_src = os.path.join(cls.tmp_dir, "other_target.cpp")
        cls.other_bin = os.path.join(cls.tmp_dir, "other_target_nostrip")
        cls.malformed_elf = os.path.join(cls.tmp_dir, "malformed.elf")

        with open(cls.src_path, "w", encoding="utf-8") as f:
            f.write(PHASE38_CPP_SRC)
        with open(cls.other_src, "w", encoding="utf-8") as f:
            f.write("int g_other_val = 42; int main() { return g_other_val - 42; }\n")
        with open(cls.malformed_elf, "wb") as f:
            f.write(b"\x7fELFnot_a_real_elf_header_bytes")

        subprocess.run(["g++", "-g", "-O0", "-pthread", cls.src_path, "-o", cls.bin_path], check=True)
        subprocess.run(["g++", "-g", "-O0", cls.other_src, "-o", cls.other_bin], check=True)
        shutil.copy2(cls.bin_path, cls.stripped_path)
        if shutil.which("strip"):
            subprocess.run(["strip", "--strip-debug", cls.stripped_path], check=True)

        cls.proc = fixture_popen([cls.bin_path])
        time.sleep(0.25)

        cls.rt = AgentRuntime(corpus_dir=os.path.join(cls.tmp_dir, "corpus_srv"))
        cls.httpd = run_server(cls.rt, host="127.0.0.1", port=0)
        cls._srv_thread = threading.Thread(target=cls.httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        cls._srv_thread.start()
        cls.port = cls.httpd.server_address[1]
        cls.token = cls.httpd.session_token

    @classmethod
    def tearDownClass(cls) -> None:
        try:
            cls.httpd.shutdown()
            cls.httpd.server_close()
        except Exception:
            pass
        if getattr(cls, "proc", None) and cls.proc.poll() is None:
            cls.proc.terminate()
            try:
                cls.proc.wait(timeout=3)
            except Exception:
                cls.proc.kill()
        shutil.rmtree(cls.tmp_dir, ignore_errors=True)

    def _http(self, method: str, path: str, body=None, *, auth: bool = True):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=15)
        headers = {"Host": f"127.0.0.1:{self.port}"}
        if auth:
            headers["X-Session-Token"] = self.token
        payload = None
        if body is not None:
            payload = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        conn.request(method, path, body=payload, headers=headers)
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8", errors="replace")
        conn.close()
        try:
            data = json.loads(raw) if raw else {}
        except Exception:
            data = {"raw": raw}
        return resp.status, data

    def test_01_static_preflight_real_nostrip_cpp_and_async_job(self) -> None:
        manifest = analyze_companion_elf_static(self.bin_path)
        self.assertTrue(manifest["success"], manifest)
        ei = manifest["elf_identity"]
        self.assertTrue(ei["arch"])
        self.assertTrue(ei["has_dwarf"])
        self.assertTrue(manifest["dwarf"]["available"])
        self.assertGreater(manifest["dwarf"]["variable_count"], 0)
        self.assertGreater(manifest["dwarf"]["type_count"], 0)

        global_names = {g["name"] for g in manifest["global_roots"]}
        self.assertIn("gpMem", global_names)
        self.assertIn("g_workers", global_names)
        for g in manifest["global_roots"]:
            self.assertEqual(g["basis"], "STATIC_CANDIDATE")
            self.assertEqual(g["runtime_status"], "STATIC_ONLY")

        type_names = {t["name"] for t in manifest["types"]}
        self.assertIn("MemPool", type_names)
        self.assertIn("BufferSlot", type_names)
        self.assertIn("WorkerContext", type_names)

        bp_names = {c["name"] for c in manifest["buffer_pool_candidates"]}
        self.assertTrue("gpMem" in bp_names or "MemPool" in bp_names)
        for c in manifest["buffer_pool_candidates"]:
            self.assertEqual(c["basis"], "STATIC_CANDIDATE")
            self.assertEqual(c["runtime_status"], "STATIC_ONLY")

        thread_cands = {t["name"] for t in manifest["thread_entry_candidates"]}
        self.assertTrue("worker_thread_func" in thread_cands or "WorkerContext" in thread_cands)

        # Lightweight async preflight job manager (isolated from DiagnoseJobManager)
        mgr = StaticPreflightJobManager(max_workers=1)
        sub = mgr.submit(self.bin_path, run_async=True)
        self.assertTrue(sub["success"])
        jid = sub["job_id"]
        for _ in range(50):
            polled = mgr.get(jid)
            if polled.get("status") == "completed":
                break
            time.sleep(0.05)
        self.assertEqual(polled["status"], "completed")
        self.assertTrue(polled["manifest"]["dwarf"]["available"])

    def test_02_missing_dwarf_malformed_elf_arch_and_build_id_mismatch(self) -> None:
        # Malformed ELF
        bad = analyze_companion_elf_static(self.malformed_elf)
        self.assertFalse(bad["success"])
        self.assertEqual(bad["error"]["code"], "MALFORMED_ELF")

        # Missing DWARF (stripped)
        if shutil.which("strip"):
            st_res = analyze_companion_elf_static(self.stripped_path)
            self.assertTrue(st_res["success"])
            self.assertFalse(st_res["dwarf"]["available"])
            self.assertTrue(st_res["warnings"])

        # Build ID mismatch against live process (architecture-only match must be REJECTED)
        adapter = LocalTargetAdapter()
        mismatch = validate_companion_elf_binding(adapter, self.proc.pid, self.other_bin)
        self.assertFalse(mismatch["valid"])
        self.assertEqual(mismatch["error_code"], "BUILD_ID_MISMATCH")

        # Architecture mismatch
        fake_ident = mock.Mock(
            architecture="aarch64" if "x86" in analyze_companion_elf_static(self.bin_path)["elf_identity"]["arch"] else "x86_64",
            build_id="deadbeef",
            has_debug_info=True,
            is_stripped=False,
        )
        with mock.patch("extractor.preflight_focus.inspect_elf", side_effect=[fake_ident, mock.Mock(architecture="x86_64" if fake_ident.architecture == "aarch64" else "aarch64", build_id="deadbeef")]):
            arch_res = validate_companion_elf_binding(adapter, self.proc.pid, self.bin_path)
        self.assertFalse(arch_res["valid"])
        self.assertEqual(arch_res["error_code"], "ARCHITECTURE_MISMATCH")

    def test_03_phase38_fixture_over_authenticated_http_routes(self) -> None:
        # Unauthenticated request must be rejected
        st_unauth, _ = self._http("POST", "/api/diagnose/preflight/static", {"companion_elf": self.bin_path}, auth=False)
        self.assertIn(st_unauth, (401, 403))

        # 1. Static preflight via HTTP (async + poll)
        st, sub = self._http("POST", "/api/diagnose/preflight/static", {"companion_elf": self.bin_path, "async": True})
        self.assertEqual(st, 200)
        self.assertTrue(sub["success"])
        pf_jid = sub["job_id"]
        for _ in range(50):
            st_p, pol = self._http("GET", f"/api/diagnose/preflight/static/{pf_jid}")
            self.assertEqual(st_p, 200)
            if pol.get("status") == "completed":
                break
            time.sleep(0.05)
        self.assertEqual(pol["status"], "completed")

        # 2. X-Ray blueprint via HTTP (validates Build ID + process identity first)
        st, xr = self._http("POST", "/api/diagnose/preflight/xray", {"pid": self.proc.pid, "companion_elf": self.bin_path})
        self.assertEqual(st, 200)
        self.assertTrue(xr["success"], xr)
        self.assertTrue(xr["binding"]["valid"])
        pools = xr["xray"]["categories"]["memory_pools_and_buffers"]
        self.assertIn("gpMem", [p["name"] for p in pools])

        # 3. Pool scan via HTTP: gpMem -> 32 slots, 7 allocated, slot 9 IN_USE
        st, ps = self._http("POST", "/api/diagnose/preflight/pool", {
            "pid": self.proc.pid,
            "companion_elf": self.bin_path,
            "base_expression": "*gpMem",
        })
        self.assertEqual(st, 200)
        self.assertTrue(ps["success"], ps)
        self.assertEqual(ps["data"]["pool_summary"]["total_slots"], 32)
        self.assertEqual(ps["data"]["pool_summary"]["allocated_count"], 7)
        self.assertEqual(ps["data"]["slots"][9]["status"], "IN_USE")

        # 4. Owner thread lookup via HTTP: slot 9 -> buf9_worker with STACK_POINTER_REFERENCE
        st, own = self._http("POST", "/api/diagnose/preflight/owners", {
            "pid": self.proc.pid,
            "companion_elf": self.bin_path,
            "target_expression": "gpMem->buffers[9]",
        })
        self.assertEqual(st, 200)
        self.assertTrue(own["success"], own)
        self.assertIn("buf9_worker", [m["thread_name"] for m in own["data"]["matched_threads"]])

        # 5. Live threads via HTTP
        st, th = self._http("POST", "/api/diagnose/preflight/threads", {
            "pid": self.proc.pid,
            "companion_elf": self.bin_path,
        })
        self.assertEqual(st, 200)
        self.assertTrue(th["success"], th)
        self.assertGreaterEqual(len(th["data"].get("threads") or []), 2)

    def _build_live_focus(self, *, buffers=None, threads=None):
        binding = validate_companion_elf_binding(LocalTargetAdapter(), self.proc.pid, self.bin_path)
        self.assertTrue(binding["valid"], binding)
        return normalize_and_validate_focus_selection({
            "schema_version": "1.0",
            "target": {
                "host": "localhost",
                "transport": "local",
                "pid": self.proc.pid,
                "process_identity": binding["process_identity"],
            },
            "debug_image": {
                "companion_elf": self.bin_path,
                "build_id": binding["elf_identity"]["build_id"],
                "arch": binding["elf_identity"]["arch"],
                "module_build_ids": binding["module_build_ids"],
            },
            "buffers": buffers or [],
            "threads": threads or [],
            "selection_origin": "web_ui_preflight",
        })

    def test_04_focus_modes_reach_session_plan_and_preserve_baseline(self) -> None:
        # Buffer-only selection
        buf_focus = self._build_live_focus(buffers=[{
            "expression": "gpMem->buffers[9]",
            "symbol_path": "gpMem->buffers[9]",
            "type_name": "BufferSlot",
            "pool_expression": "*gpMem",
            "slot_index": 9,
            "evidence_basis": "POOL_SCAN",
        }])
        self.assertEqual(buf_focus["mode"], "buffers")
        eng = ExpertDiagnosticEngine(corpus_dir=os.path.join(self.tmp_dir, "corpus_buf"))
        sess_b = eng.start_investigation(
            problem_statement="general health check",
            pid=self.proc.pid,
            companion_elf=self.bin_path,
            focus_selection=buf_focus,
        )
        sess_b._step_classify()
        sess_b._step_assess()
        sess_b._step_plan()
        self.assertIn("gpMem->buffers[9]", sess_b.target_expressions)
        self.assertEqual(sess_b.focus_application["status"], "planned")
        self.assertTrue(sess_b.focus_application["prioritized_recipes"])
        # Essential baseline checks must remain in the plan (never hard-filtered out)
        planned_rids = [s.recipe_id for s in sess_b.plan.steps]
        self.assertGreater(len(planned_rids), len(sess_b.focus_application["prioritized_recipes"]))

        # Thread-only selection
        thr_focus = self._build_live_focus(threads=[{
            "tid": self.proc.pid,
            "thread_name": "pool_target_nos",
            "evidence_basis": "RUNTIME_THREAD_INSPECT",
        }])
        self.assertEqual(thr_focus["mode"], "threads")
        sess_t = eng.start_investigation(
            problem_statement="general health check",
            pid=self.proc.pid,
            companion_elf=self.bin_path,
            focus_selection=thr_focus,
        )
        sess_t._step_classify()
        sess_t._step_assess()
        sess_t._step_plan()
        self.assertEqual(sess_t.focus_application["status"], "planned")
        self.assertTrue(any("THREAD" in r or "LOCK" in r for r in sess_t.focus_application["prioritized_recipes"]))

        # Combined buffer + owner-thread selection
        comb_focus = self._build_live_focus(
            buffers=[{
                "expression": "gpMem->buffers[9]",
                "symbol_path": "gpMem->buffers[9]",
                "type_name": "BufferSlot",
                "pool_expression": "*gpMem",
                "slot_index": 9,
                "evidence_basis": "POOL_SCAN",
            }],
            threads=[{
                "tid": self.proc.pid,
                "thread_name": "buf9_worker",
                "evidence_basis": "STACK_POINTER_REFERENCE",
            }],
        )
        self.assertEqual(comb_focus["mode"], "combined")
        res = diagnose(
            self.proc.pid,
            debug_image=self.bin_path,
            symptom="general health check",
            corpus_dir=os.path.join(self.tmp_dir, "corpus_comb"),
            time_limit_s=10.0,
            focus_selection=comb_focus,
        )
        fs_out = res.target.get("focus_selection")
        self.assertIsInstance(fs_out, dict)
        self.assertEqual(fs_out["status"], "applied")
        self.assertEqual(fs_out["focus_digest"], comb_focus["selection_digest"])

    def test_05_stale_selection_and_invalid_contracts_rejected(self) -> None:
        # Raw hex address rejected
        with self.assertRaises(FocusSelectionError) as ctx:
            normalize_and_validate_focus_selection({
                "schema_version": "1.0",
                "buffers": [{"expression": "0x7fff12340000", "evidence_basis": "POOL_SCAN"}],
            })
        self.assertEqual(ctx.exception.code, "RAW_ADDRESS_NOT_ALLOWED")

        # STATIC_ONLY buffer rejected
        with self.assertRaises(FocusSelectionError) as ctx2:
            normalize_and_validate_focus_selection({
                "schema_version": "1.0",
                "buffers": [{"expression": "gpMem", "evidence_basis": "STATIC_ONLY"}],
            })
        self.assertEqual(ctx2.exception.code, "STATIC_CANDIDATE_NOT_ALLOWED")

        # Static TID rejected
        with self.assertRaises(FocusSelectionError) as ctx3:
            normalize_and_validate_focus_selection({
                "schema_version": "1.0",
                "target": {"pid": self.proc.pid, "process_identity": {"pid": self.proc.pid}},
                "threads": [{"tid": 1234, "evidence_basis": "STATIC_CANDIDATE"}],
            })
        self.assertEqual(ctx3.exception.code, "STATIC_TID_NOT_ALLOWED")

        # Stale process_start_time rejected before diagnosis
        stale_focus = self._build_live_focus(buffers=[{"expression": "gpMem->buffers[9]", "evidence_basis": "POOL_SCAN"}])
        stale_dict = dict(stale_focus)
        stale_dict.pop("selection_digest", None)
        stale_dict["target"] = dict(stale_focus["target"])
        stale_dict["target"]["process_identity"] = dict(stale_focus["target"]["process_identity"])
        stale_dict["target"]["process_identity"]["process_start_time"] = 999999999999
        ok, err, _ = revalidate_focus_selection_against_target(
            stale_dict, adapter=LocalTargetAdapter(), pid=self.proc.pid, debug_image=self.bin_path
        )
        self.assertFalse(ok)
        self.assertIn("STALE_PROCESS_IDENTITY", err)

        # Stale focus rejected in diagnose() cleanly
        res_stale = diagnose(
            self.proc.pid,
            debug_image=self.bin_path,
            corpus_dir=os.path.join(self.tmp_dir, "corpus_stale"),
            focus_selection=stale_dict,
        )
        self.assertEqual(res_stale.verdict, "INCONCLUSIVE")
        self.assertEqual(res_stale.target["focus_selection"]["status"], "rejected")

    def test_06_resume_preserves_original_focus_digest_and_rejects_mismatch(self) -> None:
        corpus = os.path.join(self.tmp_dir, "corpus_resume")
        focus_a = self._build_live_focus(buffers=[{"expression": "gpMem->buffers[9]", "evidence_basis": "POOL_SCAN"}])
        focus_b = self._build_live_focus(buffers=[{"expression": "gpMem->buffers[14]", "evidence_basis": "POOL_SCAN"}])

        eng = ExpertDiagnosticEngine(corpus_dir=corpus)
        sess = eng.start_investigation(
            problem_statement="general health check",
            pid=self.proc.pid,
            companion_elf=self.bin_path,
            focus_selection=focus_a,
        )
        sess._step_classify()
        sess._step_assess()
        sess._step_plan()
        sess._save_to_disk()
        inv_id = sess.investigation_id

        # Reload via fresh engine: original focus_digest is preserved
        eng2 = ExpertDiagnosticEngine(corpus_dir=corpus)
        reloaded = eng2.get_session(inv_id)
        self.assertIsNotNone(reloaded)
        self.assertEqual(reloaded.focus_selection["selection_digest"], focus_a["selection_digest"])

        # Attempting to resume with a different focus_selection must fail closed
        with self.assertRaisesRegex(ValueError, "Resume focus_selection digest mismatch"):
            eng2.continue_investigation(inv_id, collected_only=True, focus_selection=focus_b)

        # Resuming with the original focus_selection succeeds and keeps exact digest
        resumed = eng2.continue_investigation(inv_id, collected_only=True, focus_selection=focus_a)
        self.assertEqual(resumed.focus_selection["selection_digest"], focus_a["selection_digest"])

    def test_07_partial_xray_failure_isolated_and_ssh_host_side_static(self) -> None:
        # Partial X-Ray error still returns valid binding and warning instead of cancelling workflow
        with mock.patch.object(self.rt, "expert_diagnostic_engine", self.rt.expert_diagnostic_engine):
            with mock.patch.object(
                self.httpd.adapter,
                "get_xray_blueprint_api",
                return_value={"success": False, "error": {"code": "XRAY_TIMEOUT", "message": "partial xray failure"}},
            ):
                st, data = self._http("POST", "/api/diagnose/preflight/xray", {
                    "pid": self.proc.pid,
                    "companion_elf": self.bin_path,
                })
        self.assertEqual(st, 200)
        self.assertTrue(data["success"])
        self.assertTrue(data["partial"])
        self.assertTrue(data["binding"]["valid"])
        self.assertTrue(data["warnings"])

        # SSH target: static preflight runs strictly on host without touching remote SSH adapter
        with mock.patch("extractor.target_adapter.RemoteSshTargetAdapter") as mock_ssh:
            st, sdata = self._http("POST", "/api/diagnose/preflight/static", {
                "companion_elf": self.bin_path,
                "remote_host": "192.0.2.99",
            })
            self.assertEqual(st, 200)
            self.assertTrue(sdata["success"])
            mock_ssh.assert_not_called()


    def _find_buf9_worker_tid(self) -> int:
        st, own = self._http("POST", "/api/diagnose/preflight/owners", {
            "pid": self.proc.pid,
            "companion_elf": self.bin_path,
            "target_expression": "gpMem->buffers[9]",
        })
        self.assertEqual(st, 200)
        self.assertTrue(own["success"], own)
        for m in own["data"]["matched_threads"]:
            if m.get("thread_name") == "buf9_worker":
                return int(m["tid"])
        self.fail(f"buf9_worker TID not found in {own}")

    def test_08_buffer_thread_and_combined_focus_actually_consumed_by_collectors_and_reports(self) -> None:
        from extractor.incident_report import export_incident_report, result_from_session, session_report_extras

        worker_tid = self._find_buf9_worker_tid()
        self.assertNotEqual(worker_tid, self.proc.pid, "Must test the actual buf9_worker TID, not only leader PID")

        # 1. Buffer-only focus: gpMem->buffers[9] actually evaluated by RuntimeEvidenceProvider
        buf_focus = self._build_live_focus(buffers=[{
            "expression": "gpMem->buffers[9]",
            "symbol_path": "gpMem->buffers[9]",
            "type_name": "BufferSlot",
            "pool_expression": "*gpMem",
            "slot_index": 9,
            "evidence_basis": "POOL_SCAN",
        }])
        eng1 = ExpertDiagnosticEngine(corpus_dir=os.path.join(self.tmp_dir, "corpus_p11_buf"))
        sess1 = eng1.start_investigation(
            problem_statement="general health check",
            pid=self.proc.pid,
            companion_elf=self.bin_path,
            focus_selection=buf_focus,
        )
        sess1._step_classify()
        sess1._step_assess()
        sess1._step_plan()
        self.assertEqual(sess1.focus_application["status"], "planned")
        sess1._execute_focus_collection()
        self.assertEqual(sess1.focus_application["status"], "applied")
        self.assertEqual(len(sess1.focus_application["inspected_buffers"]), 1)
        ib = sess1.focus_application["inspected_buffers"][0]
        self.assertEqual(ib["expression"], "gpMem->buffers[9]")
        self.assertEqual(ib["fields"].get("size"), 1280)
        self.assertEqual(ib["fields"].get("in_use"), 1)
        self.assertTrue(sess1.focus_application["evidence_ids"])
        # Evidence records and TypedEvidence emitted into session
        self.assertTrue(any(r.evidence_id in sess1.focus_application["evidence_ids"] for r in sess1.collected_evidence_records))
        self.assertTrue(any(e.get("recipe_id") == "FOCUS_RUNTIME_COLLECTION" and "typed_evidence" in e for e in sess1.collected_evidence))

        # 2. Thread-only focus: actual buf9_worker TID inspected by RuntimeEvidenceProvider
        thr_focus = self._build_live_focus(threads=[{
            "tid": worker_tid,
            "thread_name": "buf9_worker",
            "evidence_basis": "RUNTIME_THREAD_INSPECT",
        }])
        eng2 = ExpertDiagnosticEngine(corpus_dir=os.path.join(self.tmp_dir, "corpus_p11_thr"))
        sess2 = eng2.start_investigation(
            problem_statement="general health check",
            pid=self.proc.pid,
            companion_elf=self.bin_path,
            focus_selection=thr_focus,
        )
        sess2._step_classify()
        sess2._step_assess()
        sess2._step_plan()
        sess2._execute_focus_collection()
        self.assertEqual(sess2.focus_application["status"], "applied")
        self.assertEqual(len(sess2.focus_application["inspected_threads"]), 1)
        it = sess2.focus_application["inspected_threads"][0]
        self.assertEqual(it["tid"], worker_tid)
        self.assertEqual(it["thread_name"], "buf9_worker")

        # 3. Combined buffer + owner-thread focus: observed relationship + full HTML/Markdown/JSON report
        comb_focus = self._build_live_focus(
            buffers=[{
                "expression": "gpMem->buffers[9]",
                "symbol_path": "gpMem->buffers[9]",
                "type_name": "BufferSlot",
                "pool_expression": "*gpMem",
                "slot_index": 9,
                "evidence_basis": "POOL_SCAN",
            }],
            threads=[{
                "tid": worker_tid,
                "thread_name": "buf9_worker",
                "evidence_basis": "STACK_POINTER_REFERENCE",
            }],
        )
        eng3 = ExpertDiagnosticEngine(corpus_dir=os.path.join(self.tmp_dir, "corpus_p11_comb"))
        res = diagnose(
            self.proc.pid,
            debug_image=self.bin_path,
            symptom="general health check",
            engine=eng3,
            time_limit_s=10.0,
            focus_selection=comb_focus,
        )
        fs_out = res.target["focus_selection"]
        self.assertEqual(fs_out["status"], "applied")
        self.assertEqual(fs_out["binding_verification_status"], "VERIFIED")
        self.assertTrue(fs_out["observed_relationships"], f"Expected observed buffer-thread relationship, got {fs_out}")
        self.assertTrue(any(r["tid"] == worker_tid for r in fs_out["observed_relationships"]))

        # Verify official HTML / Markdown / JSON reports contain real focus state
        sess3 = eng3.get_session(res.investigation_id)
        rfs = result_from_session(sess3)
        self.assertEqual(rfs["target"]["focus_selection"]["status"], "applied")
        extras = session_report_extras(sess3, sess3.build_diagnostic_report().to_dict())
        self.assertEqual(extras["focus_application"]["focus_digest"], comb_focus["selection_digest"])
        exported = export_incident_report(session=sess3, language="en")
        self.assertIn("Selected Focus", exported["report_markdown"])
        self.assertIn("gpMem->buffers[9]", exported["report_markdown"])
        self.assertIn("focus-summary", exported["report_html"])
        self.assertIn(comb_focus["selection_digest"][:12], exported["report_html"])

    def test_09_foreign_tid_static_candidate_forged_provenance_and_partial_failure(self) -> None:
        # STATIC_CANDIDATE rejected for buffers
        with self.assertRaises(FocusSelectionError) as ctx_sc:
            normalize_and_validate_focus_selection({
                "schema_version": "1.0",
                "buffers": [{"expression": "gpMem", "evidence_basis": "STATIC_CANDIDATE"}],
            })
        self.assertEqual(ctx_sc.exception.code, "STATIC_CANDIDATE_NOT_ALLOWED")

        # Pool/slot inconsistency rejected
        with self.assertRaises(FocusSelectionError) as ctx_sl:
            normalize_and_validate_focus_selection({
                "schema_version": "1.0",
                "buffers": [{"expression": "gpMem->buffers[9]", "pool_expression": "*gpMem", "slot_index": 3, "evidence_basis": "POOL_SCAN"}],
            })
        self.assertEqual(ctx_sl.exception.code, "INCONSISTENT_SLOT_INDEX")

        # PID consistency across target.pid and process_identity.pid enforced
        with self.assertRaises(FocusSelectionError) as ctx_pid:
            normalize_and_validate_focus_selection({
                "schema_version": "1.0",
                "target": {"pid": self.proc.pid, "process_identity": {"pid": self.proc.pid + 99}},
                "buffers": [{"expression": "gpMem->buffers[9]", "evidence_basis": "POOL_SCAN"}],
            })
        self.assertEqual(ctx_pid.exception.code, "TARGET_PID_MISMATCH")

        # Foreign TID rejected immediately before diagnosis
        foreign_focus = self._build_live_focus(threads=[{
            "tid": 999999,
            "thread_name": "foreign_worker",
            "evidence_basis": "RUNTIME_THREAD_INSPECT",
        }])
        ok, err, det = revalidate_focus_selection_against_target(
            foreign_focus, adapter=LocalTargetAdapter(), pid=self.proc.pid, debug_image=self.bin_path
        )
        self.assertFalse(ok)
        self.assertEqual(det["error_code"], "STALE_OR_FOREIGN_TID")

        # Forged preflight_token / unobserved buffer expression rejected over HTTP
        st_x, xr = self._http("POST", "/api/diagnose/preflight/xray", {"pid": self.proc.pid, "companion_elf": self.bin_path})
        self.assertEqual(st_x, 200)
        tok = xr["preflight_token"]
        forged_focus = self._build_live_focus(buffers=[{
            "expression": "g_forged_nonexistent_buf[0]",
            "symbol_path": "g_forged_nonexistent_buf[0]",
            "evidence_basis": "POOL_SCAN",
        }])
        forged_focus.pop("selection_digest", None)
        forged_focus["preflight_token"] = tok
        st_d, d_res = self._http("POST", "/api/diagnose", {
            "pid": self.proc.pid,
            "debug_image": self.bin_path,
            "focus_selection": forged_focus,
        })
        self.assertEqual(st_d, 200)
        self.assertFalse(d_res["success"])
        self.assertEqual(d_res["error"]["code"], "FORGED_OR_STALE_PREFLIGHT_PROVENANCE")

        # Partial failure: one valid buffer + one unresolvable expression -> partially_applied, valid buffer preserved
        part_focus = self._build_live_focus(buffers=[
            {"expression": "gpMem->buffers[9]", "symbol_path": "gpMem->buffers[9]", "pool_expression": "*gpMem", "slot_index": 9, "evidence_basis": "POOL_SCAN"},
            {"expression": "g_does_not_exist_xyz", "symbol_path": "g_does_not_exist_xyz", "evidence_basis": "RUNTIME_XRAY"},
        ])
        eng_p = ExpertDiagnosticEngine(corpus_dir=os.path.join(self.tmp_dir, "corpus_p11_part"))
        sess_p = eng_p.start_investigation(
            problem_statement="general health check",
            pid=self.proc.pid,
            companion_elf=self.bin_path,
            focus_selection=part_focus,
        )
        sess_p._step_classify()
        sess_p._step_assess()
        sess_p._step_plan()
        sess_p._execute_focus_collection()
        self.assertEqual(sess_p.focus_application["status"], "partially_applied")
        self.assertEqual(len(sess_p.focus_application["inspected_buffers"]), 1)
        self.assertEqual(len(sess_p.focus_application["unresolved_buffers"]), 1)

    def test_10_missing_remote_build_id_unverified_and_transport_no_local_fallback(self) -> None:
        # Missing remote Build ID -> UNVERIFIED (never silently VERIFIED!)
        fake_remote = mock.Mock()
        fake_remote.is_remote.return_value = True
        fake_remote.check_liveness.return_value = True
        fake_remote.get_process_identity.return_value = {"pid": 5555, "process_start_time": 12345}
        fake_remote.get_target_binary_identity.return_value = None
        fake_remote.get_proc_maps.return_value = []
        res_unv = validate_companion_elf_binding(fake_remote, 5555, self.bin_path)
        self.assertFalse(res_unv["valid"])
        self.assertEqual(res_unv["verification_status"], "UNVERIFIED")
        self.assertEqual(res_unv["error_code"], "TARGET_BUILD_ID_UNAVAILABLE")

        # Unknown/unsupported non-local transport must NEVER fall back to LocalTargetAdapter
        st, bad_tp = self._http("POST", "/api/diagnose/preflight/xray", {
            "pid": self.proc.pid,
            "companion_elf": self.bin_path,
            "transport": "unsupported_transport_xyz",
        })
        self.assertEqual(st, 200)
        self.assertFalse(bad_tp["success"])
        self.assertEqual(bad_tp["error"]["code"], "INVALID_TARGET")

    def test_11_canonical_evidence_ledger_admission_receipt_trust_and_rejection(self) -> None:
        from extractor.evidence_ledger import PROVENANCE_CLASS_IMPORTED_UNVERIFIED
        from extractor.incident_report import export_incident_report
        from extractor.typed_evidence import POLARITY_NEUTRAL

        worker_tid = self._find_buf9_worker_tid()
        comb_focus = self._build_live_focus(
            buffers=[{
                "expression": "gpMem->buffers[9]",
                "symbol_path": "gpMem->buffers[9]",
                "type_name": "BufferSlot",
                "pool_expression": "*gpMem",
                "slot_index": 9,
                "evidence_basis": "POOL_SCAN",
            }],
            threads=[{
                "tid": worker_tid,
                "thread_name": "buf9_worker",
                "evidence_basis": "STACK_POINTER_REFERENCE",
            }],
        )

        # 1. Canonical EvidenceLedger admission for Buffer, Thread, and Derived Relationship
        eng = ExpertDiagnosticEngine(corpus_dir=os.path.join(self.tmp_dir, "corpus_p12_adm"))
        sess = eng.start_investigation(
            problem_statement="general health check",
            pid=self.proc.pid,
            companion_elf=self.bin_path,
            focus_selection=comb_focus,
        )
        sess._step_classify()
        sess._step_assess()
        sess._step_plan()
        sess._execute_focus_collection()

        fa = sess.focus_application
        self.assertEqual(fa["status"], "applied")
        adm = fa["ledger_admission"]
        self.assertGreaterEqual(len(adm["admitted_ids"]), 2)
        self.assertEqual(adm["rejected_ids"], [])
        # Every admitted ID must exist in canonical EvidenceLedger
        for ev_id in adm["admitted_ids"]:
            self.assertTrue(sess.ledger.has(ev_id), f"Missing {ev_id} in EvidenceLedger")

        # Aggregate TypedEvidence must be POLARITY_NEUTRAL (never SUPPORTS/CONTRADICTS)
        f_evs = [e for e in sess.collected_evidence if e.get("recipe_id") == "FOCUS_RUNTIME_COLLECTION"]
        self.assertEqual(len(f_evs), 1)
        self.assertEqual(f_evs[0]["typed_evidence"]["polarity"], POLARITY_NEUTRAL)

        # Buffer-to-Thread relationship must reference actual source Buffer & Thread evidence IDs
        rels = fa["observed_relationships"]
        self.assertTrue(rels)
        buf_ev_id = fa["inspected_buffers"][0]["evidence_ids"][0]
        thr_ev_id = fa["inspected_threads"][0]["evidence_ids"][0]
        self.assertIn(buf_ev_id, rels[0]["source_evidence_ids"])
        self.assertIn(thr_ev_id, rels[0]["source_evidence_ids"])
        rel_ledger_rec = sess.ledger.get_record(rels[0]["evidence_id"])
        self.assertIsNotNone(rel_ledger_rec)
        self.assertEqual(rel_ledger_rec.nature.upper(), "INFERENCE")

        # Duplicate registration is idempotent
        first_rec = next(r for r in sess.collected_evidence_records if r.evidence_id == buf_ev_id)
        dup_st, _ = sess._admit_focus_record_to_ledger(first_rec, focus_rcpt=None, capture_epoch=1)
        self.assertTrue(dup_st.startswith("DUPLICATE"), f"Expected DUPLICATE, got {dup_st}")

        # 2. Missing LiveCaptureReceipt must remain downgraded to IMPORTED_UNVERIFIED (never authoritative)
        eng_unv = ExpertDiagnosticEngine(corpus_dir=os.path.join(self.tmp_dir, "corpus_p12_unv"))
        sess_unv = eng_unv.start_investigation(
            problem_statement="general health check",
            pid=self.proc.pid,
            companion_elf=self.bin_path,
            focus_selection=comb_focus,
        )
        sess_unv._step_classify()
        sess_unv._step_assess()
        sess_unv._step_plan()
        with mock.patch.object(sess_unv.adapter, "issue_live_receipt_for_session", side_effect=RuntimeError("no receipt")):
            sess_unv._execute_focus_collection()
        self.assertFalse(sess_unv.focus_application["provenance_trust"]["has_production_receipt"])
        self.assertEqual(sess_unv.focus_application["provenance_trust"]["authoritative_ids"], [])
        self.assertTrue(sess_unv.focus_application["provenance_trust"]["unverified_ids"])
        for uid in sess_unv.focus_application["provenance_trust"]["unverified_ids"]:
            lrec = sess_unv.ledger.get_record(uid)
            self.assertIsNotNone(lrec)
            self.assertEqual(lrec.provenance_class, PROVENANCE_CLASS_IMPORTED_UNVERIFIED)

        # 3. EvidenceLedger rejection must be surfaced and must NOT set status="applied"
        eng_rej = ExpertDiagnosticEngine(corpus_dir=os.path.join(self.tmp_dir, "corpus_p12_rej"))
        sess_rej = eng_rej.start_investigation(
            problem_statement="general health check",
            pid=self.proc.pid,
            companion_elf=self.bin_path,
            focus_selection=comb_focus,
        )
        sess_rej._step_classify()
        sess_rej._step_assess()
        sess_rej._step_plan()
        with mock.patch.object(sess_rej, "_record_authoritative_evidence_in_ledger", return_value="FAILED: simulated ledger policy rejection"):
            sess_rej._execute_focus_collection()
        self.assertNotEqual(sess_rej.focus_application["status"], "applied")
        self.assertTrue(sess_rej.focus_application["ledger_admission"]["rejected_ids"])
        self.assertTrue(sess_rej.focus_application["ledger_admission"]["rejections"])

        # 4. HTML / Markdown / JSON reports agree on ledger admission & trust state
        exported = export_incident_report(session=sess, language="en")
        self.assertIn("EvidenceLedger Admission:", exported["report_markdown"])
        self.assertIn("EvidenceLedger Admission:", exported["report_html"])

    def test_12_epoch_dedup_cache_invalidation_per_tid_sampling_budget_and_resume_recovery(self) -> None:
        from extractor.observation_budget import ObservationBudgetLimits, ObservationBudgetTracker

        worker_tid = self._find_buf9_worker_tid()
        buf_focus = self._build_live_focus(buffers=[{
            "expression": "gpMem->buffers[9]",
            "symbol_path": "gpMem->buffers[9]",
            "type_name": "BufferSlot",
            "pool_expression": "*gpMem",
            "slot_index": 9,
            "evidence_basis": "POOL_SCAN",
        }])
        eng = ExpertDiagnosticEngine(corpus_dir=os.path.join(self.tmp_dir, "corpus_p12_cache"))
        sess = eng.start_investigation(
            problem_statement="general health check",
            pid=self.proc.pid,
            companion_elf=self.bin_path,
            focus_selection=buf_focus,
        )
        ep = sess.evidence_provider

        # Same epoch + same target identity -> zero duplicate physical reads
        with mock.patch.object(ep, "evaluate_dwarf_expression", wraps=ep.evaluate_dwarf_expression) as spy_eval:
            obs1, _ = ep.collect_focus_observations(self.proc.pid, self.bin_path, buf_focus, epoch_id=1, session_id="s1")
            obs2, _ = ep.collect_focus_observations(self.proc.pid, self.bin_path, buf_focus, epoch_id=1, session_id="s1")
            self.assertEqual(spy_eval.call_count, 1)
            self.assertEqual(obs1["cache_reuse"]["physical_reads"], 1)
            self.assertEqual(obs2["cache_reuse"]["physical_reads"], 0)
            self.assertEqual(obs2["cache_reuse"]["reused_reads"], 1)

            # New epoch permits a fresh read
            obs3, _ = ep.collect_focus_observations(self.proc.pid, self.bin_path, buf_focus, epoch_id=2, session_id="s1")
            self.assertEqual(spy_eval.call_count, 2)
            self.assertEqual(obs3["cache_reuse"]["physical_reads"], 1)

            # Target identity change (different process_start_time) invalidates cache
            changed_focus = dict(buf_focus)
            changed_focus["target"] = dict(buf_focus["target"])
            changed_focus["target"]["process_identity"] = dict(buf_focus["target"]["process_identity"])
            changed_focus["target"]["process_identity"]["process_start_time"] = int(buf_focus["target"]["process_identity"]["process_start_time"]) + 1
            obs4, _ = ep.collect_focus_observations(self.proc.pid, self.bin_path, changed_focus, epoch_id=2, session_id="s1")
            self.assertEqual(spy_eval.call_count, 3)
            self.assertEqual(obs4["cache_reuse"]["physical_reads"], 1)

        # Per-TID filtered path used when adapter exposes read_thread_sample(pid, tid)
        thr_focus = self._build_live_focus(threads=[{
            "tid": worker_tid,
            "thread_name": "buf9_worker",
            "evidence_basis": "RUNTIME_THREAD_INSPECT",
        }])
        ep.adapter.read_thread_sample = mock.Mock(return_value={"tid": worker_tid, "name": "buf9_worker", "state": "S", "syscall": "clock_nanosleep"})
        try:
            obs_t, _ = ep.collect_focus_observations(self.proc.pid, self.bin_path, thr_focus, epoch_id=10, session_id="s2")
            self.assertEqual(obs_t["thread_sampling_mode"], "per_tid_filtered")
            ep.adapter.read_thread_sample.assert_called_once_with(self.proc.pid, worker_tid)
        finally:
            delattr(ep.adapter, "read_thread_sample")

        # Budget exhaustion preserves partial Focus records
        tight_bt = ObservationBudgetTracker(ObservationBudgetLimits(max_samples=1, max_bytes_read=65536, max_wall_clock_ms=5000.0))
        tight_bt.start()
        two_buf_focus = self._build_live_focus(buffers=[
            {"expression": "gpMem->buffers[9]", "symbol_path": "gpMem->buffers[9]", "pool_expression": "*gpMem", "slot_index": 9, "evidence_basis": "POOL_SCAN"},
            {"expression": "gpMem->buffers[14]", "symbol_path": "gpMem->buffers[14]", "pool_expression": "*gpMem", "slot_index": 14, "evidence_basis": "POOL_SCAN"},
        ])
        ep_tight = ExpertDiagnosticEngine(corpus_dir=os.path.join(self.tmp_dir, "corpus_p12_b")).start_investigation(
            problem_statement="general health check", pid=self.proc.pid, companion_elf=self.bin_path, budget_tracker=tight_bt
        ).evidence_provider
        obs_b, _ = ep_tight.collect_focus_observations(self.proc.pid, self.bin_path, two_buf_focus, epoch_id=1, session_id="sb")
        self.assertTrue(obs_b["budget_exhausted"])
        self.assertEqual(len(obs_b["inspected_buffers"]), 1)
        self.assertEqual(len(obs_b["unresolved_buffers"]), 1)

        # Resume after successful Focus collection does not recollect or duplicate ledger entries;
        # Resume after interrupted admission (collected record missing from ledger) recovers safely!
        corpus_r = os.path.join(self.tmp_dir, "corpus_p12_res")
        eng_r = ExpertDiagnosticEngine(corpus_dir=corpus_r)
        sess_r = eng_r.start_investigation(
            problem_statement="general health check",
            pid=self.proc.pid,
            companion_elf=self.bin_path,
            focus_selection=buf_focus,
        )
        sess_r._step_classify()
        sess_r._step_assess()
        sess_r._step_plan()
        sess_r._execute_focus_collection()
        orig_ledger_count = len(sess_r.ledger.records)
        sess_r._save_to_disk()
        inv_id = sess_r.investigation_id

        eng_r2 = ExpertDiagnosticEngine(corpus_dir=corpus_r)
        resumed = eng_r2.continue_investigation(inv_id, collected_only=True, focus_selection=buf_focus)
        self.assertEqual(len(resumed.ledger.records), orig_ledger_count)
        self.assertEqual(resumed.focus_application["status"], "applied")

        # Interrupted admission recovery: simulate focus record collected but not yet admitted in ledger
        buf_ev_id = resumed.focus_application["inspected_buffers"][0]["evidence_ids"][0]
        resumed.ledger._by_id.pop(buf_ev_id, None)
        resumed.focus_application["ledger_admission"]["admitted_ids"] = []
        resumed._reconcile_focus_ledger_on_resume(new_focus_epoch=False)
        self.assertTrue(resumed.ledger.has(buf_ev_id))
        self.assertIn(buf_ev_id, resumed.focus_application["ledger_admission"]["admitted_ids"])

if __name__ == "__main__":
    unittest.main()
