"""Phase 1.2-C.2: Focus Input Contract Closure — Parser, Identity Failure, & CLI/MCP Consistency Tests."""

from __future__ import annotations

import builtins
import contextlib
import io
import json
import math
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

from extractor import cli as ds_cli
from extractor.expert_diagnostic_engine import ExpertDiagnosticEngine
from extractor.preflight_focus import (
    FocusSelectionError,
    MAX_FOCUS_TIME_LIMIT_S,
    _parse_simple_yaml_fallback,
    build_focus_selection_from_inputs,
    load_focus_selection_file,
    validate_focus_time_limit,
)
from extractor.target_adapter import LocalTargetAdapter, inspect_elf
from scripts.mcp_server import runtime_diagnose_process
from tests.test_phase1_preflight_focus_selection import PHASE38_CPP_SRC


class _StubAdapter:
    def __init__(self, *, remote: bool = False, identity: object = None, exc: Exception | None = None):
        self._remote = remote
        self._identity = identity
        self._exc = exc

    def is_remote(self) -> bool:
        return self._remote

    def get_process_identity(self, pid: int, force: bool = False):
        if self._exc is not None:
            raise self._exc
        return self._identity


class TestFocusInputContractClosure(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.tmp_dir = tempfile.mkdtemp(prefix="ds_phase12c2_")
        cls.src_path = os.path.join(cls.tmp_dir, "pool_target.cpp")
        cls.bin_path = os.path.join(cls.tmp_dir, "pool_target_nostrip")
        cls.other_src = os.path.join(cls.tmp_dir, "other_target.cpp")
        cls.other_bin = os.path.join(cls.tmp_dir, "other_target_nostrip")

        with open(cls.src_path, "w", encoding="utf-8") as f:
            f.write(PHASE38_CPP_SRC)
        with open(cls.other_src, "w", encoding="utf-8") as f:
            f.write("int g_other = 11; int main() { return g_other; }\n")

        subprocess.run(
            ["g++", "-g", "-O0", "-pthread", cls.src_path, "-o", cls.bin_path],
            check=True,
            capture_output=True,
        )
        subprocess.run(
            ["g++", "-g", "-O0", cls.other_src, "-o", cls.other_bin],
            check=True,
            capture_output=True,
        )
        cls.proc = subprocess.Popen([cls.bin_path])
        time.sleep(0.35)
        cls.bin_ident = inspect_elf(cls.bin_path)
        cls.other_ident = inspect_elf(cls.other_bin)

        tids = sorted(int(e) for e in os.listdir(f"/proc/{cls.proc.pid}/task") if e.isdigit())
        cls.worker_tid = next((t for t in tids if t != cls.proc.pid), cls.proc.pid)

    @classmethod
    def tearDownClass(cls) -> None:
        if getattr(cls, "proc", None) and cls.proc.poll() is None:
            cls.proc.terminate()
            try:
                cls.proc.wait(timeout=3)
            except Exception:
                cls.proc.kill()
        shutil.rmtree(cls.tmp_dir, ignore_errors=True)

    def _write(self, name: str, content: str) -> str:
        path = os.path.join(self.tmp_dir, name)
        with open(path, "w", encoding="utf-8") as f:
            f.write(content)
        return path

    def _run_cli(self, argv_tail: list[str]) -> tuple[int, str, str]:
        out_buf = io.StringIO()
        err_buf = io.StringIO()
        rc = 0
        with mock.patch.object(sys, "argv", ["dynamic-state", *argv_tail]):
            with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
                try:
                    ds_cli.main()
                except SystemExit as exc:
                    rc = int(exc.code) if isinstance(exc.code, int) else 1
        return rc, out_buf.getvalue(), err_buf.getvalue()

    # ------------------------------------------------------------------
    # Section 1: YAML & JSON Parser & Schema Contract
    # ------------------------------------------------------------------
    def test_01_nested_focus_and_quoted_special_chars_pyyaml_and_fallback(self) -> None:
        yaml_text = f"""# Nested focus block with quoted YAML special characters
symptom: "slot #9: stall [check] 'ok' \\"quoted\\""
time_limit_s: 25.5
focus:
  schema_version: "1.0"
  debug_image:
    companion_elf: "{self.bin_path}"
  buffers:
    - expression: "gpMem->buffers[9]"
      pool_expression: "*gpMem"
      slot_index: 9
      evidence_basis: "POOL_SCAN"
  threads:
    - {self.worker_tid}
"""
        path = self._write("nested_focus.yaml", yaml_text)

        # PyYAML path
        parsed_pyyaml = load_focus_selection_file(path)
        # Fallback parser path (simulate PyYAML unavailable)
        parsed_fallback = _parse_simple_yaml_fallback(yaml_text)
        self.assertEqual(parsed_pyyaml, parsed_fallback)
        self.assertEqual(parsed_fallback["symptom"], "slot #9: stall [check] 'ok' \"quoted\"")
        self.assertEqual(parsed_fallback["time_limit_s"], 25.5)
        self.assertEqual(parsed_fallback["focus"]["debug_image"]["companion_elf"], self.bin_path)
        self.assertEqual(parsed_fallback["focus"]["buffers"][0]["slot_index"], 9)

        # Also test nested `focus_selection:` wrapper with forced ImportError fallback
        real_import = builtins.__import__

        def _block_yaml(name, *args, **kwargs):
            if name == "yaml":
                raise ImportError("yaml blocked for fallback test")
            return real_import(name, *args, **kwargs)

        nested_fs_path = self._write(
            "nested_focus_selection.yaml",
            f"""symptom: 'single ''quoted'' #hash: val'
focus_selection:
  buffers:
    - gpMem->buffers[9]
  threads:
    - {self.worker_tid}
""",
        )
        with mock.patch.object(builtins, "__import__", side_effect=_block_yaml):
            fs, meta = build_focus_selection_from_inputs(
                self.proc.pid,
                debug_image=self.bin_path,
                focus_file=nested_fs_path,
                adapter=LocalTargetAdapter(),
                selection_origin="cli",
            )
        self.assertEqual(meta["symptom"], "single 'quoted' #hash: val")
        self.assertEqual(fs["buffers"][0]["expression"], "gpMem->buffers[9]")
        self.assertEqual(fs["threads"][0]["tid"], self.worker_tid)

    def test_02_fallback_parser_rejects_malformed_and_unsupported_yaml(self) -> None:
        bad_cases = [
            ("tab_indent", "buffers:\n\t- gpMem->buffers[9]\n", "INVALID_FOCUS_YAML"),
            ("unclosed_quote", 'symptom: "unclosed\nbuffers:\n  - gpMem->buffers[9]\n', "INVALID_FOCUS_YAML"),
            ("flow_map", "target: {pid: 1234}\n", "INVALID_FOCUS_YAML"),
            ("flow_list", "buffers: [gpMem->buffers[9]]\n", "INVALID_FOCUS_YAML"),
            ("anchor", "symptom: &a test\n", "INVALID_FOCUS_YAML"),
            ("alias", "symptom: *a\n", "INVALID_FOCUS_YAML"),
            ("block_scalar", "symptom: |\n  line1\n", "INVALID_FOCUS_YAML"),
            ("multi_doc", "---\nsymptom: a\n---\nsymptom: b\n", "INVALID_FOCUS_YAML"),
            ("orphan_line", "just_a_bare_word\n", "INVALID_FOCUS_YAML"),
            ("non_map_root", "- gpMem->buffers[9]\n", "INVALID_FOCUS_FILE"),
            ("duplicate_key", "symptom: first\nsymptom: second\n", "DUPLICATE_YAML_KEY"),
            ("empty", "   # only comment\n", "INVALID_FOCUS_FILE"),
        ]
        for label, content, expected_code in bad_cases:
            with self.subTest(case=label):
                with self.assertRaises(FocusSelectionError) as ctx:
                    _parse_simple_yaml_fallback(content)
                self.assertEqual(ctx.exception.code, expected_code)

    def test_03_duplicate_keys_and_invalid_root_or_nested_types_rejected(self) -> None:
        # Duplicate YAML key via load_focus_selection_file (PyYAML)
        dup_yaml = self._write("dup.yaml", "symptom: a\nsymptom: b\n")
        with self.assertRaises(FocusSelectionError) as ctx:
            load_focus_selection_file(dup_yaml)
        self.assertEqual(ctx.exception.code, "DUPLICATE_YAML_KEY")

        # Duplicate JSON key
        dup_json = self._write("dup.json", '{"symptom": "a", "symptom": "b"}')
        with self.assertRaises(FocusSelectionError) as ctx:
            load_focus_selection_file(dup_json)
        self.assertEqual(ctx.exception.code, "DUPLICATE_JSON_KEY")

        # Non-object JSON root
        arr_json = self._write("arr.json", '["gpMem->buffers[9]"]')
        with self.assertRaises(FocusSelectionError) as ctx:
            load_focus_selection_file(arr_json)
        self.assertEqual(ctx.exception.code, "INVALID_FOCUS_FILE")

        # Invalid nested types & unknown keys
        schema_bad = [
            ("unknown_key", {"bufer": ["gpMem->buffers[9]"]}, "INVALID_FOCUS_SCHEMA"),
            ("both_wrappers", {"focus": {"buffers": ["a"]}, "focus_selection": {"buffers": ["b"]}}, "INVALID_FOCUS_SCHEMA"),
            ("focus_not_dict", {"focus": "not_a_dict"}, "INVALID_FOCUS_SCHEMA"),
            ("buffers_str", {"buffers": "gpMem->buffers[9]"}, "INVALID_BUFFER_EXPRESSION"),
            ("threads_int", {"threads": 1234}, "INVALID_THREAD_TID"),
            ("symptom_int", {"symptom": 42, "buffers": ["gpMem->buffers[9]"]}, "INVALID_FOCUS_SCHEMA"),
            ("debug_image_list", {"debug_image": ["a"], "buffers": ["gpMem->buffers[9]"]}, "INVALID_FOCUS_SCHEMA"),
            ("target_str", {"target": "localhost", "buffers": ["gpMem->buffers[9]"]}, "INVALID_FOCUS_SCHEMA"),
            ("bad_tid_zero", {"threads": [0]}, "INVALID_THREAD_TID"),
            ("bad_tid_bool", {"threads": [True]}, "INVALID_THREAD_TID"),
            ("bad_buf_empty", {"buffers": [""]}, "INVALID_BUFFER_EXPRESSION"),
        ]
        for label, payload, expected_code in schema_bad:
            with self.subTest(case=label):
                p = self._write(f"bad_{label}.json", json.dumps(payload))
                with self.assertRaises(FocusSelectionError) as ctx:
                    build_focus_selection_from_inputs(self.proc.pid, focus_file=p, adapter=LocalTargetAdapter())
                self.assertEqual(ctx.exception.code, expected_code)

    def test_04_time_limit_validation_and_duplicate_buffer_handling(self) -> None:
        for bad_tl in (0, -1, -0.5, float("nan"), float("inf"), float("-inf"), True, False, "15", MAX_FOCUS_TIME_LIMIT_S + 1):
            with self.subTest(bad_tl=bad_tl):
                with self.assertRaises(FocusSelectionError) as ctx:
                    validate_focus_time_limit(bad_tl)
                self.assertEqual(ctx.exception.code, "INVALID_TIME_LIMIT")
        self.assertEqual(validate_focus_time_limit(20), 20.0)
        self.assertEqual(validate_focus_time_limit(MAX_FOCUS_TIME_LIMIT_S), MAX_FOCUS_TIME_LIMIT_S)

        # Identical duplicate buffers & threads are deduplicated deterministically
        fs, _ = build_focus_selection_from_inputs(
            self.proc.pid,
            debug_image=self.bin_path,
            focus_buffers=["gpMem->buffers[9]", "gpMem->buffers[9]", "gpMem->buffers[0]"],
            focus_tids=[self.worker_tid, self.worker_tid],
            adapter=LocalTargetAdapter(),
        )
        self.assertEqual([b["expression"] for b in fs["buffers"]], ["gpMem->buffers[9]", "gpMem->buffers[0]"])
        self.assertEqual([t["tid"] for t in fs["threads"]], [self.worker_tid])

        # Conflicting pool/slot metadata on the same buffer expression is rejected
        with self.assertRaises(FocusSelectionError) as ctx:
            build_focus_selection_from_inputs(
                self.proc.pid,
                debug_image=self.bin_path,
                focus_selection={
                    "buffers": [
                        {"expression": "gpMem->buffers[9]", "slot_index": 9, "evidence_basis": "POOL_SCAN"},
                        {"expression": "gpMem->buffers[9]", "slot_index": 3, "evidence_basis": "POOL_SCAN"},
                    ]
                },
                adapter=LocalTargetAdapter(),
            )
        self.assertEqual(ctx.exception.code, "CONFLICTING_BUFFER_ENTRY")

    # ------------------------------------------------------------------
    # Section 2: Identity Resolution Failure Behavior & State Distinctions
    # ------------------------------------------------------------------
    def test_05_identity_resolution_failure_modes_never_swallowed_or_false_verified(self) -> None:
        # 1. Adapter initialization failure
        with mock.patch("extractor.target_adapter.LocalTargetAdapter", side_effect=RuntimeError("adapter init boom")):
            fs, meta = build_focus_selection_from_inputs(
                self.proc.pid,
                debug_image=self.bin_path,
                focus_buffers=["gpMem->buffers[9]"],
            )
        ir = meta["identity_resolution"]
        self.assertTrue(ir["config_parsed"])
        self.assertTrue(ir["focus_normalized"])
        self.assertFalse(ir["identity_verified"])
        self.assertEqual(ir["status"], "failed")
        self.assertEqual(ir["reason"], "adapter_init_failed:RuntimeError")

        # 2. Local process identity lookup failure
        _, meta_loc = build_focus_selection_from_inputs(
            self.proc.pid,
            debug_image=self.bin_path,
            focus_buffers=["gpMem->buffers[9]"],
            adapter=_StubAdapter(remote=False, exc=PermissionError("proc denied")),
        )
        self.assertFalse(meta_loc["identity_resolution"]["identity_verified"])
        self.assertEqual(meta_loc["identity_resolution"]["status"], "failed")
        self.assertEqual(meta_loc["identity_resolution"]["reason"], "local_identity_lookup_failed:PermissionError")

        # 3. SSH timeout
        _, meta_ssh = build_focus_selection_from_inputs(
            self.proc.pid,
            debug_image=self.bin_path,
            target={"remote_host": "192.0.2.10"},
            focus_buffers=["gpMem->buffers[9]"],
            adapter=_StubAdapter(remote=True, exc=TimeoutError("SSH command timed out")),
        )
        self.assertFalse(meta_ssh["identity_resolution"]["identity_verified"])
        self.assertEqual(meta_ssh["identity_resolution"]["status"], "failed")
        self.assertEqual(meta_ssh["identity_resolution"]["reason"], "ssh_timeout")

        # 4. Remote process exit
        _, meta_exit = build_focus_selection_from_inputs(
            self.proc.pid,
            debug_image=self.bin_path,
            target={"remote_host": "192.0.2.10"},
            focus_buffers=["gpMem->buffers[9]"],
            adapter=_StubAdapter(remote=True, exc=ProcessLookupError("process exited")),
        )
        self.assertFalse(meta_exit["identity_resolution"]["identity_verified"])
        self.assertEqual(meta_exit["identity_resolution"]["reason"], "remote_process_exited")

        # 5. Missing live Build ID (must NEVER substitute companion ELF Build ID into live_build_id)
        _, meta_nobid = build_focus_selection_from_inputs(
            self.proc.pid,
            debug_image=self.bin_path,
            focus_buffers=["gpMem->buffers[9]"],
            adapter=_StubAdapter(
                remote=False,
                identity={
                    "pid": self.proc.pid,
                    "host_identity": "host-a",
                    "boot_id": "boot-a",
                    "start_time": "100",
                    "executable": self.bin_path,
                },
            ),
        )
        ir_nb = meta_nobid["identity_resolution"]
        self.assertFalse(ir_nb["identity_verified"])
        self.assertEqual(ir_nb["status"], "unverified")
        self.assertEqual(ir_nb["reason"], "missing_live_build_id")
        self.assertIsNone(ir_nb["live_build_id"])
        self.assertEqual(ir_nb["companion_build_id"], self.bin_ident.build_id)

        # 6. Malformed identity response (non-dict)
        _, meta_mal = build_focus_selection_from_inputs(
            self.proc.pid,
            debug_image=self.bin_path,
            focus_buffers=["gpMem->buffers[9]"],
            adapter=_StubAdapter(remote=False, identity="not-a-dict"),
        )
        self.assertFalse(meta_mal["identity_resolution"]["identity_verified"])
        self.assertEqual(meta_mal["identity_resolution"]["status"], "failed")
        self.assertIn("malformed", meta_mal["identity_resolution"]["reason"])

        # 7. PID mismatch (explicit focus_selection.target.pid != pid -> raises TARGET_PID_MISMATCH)
        with self.assertRaises(FocusSelectionError) as ctx_pid:
            build_focus_selection_from_inputs(
                self.proc.pid,
                debug_image=self.bin_path,
                focus_selection={"target": {"pid": self.proc.pid + 999}, "buffers": [{"expression": "gpMem->buffers[9]"}]},
                adapter=LocalTargetAdapter(),
            )
        self.assertEqual(ctx_pid.exception.code, "TARGET_PID_MISMATCH")

        # 8. Live PID mismatch from adapter
        _, meta_lpid = build_focus_selection_from_inputs(
            self.proc.pid,
            debug_image=self.bin_path,
            focus_buffers=["gpMem->buffers[9]"],
            adapter=_StubAdapter(remote=False, identity={"pid": self.proc.pid + 50, "host_identity": "h", "boot_id": "b", "start_time": "1"}),
        )
        self.assertFalse(meta_lpid["identity_resolution"]["identity_verified"])
        self.assertEqual(meta_lpid["identity_resolution"]["status"], "mismatch")
        self.assertEqual(meta_lpid["identity_resolution"]["reason"], "live_pid_mismatch")

        # 9. Companion ELF Build ID mismatch
        _, meta_cbid = build_focus_selection_from_inputs(
            self.proc.pid,
            debug_image=self.other_bin,
            focus_buffers=["gpMem->buffers[9]"],
            adapter=LocalTargetAdapter(),
        )
        ir_cb = meta_cbid["identity_resolution"]
        self.assertFalse(ir_cb["identity_verified"])
        self.assertEqual(ir_cb["status"], "mismatch")
        self.assertEqual(ir_cb["reason"], "companion_build_id_mismatch")
        self.assertNotEqual(ir_cb["live_build_id"], ir_cb["companion_build_id"])

        # 10. Even when live identity resolves cleanly, parse stage NEVER claims identity_verified=True
        _, meta_ok = build_focus_selection_from_inputs(
            self.proc.pid,
            debug_image=self.bin_path,
            focus_buffers=["gpMem->buffers[9]"],
            adapter=LocalTargetAdapter(),
        )
        self.assertEqual(meta_ok["identity_resolution"]["status"], "resolved")
        self.assertFalse(meta_ok["identity_resolution"]["identity_verified"])

    # ------------------------------------------------------------------
    # Section 3: CLI & MCP Consistency & Deterministic Precedence
    # ------------------------------------------------------------------
    def test_06_deterministic_precedence_and_json_vs_yaml_consistency(self) -> None:
        # Conflicting debug_image, symptom, time_limit_s: explicit CLI/MCP args MUST override file
        yaml_file = self._write(
            "precedence.yaml",
            f"""symptom: "file symptom"
debug_image: "{self.other_bin}"
time_limit_s: 55
buffers:
  - gpMem->buffers[9]
""",
        )
        json_file = self._write(
            "precedence.json",
            json.dumps({
                "symptom": "file symptom",
                "debug_image": self.other_bin,
                "time_limit_s": 55,
                "buffers": ["gpMem->buffers[9]"],
            }),
        )

        # Explicitly overriding debug_image with the REAL matching binary must refresh build_id & verify cleanly
        fs_yaml, meta_yaml = build_focus_selection_from_inputs(
            self.proc.pid,
            debug_image=self.bin_path,
            symptom="explicit symptom",
            time_limit_s=18.0,
            focus_file=yaml_file,
            focus_tids=[self.worker_tid],
            adapter=LocalTargetAdapter(),
            selection_origin="cli",
        )
        fs_json, meta_json = build_focus_selection_from_inputs(
            self.proc.pid,
            debug_image=self.bin_path,
            symptom="explicit symptom",
            time_limit_s=18.0,
            focus_file=json_file,
            focus_tids=[self.worker_tid],
            adapter=LocalTargetAdapter(),
            selection_origin="cli",
        )
        self.assertEqual(meta_yaml["debug_image"], self.bin_path)
        self.assertEqual(meta_yaml["symptom"], "explicit symptom")
        self.assertEqual(meta_yaml["time_limit_s"], 18.0)
        self.assertEqual(fs_yaml["debug_image"]["companion_elf"], self.bin_path)
        self.assertEqual(fs_yaml["debug_image"]["build_id"], self.bin_ident.build_id)
        self.assertEqual(fs_yaml["selection_digest"], fs_json["selection_digest"])

        # CLI end-to-end with JSON file + overriding -d / --symptom / --time-limit / --focus-tid
        rc, stdout, stderr = self._run_cli([
            "diagnose",
            "-p", str(self.proc.pid),
            "--focus-file", json_file,
            "-d", self.bin_path,
            "--symptom", "explicit cli symptom",
            "--time-limit", "18",
            "--focus-tid", str(self.worker_tid),
            "--corpus", os.path.join(self.tmp_dir, "corpus_prec_cli"),
            "--json",
        ])
        self.assertEqual(rc, 0, stderr)
        cli_out = json.loads(stdout)
        cli_tfs = (cli_out.get("target") or {}).get("focus_selection") or {}
        self.assertEqual(cli_tfs.get("status"), "applied")
        self.assertTrue(cli_tfs.get("identity_verified"))

        # MCP end-to-end with identical override -> consistent verified behavior
        mcp_out = json.loads(
            runtime_diagnose_process(
                pid=self.proc.pid,
                focus_file=yaml_file,
                debug_image=self.bin_path,
                symptom="explicit mcp symptom",
                time_limit_s=18.0,
                focus_tids=[self.worker_tid],
            )
        )
        mcp_tfs = (mcp_out.get("target") or {}).get("focus_selection") or {}
        self.assertEqual(mcp_tfs.get("status"), "applied")
        self.assertTrue(mcp_tfs.get("identity_verified"))

    def test_07_cli_and_mcp_error_handling_without_tracebacks(self) -> None:
        bad_yaml = self._write("bad_syntax.yaml", 'symptom: "unclosed\n')
        cases = [
            ("malformed_file", ["--focus-file", bad_yaml], {"focus_file": bad_yaml}, "INVALID_FOCUS_YAML"),
            ("nonexistent_file", ["--focus-file", "/nonexistent/focus.yaml"], {"focus_file": "/nonexistent/focus.yaml"}, "FOCUS_FILE_NOT_FOUND"),
            ("empty_file_arg", ["--focus-file", ""], {"focus_file": ""}, "INVALID_FOCUS_FILE"),
            ("invalid_tid", ["--focus-tid", "0"], {"focus_tids": [0]}, "INVALID_THREAD_TID"),
            ("invalid_buffer", ["--focus-buffer", "0x7f1234"], {"focus_buffers": ["0x7f1234"]}, "RAW_ADDRESS_NOT_ALLOWED"),
            ("invalid_time_limit", ["--time-limit", "-5", "--focus-buffer", "gpMem->buffers[9]"], {"time_limit_s": -5.0, "focus_buffers": ["gpMem->buffers[9]"]}, "INVALID_TIME_LIMIT"),
        ]
        for label, cli_args, mcp_kwargs, expected_code in cases:
            with self.subTest(case=label):
                rc, _, err = self._run_cli(["diagnose", "-p", str(self.proc.pid), *cli_args, "--json"])
                self.assertEqual(rc, 2)
                self.assertIn(expected_code, err)
                self.assertNotIn("Traceback", err)

                mcp_res = json.loads(runtime_diagnose_process(pid=self.proc.pid, **mcp_kwargs))
                self.assertFalse(mcp_res.get("success"))
                self.assertEqual(mcp_res.get("error_code"), "INVALID_PARAM")
                self.assertEqual(mcp_res.get("focus_error_code"), expected_code)
                self.assertNotIn("Traceback", json.dumps(mcp_res))

        # Invalid PID on both CLI and MCP
        rc_pid, _, err_pid = self._run_cli(["diagnose", "-p", "1", "--focus-buffer", "gpMem->buffers[9]", "--json"])
        self.assertEqual(rc_pid, 2)
        self.assertIn("INVALID_TARGET_PID", err_pid)
        mcp_pid = json.loads(runtime_diagnose_process(pid=1, focus_buffers=["gpMem->buffers[9]"]))
        self.assertFalse(mcp_pid.get("success"))


if __name__ == "__main__":
    unittest.main()
