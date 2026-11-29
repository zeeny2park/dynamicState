"""Unit & end-to-end tests for CLI / MCP Focus Selection and routine YAML/JSON input."""

from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

from extractor import cli as ds_cli
from extractor.preflight_focus import (
    _parse_simple_yaml_fallback,
    build_focus_selection_from_inputs,
    load_focus_selection_file,
)
from extractor.target_adapter import LocalTargetAdapter, inspect_elf
from scripts.mcp_server import runtime_diagnose_process
from tests.test_phase1_preflight_focus_selection import PHASE38_CPP_SRC


class TestCliMcpFocusYaml(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.tmp_dir = tempfile.mkdtemp(prefix="ds_cli_mcp_focus_")
        cls.src_path = os.path.join(cls.tmp_dir, "pool_target.cpp")
        cls.bin_path = os.path.join(cls.tmp_dir, "pool_target_nostrip")
        cls.other_src = os.path.join(cls.tmp_dir, "other_target.cpp")
        cls.other_bin = os.path.join(cls.tmp_dir, "other_target_nostrip")

        with open(cls.src_path, "w", encoding="utf-8") as f:
            f.write(PHASE38_CPP_SRC)
        with open(cls.other_src, "w", encoding="utf-8") as f:
            f.write("int g_other = 7; int main() { return g_other; }\n")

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

        tids = sorted(
            int(ent) for ent in os.listdir(f"/proc/{cls.proc.pid}/task") if ent.isdigit()
        )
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

    def _write_file(self, name: str, content: str) -> str:
        path = os.path.join(self.tmp_dir, name)
        with open(path, "w", encoding="utf-8") as f:
            f.write(content)
        return path

    def _run_cli(self, argv_tail: list[str]) -> tuple[int, str, str]:
        """Run extractor.cli.main() in-process so ptrace_scope=1 allows reading child cls.proc."""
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

    def test_01_simple_yaml_loader_and_fallback_parser(self) -> None:
        yaml_text = f"""# Routine focus check
symptom: "buffer slot 9 ownership check"
debug_image: "{self.bin_path}"
time_limit_s: 15
buffers:
  - gpMem->buffers[9]
threads:
  - {self.worker_tid}
"""
        path = self._write_file("routine_check.yaml", yaml_text)

        loaded = load_focus_selection_file(path)
        self.assertEqual(loaded["symptom"], "buffer slot 9 ownership check")
        self.assertEqual(loaded["debug_image"], self.bin_path)
        self.assertEqual(loaded["buffers"], ["gpMem->buffers[9]"])
        self.assertEqual(loaded["threads"], [self.worker_tid])

        # Verify zero-dependency fallback parser handles the exact same YAML
        fb = _parse_simple_yaml_fallback(yaml_text)
        self.assertEqual(fb["symptom"], "buffer slot 9 ownership check")
        self.assertEqual(fb["buffers"], ["gpMem->buffers[9]"])
        self.assertEqual(fb["threads"], [self.worker_tid])

        fs, defaults = build_focus_selection_from_inputs(
            self.proc.pid,
            focus_file=path,
            adapter=LocalTargetAdapter(),
            selection_origin="cli",
        )
        self.assertIsNotNone(fs)
        self.assertEqual(fs["selection_origin"], "cli")
        self.assertEqual(fs["target"]["pid"], self.proc.pid)
        self.assertEqual(fs["debug_image"]["build_id"], self.bin_ident.build_id)
        self.assertEqual(fs["buffers"][0]["expression"], "gpMem->buffers[9]")
        self.assertEqual(fs["threads"][0]["tid"], self.worker_tid)
        self.assertEqual(defaults["symptom"], "buffer slot 9 ownership check")
        self.assertEqual(defaults["debug_image"], self.bin_path)

    def test_02_cli_diagnose_with_yaml_focus_file(self) -> None:
        yaml_path = self._write_file(
            "cli_routine.yaml",
            f"""symptom: "routine pool slot check"
debug_image: "{self.bin_path}"
time_limit_s: 20
buffers:
  - expression: "gpMem->buffers[9]"
    pool_expression: "*gpMem"
    slot_index: 9
    evidence_basis: "POOL_SCAN"
threads:
  - {self.worker_tid}
""",
        )
        corpus_dir = os.path.join(self.tmp_dir, "corpus_cli_yaml")
        rc, stdout, stderr = self._run_cli([
            "diagnose",
            "-p",
            str(self.proc.pid),
            "--focus-file",
            yaml_path,
            "--corpus",
            corpus_dir,
            "--json",
        ])
        self.assertEqual(rc, 0, f"CLI stderr:\n{stderr}\nstdout:\n{stdout[:400]}")
        data = json.loads(stdout)
        target_fs = (data.get("target") or {}).get("focus_selection") or {}
        self.assertEqual(target_fs.get("status"), "applied")
        self.assertTrue(target_fs.get("identity_verified"))
        buf_exprs = [b.get("expression") for b in (target_fs.get("selected_buffers") or [])]
        thr_tids = [t.get("tid") for t in (target_fs.get("selected_threads") or [])]
        self.assertIn("gpMem->buffers[9]", buf_exprs)
        self.assertIn(self.worker_tid, thr_tids)
        self.assertIn("gpMem->buffers[9]", data.get("human_summary") or "")

    def test_03_cli_diagnose_with_repeatable_flags(self) -> None:
        corpus_dir = os.path.join(self.tmp_dir, "corpus_cli_flags")
        rc, stdout, stderr = self._run_cli([
            "diagnose",
            "-p",
            str(self.proc.pid),
            "-d",
            self.bin_path,
            "--focus-buffer",
            "gpMem->buffers[9]",
            "--focus-tid",
            str(self.worker_tid),
            "--corpus",
            corpus_dir,
            "--json",
        ])
        self.assertEqual(rc, 0, f"CLI stderr:\n{stderr}\nstdout:\n{stdout[:400]}")
        data = json.loads(stdout)
        target_fs = (data.get("target") or {}).get("focus_selection") or {}
        self.assertEqual(target_fs.get("status"), "applied")
        self.assertTrue(target_fs.get("identity_verified"))
        buf_exprs = [b.get("expression") for b in (target_fs.get("selected_buffers") or [])]
        thr_tids = [t.get("tid") for t in (target_fs.get("selected_threads") or [])]
        self.assertIn("gpMem->buffers[9]", buf_exprs)
        self.assertIn(self.worker_tid, thr_tids)

    def test_04_cli_rejects_raw_hex_and_missing_focus_file(self) -> None:
        rc_hex, _, err_hex = self._run_cli([
            "diagnose",
            "-p",
            str(self.proc.pid),
            "-d",
            self.bin_path,
            "--focus-buffer",
            "0x7f1234560000",
            "--json",
        ])
        self.assertEqual(rc_hex, 2)
        self.assertIn("RAW_ADDRESS_NOT_ALLOWED", err_hex)

        rc_miss, _, err_miss = self._run_cli([
            "diagnose",
            "-p",
            str(self.proc.pid),
            "--focus-file",
            os.path.join(self.tmp_dir, "does_not_exist.yaml"),
            "--json",
        ])
        self.assertEqual(rc_miss, 2)
        self.assertIn("FOCUS_FILE_NOT_FOUND", err_miss)

    def test_05_mcp_runtime_diagnose_with_focus_file_and_lists(self) -> None:
        yaml_path = self._write_file(
            "mcp_routine.yaml",
            f"""symptom: "mcp routine focus check"
debug_image: "{self.bin_path}"
buffers:
  - gpMem->buffers[9]
threads:
  - {self.worker_tid}
""",
        )
        raw_file = runtime_diagnose_process(
            pid=self.proc.pid,
            focus_file=yaml_path,
            time_limit_s=20.0,
        )
        res_file = json.loads(raw_file)
        self.assertTrue(res_file.get("success", True), f"MCP focus_file failed: {res_file}")
        tfs = (res_file.get("target") or {}).get("focus_selection") or {}
        self.assertEqual(tfs.get("status"), "applied")
        self.assertTrue(tfs.get("identity_verified"))
        buf_exprs = [b.get("expression") for b in (tfs.get("selected_buffers") or [])]
        thr_tids = [t.get("tid") for t in (tfs.get("selected_threads") or [])]
        self.assertIn("gpMem->buffers[9]", buf_exprs)
        self.assertIn(self.worker_tid, thr_tids)

        raw_lists = runtime_diagnose_process(
            pid=self.proc.pid,
            debug_image=self.bin_path,
            focus_buffers=["gpMem->buffers[9]"],
            focus_tids=[self.worker_tid],
            time_limit_s=20.0,
        )
        res_lists = json.loads(raw_lists)
        tfs2 = (res_lists.get("target") or {}).get("focus_selection") or {}
        self.assertEqual(tfs2.get("status"), "applied")
        buf_exprs2 = [b.get("expression") for b in (tfs2.get("selected_buffers") or [])]
        self.assertIn("gpMem->buffers[9]", buf_exprs2)

    def test_06_mcp_rejects_invalid_focus_input(self) -> None:
        res_bad = json.loads(
            runtime_diagnose_process(
                pid=self.proc.pid,
                debug_image=self.bin_path,
                focus_buffers=["0xdeadbeef"],
            )
        )
        self.assertFalse(res_bad.get("success"))
        self.assertEqual(res_bad.get("error_code"), "INVALID_PARAM")

        res_static = json.loads(
            runtime_diagnose_process(
                pid=self.proc.pid,
                debug_image=self.bin_path,
                focus_selection={
                    "buffers": [{"expression": "gpMem->buffers[9]", "evidence_basis": "STATIC_ONLY"}]
                },
            )
        )
        self.assertFalse(res_static.get("success"))
        self.assertEqual(res_static.get("error_code"), "INVALID_PARAM")

    def test_07_mismatched_companion_elf_fails_closed(self) -> None:
        yaml_path = self._write_file(
            "mismatched_companion.yaml",
            f"""debug_image: "{self.other_bin}"
buffers:
  - gpMem->buffers[9]
""",
        )
        res = json.loads(
            runtime_diagnose_process(
                pid=self.proc.pid,
                focus_file=yaml_path,
                time_limit_s=15.0,
            )
        )
        # Focus target identity must NOT be verified when companion ELF Build ID mismatches
        tfs = (res.get("target") or {}).get("focus_selection") or {}
        self.assertFalse(bool(tfs.get("identity_verified")))


if __name__ == "__main__":
    unittest.main()
