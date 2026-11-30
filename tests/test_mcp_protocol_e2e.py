"""Phase 1.2-C.2: Actual MCP Protocol Client E2E Integration Test (over stdio).

Verifies with a real MCP client (`mcp.ClientSession` + `stdio_client`):
- server initialization
- tool discovery & parameter schema (`focus_file`, `focus_buffers`, `focus_tids`, `focus_selection`)
- `focus_file` invocation & report generation
- `focus_buffers` / `focus_tids` invocation
- invalid input structured error response
- server restart and client reconnection
"""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

try:
    from mcp.client.session import ClientSession
    from mcp.client.stdio import StdioServerParameters, stdio_client
    HAS_MCP_CLIENT = True
except ImportError:
    HAS_MCP_CLIENT = False

from tests.test_phase1_preflight_focus_selection import PHASE38_CPP_SRC

# Inject prctl(PR_SET_PTRACER, PR_SET_PTRACER_ANY) into the C++ test fixture so a separate
# child MCP server process can read /proc/<target_pid>/mem even when yama.ptrace_scope=1.
PRCTL_WRAPPER_SRC = (
    "#include <sys/prctl.h>\n"
    + PHASE38_CPP_SRC.replace(
        "int main() {",
        "int main() {\n#ifdef PR_SET_PTRACER\n    prctl(PR_SET_PTRACER, PR_SET_PTRACER_ANY, 0, 0, 0);\n#endif\n",
    )
)


@unittest.skipUnless(HAS_MCP_CLIENT, "mcp>=2.0 client SDK is not installed")
class TestMcpProtocolClientE2E(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.tmp_dir = tempfile.mkdtemp(prefix="ds_mcp_proto_e2e_")
        cls.src_path = os.path.join(cls.tmp_dir, "pool_target.cpp")
        cls.bin_path = os.path.join(cls.tmp_dir, "pool_target_nostrip")
        with open(cls.src_path, "w", encoding="utf-8") as f:
            f.write(PRCTL_WRAPPER_SRC)
        subprocess.run(
            ["g++", "-g", "-O0", "-pthread", cls.src_path, "-o", cls.bin_path],
            check=True,
            capture_output=True,
        )
        cls.proc = subprocess.Popen([cls.bin_path])
        time.sleep(0.35)
        tids = sorted(int(e) for e in os.listdir(f"/proc/{cls.proc.pid}/task") if e.isdigit())
        cls.worker_tid = next((t for t in tids if t != cls.proc.pid), cls.proc.pid)

        cls.yaml_path = os.path.join(cls.tmp_dir, "mcp_proto_routine.yaml")
        with open(cls.yaml_path, "w", encoding="utf-8") as f:
            f.write(
                f"""symptom: "mcp protocol e2e routine pool check"
debug_image: "{cls.bin_path}"
time_limit_s: 20
buffers:
  - gpMem->buffers[9]
threads:
  - {cls.worker_tid}
"""
            )

    @classmethod
    def tearDownClass(cls) -> None:
        if getattr(cls, "proc", None) and cls.proc.poll() is None:
            cls.proc.terminate()
            try:
                cls.proc.wait(timeout=3)
            except Exception:
                cls.proc.kill()
        shutil.rmtree(cls.tmp_dir, ignore_errors=True)

    @staticmethod
    def _extract_json(call_result) -> dict:
        texts = [getattr(c, "text", "") for c in (call_result.content or []) if getattr(c, "text", None)]
        raw = "\n".join(texts)
        return json.loads(raw)

    def test_full_mcp_protocol_lifecycle_and_restart_reconnection(self) -> None:
        repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
        server_script = os.path.join(repo_root, "scripts", "mcp_server.py")
        server_params = StdioServerParameters(
            command=sys.executable,
            args=[server_script],
            cwd=repo_root,
            env={**os.environ, "DYNAMICSTATE_CORPUS_DIR": os.path.join(self.tmp_dir, "mcp_corpus")},
        )

        async def _run() -> None:
            # --- Session 1: init, discovery, schema, focus_file, focus_buffers/tids, invalid input ---
            async with stdio_client(server_params) as (read_stream, write_stream):
                async with ClientSession(read_stream, write_stream) as session:
                    init_res = await session.initialize()
                    self.assertIsNotNone(getattr(init_res, 'server_info', None) or getattr(init_res, 'serverInfo', None))

                    tools_res = await session.list_tools()
                    by_name = {t.name: t for t in tools_res.tools}
                    self.assertIn("runtime_diagnose_process", by_name)

                    diag_schema = getattr(by_name["runtime_diagnose_process"], "input_schema", None) or getattr(by_name["runtime_diagnose_process"], "inputSchema", None) or {}
                    props = diag_schema.get("properties") or {}
                    for param in ("pid", "focus_file", "focus_buffers", "focus_tids", "focus_selection"):
                        self.assertIn(param, props, f"Missing '{param}' in MCP tool inputSchema")

                    # 1. focus_file invocation + report generation
                    res_file = self._extract_json(
                        await session.call_tool(
                            "runtime_diagnose_process",
                            {"pid": self.proc.pid, "focus_file": self.yaml_path, "time_limit_s": 20.0},
                        )
                    )
                    self.assertIn("verdict", res_file)
                    tfs = (res_file.get("target") or {}).get("focus_selection") or {}
                    self.assertEqual(tfs.get("status"), "applied")
                    self.assertTrue(tfs.get("identity_verified"))
                    self.assertTrue(res_file.get("report_path") and os.path.exists(res_file["report_path"]))

                    # 2. focus_buffers / focus_tids invocation
                    res_flags = self._extract_json(
                        await session.call_tool(
                            "runtime_diagnose_process",
                            {
                                "pid": self.proc.pid,
                                "debug_image": self.bin_path,
                                "focus_buffers": ["gpMem->buffers[9]"],
                                "focus_tids": [self.worker_tid],
                                "time_limit_s": 20.0,
                            },
                        )
                    )
                    tfs2 = (res_flags.get("target") or {}).get("focus_selection") or {}
                    self.assertEqual(tfs2.get("status"), "applied")
                    self.assertTrue(tfs2.get("identity_verified"))

                    # 3. Invalid input response
                    res_bad = self._extract_json(
                        await session.call_tool(
                            "runtime_diagnose_process",
                            {"pid": self.proc.pid, "focus_buffers": ["0xdeadbeef"]},
                        )
                    )
                    self.assertFalse(res_bad.get("success"))
                    self.assertEqual(res_bad.get("error_code"), "INVALID_PARAM")
                    self.assertEqual(res_bad.get("focus_error_code"), "RAW_ADDRESS_NOT_ALLOWED")

            # --- Session 2: Server restart and fresh client reconnection ---
            async with stdio_client(server_params) as (read_stream2, write_stream2):
                async with ClientSession(read_stream2, write_stream2) as session2:
                    init_res2 = await session2.initialize()
                    self.assertIsNotNone(getattr(init_res2, 'server_info', None) or getattr(init_res2, 'serverInfo', None))
                    res_reconn = self._extract_json(
                        await session2.call_tool(
                            "runtime_diagnose_process",
                            {"pid": self.proc.pid, "focus_file": self.yaml_path, "time_limit_s": 20.0},
                        )
                    )
                    tfs3 = (res_reconn.get("target") or {}).get("focus_selection") or {}
                    self.assertEqual(tfs3.get("status"), "applied")
                    self.assertTrue(tfs3.get("identity_verified"))

        asyncio.run(_run())


if __name__ == "__main__":
    unittest.main()
