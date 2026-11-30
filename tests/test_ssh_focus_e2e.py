"""Phase 1.2-C.2: Real SSH Endpoint Focus Integration Test.

Never simulates SSH via local /bin/sh or mocks.
Requires a real SSH target configured via environment variables:
  DYNAMICSTATE_REAL_SSH_HOST (required)
  DYNAMICSTATE_REAL_SSH_USER (optional, default: root)
  DYNAMICSTATE_REAL_SSH_PORT (optional, default: 22)
  DYNAMICSTATE_REAL_SSH_KEY  (optional)
  DYNAMICSTATE_REAL_SSH_PID  (required: live PID on remote target)
  DYNAMICSTATE_REAL_SSH_DEBUG_IMAGE (required: matching host companion ELF)
  DYNAMICSTATE_REAL_SSH_FOCUS_BUFFER (optional, e.g. 'gpMem->buffers[9]')
"""

from __future__ import annotations

import os
import unittest

from extractor.human_report import diagnose_with_summary
from extractor.preflight_focus import build_focus_selection_from_inputs

SSH_HOST = os.environ.get("DYNAMICSTATE_REAL_SSH_HOST", "").strip()
SSH_PID_RAW = os.environ.get("DYNAMICSTATE_REAL_SSH_PID", "").strip()
SSH_DEBUG_IMAGE = os.environ.get("DYNAMICSTATE_REAL_SSH_DEBUG_IMAGE", "").strip()


@unittest.skipUnless(
    SSH_HOST and SSH_PID_RAW.isdigit() and SSH_DEBUG_IMAGE,
    "ENVIRONMENT_VERIFIED: BLOCKED — real SSH endpoint env vars (DYNAMICSTATE_REAL_SSH_HOST/PID/DEBUG_IMAGE) not configured",
)
class TestRealSshFocusE2E(unittest.TestCase):
    def test_real_ssh_focus_collection_and_low_impact_receipt(self) -> None:
        pid = int(SSH_PID_RAW)
        target = {
            "remote_host": SSH_HOST,
            "ssh_user": os.environ.get("DYNAMICSTATE_REAL_SSH_USER") or "root",
            "ssh_port": int(os.environ.get("DYNAMICSTATE_REAL_SSH_PORT") or "22"),
            "ssh_key": os.environ.get("DYNAMICSTATE_REAL_SSH_KEY") or None,
            "auto_deploy_collector": True,
        }
        buf_expr = os.environ.get("DYNAMICSTATE_REAL_SSH_FOCUS_BUFFER", "").strip()
        focus_sel, meta = build_focus_selection_from_inputs(
            pid,
            debug_image=SSH_DEBUG_IMAGE,
            target=target,
            focus_buffers=[buf_expr] if buf_expr else None,
            selection_origin="cli",
        )
        self.assertIsNotNone(focus_sel)
        self.assertFalse(meta["identity_resolution"]["identity_verified"])

        res, _ = diagnose_with_summary(
            pid,
            debug_image=SSH_DEBUG_IMAGE,
            target=target,
            focus_selection=focus_sel,
            time_limit_s=90.0,
        )
        impact = res.get("collection_impact") or {}
        self.assertTrue(impact.get("zero_stop", False))
        self.assertEqual(float(impact.get("measured_stop_ms", 0.0)), 0.0)
        tfs = (res.get("target") or {}).get("focus_selection") or {}
        self.assertEqual(tfs.get("status"), "applied")
        self.assertTrue(tfs.get("identity_verified"))


if __name__ == "__main__":
    unittest.main()
