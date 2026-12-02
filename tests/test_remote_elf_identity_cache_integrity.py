import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from extractor.inspection.process_maps import calculate_load_bias
from extractor.target_adapter import RemoteSshTargetAdapter


def _make_stat(pid: int, comm: str, start_time: int) -> str:
    # /proc/<pid>/stat: fields after ')': state(0) .. starttime(19)
    fields = ["S"] + ["0"] * 18 + [str(start_time)] + ["0"] * 5
    return f"{pid} ({comm}) " + " ".join(fields)


class TestRemoteElfIdentityCacheIntegrity(unittest.TestCase):
    def _make_adapter(self, daemon_handler=None, ssh_handler=None):
        ad = RemoteSshTargetAdapter(
            host="127.0.0.1",
            user="tester",
            collector_path="/usr/local/bin/collector",
            use_daemon=True,
            command_runner=ssh_handler or (lambda _cmd, _t: (0, "", "")),
        )
        if daemon_handler is not None:
            ad._daemon_json = daemon_handler  # type: ignore[method-assign]
        return ad

    def test_01_pid_reuse_start_time_change_invalidates_stale_elf_cache(self):
        """PID reuse (same PID, new start_time) must atomically clear old ELF identity & micro-caches."""
        pid = 4242
        snaps = [
            {
                "success": True,
                "stat": _make_stat(pid, "old_srv", 10001),
                "exe": "/opt/app/old_srv",
                "exe_fp": "101:4096:1700000001",
                "boot_id": "boot-aaa",
                "machine": "aarch64",
                "build_id": "aaaa1111bbbb2222cccc3333dddd4444eeee5555",
                "elf_type": "ET_DYN",
                "elf_identity_status": "OK",
                "pt_loads": [{"p_offset": 0, "p_vaddr": 0, "p_memsz": 4096, "p_filesz": 4096, "p_flags": 5}],
                "pt_loads_truncated": True,
                "pt_loads_scanned": 8,
                "pt_loads_total": 12,
                "maps": "5500000000-5500001000 r-xp 00000000 00:00 0 /opt/app/old_srv\n",
            },
            # Same PID reused by a completely different binary with UNAVAILABLE build_id
            {
                "success": True,
                "stat": _make_stat(pid, "new_worker", 20002),
                "exe": "/opt/app/new_worker",
                "exe_fp": "202:8192:1700000999",
                "boot_id": "boot-aaa",
                "machine": "aarch64",
                "build_id": None,
                "elf_type": "ET_EXEC",
                "elf_identity_status": "UNAVAILABLE",
                "pt_loads": [{"p_offset": 0, "p_vaddr": 0x400000, "p_memsz": 8192, "p_filesz": 8192, "p_flags": 5}],
                "maps": "00400000-00402000 r-xp 00000000 00:00 0 /opt/app/new_worker\n",
            },
        ]
        idx = {"i": 0}

        def fake_daemon(cmd: str):
            if cmd.startswith("SNAPSHOT "):
                res = snaps[idx["i"]]
                idx["i"] = min(idx["i"] + 1, len(snaps) - 1)
                return dict(res)
            return None

        ad = self._make_adapter(daemon_handler=fake_daemon)
        ad._maps_micro_cache[pid] = (999999999.0, [{"stale": True}])
        ad._status_micro_cache[pid] = (999999999.0, {"stale": True})
        ad._threads_raw_micro_cache[pid] = (999999999.0, ["stale"])
        ad._ident_seen.add(pid)

        # First process snapshot
        s1 = ad.prefetch_snapshot(pid, force=True)
        self.assertIsNotNone(s1)
        id1 = ad.get_process_identity(pid, force=False)
        self.assertEqual(id1["build_id"], "aaaa1111bbbb2222cccc3333dddd4444eeee5555")
        self.assertEqual(id1["elf_type"], "ET_DYN")
        self.assertEqual(id1["elf_identity_status"], "OK")
        self.assertTrue(id1.get("pt_loads_truncated"))
        self.assertEqual(id1["start_time"], "10001")

        # Re-populate micro-caches before PID reuse
        ad._maps_micro_cache[pid] = (999999999.0, [{"stale": True}])
        ad._status_micro_cache[pid] = (999999999.0, {"stale": True})
        ad._threads_raw_micro_cache[pid] = (999999999.0, ["stale"])

        # Second process snapshot (PID reused)
        s2 = ad.prefetch_snapshot(pid, force=True)
        self.assertIsNotNone(s2)
        id2 = ad.get_process_identity(pid, force=False)
        self.assertEqual(id2["start_time"], "20002")
        self.assertEqual(id2["executable"], "/opt/app/new_worker")
        self.assertEqual(id2["exe_fingerprint"], "202:8192:1700000999")
        # Stale build_id, elf_type, pt_loads, truncation flags MUST NOT leak
        self.assertIsNone(id2["build_id"])
        self.assertEqual(id2["elf_type"], "ET_EXEC")
        self.assertEqual(id2["elf_identity_status"], "UNAVAILABLE")
        self.assertEqual(id2["pt_loads"][0]["p_vaddr"], 0x400000)
        self.assertNotIn("pt_loads_truncated", id2)
        self.assertNotIn("pt_loads_total", id2)
        # Micro-caches invalidated
        self.assertNotIn(pid, ad._maps_micro_cache)
        self.assertNotIn(pid, ad._status_micro_cache)
        self.assertNotIn(pid, ad._threads_raw_micro_cache)

    def test_02_execve_replacement_same_pid_and_start_time_replaces_elf_identity(self):
        """execve keeps PID and start_time identical, but changes executable/exe_fp -> must atomically replace ELF cache."""
        pid = 5150
        snaps = [
            {
                "success": True,
                "stat": _make_stat(pid, "launcher", 30003),
                "exe": "/usr/bin/launcher",
                "exe_fp": "301:2048:1700000100",
                "boot_id": "boot-bbb",
                "machine": "x86_64",
                "build_id": "1111111111111111111111111111111111111111",
                "elf_type": "ET_DYN",
                "elf_identity_status": "OK",
                "pt_loads": [{"p_offset": 0, "p_vaddr": 0, "p_memsz": 4096, "p_filesz": 4096, "p_flags": 5}],
            },
            # execve into a new binary (same pid, same start_time, same boot_id, new exe & exe_fp)
            {
                "success": True,
                "stat": _make_stat(pid, "target_bin", 30003),
                "exe": "/opt/bin/target_bin",
                "exe_fp": "302:16384:1700000200",
                "boot_id": "boot-bbb",
                "machine": "x86_64",
                "build_id": "9999999999999999999999999999999999999999",
                "elf_type": "ET_EXEC",
                "elf_identity_status": "OK",
                "pt_loads": [{"p_offset": 0, "p_vaddr": 0x400000, "p_memsz": 16384, "p_filesz": 16384, "p_flags": 5}],
            },
            # execve in-place overwrite (same path, changed exe_fp, now INVALID_ELF)
            {
                "success": True,
                "stat": _make_stat(pid, "target_bin", 30003),
                "exe": "/opt/bin/target_bin",
                "exe_fp": "303:128:1700000300",
                "boot_id": "boot-bbb",
                "machine": "x86_64",
                "build_id": None,
                "elf_type": "unknown",
                "elf_identity_status": "INVALID_ELF",
                "pt_loads": [],
            },
        ]
        idx = {"i": 0}

        def fake_daemon(cmd: str):
            if cmd.startswith("SNAPSHOT "):
                res = snaps[idx["i"]]
                idx["i"] += 1
                return dict(res)
            return None

        ad = self._make_adapter(daemon_handler=fake_daemon)
        ad.prefetch_snapshot(pid, force=True)
        id1 = ad.get_process_identity(pid, force=False)
        self.assertEqual(id1["build_id"], "1111111111111111111111111111111111111111")
        self.assertEqual(id1["elf_type"], "ET_DYN")

        ad.prefetch_snapshot(pid, force=True)
        id2 = ad.get_process_identity(pid, force=False)
        self.assertEqual(id2["executable"], "/opt/bin/target_bin")
        self.assertEqual(id2["build_id"], "9999999999999999999999999999999999999999")
        self.assertEqual(id2["elf_type"], "ET_EXEC")
        self.assertEqual(id2["pt_loads"][0]["p_vaddr"], 0x400000)

        ad.prefetch_snapshot(pid, force=True)
        id3 = ad.get_process_identity(pid, force=False)
        self.assertEqual(id3["exe_fingerprint"], "303:128:1700000300")
        self.assertEqual(id3["elf_identity_status"], "INVALID_ELF")
        self.assertIsNone(id3["build_id"])
        self.assertEqual(id3["elf_type"], "unknown")
        self.assertEqual(id3["pt_loads"], [])

    def test_03_same_process_repeated_snapshots_preserve_cache_without_extra_elf_probes(self):
        """Repeated snapshots for the SAME process must preserve cached ELF identity with zero extra IDENT HDR calls."""
        pid = 6160
        calls = []

        def fake_daemon(cmd: str):
            calls.append(cmd)
            if cmd.startswith("SNAPSHOT "):
                if len(calls) == 1:
                    return {
                        "success": True,
                        "stat": _make_stat(pid, "steady", 40004),
                        "exe": "/opt/steady",
                        "exe_fp": "401:4096:1700000400",
                        "boot_id": "boot-ccc",
                        "machine": "x86_64",
                        "build_id": "deadbeef0102030405060708090a0b0c0d0e0f10",
                        "elf_type": "ET_DYN",
                        "elf_identity_status": "OK",
                        "pt_loads": [{"p_offset": 0, "p_vaddr": 0, "p_memsz": 4096, "p_filesz": 4096, "p_flags": 5}],
                    }
                # Second snapshot omits ELF fields (e.g. lightweight refresh) for the exact same process
                return {
                    "success": True,
                    "stat": _make_stat(pid, "steady", 40004),
                    "exe": "/opt/steady",
                    "exe_fp": "401:4096:1700000400",
                    "boot_id": "boot-ccc",
                    "machine": "x86_64",
                }
            return None

        ad = self._make_adapter(daemon_handler=fake_daemon)
        ad.prefetch_snapshot(pid, force=True)
        ad.prefetch_snapshot(pid, force=True)
        ident = ad.get_process_identity(pid, force=False)

        self.assertEqual(ident["build_id"], "deadbeef0102030405060708090a0b0c0d0e0f10")
        self.assertEqual(ident["elf_type"], "ET_DYN")
        self.assertEqual(len(ident["pt_loads"]), 1)
        # Zero IDENT / IDENT HDR probes emitted
        self.assertFalse(any(c.startswith("IDENT ") for c in calls), f"Unexpected IDENT calls: {calls}")

    def test_04_force_true_bypasses_snapshot_and_updates_on_boot_id_change(self):
        """get_process_identity(pid, force=True) must bypass stale snapshot cache and detect boot_id change."""
        pid = 7170
        ident_calls = []

        def fake_daemon(cmd: str):
            ident_calls.append(cmd)
            if cmd.startswith("SNAPSHOT "):
                return {
                    "success": True,
                    "stat": _make_stat(pid, "svc", 50005),
                    "exe": "/opt/svc",
                    "exe_fp": "501:4096:1700000500",
                    "boot_id": "boot-old",
                    "machine": "x86_64",
                    "build_id": "1111222233334444555566667777888899990000",
                    "elf_type": "ET_DYN",
                    "elf_identity_status": "OK",
                    "pt_loads": [{"p_offset": 0, "p_vaddr": 0, "p_memsz": 4096, "p_filesz": 4096, "p_flags": 5}],
                }
            if cmd.startswith("IDENT "):
                return {
                    "success": True,
                    "stat": _make_stat(pid, "svc", 50005),
                    "exe": "/opt/svc",
                    "exe_fp": "502:4096:1700000600",
                    "boot_id": "boot-new",
                    "machine": "x86_64",
                    "build_id": "abcdefabcdefabcdefabcdefabcdefabcdefabcd",
                    "elf_type": "ET_EXEC",
                    "elf_identity_status": "OK",
                    "pt_loads": [{"p_offset": 0, "p_vaddr": 0x400000, "p_memsz": 4096, "p_filesz": 4096, "p_flags": 5}],
                }
            return None

        ad = self._make_adapter(daemon_handler=fake_daemon)
        ad.prefetch_snapshot(pid, force=True)
        id_cached = ad.get_process_identity(pid, force=False)
        self.assertEqual(id_cached["boot_id"], "boot-old")
        self.assertEqual(id_cached["build_id"], "1111222233334444555566667777888899990000")

        # force=True must bypass _active_snapshot() and call daemon IDENT
        id_forced = ad.get_process_identity(pid, force=True)
        self.assertTrue(any(c.startswith("IDENT ") for c in ident_calls))
        self.assertEqual(id_forced["boot_id"], "boot-new")
        self.assertEqual(id_forced["build_id"], "abcdefabcdefabcdefabcdefabcdefabcdefabcd")
        self.assertEqual(id_forced["elf_type"], "ET_EXEC")
        # Stale snapshot cache from old boot_id must have been invalidated
        self.assertNotIn(pid, ad._snapshot_cache)

    def test_05_bundle_hydration_and_downstream_process_maps_status_propagation(self):
        """INVALID_ELF and pt_loads_truncated must propagate through bundle hydration and mark load bias ambiguous."""
        pid = 8180
        mappings = [
            {"start_int": 0x555555554000, "end_int": 0x555555555000, "offset_int": 0, "is_executable": True, "pathname": "/opt/app"},
        ]

        # Case A: INVALID_ELF via collect_and_download_bundle -> hydrate_from_bundle -> calculate_load_bias
        invalid_snap = {
            "success": True,
            "stat": _make_stat(pid, "corrupt", 60006),
            "exe": "/opt/corrupt",
            "exe_fp": "601:256:1700000700",
            "boot_id": "boot-ddd",
            "machine": "x86_64",
            "build_id": "should_be_cleared",
            "elf_type": "ET_DYN",
            "elf_identity_status": "INVALID_ELF",
            "pt_loads": [{"p_offset": 0, "p_vaddr": 0, "p_memsz": 4096, "p_filesz": 4096, "p_flags": 5}],
        }

        def ssh_invalid(cmd: str, _t: float):
            if "--snapshot" in " ".join(cmd):
                return 0, json.dumps(invalid_snap), ""
            return 1, "", "unexpected"

        ad_inv = RemoteSshTargetAdapter(
            host="127.0.0.1",
            user="tester",
            collector_path="/usr/local/bin/collector",
            use_daemon=False,
            use_snapshot_bundle=False,
            command_runner=ssh_invalid,
        )
        bundle_inv = ad_inv.collect_and_download_bundle(pid, use_snapshot_bundle=False)
        self.assertIsNotNone(bundle_inv)
        id_inv = ad_inv.get_process_identity(pid, force=False)
        self.assertEqual(id_inv["elf_identity_status"], "INVALID_ELF")
        self.assertIsNone(id_inv["build_id"])
        self.assertEqual(id_inv["elf_type"], "unknown")
        self.assertEqual(id_inv["pt_loads"], [])

        lb_inv = calculate_load_bias(None, id_inv, mappings)
        self.assertTrue(lb_inv["is_ambiguous"])
        self.assertEqual(lb_inv["verified_segments"], 0)
        self.assertIn("INVALID_ELF", lb_inv["ambiguity_reason"])

        # Case B: pt_loads_truncated via bundle -> hydrate -> calculate_load_bias
        trunc_snap = {
            "success": True,
            "stat": _make_stat(pid, "many_seg", 60007),
            "exe": "/opt/many_seg",
            "exe_fp": "602:65536:1700000800",
            "boot_id": "boot-ddd",
            "machine": "x86_64",
            "build_id": "aabbccddeeff00112233445566778899aabbccdd",
            "elf_type": "ET_DYN",
            "elf_identity_status": "OK",
            "pt_loads": [{"p_offset": 0, "p_vaddr": 0, "p_memsz": 4096, "p_filesz": 4096, "p_flags": 5}],
            "pt_loads_truncated": True,
            "pt_loads_scanned": 32,
            "pt_loads_total": 40,
            "phdrs_truncated": False,
        }

        def ssh_trunc(cmd: str, _t: float):
            if "--snapshot" in " ".join(cmd):
                return 0, json.dumps(trunc_snap), ""
            return 1, "", "unexpected"

        ad_tr = RemoteSshTargetAdapter(
            host="127.0.0.1",
            user="tester",
            collector_path="/usr/local/bin/collector",
            use_daemon=False,
            use_snapshot_bundle=False,
            command_runner=ssh_trunc,
        )
        bundle_tr = ad_tr.collect_and_download_bundle(pid, use_snapshot_bundle=False)
        self.assertIsNotNone(bundle_tr)
        id_tr = ad_tr.get_process_identity(pid, force=False)
        self.assertTrue(id_tr["pt_loads_truncated"])
        self.assertEqual(id_tr["pt_loads_scanned"], 32)
        self.assertEqual(id_tr["pt_loads_total"], 40)
        self.assertFalse(id_tr["phdrs_truncated"])

        lb_tr = calculate_load_bias(None, id_tr, mappings)
        self.assertTrue(lb_tr["is_ambiguous"])
        self.assertEqual(lb_tr["verified_segments"], 0)
        self.assertIn("truncated", lb_tr["ambiguity_reason"].lower())

        # Case C: Valid OK non-truncated ET_DYN -> exact unambiguous load bias
        id_ok = dict(id_tr)
        id_ok["pt_loads_truncated"] = False
        lb_ok = calculate_load_bias(None, id_ok, mappings)
        self.assertFalse(lb_ok["is_ambiguous"])
        self.assertEqual(lb_ok["load_bias"], 0x555555554000)

    def test_06_shell_fallback_pid_reuse_does_not_merge_stale_snapshot_domains(self):
        """Shell snapshot fallback must not merge cached domains across PID reuse."""
        pid = 9190
        shell_outputs = [
            (
                "@@BOOT\nboot-1\n@@MACHINE\nx86_64\n@@EXE\n/opt/v1\n@@EXE_FP\n1:100:10\n"
                f"@@STAT\n{_make_stat(pid, 'v1', 70001)}\n@@MAPS\n550000-551000 r-xp 0 0:0 0 /opt/v1\n@@END\n"
            ),
            (
                "@@BOOT\nboot-1\n@@MACHINE\nx86_64\n@@EXE\n/opt/v2\n@@EXE_FP\n2:200:20\n"
                f"@@STAT\n{_make_stat(pid, 'v2', 70002)}\n@@END\n"
            ),
        ]
        call_n = {"n": 0}

        def fake_ssh(_cmd: str, _t: float):
            out = shell_outputs[min(call_n["n"], len(shell_outputs) - 1)]
            call_n["n"] += 1
            return 0, out, ""

        ad = RemoteSshTargetAdapter(
            host="127.0.0.1",
            user="tester",
            collector_path=None,
            use_daemon=False,
            command_runner=fake_ssh,
        )
        s1 = ad.prefetch_snapshot(pid, force=True, domains={"basic", "maps"})
        self.assertIsNotNone(s1)
        self.assertIn("/opt/v1", s1.get("maps", ""))

        # Second shell fetch requests 'threads' (partial domain), sees new start_time/exe -> must NOT retain v1 maps
        s2 = ad.prefetch_snapshot(pid, force=False, domains={"basic", "threads"})
        self.assertIsNotNone(s2)
        self.assertEqual(s2.get("exe"), "/opt/v2")
        self.assertNotIn("/opt/v1", str(s2.get("maps") or ""))


if __name__ == "__main__":
    unittest.main()
