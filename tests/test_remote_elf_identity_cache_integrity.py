import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from extractor.debug_image import BinaryIdentity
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


    def test_07_missing_or_malformed_identity_fields_fail_closed_without_stale_reuse(self):
        """Missing/malformed start_time, boot_id, executable, or exe_fp on a new snapshot must NOT reuse stale ELF cache."""
        pid = 9290
        base_valid = {
            "success": True,
            "stat": _make_stat(pid, "old_proc", 80001),
            "exe": "/opt/old_proc",
            "exe_fp": "801:4096:1700000801",
            "boot_id": "boot-stable",
            "machine": "x86_64",
            "build_id": "1234567890abcdef1234567890abcdef12345678",
            "elf_type": "ET_DYN",
            "elf_identity_status": "OK",
            "pt_loads": [{"p_offset": 0, "p_vaddr": 0, "p_memsz": 4096, "p_filesz": 4096, "p_flags": 5}],
        }

        # (a) Missing boot_id on subsequent snapshot (e.g. partial/corrupted snapshot after PID reuse)
        # (b) Missing exe_fp on subsequent snapshot
        # (c) Missing/malformed start_time on subsequent snapshot -> _last_identity_cache entry invalidated
        # (d) Missing executable on subsequent snapshot -> _last_identity_cache entry invalidated
        cases = [
            ("missing_boot_id", dict(base_valid, boot_id="", build_id=None, elf_type="unknown", pt_loads=[], elf_identity_status="UNAVAILABLE")),
            ("missing_exe_fp", dict(base_valid, exe_fp="", build_id=None, elf_type="unknown", pt_loads=[], elf_identity_status="UNAVAILABLE")),
            ("malformed_start_time", dict(base_valid, stat=f"{pid} (new) S not_a_valid_stat_line", build_id=None, elf_type="unknown", pt_loads=[])),
            ("missing_executable", dict(base_valid, exe="", build_id=None, elf_type="unknown", pt_loads=[])),
        ]

        for name, bad_snap in cases:
            with self.subTest(case=name):
                seq = [dict(base_valid), dict(bad_snap)]
                idx = {"i": 0}

                def fake_daemon(cmd: str):
                    if cmd.startswith("SNAPSHOT "):
                        r = seq[min(idx["i"], len(seq) - 1)]
                        idx["i"] += 1
                        return dict(r)
                    return None

                ad = self._make_adapter(daemon_handler=fake_daemon)
                ad.prefetch_snapshot(pid, force=True)
                id1 = ad.get_process_identity(pid, force=False)
                self.assertEqual(id1["build_id"], "1234567890abcdef1234567890abcdef12345678")
                ad._maps_micro_cache[pid] = (999999999.0, [{"stale": True}])

                ad.prefetch_snapshot(pid, force=True)
                # Micro-cache must be invalidated on unverified identity
                self.assertNotIn(pid, ad._maps_micro_cache)
                cached = ad._last_identity_cache.get(pid)
                if name in ("malformed_start_time", "missing_executable"):
                    # Fail-closed: cannot cache incomplete identity without valid start_time/exe
                    self.assertIsNone(cached)
                else:
                    # Stale build_id/elf_type/pt_loads from old_proc MUST NOT survive
                    self.assertIsNotNone(cached)
                    self.assertIsNone(cached[1].get("build_id"))
                    self.assertEqual(cached[1].get("elf_type"), "unknown")
                    self.assertEqual(cached[1].get("pt_loads"), [])

    def test_08_invalid_elf_companion_build_id_match_vs_mismatch(self):
        """INVALID_ELF runtime may only trust companion PT_LOAD when Build ID matches; mismatch/missing stays ambiguous."""
        mappings = [
            {"start_int": 0x555555554000, "end_int": 0x555555555000, "offset_int": 0, "is_executable": True, "pathname": "/opt/app"},
        ]
        companion = BinaryIdentity(
            path="/debug/app.debug",
            elf_class="ELF64",
            architecture="x86_64",
            endianness="little",
            build_id="aabbccddeeff00112233445566778899aabbccdd",
            elf_type="ET_DYN",
            pt_loads=[{"p_offset": 0, "p_vaddr": 0, "p_memsz": 4096, "p_filesz": 4096, "p_flags": 5}],
        )

        # Case 1: INVALID_ELF + matching Build ID -> companion metadata verified and used
        rt_match = {
            "executable": "/opt/app",
            "architecture": "x86_64",
            "elf_type": "unknown",
            "elf_identity_status": "INVALID_ELF",
            "build_id": "AABBCCDDEEFF00112233445566778899AABBCCDD",
            "pt_loads": [],
        }
        res_match = calculate_load_bias(companion, rt_match, mappings)
        self.assertFalse(res_match["is_ambiguous"])
        self.assertEqual(res_match["load_bias"], 0x555555554000)

        # Case 2: INVALID_ELF + mismatched Build ID -> refused (ambiguous)
        rt_mismatch = dict(rt_match, build_id="0000111122223333444455556666777788889999")
        res_mismatch = calculate_load_bias(companion, rt_mismatch, mappings)
        self.assertTrue(res_mismatch["is_ambiguous"])
        self.assertEqual(res_mismatch["verified_segments"], 0)
        self.assertIn("Build ID mismatch", res_mismatch["ambiguity_reason"])

        # Case 3: INVALID_ELF + missing runtime Build ID -> refused (ambiguous)
        rt_nobid = dict(rt_match, build_id=None)
        res_nobid = calculate_load_bias(companion, rt_nobid, mappings)
        self.assertTrue(res_nobid["is_ambiguous"])
        self.assertEqual(res_nobid["verified_segments"], 0)

    def test_09_pt_load_truncation_companion_verification_and_non_stripped_same_version(self):
        """Truncated runtime PT_LOAD allows verified companion substitution, rejects mismatch/unverified,
        and preserves normal same-version non-stripped companion behavior without Build ID."""
        mappings = [
            {"start_int": 0x7f0000000000, "end_int": 0x7f0000002000, "offset_int": 0, "is_executable": True, "pathname": "/opt/svc"},
        ]
        comp_with_bid = BinaryIdentity(
            path="/debug/svc.debug",
            elf_class="ELF64",
            architecture="x86_64",
            endianness="little",
            build_id="deadbeef11223344556677889900aabbccddeeff",
            elf_type="ET_DYN",
            pt_loads=[{"p_offset": 0, "p_vaddr": 0, "p_memsz": 8192, "p_filesz": 8192, "p_flags": 5}],
        )
        rt_trunc = {
            "executable": "/opt/svc",
            "architecture": "x86_64",
            "elf_type": "ET_DYN",
            "elf_identity_status": "OK",
            "build_id": "deadbeef11223344556677889900aabbccddeeff",
            "pt_loads": [{"p_offset": 0, "p_vaddr": 0, "p_memsz": 4096, "p_filesz": 4096, "p_flags": 5}],
            "pt_loads_truncated": True,
            "pt_loads_scanned": 32,
            "pt_loads_total": 48,
        }

        # Matching Build ID -> safe companion substitution
        res_ok = calculate_load_bias(comp_with_bid, rt_trunc, mappings)
        self.assertFalse(res_ok["is_ambiguous"])
        self.assertEqual(res_ok["load_bias"], 0x7f0000000000)

        # Mismatched Build ID -> refused
        rt_trunc_bad = dict(rt_trunc, build_id="1111111111111111111111111111111111111111")
        res_bad = calculate_load_bias(comp_with_bid, rt_trunc_bad, mappings)
        self.assertTrue(res_bad["is_ambiguous"])
        self.assertEqual(res_bad["verified_segments"], 0)

        # Missing Build ID on both sides when truncated -> refused (cannot verify companion)
        comp_no_bid = BinaryIdentity(
            path="/opt/svc",
            elf_class="ELF64",
            architecture="x86_64",
            endianness="little",
            build_id=None,
            elf_type="ET_DYN",
            pt_loads=[{"p_offset": 0, "p_vaddr": 0, "p_memsz": 8192, "p_filesz": 8192, "p_flags": 5}],
        )
        rt_trunc_no_bid = dict(rt_trunc, build_id=None)
        res_unver = calculate_load_bias(comp_no_bid, rt_trunc_no_bid, mappings)
        self.assertTrue(res_unver["is_ambiguous"])
        self.assertEqual(res_unver["verified_segments"], 0)

        # Normal same-version non-stripped companion (intact runtime ELF, no GNU Build ID) -> continues to work
        rt_intact_no_bid = dict(rt_trunc, build_id=None, pt_loads_truncated=False)
        res_same_ver = calculate_load_bias(comp_no_bid, rt_intact_no_bid, mappings)
        self.assertFalse(res_same_ver["is_ambiguous"])
        self.assertEqual(res_same_ver["load_bias"], 0x7f0000000000)

    def test_10_companion_elf_class_endianness_elf_type_mismatch_rejected(self):
        """Companion metadata must be rejected when elf_class, endianness, elf_type, or architecture mismatches."""
        mappings = [
            {"start_int": 0x555555554000, "end_int": 0x555555556000, "offset_int": 0, "is_executable": True, "pathname": "/opt/app"},
        ]
        base_comp = BinaryIdentity(
            path="/debug/app.debug",
            elf_class="ELF64",
            architecture="x86_64",
            endianness="little",
            build_id="aabbccddeeff00112233445566778899aabbccdd",
            elf_type="ET_DYN",
            pt_loads=[{"p_offset": 0, "p_vaddr": 0, "p_memsz": 4096, "p_filesz": 4096, "p_flags": 5}],
        )
        base_rt = {
            "executable": "/opt/app",
            "architecture": "x86_64",
            "elf_class": "ELF64",
            "endianness": "little",
            "elf_type": "ET_DYN",
            "elf_identity_status": "OK",
            "build_id": "aabbccddeeff00112233445566778899aabbccdd",
            "pt_loads": [{"p_offset": 0, "p_vaddr": 0, "p_memsz": 4096, "p_filesz": 4096, "p_flags": 5}],
        }

        # Exact match across all 5 attributes -> unambiguous load bias
        ok_res = calculate_load_bias(base_comp, base_rt, mappings)
        self.assertFalse(ok_res["is_ambiguous"])
        self.assertEqual(ok_res["load_bias"], 0x555555554000)

        mismatches = [
            ("elf_class", dict(base_rt, elf_class="ELF32"), "ELF class mismatch"),
            ("endianness", dict(base_rt, endianness="big"), "endianness mismatch"),
            ("elf_type", dict(base_rt, elf_type="ET_EXEC"), "ELF type mismatch"),
            ("architecture", dict(base_rt, architecture="aarch64"), "architecture mismatch"),
        ]
        for label, rt_bad, expected_substr in mismatches:
            with self.subTest(mismatch=label):
                res = calculate_load_bias(base_comp, rt_bad, mappings)
                self.assertTrue(res["is_ambiguous"])
                self.assertEqual(res["verified_segments"], 0)
                self.assertFalse(res.get("companion_identity_verified", True))
                self.assertIn(expected_substr, res["ambiguity_reason"])

    def test_11_process_termination_and_restart_same_pid_clears_stale_cache(self):
        """TARGET_TERMINATED followed by a new process on the same PID must never inherit pre-termination ELF cache."""
        pid = 9393
        seq = [
            {
                "success": True,
                "stat": _make_stat(pid, "svc_old", 90001),
                "exe": "/opt/svc_old",
                "exe_fp": "901:4096:1700000901",
                "boot_id": "boot-term",
                "machine": "aarch64",
                "elf_class": "ELF64",
                "endianness": "little",
                "build_id": "1111aaaa2222bbbb3333cccc4444dddd5555eeee",
                "elf_type": "ET_DYN",
                "elf_identity_status": "OK",
                "pt_loads": [{"p_offset": 0, "p_vaddr": 0, "p_memsz": 4096, "p_filesz": 4096, "p_flags": 5}],
            },
            {"success": False, "error": "TARGET_TERMINATED"},
            {
                "success": True,
                "stat": _make_stat(pid, "svc_new", 90099),
                "exe": "/opt/svc_new",
                "exe_fp": "902:8192:1700000999",
                "boot_id": "boot-term",
                "machine": "aarch64",
                "elf_class": "ELF64",
                "endianness": "little",
                "build_id": None,
                "elf_type": "ET_EXEC",
                "elf_identity_status": "UNAVAILABLE",
                "pt_loads": [{"p_offset": 0, "p_vaddr": 0x400000, "p_memsz": 8192, "p_filesz": 8192, "p_flags": 5}],
            },
        ]
        idx = {"i": 0}

        def fake_daemon(cmd: str):
            if cmd.startswith("SNAPSHOT "):
                r = seq[min(idx["i"], len(seq) - 1)]
                idx["i"] += 1
                return dict(r)
            return None

        ad = self._make_adapter(daemon_handler=fake_daemon)
        ad.prefetch_snapshot(pid, force=True)
        id1 = ad.get_process_identity(pid, force=False)
        self.assertEqual(id1["build_id"], "1111aaaa2222bbbb3333cccc4444dddd5555eeee")
        self.assertEqual(id1.get("elf_class"), "ELF64")
        self.assertEqual(id1.get("endianness"), "little")

        # Process terminates -> caches cleared
        s_term = ad.prefetch_snapshot(pid, force=True)
        self.assertIsNone(s_term)
        self.assertNotIn(pid, ad._last_identity_cache)
        self.assertNotIn(pid, ad._ident_seen)

        # Restarted process reuses same PID -> gets fresh identity with zero stale build_id
        s_new = ad.prefetch_snapshot(pid, force=True)
        self.assertIsNotNone(s_new)
        id2 = ad.get_process_identity(pid, force=False)
        self.assertEqual(id2["start_time"], "90099")
        self.assertEqual(id2["executable"], "/opt/svc_new")
        self.assertIsNone(id2["build_id"])
        self.assertEqual(id2["elf_type"], "ET_EXEC")

    def test_12_mixed_partial_snapshot_domain_refresh_isolates_maps_and_threads(self):
        """Partial-domain refresh must preserve maps for confirmed same-process, but drop stale maps if identity fields go missing."""
        pid = 9494
        shell_outputs = [
            (
                "@@BOOT\nboot-mix\n@@MACHINE\nx86_64\n@@EXE\n/opt/mix\n@@FP\n50:100:10\n"
                f"@@STAT\n{_make_stat(pid, 'mix', 95001)}\n@@MAPS\n550000-551000 r-xp 0 0:0 0 /opt/mix\n@@END\n"
            ),
            # Same process, partial domain ('threads') with matching identity -> keeps maps
            (
                "@@BOOT\nboot-mix\n@@MACHINE\nx86_64\n@@EXE\n/opt/mix\n@@FP\n50:100:10\n"
                f"@@STAT\n{_make_stat(pid, 'mix', 95001)}\n@@TASKS\n@@T {pid}\n@@END\n"
            ),
            # Subsequent partial domain ('fds') missing boot_id -> unverified identity, MUST drop stale maps
            (
                "@@BOOT\n\n@@MACHINE\nx86_64\n@@EXE\n/opt/mix\n@@FP\n50:100:10\n"
                f"@@STAT\n{_make_stat(pid, 'mix', 95001)}\n@@FDS\n0 -> /dev/null\n@@END\n"
            ),
        ]
        n = {"i": 0}

        def fake_ssh(_argv, _t):
            out = shell_outputs[min(n["i"], len(shell_outputs) - 1)]
            n["i"] += 1
            return 0, out, ""

        ad = RemoteSshTargetAdapter(
            host="127.0.0.1",
            user="tester",
            collector_path=None,
            use_daemon=False,
            command_runner=fake_ssh,
        )
        s1 = ad.prefetch_snapshot(pid, force=True, domains={"basic", "maps"})
        self.assertIn("/opt/mix", s1.get("maps", ""))

        s2 = ad.prefetch_snapshot(pid, force=False, domains={"basic", "threads"})
        self.assertIn("/opt/mix", s2.get("maps", ""))

        s3 = ad.prefetch_snapshot(pid, force=False, domains={"basic", "fds"})
        self.assertNotIn("/opt/mix", str(s3.get("maps") or ""))

if __name__ == "__main__":
    unittest.main()
