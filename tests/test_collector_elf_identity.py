"""Native C collector ELF identity parser boundary tests (Phase 2.0-A.3.17 P0-3).

Exercises target/collector/src/collector.c:collector_emit_elf_identity_json() and
collector_read_elf_build_id() directly via the zero-dependency native C binary
target/collector/test_elf across:
- ELF64 little-endian and big-endian (ET_DYN, ET_EXEC, PT_LOAD, NT_GNU_BUILD_ID)
- ELF32 little-endian and big-endian (ET_DYN, ET_EXEC, PT_LOAD, NT_GNU_BUILD_ID)
- Invalid magic, invalid EI_CLASS, invalid EI_DATA rejection
- Truncated ELF64/ELF32 headers and truncated program header tables
- Offset arithmetic overflow in e_phoff (ELF64 & ELF32)
- PT_LOAD truncation reporting (>32 PT_LOAD entries)
- JSON correctness across all valid and invalid inputs
"""

import json
import os
import shutil
import struct
import subprocess
import tempfile
import unittest

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
COLLECTOR_DIR = os.path.join(REPO_ROOT, "target", "collector")
TEST_ELF_BIN = os.path.join(COLLECTOR_DIR, "test_elf")


def _build_gnu_note(build_id_bytes: bytes, endian: str) -> bytes:
    name = b"GNU\x00"
    hdr = struct.pack(endian + "III", len(name), len(build_id_bytes), 3)
    pad_name = name + b"\x00" * ((4 - len(name) % 4) % 4)
    pad_desc = build_id_bytes + b"\x00" * ((4 - len(build_id_bytes) % 4) % 4)
    return hdr + pad_name + pad_desc


def _make_elf(
    *,
    is_64: bool,
    is_be: bool,
    e_type: int = 3,
    pt_loads: list = None,
    build_id: bytes = None,
    override_ei_class: int = None,
    override_ei_data: int = None,
    override_phoff: int = None,
    override_phnum: int = None,
    truncate_to: int = None,
) -> bytes:
    endian = ">" if is_be else "<"
    ei_class = override_ei_class if override_ei_class is not None else (2 if is_64 else 1)
    ei_data = override_ei_data if override_ei_data is not None else (2 if is_be else 1)
    e_ident = b"\x7fELF" + bytes([ei_class, ei_data, 1]) + b"\x00" * 9

    pt_loads = pt_loads if pt_loads is not None else []
    note_bytes = _build_gnu_note(build_id, endian) if build_id else b""
    ehdr_size = 64 if is_64 else 52
    phent_size = 56 if is_64 else 32
    ph_count = len(pt_loads) + (1 if note_bytes else 0)
    phoff = ehdr_size if ph_count > 0 else 0
    note_offset = ehdr_size + ph_count * phent_size

    eff_phoff = override_phoff if override_phoff is not None else phoff
    eff_phnum = override_phnum if override_phnum is not None else ph_count

    if is_64:
        ehdr = e_ident + struct.pack(
            endian + "HHIQQQIHHHHHH",
            e_type, 183, 1, 0, eff_phoff, 0, 0, ehdr_size, phent_size, eff_phnum, 0, 0, 0,
        )
    else:
        ehdr = e_ident + struct.pack(
            endian + "HHIIIIIHHHHHH",
            e_type, 40, 1, 0, eff_phoff & 0xFFFFFFFF, 0, 0, ehdr_size, phent_size, eff_phnum, 0, 0, 0,
        )

    phdrs = bytearray()
    for seg in pt_loads:
        if is_64:
            phdrs += struct.pack(
                endian + "IIQQQQQQ",
                1, seg["p_flags"], seg["p_offset"], seg["p_vaddr"],
                seg["p_paddr"], seg["p_filesz"], seg["p_memsz"], seg["p_align"],
            )
        else:
            phdrs += struct.pack(
                endian + "IIIIIIII",
                1, seg["p_offset"], seg["p_vaddr"], seg["p_paddr"],
                seg["p_filesz"], seg["p_memsz"], seg["p_flags"], seg["p_align"],
            )

    if note_bytes:
        if is_64:
            phdrs += struct.pack(endian + "IIQQQQQQ", 4, 4, note_offset, note_offset, note_offset, len(note_bytes), len(note_bytes), 4)
        else:
            phdrs += struct.pack(endian + "IIIIIIII", 4, note_offset, note_offset, note_offset, len(note_bytes), len(note_bytes), 4, 4)

    blob = ehdr + bytes(phdrs) + note_bytes
    if truncate_to is not None:
        blob = blob[:truncate_to]
    return blob


class TestCollectorElfIdentityParser(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        if not os.path.isfile(TEST_ELF_BIN):
            r = subprocess.run(["make", "-C", COLLECTOR_DIR, "test_elf"], capture_output=True, text=True)
            if r.returncode != 0:
                raise RuntimeError(f"Failed to build test_elf: {r.stderr}")

    def setUp(self):
        self.tmpdir = tempfile.mkdtemp(prefix="collector_elf_test_")

    def tearDown(self):
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def _run_test_elf(self, blob: bytes, name: str = "sample.elf") -> dict:
        p = os.path.join(self.tmpdir, name)
        with open(p, "wb") as f:
            f.write(blob)
        res = subprocess.run([TEST_ELF_BIN, p], capture_output=True, text=True, timeout=10)
        self.assertEqual(res.returncode, 0, f"test_elf failed: {res.stderr}")
        parsed = json.loads(res.stdout)
        self.assertTrue(parsed.get("ok"))
        return parsed

    def test_01_elf64_le_and_be_valid_with_build_id_and_pt_loads(self):
        bid = bytes.fromhex("0123456789abcdef0123456789abcdef01234567")
        segs = [
            {"p_offset": 0, "p_vaddr": 0, "p_paddr": 0, "p_filesz": 4096, "p_memsz": 4096, "p_flags": 5, "p_align": 4096},
            {"p_offset": 4096, "p_vaddr": 8192, "p_paddr": 8192, "p_filesz": 512, "p_memsz": 1024, "p_flags": 6, "p_align": 4096},
        ]
        for is_be, et, et_name in [(False, 3, "ET_DYN"), (True, 2, "ET_EXEC")]:
            blob = _make_elf(is_64=True, is_be=is_be, e_type=et, pt_loads=segs, build_id=bid)
            out = self._run_test_elf(blob, f"elf64_{'be' if is_be else 'le'}.elf")
            self.assertEqual(out["build_id"], bid.hex())
            self.assertEqual(out["elf_type"], et_name)
            self.assertFalse(out["pt_loads_truncated"])
            self.assertEqual(out["pt_loads_total"], 2)
            self.assertEqual(len(out["pt_loads"]), 2)
            self.assertEqual(out["pt_loads"][1]["p_vaddr"], 8192)
            self.assertEqual(out["pt_loads"][1]["p_flags"], 6)

    def test_02_elf32_le_and_be_valid_with_build_id_and_pt_loads(self):
        bid = bytes.fromhex("deadbeefcafebabe00112233445566778899aabb")
        segs = [
            {"p_offset": 0, "p_vaddr": 0x08048000, "p_paddr": 0x08048000, "p_filesz": 2048, "p_memsz": 2048, "p_flags": 5, "p_align": 4096},
        ]
        for is_be, et, et_name in [(False, 3, "ET_DYN"), (True, 2, "ET_EXEC")]:
            blob = _make_elf(is_64=False, is_be=is_be, e_type=et, pt_loads=segs, build_id=bid)
            out = self._run_test_elf(blob, f"elf32_{'be' if is_be else 'le'}.elf")
            self.assertEqual(out["build_id"], bid.hex())
            self.assertEqual(out["elf_type"], et_name)
            self.assertFalse(out["pt_loads_truncated"])
            self.assertEqual(out["pt_loads_total"], 1)
            self.assertEqual(out["pt_loads"][0]["p_vaddr"], 0x08048000)

    def test_03_invalid_magic_ei_class_ei_data_rejected_cleanly(self):
        cases = [
            ("non_elf", b"NOT_AN_ELF_FILE" * 10),
            ("bad_class_0", _make_elf(is_64=True, is_be=False, override_ei_class=0)),
            ("bad_class_99", _make_elf(is_64=True, is_be=False, override_ei_class=99)),
            ("bad_data_0", _make_elf(is_64=True, is_be=False, override_ei_data=0)),
            ("bad_data_3", _make_elf(is_64=False, is_be=False, override_ei_data=3)),
        ]
        for name, blob in cases:
            out = self._run_test_elf(blob, f"{name}.elf")
            self.assertNotIn("elf_type", out, f"{name} must not emit elf_type")
            self.assertNotIn("pt_loads", out, f"{name} must not emit pt_loads")
            self.assertNotIn("build_id", out, f"{name} must not emit build_id")

    def test_04_truncated_headers_and_phdr_table_rejected_cleanly(self):
        segs = [{"p_offset": 0, "p_vaddr": 0, "p_paddr": 0, "p_filesz": 64, "p_memsz": 64, "p_flags": 5, "p_align": 4096}]
        cases = [
            ("trunc_elf64_hdr", _make_elf(is_64=True, is_be=False, pt_loads=segs, truncate_to=56)),
            ("trunc_elf32_hdr", _make_elf(is_64=False, is_be=False, pt_loads=segs, truncate_to=40)),
            ("trunc_elf64_phdr", _make_elf(is_64=True, is_be=False, pt_loads=segs, truncate_to=80)),
            ("trunc_elf32_phdr", _make_elf(is_64=False, is_be=False, pt_loads=segs, truncate_to=60)),
        ]
        for name, blob in cases:
            out = self._run_test_elf(blob, f"{name}.elf")
            self.assertNotIn("elf_type", out, f"{name} must fail closed")
            self.assertNotIn("pt_loads", out, f"{name} must fail closed")

    def test_05_offset_arithmetic_overflow_rejected_cleanly(self):
        segs = [{"p_offset": 0, "p_vaddr": 0, "p_paddr": 0, "p_filesz": 64, "p_memsz": 64, "p_flags": 5, "p_align": 4096}]
        elf64_ovf = _make_elf(is_64=True, is_be=False, pt_loads=segs, override_phoff=(1 << 64) - 16, override_phnum=2)
        elf32_ovf = _make_elf(is_64=False, is_be=False, pt_loads=segs, override_phoff=0xFFFFFFF0, override_phnum=2)
        for name, blob in [("elf64_ovf", elf64_ovf), ("elf32_ovf", elf32_ovf)]:
            out = self._run_test_elf(blob, f"{name}.elf")
            self.assertNotIn("elf_type", out, f"{name} overflow must fail closed")
            self.assertNotIn("pt_loads", out, f"{name} overflow must fail closed")

    def test_06_pt_load_truncation_reported_explicitly(self):
        segs = [
            {"p_offset": i * 4096, "p_vaddr": i * 4096, "p_paddr": i * 4096, "p_filesz": 4096, "p_memsz": 4096, "p_flags": 5, "p_align": 4096}
            for i in range(40)
        ]
        blob = _make_elf(is_64=True, is_be=False, e_type=3, pt_loads=segs)
        out = self._run_test_elf(blob, "many_pt_loads.elf")
        self.assertEqual(out["elf_type"], "ET_DYN")
        self.assertTrue(out["pt_loads_truncated"])
        self.assertEqual(out["pt_loads_total"], 40)
        self.assertEqual(len(out["pt_loads"]), 32)


if __name__ == "__main__":
    unittest.main()
