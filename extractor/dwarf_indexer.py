"""High-performance DWARF Debug Information Indexer.

Parses DWARF compilation units, DIE hierarchies, type definitions, member offsets,
and global/static variable locations from ELF artifacts without running GDB or stopping
target processes.
"""

from dataclasses import asdict, dataclass, field
import hashlib
import json
import os
import re
import subprocess
import tempfile
import threading
import time
from typing import Any, Dict, List, Optional, Set, Tuple

from .debug_image import BinaryIdentity, inspect_elf


@dataclass
class DwarfMember:
    """Structure or class data member."""
    name: str
    type_offset: Optional[int]
    offset: int = 0
    byte_size: int = 0
    accessibility: str = "public"
    decl_file: Optional[str] = None
    decl_line: Optional[int] = None
    die_offset: Optional[int] = None


@dataclass
class DwarfBaseClass:
    """Inherited base class relationship."""
    type_offset: int
    offset: int = 0
    accessibility: str = "public"


@dataclass
class DwarfVariable:
    """Global, static, or local variable declaration/definition."""
    die_offset: int
    name: str
    linkage_name: Optional[str] = None
    type_offset: Optional[int] = None
    link_time_address: Optional[int] = None
    location_expr: Optional[str] = None
    location_list_offset: Optional[int] = None
    is_external: bool = False
    is_declaration: bool = False
    is_parameter: bool = False
    specification_offset: Optional[int] = None
    decl_file: Optional[str] = None
    decl_line: Optional[int] = None
    tls_offset: Optional[int] = None
    is_tls: bool = False


@dataclass
class DwarfType:
    """Indexed DWARF type definition."""
    die_offset: int
    tag: str
    name: str
    byte_size: int = 0
    members: List[DwarfMember] = field(default_factory=list)
    base_classes: List[DwarfBaseClass] = field(default_factory=list)
    target_type_offset: Optional[int] = None  # Pointer, array element, typedef target, const/volatile target
    array_count: Optional[int] = None
    enum_values: Dict[int, str] = field(default_factory=dict)
    decl_file: Optional[str] = None
    decl_line: Optional[int] = None


@dataclass
class DwarfSubprogram:
    """Function or method subprogram declaration/definition."""
    die_offset: int
    name: str
    linkage_name: Optional[str] = None
    low_pc: Optional[int] = None
    high_pc: Optional[int] = None
    frame_base: Optional[str] = None
    decl_file: Optional[str] = None
    decl_line: Optional[int] = None
    is_external: bool = False
    is_declaration: bool = False
    specification_offset: Optional[int] = None
    has_frame_pointer: Optional[bool] = None
    frame_established_pc: Optional[int] = None
    frame_destroyed_pc: Optional[int] = None
    fp_offset_from_cfa: Optional[int] = None
    cfa_rules: List[Tuple[int, int, str, int, bool]] = field(default_factory=list)
    variables: List[DwarfVariable] = field(default_factory=list)
    has_unsupported_cfi: bool = False

    def get_variable(self, var_name: str) -> Optional[DwarfVariable]:
        for v in self.variables:
            if v.name == var_name:
                return v
        return None

    def get_cfa_rule_at(self, pc: int) -> Optional[Tuple[str, int, bool]]:
        """Return (cfa_reg, cfa_offset, fp_established) active at given link-time PC."""
        for start_pc, end_pc, reg, off, fp_est in self.cfa_rules:
            if start_pc <= pc < end_pc:
                return (reg, off, fp_est)
        if self.cfa_rules:
            if pc < self.cfa_rules[0][0]:
                _, _, reg, off, fp_est = self.cfa_rules[0]
                return (reg, off, fp_est)
            if pc >= self.cfa_rules[-1][0]:
                _, _, reg, off, fp_est = self.cfa_rules[-1]
                return (reg, off, fp_est)
        return None


@dataclass
class DwarfIndex:
    """Complete indexed DWARF symbol and type database for an ELF artifact."""
    artifact_path: str
    build_id: Optional[str] = None
    pointer_size: int = 8
    endianness: str = "little"
    elf_class: str = "ELF64"
    architecture: str = "x86_64"
    elf_type: str = "ET_DYN"
    pt_loads: List[Dict[str, Any]] = field(default_factory=list)
    pt_tls: Optional[Dict[str, Any]] = None

    types_by_die: Dict[int, DwarfType] = field(default_factory=dict)
    types_by_name: Dict[str, List[DwarfType]] = field(default_factory=dict)
    variables_by_name: Dict[str, List[DwarfVariable]] = field(default_factory=dict)
    variables: List[DwarfVariable] = field(default_factory=list)
    global_variables: List[DwarfVariable] = field(default_factory=list)
    static_variables: List[DwarfVariable] = field(default_factory=list)
    tls_variables: List[DwarfVariable] = field(default_factory=list)
    subprograms: List[DwarfSubprogram] = field(default_factory=list)
    subprograms_by_name: Dict[str, List[DwarfSubprogram]] = field(default_factory=dict)
    file_table: Dict[int, str] = field(default_factory=dict)
    truncated: bool = False
    truncation_reason: Optional[str] = None

    def get_type_by_die(self, die_offset: int) -> Optional[DwarfType]:
        return self.types_by_die.get(die_offset)

    def _ensure_subprogram_interval_index(self) -> Tuple[List[int], List[Tuple[int, DwarfSubprogram]], List[int]]:
        """Build a sorted low_pc index with prefix max_high_pc and original order indices
        for O(log F) PC resolution with exact reference-scan tie-breaking."""
        n_subps = len(self.subprograms)
        fp = (
            n_subps,
            id(self.subprograms[0]) if n_subps else 0,
            id(self.subprograms[-1]) if n_subps else 0,
        )
        cached = self.__dict__.get("_subp_interval_idx")
        if cached is not None and cached[3] == fp:
            return cached[0], cached[1], cached[2]
        valid: List[Tuple[int, DwarfSubprogram]] = [
            (orig_i, s) for orig_i, s in enumerate(self.subprograms) if s.low_pc is not None and s.low_pc > 0
        ]
        valid.sort(key=lambda pair: (int(pair[1].low_pc or 0), pair[0]))
        low_pcs: List[int] = []
        max_highs: List[int] = []
        cur_max = 0
        for _orig_i, s in valid:
            lp = int(s.low_pc or 0)
            hp = int(s.high_pc) if s.high_pc is not None else lp
            if hp > cur_max:
                cur_max = hp
            low_pcs.append(lp)
            max_highs.append(cur_max)
        self.__dict__["_subp_interval_idx"] = (low_pcs, valid, max_highs, fp)
        # Invalidate PC memo cache whenever subprograms list changed
        self.__dict__["_code_addr_cache"] = {}
        return low_pcs, valid, max_highs

    def get_lookup_stats(self) -> Dict[str, int]:
        """Return DWARF code-address lookup and cache hit/miss counters for this index."""
        st = self.__dict__.get("_lookup_stats") or {}
        return {
            "code_lookups": int(st.get("code_lookups", 0)),
            "code_cache_hits": int(st.get("code_cache_hits", 0)),
            "code_cache_misses": int(st.get("code_cache_misses", 0)),
        }

    def resolve_code_address(self, link_time_pc: int) -> Optional[Dict[str, Any]]:
        """Resolves a link-time instruction/function address to a DWARF subprogram or ELF symbol."""
        if link_time_pc <= 0:
            return None
        stats = self.__dict__.setdefault("_lookup_stats", {"code_lookups": 0, "code_cache_hits": 0, "code_cache_misses": 0})
        stats["code_lookups"] += 1

        import bisect as _bisect
        low_pcs, sorted_subps, max_highs = self._ensure_subprogram_interval_index()
        pc_cache = self.__dict__.setdefault("_code_addr_cache", {})
        if link_time_pc in pc_cache:
            stats["code_cache_hits"] += 1
            return pc_cache[link_time_pc]
        stats["code_cache_misses"] += 1

        best_subp = None
        best_span = None
        best_orig_i: Optional[int] = None
        if low_pcs:
            # 1. Exact low_pc match (preserving earliest original index, identical to reference linear scan)
            exact_idx = _bisect.bisect_left(low_pcs, link_time_pc)
            if exact_idx < len(low_pcs) and low_pcs[exact_idx] == link_time_pc:
                best_orig_i, best_subp = sorted_subps[exact_idx]
                best_span = 0
            else:
                # 2. Covering interval [low_pc, high_pc) with smallest span; tie-break by earliest original index
                pos = exact_idx - 1
                while pos >= 0 and max_highs[pos] > link_time_pc:
                    orig_i, subp = sorted_subps[pos]
                    if subp.high_pc is not None and subp.low_pc <= link_time_pc < subp.high_pc:
                        span = subp.high_pc - subp.low_pc
                        if best_span is None or span < best_span or (span == best_span and (best_orig_i is None or orig_i < best_orig_i)):
                            best_subp = subp
                            best_span = span
                            best_orig_i = orig_i
                    pos -= 1

        if best_subp is not None and best_subp.low_pc is not None:
            off = link_time_pc - best_subp.low_pc
            src_loc = f"{best_subp.decl_file}:{best_subp.decl_line}" if best_subp.decl_file else None
            res_d = {
                "function_name": best_subp.name,
                "linkage_name": best_subp.linkage_name or best_subp.name,
                "low_pc": f"0x{best_subp.low_pc:x}",
                "low_pc_int": best_subp.low_pc,
                "offset_in_func": off,
                "symbol_plus_offset": f"{best_subp.name}+0x{off:x}" if off > 0 else best_subp.name,
                "decl_file": best_subp.decl_file,
                "decl_line": best_subp.decl_line,
                "source_location": src_loc,
                "resolution_source": "DWARF_SUBPROGRAM",
            }
            if len(pc_cache) < 16384:
                pc_cache[link_time_pc] = res_d
            return res_d

        # Fallback: check cached nm function table
        func_syms = getattr(self, "_cached_nm_funcs", None)
        if func_syms is None:
            func_syms = []
            if self.artifact_path and os.path.isfile(self.artifact_path):
                try:
                    proc = subprocess.run(
                        ["nm", "-C", "-n", self.artifact_path],
                        capture_output=True,
                        text=True,
                        timeout=5,
                    )
                    if proc.returncode == 0:
                        for line in proc.stdout.splitlines():
                            parts = line.strip().split(None, 2)
                            if len(parts) == 3 and parts[1] in ("T", "t", "W", "w", "V", "v"):
                                try:
                                    f_addr = int(parts[0], 16)
                                    if f_addr > 0:
                                        func_syms.append((f_addr, parts[1], parts[2]))
                                except ValueError:
                                    pass
                except Exception:
                    pass
            setattr(self, "_cached_nm_funcs", func_syms)

        # Binary search or linear scan on sorted func_syms
        matched_sym = None
        for f_addr, f_type, f_name in func_syms:
            if f_addr <= link_time_pc:
                if link_time_pc - f_addr <= 65536:
                    matched_sym = (f_addr, f_type, f_name)
            else:
                break

        if matched_sym is not None:
            f_addr, f_type, f_name = matched_sym
            off = link_time_pc - f_addr
            return {
                "function_name": f_name,
                "linkage_name": f_name,
                "low_pc": f"0x{f_addr:x}",
                "low_pc_int": f_addr,
                "offset_in_func": off,
                "symbol_plus_offset": f"{f_name}+0x{off:x}" if off > 0 else f_name,
                "decl_file": None,
                "decl_line": None,
                "source_location": None,
                "resolution_source": "ELF_SYMTAB",
            }

        return None

    def resolve_source_line(self, link_time_pc: int) -> Optional[Dict[str, Any]]:
        """Resolve a link-time PC to ``{"file": ..., "line": ..., "function": ...}``.

        Identity & Cache Contract (P1):
        - Closed races: atomic/in-place ELF replacement before lookup, during persistent worker query,
          during one-shot addr2line fallback, before inserting into ``_line_cache``, and during cache-hit
          validation (re-validated via ``_stat_file_identity()`` after every cache hit; mismatches flush
          ``_line_cache`` and retry up to ``_ADDR2LINE_MAX_RETRIES``).
        - Failed ``inspect_elf()`` Build ID extraction is treated as infrastructure uncertainty (returns
          ``bid=""`` without adopting a caller's potentially stale ``known_build_id`` and without writing a
          negative entry to ``_ADDR2LINE_BUILD_ID_CACHE``).
        - FD-pinned spawn (Linux): both persistent ``_PersistentAddr2Line._start_locked()`` and one-shot
          fallback open ``self.artifact_path`` with ``os.open()``, verify ``os.fstat(fd)`` matches the
          validated identity tuple, and pass ``/proc/self/fd/<fd>`` via ``pass_fds=(fd,)`` so ``addr2line``
          can never open a replaced ELF at the same path.
        - Residual window: if the ELF on disk is replaced *after* ``resolve_source_line()`` returns the
          result dict to the caller (or swapped and swapped back to an identical stat/fingerprint/Build-ID
          tuple), the already-returned dict reflects the ELF generation verified at return time.
        """
        """Exact source position of a link-time code address from the DWARF line table (.debug_line).

        Pass ``return_address - 1`` for caller frames (the call site) and the pc itself for a leaf.
        Returns ``{"file", "line", "inlined_chain"}`` or None when no line-table entry covers the address
        (stripped image, no debug info, addr2line missing).  ``inlined_chain`` lists, innermost first, the
        functions inlined at that address as ``{"function", "file", "line"}``; its last entry is the real
        (outermost) function.  Results are cached per (image, address).
        """
        path = self.artifact_path
        if link_time_pc <= 0 or not path or not os.path.isfile(path):
            return None
        path = os.path.abspath(path)  # never depend on the caller's cwd
        cache_lock = self.__dict__.setdefault("_line_cache_lock", threading.Lock())
        known_bid = getattr(self, "build_id", None)

        # Optional deterministic test hooks on DwarfIndex (None in production)
        on_before_fallback = self.__dict__.get("_on_before_fallback")
        on_during_fallback = self.__dict__.get("_on_during_fallback")
        on_before_cache = self.__dict__.get("_on_before_cache")
        on_cache_hit = self.__dict__.get("_on_cache_hit")
        max_retries = int(self.__dict__.get("_addr2line_max_retries", _ADDR2LINE_MAX_RETRIES))

        res: Optional[Dict[str, Any]] = None
        definitive = False  # ONLY true for a completed, identity-verified addr2line result
        out: Optional[List[str]] = None
        verified_ident: Optional[Tuple[str, int, int, int, int, int, str, str]] = None

        for _attempt in range(max(1, max_retries)):
            ident_before = _stat_file_identity(path, known_build_id=known_bid)
            if ident_before is None:
                return None  # file missing or unstable; never negatively cache

            with cache_lock:
                prev_ident = self.__dict__.get("_line_cache_ident")
                if prev_ident is not None and prev_ident != ident_before:
                    self.__dict__["_line_cache"] = {}
                self.__dict__["_line_cache_ident"] = ident_before
                cache = self.__dict__.setdefault("_line_cache", {})
                if link_time_pc in cache:
                    cached_val = cache[link_time_pc]
                else:
                    cached_val = _CACHE_MISS_SENTINEL
            if cached_val is not _CACHE_MISS_SENTINEL:
                if callable(on_cache_hit):
                    on_cache_hit()
                ident_post_hit = _stat_file_identity(path, known_build_id=known_bid)
                if ident_post_hit == ident_before:
                    return cached_val
                with cache_lock:
                    self.__dict__["_line_cache"] = {}
                    if ident_post_hit is not None:
                        self.__dict__["_line_cache_ident"] = ident_post_hit
                continue  # ELF replaced during cache-hit window -> discard & retry

            # 1. Persistent worker attempt
            worker = None
            worker_out: Optional[List[str]] = None
            worker_retired_mid_flight = False
            try:
                worker = _get_addr2line_worker(path, build_id=known_bid)
                if worker is not None:
                    if worker.file_identity != ident_before:
                        worker.retire()
                        worker_retired_mid_flight = True
                    else:
                        worker_out = worker.query(link_time_pc, timeout_s=15.0)
                        worker_retired_mid_flight = bool(worker._retired)
            except Exception:
                worker_out = None

            if worker_out is not None:
                # Revalidate identity before accepting persistent worker response
                ident_after = _stat_file_identity(path, known_build_id=known_bid)
                if ident_after != ident_before:
                    if worker is not None:
                        worker.retire()
                    with cache_lock:
                        self.__dict__["_line_cache"] = {}
                        if ident_after is not None:
                            self.__dict__["_line_cache_ident"] = ident_after
                    continue  # ELF replaced -> discard and retry against new ELF
                out = worker_out
                definitive = True
                verified_ident = ident_after
                break

            # Persistent worker returned None: distinguish ELF replacement from infrastructure error
            ident_mid = _stat_file_identity(path, known_build_id=known_bid)
            if worker_retired_mid_flight or ident_mid != ident_before:
                if worker is not None:
                    worker.retire()
                with cache_lock:
                    self.__dict__["_line_cache"] = {}
                    if ident_mid is not None:
                        self.__dict__["_line_cache_ident"] = ident_mid
                continue  # ELF replaced -> retry on freshly keyed worker, never fall through with stale identity

            # 2. One-shot fallback under the EXACT SAME identity contract
            if callable(on_before_fallback):
                on_before_fallback()
            ident_pre_fb = _stat_file_identity(path, known_build_id=known_bid)
            if ident_pre_fb != ident_before:
                with cache_lock:
                    self.__dict__["_line_cache"] = {}
                    if ident_pre_fb is not None:
                        self.__dict__["_line_cache_ident"] = ident_pre_fb
                continue  # replaced right before fallback -> retry

            fb_out: Optional[List[str]] = None
            fb_ok = False
            for timeout in (15, 60):
                try:
                    if os.path.isdir("/proc/self/fd"):
                        pin_fd = os.open(path, os.O_RDONLY)
                        try:
                            st_pin = os.fstat(pin_fd)
                            if (int(st_pin.st_dev), int(st_pin.st_ino), int(st_pin.st_size), int(st_pin.st_mtime_ns)) != ident_before[1:5]:
                                continue  # ELF replaced between _stat_file_identity() and open() -> retry cleanly
                            proc = subprocess.run(
                                ["addr2line", "-i", "-f", "-C", "-e", f"/proc/self/fd/{pin_fd}", f"0x{link_time_pc:x}"],
                                pass_fds=(pin_fd,),
                                capture_output=True, text=True, timeout=timeout,
                                cwd=os.path.dirname(path) or None,
                            )
                        finally:
                            os.close(pin_fd)
                    else:
                        proc = subprocess.run(
                            ["addr2line", "-i", "-f", "-C", "-e", path, f"0x{link_time_pc:x}"],
                            capture_output=True, text=True, timeout=timeout,
                            cwd=os.path.dirname(path) or None,
                        )
                except subprocess.TimeoutExpired:
                    continue  # timeout is infrastructure error, never negatively cached
                except Exception:
                    break  # missing addr2line / OS error -> infrastructure error, never negatively cached
                if callable(on_during_fallback):
                    on_during_fallback()
                if proc.returncode != 0:
                    # Non-zero exit is an infrastructure/tool error, NOT a definitive no-line result
                    break
                lines = proc.stdout.splitlines()
                # Valid addr2line -i -f -C output is always non-empty even pairs of (func, file:line)
                if not lines or (len(lines) % 2) != 0:
                    # Malformed/truncated output -> infrastructure error, never negatively cached
                    break
                fb_out = lines
                fb_ok = True
                break

            ident_after_fb = _stat_file_identity(path, known_build_id=known_bid)
            if ident_after_fb != ident_before:
                # ELF replaced during one-shot fallback -> discard and retry
                with cache_lock:
                    self.__dict__["_line_cache"] = {}
                    if ident_after_fb is not None:
                        self.__dict__["_line_cache_ident"] = ident_after_fb
                continue

            if fb_ok and fb_out is not None:
                out = fb_out
                definitive = True
                verified_ident = ident_after_fb
                break
            # Pure infrastructure failure with stable ELF -> fail closed without caching
            return None

        if definitive and out is not None and verified_ident is not None:
            chain: List[Dict[str, Any]] = []
            for i in range(0, len(out) - 1, 2):
                fn, loc = out[i].strip(), out[i + 1].strip()
                m = re.match(r"^(.*):(\d+|\?)(?: \(discriminator \d+\))?$", loc)
                if not m or m.group(2) in ("0", "?") or m.group(1).startswith("??"):
                    continue
                chain.append({"function": fn, "file": os.path.basename(m.group(1)), "line": int(m.group(2)),
                              "path": m.group(1)})
            if chain:
                # Align source file with DWARF DIE subprogram declaration file when addr2line
                # attributes an out-of-line or inlined header function to the compilation unit's base source file (DWARF-5 addr2line issue).
                code_addr = self.resolve_code_address(link_time_pc)
                if code_addr and code_addr.get("decl_file"):
                    decl_file = code_addr["decl_file"]
                    decl_base = os.path.basename(decl_file)
                    target_frame = chain[-1] if len(chain) > 1 else chain[0]
                    if target_frame["file"] != decl_base and (decl_file.endswith((".h", ".hpp", ".hxx", ".tcc")) or not target_frame["file"].endswith((".h", ".hpp", ".hxx"))):
                        target_frame["file"] = decl_base
                        target_frame["path"] = decl_file
                    if len(chain) == 1:
                        chain[0]["file"] = decl_base
                        chain[0]["path"] = decl_file

                for fr in chain:
                    fn_raw = fr.get("function") or ""
                    fn_base = re.sub(r"\(.*\)$", "", fn_raw).strip()
                    candidates = []
                    for fn_key in (fn_base, fn_base.split("::")[-1], fn_raw):
                        if fn_key in self.subprograms_by_name:
                            candidates.extend(self.subprograms_by_name[fn_key])
                    for subp in candidates:
                        if subp.decl_file and (subp.decl_file.endswith((".h", ".hpp", ".hxx", ".tcc")) or "/include/" in subp.decl_file):
                            decl_base = os.path.basename(subp.decl_file)
                            if fr["file"] != decl_base and not fr["file"].endswith((".h", ".hpp", ".hxx")):
                                fr["file"] = decl_base
                                fr["path"] = subp.decl_file
                            break

                res = {"file": chain[0]["file"], "line": chain[0]["line"], "path": chain[0]["path"],
                       "inlined_chain": chain}
        if definitive and verified_ident is not None:
            if callable(on_before_cache):
                on_before_cache()
            ident_final = _stat_file_identity(path, known_build_id=known_bid)
            if ident_final != verified_ident:
                # ELF replaced after resolution but before caching -> discard & never cache stale result
                with cache_lock:
                    self.__dict__["_line_cache"] = {}
                    if ident_final is not None:
                        self.__dict__["_line_cache_ident"] = ident_final
                return None
            with cache_lock:
                if self.__dict__.get("_line_cache_ident") == ident_final:
                    self.__dict__.setdefault("_line_cache", {})[link_time_pc] = res
        return res

    def resolve_type_by_name(self, type_name: str) -> Optional[DwarfType]:
        """Resolves a C/C++ type name (including primitives and structs) to its canonical DwarfType."""
        if not type_name:
            return None
        clean = type_name.strip()
        for prefix in ("const ", "volatile ", "struct ", "class ", "enum "):
            if clean.startswith(prefix):
                clean = clean[len(prefix):].strip()
        candidates = list(self.types_by_name.get(clean, []))
        if not candidates:
            for pfx in ("std::__cxx11::", "std::__1::", "std::"):
                if clean.startswith(pfx):
                    candidates = list(self.types_by_name.get(clean[len(pfx):].strip(), []))
                    if candidates:
                        break
        if not candidates:
            # Handle common C/C++ integer aliases
            alias_map = {
                "int32_t": "int",
                "uint32_t": "unsigned int",
                "int64_t": "long int",
                "uint64_t": "long unsigned int",
                "size_t": "long unsigned int",
                "int16_t": "short int",
                "uint16_t": "short unsigned int",
                "int8_t": "signed char",
                "uint8_t": "unsigned char",
                "std::string": "string",
            }
            mapped = alias_map.get(clean)
            if mapped:
                candidates = list(self.types_by_name.get(mapped, []))
        if not candidates:
            return None
        # Prefer complete definitions (with members or positive byte_size)
        resolved = []
        for c in candidates:
            rc = self.resolve_canonical_type(c.die_offset) or c
            resolved.append(rc)
        resolved.sort(key=lambda t: (1 if t.members else 0, t.byte_size or 0), reverse=True)
        return resolved[0]

    @staticmethod
    def _extract_first_template_arg(type_name: str) -> Optional[str]:
        """Extracts the first top-level template argument T from `container<T, ...>`."""
        lt = type_name.find("<")
        gt = type_name.rfind(">")
        if lt == -1 or gt == -1 or gt <= lt + 1:
            return None
        inner = type_name[lt + 1:gt].strip()
        depth = 0
        for idx, ch in enumerate(inner):
            if ch == "<":
                depth += 1
            elif ch == ">":
                depth -= 1
            elif ch == "," and depth == 0:
                return inner[:idx].strip()
        return inner.strip()

    def classify_stl_type(self, type_offset: Optional[int]) -> Optional[Dict[str, Any]]:
        """Detects C++ STL containers (`std::string`, `std::vector`, `std::unique_ptr`, `std::shared_ptr`, `std::weak_ptr`)
        and resolves their underlying element type metadata.
        """
        if type_offset is None:
            return None
        canon_t = self.resolve_canonical_type(type_offset)
        t_name = self.get_type_name(type_offset)
        c_name = (canon_t.name if canon_t and canon_t.name else t_name).strip()

        norm_name = c_name
        for pfx in ("std::__cxx11::", "std::__1::", "std::"):
            norm_name = norm_name.replace(pfx, "")

        # 1. std::string / basic_string<char, ...>
        if (
            t_name in ("string", "std::string", "const string", "const std::string")
            or norm_name.startswith("basic_string<char")
            or norm_name in ("string", "const string")
            or norm_name.startswith("string")
        ):
            return {
                "stl_kind": "std::string",
                "element_type_name": "char",
                "element_type_offset": None,
                "element_size": 1,
                "byte_size": canon_t.byte_size if canon_t else None,
            }

        # 2. std::vector<T, Alloc>
        if norm_name.startswith("vector<"):
            elem_name = self._extract_first_template_arg(c_name) or "int"
            elem_t = self.resolve_type_by_name(elem_name)
            elem_sz = elem_t.byte_size if (elem_t and elem_t.byte_size > 0) else (self.pointer_size if elem_name.endswith("*") else 4)
            return {
                "stl_kind": "std::vector",
                "element_type_name": elem_name,
                "element_type_offset": elem_t.die_offset if elem_t else None,
                "element_size": elem_sz,
                "byte_size": canon_t.byte_size if canon_t else None,
            }

        # 3. std::unique_ptr<T, Deleter>, std::shared_ptr<T>, std::weak_ptr<T>
        for prefix, kind in (
            ("unique_ptr<", "std::unique_ptr"),
            ("shared_ptr<", "std::shared_ptr"),
            ("weak_ptr<", "std::weak_ptr"),
        ):
            if norm_name.startswith(prefix):
                elem_name = self._extract_first_template_arg(c_name) or "void"
                elem_t = self.resolve_type_by_name(elem_name)
                elem_sz = elem_t.byte_size if (elem_t and elem_t.byte_size > 0) else 4
                return {
                    "stl_kind": kind,
                    "element_type_name": elem_name,
                    "element_type_offset": elem_t.die_offset if elem_t else None,
                    "element_size": elem_sz,
                    "byte_size": canon_t.byte_size if canon_t else None,
                }

        return None

    def resolve_canonical_type(self, type_offset: Optional[int]) -> Optional[DwarfType]:
        """Traverse typedef, const, volatile qualifiers to reach underlying canonical type."""
        curr = type_offset
        visited: Set[int] = set()
        while curr is not None and curr in self.types_by_die:
            if curr in visited:
                break
            visited.add(curr)
            t = self.types_by_die[curr]
            if t.tag in ("DW_TAG_typedef", "DW_TAG_const_type", "DW_TAG_volatile_type"):
                if t.target_type_offset is not None:
                    curr = t.target_type_offset
                    continue
            return t
        return None

    def search_symbols(
        self,
        query: str = "",
        category: str = "all",
        limit: int = 50,
        smart_rank: bool = True,
        load_bias: int = 0,
        is_dyn: bool = True,
    ) -> List[Dict[str, Any]]:
        """Search indexed DWARF global/static variables and composite types with smart state ranking."""
        q = (query or "").strip().lower()
        cat = (category or "all").strip().lower()
        results: List[Dict[str, Any]] = []

        priority_keywords = (
            "state", "status", "mode", "err", "count", "retry", "queue", "pool",
            "buf", "mgr", "ctx", "session", "flag", "active", "seq", "config", "ctrl", "node", "heap"
        )

        def _score_name(name: str, is_struct_or_ptr: bool = False) -> float:
            score = 0.0
            nl = name.lower()
            if q:
                if nl == q:
                    score += 100.0
                elif nl.startswith(q):
                    score += 50.0
                elif q in nl:
                    score += 25.0
            if smart_rank:
                for kw in priority_keywords:
                    if kw in nl:
                        score += 10.0
                if is_struct_or_ptr:
                    score += 5.0
                if not nl.startswith("_"):
                    score += 3.0
            return score

        if cat in ("all", "variables", "globals", "statics"):
            seen_vars = set()
            for var in self.variables:
                if var.link_time_address is None or var.is_declaration or not var.name:
                    continue
                if var.name.startswith("__"):
                    continue
                if (var.name, var.link_time_address) in seen_vars:
                    continue
                seen_vars.add((var.name, var.link_time_address))

                t_name = self.get_type_name(var.type_offset)
                canon_t = self.resolve_canonical_type(var.type_offset)
                is_ptr = bool(canon_t and canon_t.tag == "DW_TAG_pointer_type")
                is_struct = bool(canon_t and canon_t.tag in ("DW_TAG_structure_type", "DW_TAG_class_type"))

                # Check query against variable name, type name, or member names
                members_preview = []
                target_struct = canon_t
                if is_ptr and canon_t and canon_t.target_type_offset is not None:
                    target_struct = self.resolve_canonical_type(canon_t.target_type_offset)

                member_match = False
                if target_struct and target_struct.members:
                    for m in target_struct.members[:16]:
                        mt_name = self.get_type_name(m.type_offset)
                        if q and (q in m.name.lower() or q in mt_name.lower()):
                            member_match = True
                        members_preview.append({
                            "name": m.name,
                            "type_name": mt_name,
                            "offset": m.offset,
                            "size": m.byte_size or 4,
                            "expression": f"{var.name}->{m.name}" if is_ptr else f"{var.name}.{m.name}",
                        })

                if q and (q not in var.name.lower() and q not in t_name.lower() and not member_match):
                    continue

                runtime_addr = (load_bias + var.link_time_address) if is_dyn else var.link_time_address
                size = canon_t.byte_size if (canon_t and canon_t.byte_size) else 4
                score = _score_name(var.name, is_struct_or_ptr=(is_struct or is_ptr))
                if member_match:
                    score += 15.0

                results.append({
                    "kind": "global_variable" if var.is_external else "static_variable",
                    "name": var.name,
                    "type_name": t_name,
                    "size": size,
                    "is_pointer": is_ptr,
                    "is_struct": is_struct,
                    "link_time_address": f"0x{var.link_time_address:x}",
                    "runtime_address": f"0x{runtime_addr:x}",
                    "source_location": f"{var.decl_file}:{var.decl_line}" if var.decl_file else None,
                    "members": members_preview,
                    "score": score,
                })

        if cat in ("all", "types", "structs", "enums"):
            seen_types = set()
            for t in self.types_by_die.values():
                if not t.name or t.name.startswith("_") or t.name in seen_types:
                    continue
                if t.tag not in ("DW_TAG_structure_type", "DW_TAG_class_type", "DW_TAG_enumeration_type"):
                    continue
                seen_types.add(t.name)

                member_match = any(q in m.name.lower() for m in t.members) if q else False
                enum_match = any(q in ev.lower() for ev in t.enum_values.values()) if q else False
                if q and (q not in t.name.lower() and not member_match and not enum_match):
                    continue

                score = _score_name(t.name, is_struct_or_ptr=True) - 2.0
                entry: Dict[str, Any] = {
                    "kind": "enum_type" if t.tag == "DW_TAG_enumeration_type" else "struct_type",
                    "name": t.name,
                    "type_name": t.name,
                    "size": t.byte_size,
                    "source_location": f"{t.decl_file}:{t.decl_line}" if t.decl_file else None,
                    "score": score,
                }
                if t.tag == "DW_TAG_enumeration_type":
                    entry["enum_values"] = {str(k): v for k, v in list(t.enum_values.items())[:20]}
                else:
                    entry["members"] = [
                        {
                            "name": m.name,
                            "type_name": self.get_type_name(m.type_offset),
                            "offset": m.offset,
                            "size": m.byte_size or 4,
                        }
                        for m in t.members[:20]
                    ]
                results.append(entry)

        results.sort(key=lambda r: (r.get("score", 0.0), r.get("name", "")), reverse=True)
        return results[:max(1, limit)]

    def to_cache_dict(self) -> Dict[str, Any]:
        """Serialize DwarfIndex to a JSON-compatible dictionary for persistent disk caching."""
        return {
            "schema_version": "1.1.2",
            "artifact_path": self.artifact_path,
            "build_id": self.build_id,
            "pointer_size": self.pointer_size,
            "endianness": self.endianness,
            "elf_class": self.elf_class,
            "architecture": self.architecture,
            "elf_type": self.elf_type,
            "pt_loads": self.pt_loads,
            "pt_tls": self.pt_tls,
            "file_table": {str(k): v for k, v in self.file_table.items()},
            "types": [asdict(t) for t in self.types_by_die.values()],
            "variables": [asdict(v) for v in self.variables],
            "subprograms": [asdict(s) for s in self.subprograms],
        }

    @classmethod
    def from_cache_dict(cls, d: Dict[str, Any]) -> "DwarfIndex":
        """Deserialize DwarfIndex from a cached dictionary."""
        idx = cls(
            artifact_path=d.get("artifact_path", ""),
            build_id=d.get("build_id"),
            pointer_size=int(d.get("pointer_size", 8)),
            endianness=d.get("endianness", "little"),
            elf_class=d.get("elf_class", "ELF64"),
            architecture=d.get("architecture", "x86_64"),
            elf_type=d.get("elf_type", "ET_DYN"),
            pt_loads=d.get("pt_loads", []),
            pt_tls=d.get("pt_tls"),
            file_table={int(k): v for k, v in d.get("file_table", {}).items()},
        )
        for td in d.get("types", []):
            members = [DwarfMember(**m) for m in td.get("members", [])]
            bases = [DwarfBaseClass(**b) for b in td.get("base_classes", [])]
            enums = {int(k): v for k, v in td.get("enum_values", {}).items()}
            dt = DwarfType(
                die_offset=int(td["die_offset"]),
                tag=td.get("tag", ""),
                name=td.get("name", ""),
                byte_size=int(td.get("byte_size", 0)),
                members=members,
                base_classes=bases,
                target_type_offset=td.get("target_type_offset"),
                array_count=td.get("array_count"),
                enum_values=enums,
                decl_file=td.get("decl_file"),
                decl_line=td.get("decl_line"),
            )
            idx.types_by_die[dt.die_offset] = dt
            if dt.name:
                idx.types_by_name.setdefault(dt.name, []).append(dt)

        for vd in d.get("variables", []):
            dv = DwarfVariable(**vd)
            idx.variables.append(dv)
            if dv.name:
                idx.variables_by_name.setdefault(dv.name, []).append(dv)
            if dv.is_tls and dv.tls_offset is not None and not dv.is_declaration and dv.name:
                idx.tls_variables.append(dv)
            elif dv.link_time_address is not None and not dv.is_declaration and dv.name:
                if dv.is_external:
                    idx.global_variables.append(dv)
                else:
                    idx.static_variables.append(dv)

        for sd in d.get("subprograms", []):
            svars = [DwarfVariable(**v) for v in sd.get("variables", [])]
            rules = [tuple(r) for r in sd.get("cfa_rules", [])]
            sd_copy = dict(sd)
            sd_copy["variables"] = svars
            sd_copy["cfa_rules"] = rules
            sp = DwarfSubprogram(**sd_copy)
            idx.subprograms.append(sp)
            if sp.name:
                idx.subprograms_by_name.setdefault(sp.name, []).append(sp)
            if sp.linkage_name and sp.linkage_name != sp.name:
                idx.subprograms_by_name.setdefault(sp.linkage_name, []).append(sp)

        return idx

    def get_type_name(self, type_offset: Optional[int]) -> str:
        """Construct canonical human-readable type signature."""
        if type_offset is None:
            return "void"
        t = self.types_by_die.get(type_offset)
        if not t:
            return f"type_0x{type_offset:x}"

        if t.tag == "DW_TAG_pointer_type":
            target_name = self.get_type_name(t.target_type_offset)
            return f"{target_name}*"
        if t.tag in ("DW_TAG_reference_type", "DW_TAG_rvalue_reference_type"):
            target_name = self.get_type_name(t.target_type_offset)
            return f"{target_name}&"
        if t.tag == "DW_TAG_const_type":
            target_name = self.get_type_name(t.target_type_offset)
            return f"const {target_name}"
        if t.tag == "DW_TAG_volatile_type":
            target_name = self.get_type_name(t.target_type_offset)
            return f"volatile {target_name}"
        if t.tag == "DW_TAG_array_type":
            elem_name = self.get_type_name(t.target_type_offset)
            count = t.array_count if t.array_count is not None else ""
            return f"{elem_name}[{count}]"
        if t.name:
            return t.name
        return f"type_0x{t.die_offset:x}"


_CFI_CACHE: Dict[Tuple[str, int, int, Optional[str]], Dict[int, Dict[str, Any]]] = {}
_CFI_ERROR: Dict[Tuple[str, int, int, Optional[str]], str] = {}
_CFI_LOCK = threading.Lock()
_CFI_INFLIGHT: Dict[Tuple[str, int, int, Optional[str]], threading.Lock] = {}


def _low_priority_preexec() -> None:
    try:
        os.nice(10)
    except Exception:
        pass

# ---------------------------------------------------------------------------
# Persistent thread-safe addr2line worker pool (avoids O(unique_PCs) cold
# DWARF reloads on large >100K LOC debug binaries).
# Keyed by complete file identity (abspath, dev, ino, size, mtime_ns, ctime_ns,
# bounded head/tail content fingerprint, build_id) with post-start and
# pre-return TOCTOU revalidation, eviction-safe refcounting, and '-a' sentinel.
# ---------------------------------------------------------------------------
import atexit as _atexit
import select as _select
from collections import OrderedDict as _OrderedDict

_ADDR2LINE_POOL_LOCK = threading.Lock()
_ADDR2LINE_POOL: "_OrderedDict[Tuple[str, int, int, int, int, int, str, str], _PersistentAddr2Line]" = _OrderedDict()
_ADDR2LINE_BUILD_ID_CACHE: "_OrderedDict[Tuple[str, int, int, int, int, int, str], str]" = _OrderedDict()
_ADDR2LINE_POOL_MAX = 16
_ADDR2LINE_MAX_RESPONSE_BYTES = 65536
_ADDR2LINE_FP_SLICE_BYTES = 4096


_ADDR2LINE_MAX_RETRIES = 3
_CACHE_MISS_SENTINEL = object()


def _fast_elf_content_fingerprint_fd(f: Any, file_size: int) -> Optional[str]:
    """Bounded O(1) content fingerprint (<= 8 KiB head + tail SHA-256) from an already-open fd."""
    try:
        h = hashlib.sha256()
        f.seek(0)
        head = f.read(_ADDR2LINE_FP_SLICE_BYTES)
        h.update(head)
        if file_size > _ADDR2LINE_FP_SLICE_BYTES:
            tail_off = max(_ADDR2LINE_FP_SLICE_BYTES, file_size - _ADDR2LINE_FP_SLICE_BYTES)
            f.seek(tail_off)
            h.update(f.read(_ADDR2LINE_FP_SLICE_BYTES))
        return h.hexdigest()[:32]
    except OSError:
        return None


def _fast_elf_content_fingerprint(abs_path: str, file_size: int) -> Optional[str]:
    """Bounded O(1) content fingerprint (<= 8 KiB head + tail SHA-256)."""
    try:
        with open(abs_path, "rb") as f:
            return _fast_elf_content_fingerprint_fd(f, file_size)
    except OSError:
        return None


def _stat_file_identity(path: str, known_build_id: Optional[str] = None) -> Optional[Tuple[str, int, int, int, int, int, str, str]]:
    """Return single-generation coherent (abs_path, dev, ino, size, mtime_ns, ctime_ns, content_fp, build_id).

    Uses fstat() on the open file descriptor for stat+fingerprint coherence and verifies path stat
    matches after any Build ID inspection so stat metadata, content fingerprint, and Build ID can
    never silently describe different file generations.
    """
    abs_p = os.path.abspath(path)
    for _gen_try in range(3):
        try:
            with open(abs_p, "rb") as f:
                st = os.fstat(f.fileno())
                fsize = int(st.st_size)
                fp = _fast_elf_content_fingerprint_fd(f, fsize)
                if fp is None:
                    return None
                st_post_fp = os.fstat(f.fileno())
                if (
                    int(st_post_fp.st_size) != fsize
                    or int(st_post_fp.st_mtime_ns) != int(st.st_mtime_ns)
                    or int(st_post_fp.st_ctime_ns) != int(st.st_ctime_ns)
                ):
                    continue  # modified in-place during read; retry
                st_path = os.stat(abs_p)
                if int(st_path.st_dev) != int(st.st_dev) or int(st_path.st_ino) != int(st.st_ino):
                    continue  # atomically replaced while reading; retry
        except OSError:
            return None

        stat_key = (abs_p, int(st.st_dev), int(st.st_ino), fsize, int(st.st_mtime_ns), int(st.st_ctime_ns), fp)
        with _ADDR2LINE_POOL_LOCK:
            cached = _ADDR2LINE_BUILD_ID_CACHE.get(stat_key)
        if cached is not None:
            return (stat_key[0], stat_key[1], stat_key[2], stat_key[3], stat_key[4], stat_key[5], stat_key[6], cached)

        bid_verified = False
        try:
            from .debug_image import inspect_elf
            bid = str(getattr(inspect_elf(abs_p), "build_id", "") or "").strip().lower()
            bid_verified = True
        except Exception:
            # Never fall back to caller's potentially stale known_build_id on inspect_elf failure
            bid = ""

        # Verify disk stat did not change while inspect_elf() read the Build ID note
        try:
            st_after = os.stat(abs_p)
        except OSError:
            return None
        if (
            int(st_after.st_dev) != stat_key[1]
            or int(st_after.st_ino) != stat_key[2]
            or int(st_after.st_size) != stat_key[3]
            or int(st_after.st_mtime_ns) != stat_key[4]
            or int(st_after.st_ctime_ns) != stat_key[5]
        ):
            continue  # generation changed during Build ID extraction; retry cleanly

        if bid_verified:
            with _ADDR2LINE_POOL_LOCK:
                _ADDR2LINE_BUILD_ID_CACHE[stat_key] = bid
                while len(_ADDR2LINE_BUILD_ID_CACHE) > 256:
                    _ADDR2LINE_BUILD_ID_CACHE.popitem(last=False)
        return (stat_key[0], stat_key[1], stat_key[2], stat_key[3], stat_key[4], stat_key[5], stat_key[6], bid)
    return None


class _PersistentAddr2Line:
    """Thread-safe persistent ``addr2line -a -i -f -C -e <path>`` process for one exact ELF identity."""

    def __init__(self, path: str, file_identity: Optional[Tuple[str, int, int, int, int, int, str, str]] = None) -> None:
        self.path = os.path.abspath(path)
        self.file_identity = file_identity or _stat_file_identity(self.path)
        self._lock = threading.Lock()
        self._proc: Optional[subprocess.Popen] = None
        self._buf = bytearray()
        self._in_flight = 0
        self._retired = False
        self.restart_count = 0
        # Optional deterministic concurrency test hooks (None in production)
        self._on_before_start: Optional[Any] = None
        self._on_in_flight: Optional[Any] = None

    def _start_locked(self) -> Optional[subprocess.Popen]:
        if self._retired:
            return None
        if self._proc is not None and self._proc.poll() is None:
            return self._proc
        if not self._matches_disk_identity():
            self._retired = True
            self._close_locked()
            return None
        if callable(self._on_before_start):
            self._on_before_start()
        was_running = self._proc is not None
        self._close_locked()
        try:
            if os.path.isdir("/proc/self/fd"):
                pin_fd = os.open(self.path, os.O_RDONLY)
                try:
                    st_pin = os.fstat(pin_fd)
                    if self.file_identity is not None and (
                        int(st_pin.st_dev), int(st_pin.st_ino), int(st_pin.st_size), int(st_pin.st_mtime_ns)
                    ) != self.file_identity[1:5]:
                        self._retired = True
                        self._close_locked()
                        return None
                    self._proc = subprocess.Popen(
                        ["addr2line", "-a", "-i", "-f", "-C", "-e", f"/proc/self/fd/{pin_fd}"],
                        pass_fds=(pin_fd,),
                        stdin=subprocess.PIPE,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.DEVNULL,
                        bufsize=0,
                        cwd=os.path.dirname(self.path) or None,
                        preexec_fn=_low_priority_preexec if hasattr(os, "nice") else None,
                    )
                finally:
                    os.close(pin_fd)
            else:
                self._proc = subprocess.Popen(
                    ["addr2line", "-a", "-i", "-f", "-C", "-e", self.path],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    bufsize=0,
                    cwd=os.path.dirname(self.path) or None,
                    preexec_fn=_low_priority_preexec if hasattr(os, "nice") else None,
                )
            self._buf.clear()
            # Post-start TOCTOU revalidation: if ELF was replaced between pre-check and open, discard & retire
            if not self._matches_disk_identity():
                self._retired = True
                self._close_locked()
                return None
            if was_running:
                self.restart_count += 1
            return self._proc
        except Exception:
            self._proc = None
            return None

    def _close_locked(self) -> None:
        p = self._proc
        self._proc = None
        self._buf.clear()
        if p is not None:
            try:
                if p.stdin:
                    p.stdin.close()
            except Exception:
                pass
            try:
                if p.stdout:
                    p.stdout.close()
            except Exception:
                pass
            try:
                p.terminate()
                p.wait(timeout=1.0)
            except Exception:
                try:
                    p.kill()
                except Exception:
                    pass

    def retire(self) -> None:
        """Mark worker retired; close immediately if idle, else when last in-flight query finishes."""
        with self._lock:
            self._retired = True
            if self._in_flight == 0:
                self._close_locked()

    def close(self) -> None:
        self.retire()

    def _readline_timed(self, fd: int, deadline: float, max_bytes: int) -> Optional[str]:
        while True:
            nl = self._buf.find(b"\n")
            if nl != -1:
                if nl + 1 > max_bytes:
                    return None
                line = bytes(self._buf[:nl + 1])
                del self._buf[:nl + 1]
                return line.decode("utf-8", errors="replace")
            if len(self._buf) > max_bytes:
                return None
            rem = deadline - time.monotonic()
            if rem <= 0:
                return None
            try:
                rlist, _, _ = _select.select([fd], [], [], rem)
            except Exception:
                return None
            if not rlist:
                return None
            try:
                chunk = os.read(fd, 4096)
            except Exception:
                return None
            if not chunk:
                return None
            self._buf.extend(chunk)

    def _matches_disk_identity(self) -> bool:
        if self.file_identity is None:
            return True
        cur = _stat_file_identity(self.path)
        if cur is None:
            return False
        # Full identity check: dev, ino, size, mtime_ns, ctime_ns, content_fp, build_id
        return cur == self.file_identity

    def query(self, link_time_pc: int, timeout_s: float = 15.0) -> Optional[List[str]]:
        """Return alternating [func, file:line, ...] lines for ``link_time_pc`` or None on failure/invalidation."""
        if not self._matches_disk_identity():
            self.retire()
            return None
        with self._lock:
            if self._retired:
                return None
            self._in_flight += 1
            try:
                proc = self._start_locked()
                if proc is None or proc.stdin is None or proc.stdout is None:
                    return None
                try:
                    payload = f"0x{link_time_pc:x}\n0x0\n".encode("ascii")
                    proc.stdin.write(payload)
                    proc.stdin.flush()
                except Exception:
                    self._close_locked()
                    return None

                if callable(self._on_in_flight):
                    self._on_in_flight()

                fd = proc.stdout.fileno()
                deadline = time.monotonic() + max(0.5, float(timeout_s))
                budget = _ADDR2LINE_MAX_RESPONSE_BYTES

                # 1. Read echoed address header line for link_time_pc
                hdr = self._readline_timed(fd, deadline, budget)
                if hdr is None:
                    self._close_locked()
                    return None
                budget -= len(hdr)
                hdr_s = hdr.strip()
                try:
                    if not hdr_s.lower().startswith("0x") or int(hdr_s, 16) != int(link_time_pc):
                        self._close_locked()
                        return None
                except ValueError:
                    self._close_locked()
                    return None

                # 2. Read (func, file:line) pairs until unambiguous '0x0...' sentinel address header
                out: List[str] = []
                max_frames = 64
                for _ in range(max_frames):
                    line1 = self._readline_timed(fd, deadline, budget)
                    if line1 is None:
                        self._close_locked()
                        return None
                    budget -= len(line1)
                    l1_s = line1.strip()
                    if l1_s.lower().startswith("0x"):
                        try:
                            if int(l1_s, 16) == 0:
                                s_fn = self._readline_timed(fd, deadline, budget)
                                s_loc = self._readline_timed(fd, deadline, budget)
                                if s_fn is None or s_loc is None:
                                    self._close_locked()
                                    return None
                                # Pre-return TOCTOU revalidation: if ELF changed while query was in flight,
                                # discard result and retire worker so stale data can never be returned.
                                if not self._matches_disk_identity():
                                    self._retired = True
                                    self._close_locked()
                                    return None
                                return out
                        except ValueError:
                            pass
                    line2 = self._readline_timed(fd, deadline, budget)
                    if line2 is None:
                        self._close_locked()
                        return None
                    budget -= len(line2)
                    out.append(l1_s)
                    out.append(line2.strip())
                self._close_locked()
                return None
            finally:
                self._in_flight -= 1
                if self._retired and self._in_flight == 0:
                    self._close_locked()


def _get_addr2line_worker(path: str, build_id: Optional[str] = None) -> Optional[_PersistentAddr2Line]:
    ident = _stat_file_identity(path, known_build_id=build_id)
    if ident is None:
        return None
    abs_p = ident[0]
    evicted_workers: List[_PersistentAddr2Line] = []
    with _ADDR2LINE_POOL_LOCK:
        stale_keys = [k for k in list(_ADDR2LINE_POOL.keys()) if k[0] == abs_p and k != ident]
        for sk in stale_keys:
            evicted_workers.append(_ADDR2LINE_POOL.pop(sk))
        w = _ADDR2LINE_POOL.get(ident)
        if w is not None and not w._retired:
            _ADDR2LINE_POOL.move_to_end(ident)
            worker = w
        else:
            worker = _PersistentAddr2Line(abs_p, file_identity=ident)
            _ADDR2LINE_POOL[ident] = worker
            while len(_ADDR2LINE_POOL) > _ADDR2LINE_POOL_MAX:
                _, evicted = _ADDR2LINE_POOL.popitem(last=False)
                evicted_workers.append(evicted)
    for ew in evicted_workers:
        ew.retire()
    return worker


def _shutdown_addr2line_pool() -> None:
    with _ADDR2LINE_POOL_LOCK:
        workers = list(_ADDR2LINE_POOL.values())
        _ADDR2LINE_POOL.clear()
        _ADDR2LINE_BUILD_ID_CACHE.clear()
    for w in workers:
        w.retire()


_atexit.register(_shutdown_addr2line_pool)



def _get_cfi_cache_key(path: str) -> Tuple[str, int, int, Optional[str]]:
    abs_path = os.path.abspath(path)
    if not os.path.exists(abs_path):
        return (abs_path, 0, 0, None)
    st = os.stat(abs_path)
    build_id = None
    try:
        from .debug_image import inspect_elf
        ident = inspect_elf(abs_path)
        build_id = ident.build_id
    except Exception:
        pass
    return (abs_path, st.st_mtime_ns, st.st_size, build_id)


def parse_cfi_table(artifact_path: str, arch: str = "x86_64") -> Dict[int, Dict[str, Any]]:
    """Parse .eh_frame / .debug_frame CFI rules using readelf to detect frame pointer presence, establishment PC, and rule intervals."""
    cache_key = _get_cfi_cache_key(artifact_path)
    with _CFI_LOCK:
        if cache_key in _CFI_CACHE:
            return _CFI_CACHE[cache_key]
        inflight = _CFI_INFLIGHT.get(cache_key)
        if inflight is None:
            inflight = threading.Lock()
            _CFI_INFLIGHT[cache_key] = inflight

    with inflight:
        with _CFI_LOCK:
            if cache_key in _CFI_CACHE:
                return _CFI_CACHE[cache_key]

        cfi_map: Dict[int, Dict[str, Any]] = {}
        try:
            cmd = ["readelf", "--debug-dump=frames", cache_key[0]]
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                errors="replace",
                preexec_fn=_low_priority_preexec if hasattr(os, "nice") else None,
            )

            fp_reg_names = ("r29", "x29") if arch in ("aarch64", "arm64") else ("r6", "rbp")
            sp_reg_names = ("r31", "sp") if arch in ("aarch64", "arm64") else ("r7", "rsp")

            cie_re = re.compile(r"^\s*([0-9a-fA-F]+)\s+[0-9a-fA-F]+\s+[0-9a-fA-F]+\s+CIE\b")
            fde_re = re.compile(r"FDE\s+cie=([0-9a-fA-F]+)\s+pc=([0-9a-fA-F]+)\.\.([0-9a-fA-F]+)")
            adv_re = re.compile(r"(?:DW_CFA_advance_loc\w*:\s+\d+\s+to\s+|DW_CFA_set_loc:\s+)([0-9a-fA-F]+)")
            def_cfa_re = re.compile(r"DW_CFA_def_cfa:\s+(\w+)(?:\s+\([^)]*\))?\s+ofs\s+(\d+)")
            def_cfa_reg_re = re.compile(r"DW_CFA_def_cfa_register:\s+(\w+)")
            def_cfa_off_re = re.compile(r"DW_CFA_def_cfa_offset:\s+(\d+)")
            offset_fp_re = re.compile(r"DW_CFA_offset:\s+(?:r29|x29|r6|rbp)\b.*at cfa(-?\d+)")
            restore_fp_re = re.compile(r"DW_CFA_restore(?:_extended)?:\s+(?:r29|x29|r6|rbp|\b29\b|\b6\b)\b")

            cie_table: Dict[int, Dict[str, Any]] = {}
            curr_cie_offset: Optional[int] = None
            curr_fde: Optional[Dict[str, Any]] = None
            curr_pc: int = 0
            curr_cfa_reg: str = "sp"
            curr_cfa_off: int = 0 if arch in ("aarch64", "arm64") else 8
            fp_established: bool = False
            last_rule_pc: int = 0
            state_stack: List[Tuple[str, int, bool]] = []
            fde_entry_cfa: Tuple[str, int] = ("sp", 0)

            assert proc.stdout is not None
            _cfi_timeout_s = float(os.environ.get("DYNAMICSTATE_CFI_PARSE_TIMEOUT_S", "6.0"))
            _cfi_deadline = time.monotonic() + max(1.0, _cfi_timeout_s)
            _cfi_lines = 0
            for raw_line in proc.stdout:
                _cfi_lines += 1
                if (_cfi_lines & 1023) == 0 and time.monotonic() > _cfi_deadline:
                    try:
                        proc.terminate()
                    except Exception:
                        pass
                    break
                line = raw_line.rstrip("\r\n")
                # Check CIE header
                m_cie = cie_re.match(line)
                if m_cie:
                    if curr_fde is not None:
                        curr_fde["cfa_rules"].append((last_rule_pc, curr_fde["high_pc"], curr_cfa_reg, curr_cfa_off, fp_established))
                        curr_fde = None
                    curr_cie_offset = int(m_cie.group(1), 16)
                    cie_table[curr_cie_offset] = {
                        "cfa_reg": "sp",
                        "cfa_off": 0 if arch in ("aarch64", "arm64") else 8,
                    }
                    continue

                # Check FDE header
                m_fde = fde_re.search(line)
                if m_fde:
                    if curr_fde is not None:
                        curr_fde["cfa_rules"].append((last_rule_pc, curr_fde["high_pc"], curr_cfa_reg, curr_cfa_off, fp_established))
                    cie_off = int(m_fde.group(1), 16)
                    low_pc = int(m_fde.group(2), 16)
                    high_pc = int(m_fde.group(3), 16)
                    curr_fde = {
                        "low_pc": low_pc,
                        "high_pc": high_pc,
                        "has_frame_pointer": False,
                        "frame_established_pc": None,
                        "frame_destroyed_pc": None,
                        "fp_offset_from_cfa": None,
                        "cfa_rules": [],
                        "has_unsupported_cfi": False,
                    }
                    cfi_map[low_pc] = curr_fde
                    curr_pc = low_pc
                    if cie_off in cie_table:
                        curr_cfa_reg = cie_table[cie_off]["cfa_reg"]
                        curr_cfa_off = cie_table[cie_off]["cfa_off"]
                    else:
                        curr_cfa_reg = "sp"
                        curr_cfa_off = 0 if arch in ("aarch64", "arm64") else 8
                    fp_established = False
                    fde_entry_cfa = (curr_cfa_reg, curr_cfa_off)
                    last_rule_pc = low_pc
                    state_stack.clear()
                    curr_cie_offset = None
                    continue

                if curr_cie_offset is not None:
                    m_cfa = def_cfa_re.search(line)
                    if m_cfa:
                        r = m_cfa.group(1).lower()
                        r_canon = "fp" if any(x in r for x in fp_reg_names) else ("sp" if any(x in r for x in sp_reg_names) else r)
                        cie_table[curr_cie_offset]["cfa_reg"] = r_canon
                        cie_table[curr_cie_offset]["cfa_off"] = int(m_cfa.group(2))
                    m_cfa_r = def_cfa_reg_re.search(line)
                    if m_cfa_r:
                        r = m_cfa_r.group(1).lower()
                        cie_table[curr_cie_offset]["cfa_reg"] = "fp" if any(x in r for x in fp_reg_names) else ("sp" if any(x in r for x in sp_reg_names) else r)
                    m_cfa_o = def_cfa_off_re.search(line)
                    if m_cfa_o:
                        cie_table[curr_cie_offset]["cfa_off"] = int(m_cfa_o.group(1))
                    continue

                if curr_fde is None:
                    continue

                if re.match(r"^[0-9a-fA-F]{4,16}\s+[0-9a-fA-F]{4,16}\s+[0-9a-fA-F]{4,16}\s+(?:FDE|CIE)", line):
                    curr_fde["cfa_rules"].append((last_rule_pc, curr_fde["high_pc"], curr_cfa_reg, curr_cfa_off, fp_established))
                    curr_fde = None
                    continue

                if "DW_CFA_def_cfa_expression" in line or "DW_CFA_expression" in line:
                    curr_fde["has_unsupported_cfi"] = True

                m_adv = adv_re.search(line)
                if m_adv:
                    new_pc = int(m_adv.group(1), 16)
                    curr_fde["cfa_rules"].append((last_rule_pc, new_pc, curr_cfa_reg, curr_cfa_off, fp_established))
                    last_rule_pc = new_pc
                    curr_pc = new_pc

                if "DW_CFA_remember_state" in line:
                    state_stack.append((curr_cfa_reg, curr_cfa_off, fp_established))
                if "DW_CFA_restore_state" in line and state_stack:
                    curr_cfa_reg, curr_cfa_off, fp_established = state_stack.pop()

                m_cfa = def_cfa_re.search(line)
                if m_cfa:
                    r = m_cfa.group(1).lower()
                    curr_cfa_reg = "fp" if any(x in r for x in fp_reg_names) else ("sp" if any(x in r for x in sp_reg_names) else r)
                    curr_cfa_off = int(m_cfa.group(2))

                m_cfa_r = def_cfa_reg_re.search(line)
                if m_cfa_r:
                    r = m_cfa_r.group(1).lower()
                    curr_cfa_reg = "fp" if any(x in r for x in fp_reg_names) else ("sp" if any(x in r for x in sp_reg_names) else r)

                m_cfa_o = def_cfa_off_re.search(line)
                if m_cfa_o:
                    curr_cfa_off = int(m_cfa_o.group(1))

                m_off = offset_fp_re.search(line)
                if m_off:
                    curr_fde["has_frame_pointer"] = True
                    fp_established = True
                    curr_fde["fp_offset_from_cfa"] = int(m_off.group(1))
                    if curr_fde["frame_established_pc"] is None:
                        curr_fde["frame_established_pc"] = curr_pc
                    # A frame set up again after an epilogue (code shared by several exit paths) is live again:
                    # only a teardown that is not followed by a new frame marks the end of the function's frame.
                    curr_fde["frame_destroyed_pc"] = None

                if restore_fp_re.search(line) and not state_stack:
                    fp_established = False
                    if curr_fde["frame_destroyed_pc"] is None:
                        curr_fde["frame_destroyed_pc"] = curr_pc
                elif (
                    (m_cfa or m_cfa_r or m_cfa_o)
                    and curr_fde["frame_established_pc"] is not None
                    and not state_stack
                    and (curr_cfa_reg, curr_cfa_off) == fde_entry_cfa
                ):
                    # Epilogue without DW_CFA_restore (x86_64 `pop %rbp; ret` is only
                    # `DW_CFA_def_cfa: r7 (rsp) ofs 8`): the CFA rule is back to the CIE entry state after the
                    # frame had been set up, so the frame is gone from this PC on. Early-return epilogues inside
                    # DW_CFA_remember_state/restore_state pairs are not the end of the function and are skipped.
                    fp_established = False
                    if curr_fde["frame_destroyed_pc"] is None:
                        curr_fde["frame_destroyed_pc"] = curr_pc

            if curr_fde is not None:
                curr_fde["cfa_rules"].append((last_rule_pc, curr_fde["high_pc"], curr_cfa_reg, curr_cfa_off, fp_established))

            stderr_txt = ""
            if proc.stderr:
                stderr_txt = proc.stderr.read().strip()
                proc.stderr.close()
            proc.stdout.close()
            rc = proc.wait(timeout=15)
            if rc != 0:
                with _CFI_LOCK:
                    _CFI_ERROR[cache_key] = stderr_txt or f"readelf exited with code {rc}"
                return {}
        except Exception as e:
            with _CFI_LOCK:
                _CFI_ERROR[cache_key] = str(e)
            return {}

        with _CFI_LOCK:
            _CFI_CACHE[cache_key] = cfi_map
        return cfi_map


def clear_cfi_cache() -> None:
    """Clear cached CFI tables (used in test teardown)."""
    _CFI_CACHE.clear()
    _CFI_ERROR.clear()


class DwarfIndexer:
    """Thread-safe indexer and cache manager for DWARF debug images with single-flight deduplication."""

    _cache: Dict[Tuple[str, int, int, Optional[str]], DwarfIndex] = {}
    _fast_sym_cache: Dict[Tuple[str, int, int, Optional[str]], List[Dict[str, Any]]] = {}
    _inflight_locks: Dict[Tuple[str, int, int, Optional[str]], threading.Lock] = {}
    _lock = threading.Lock()

    @classmethod
    def _get_inflight_lock(cls, cache_key: Tuple[str, int, int, Optional[str]]) -> threading.Lock:
        with cls._lock:
            lock = cls._inflight_locks.get(cache_key)
            if lock is None:
                lock = threading.RLock()
                cls._inflight_locks[cache_key] = lock
            return lock

    @classmethod
    def _get_disk_cache_path(cls, cache_key: Tuple[str, int, int, Optional[str]]) -> str:
        cache_dir = os.environ.get("DYNAMICSTATE_DWARF_CACHE_DIR") or os.path.join(tempfile.gettempdir(), "dynamicstate_dwarf_cache")
        os.makedirs(cache_dir, exist_ok=True)
        raw_key = f"{cache_key[0]}|{cache_key[1]}|{cache_key[2]}|{cache_key[3] or ''}"
        digest = hashlib.sha256(raw_key.encode("utf-8")).hexdigest()[:24]
        return os.path.join(cache_dir, f"dwarf_idx_{digest}.json")

    @classmethod
    def get_index(cls, artifact_path: str, use_disk_cache: bool = True) -> DwarfIndex:
        primary_path = str(artifact_path).split(",")[0].strip() if "," in str(artifact_path) else str(artifact_path).strip()
        abs_path = os.path.abspath(primary_path)
        if not os.path.exists(abs_path):
            raise FileNotFoundError(f"Debug artifact not found: {abs_path}")

        st = os.stat(abs_path)
        mtime = st.st_mtime_ns
        size = st.st_size

        # Inspect ELF header for build ID and architecture
        elf_info: BinaryIdentity = inspect_elf(abs_path)
        cache_key = (abs_path, mtime, size, elf_info.build_id)

        with cls._lock:
            if cache_key in cls._cache:
                return cls._cache[cache_key]

        inflight = cls._get_inflight_lock(cache_key)
        with inflight:
            with cls._lock:
                if cache_key in cls._cache:
                    return cls._cache[cache_key]

            # Stage 1: Check persistent on-disk DWARF cache to avoid slow readelf --debug-dump=info
            disk_cache_file = cls._get_disk_cache_path(cache_key) if use_disk_cache else None
            if disk_cache_file and os.path.isfile(disk_cache_file):
                try:
                    with open(disk_cache_file, "r", encoding="utf-8") as cf:
                        cached_data = json.load(cf)
                    if (cached_data.get("schema_version") == "1.1.2"
                            and cached_data.get("build_id") == elf_info.build_id):
                        index = DwarfIndex.from_cache_dict(cached_data)
                        index.artifact_path = abs_path  # the image actually opened, not the path recorded at write time
                        try:
                            os.utime(disk_cache_file, None)  # LRU recency; the file may have been pruned meanwhile
                        except OSError:
                            pass
                        with cls._lock:
                            cls._cache[cache_key] = index
                        return index
                except Exception:
                    pass

            index = cls._build_index(abs_path, elf_info)

            if disk_cache_file:
                try:
                    tmp_fd, tmp_path = tempfile.mkstemp(dir=os.path.dirname(disk_cache_file), prefix="dw_", suffix=".tmp")
                    with os.fdopen(tmp_fd, "w", encoding="utf-8") as tf:
                        json.dump(index.to_cache_dict(), tf, ensure_ascii=False)
                    os.replace(tmp_path, disk_cache_file)
                    from .corpus_retention import prune_cache_dir
                    prune_cache_dir(os.path.dirname(disk_cache_file), protect=[disk_cache_file])
                except Exception:
                    pass

            with cls._lock:
                cls._cache[cache_key] = index

            return index

    @classmethod
    def get_fast_symbol_table(
        cls,
        artifact_path: str,
        load_bias: int = 0,
    ) -> List[Dict[str, Any]]:
        """Stage-1 ultra-fast symbol table scanner using `readelf -s -W` (.symtab / .dynsym).
        
        Extracts global and static OBJECT symbols with exact addresses and byte sizes in milliseconds
        without parsing full DWARF DIE trees.
        """
        primary_path = str(artifact_path).split(",")[0].strip() if "," in str(artifact_path) else str(artifact_path).strip()
        abs_path = os.path.abspath(primary_path)
        if not os.path.exists(abs_path):
            raise FileNotFoundError(f"Debug artifact not found: {abs_path}")

        st = os.stat(abs_path)
        elf_info: BinaryIdentity = inspect_elf(abs_path)
        is_dyn = (elf_info.elf_type == "ET_DYN")
        cache_key = (abs_path, st.st_mtime_ns, st.st_size, elf_info.build_id)

        with cls._lock:
            base_syms = cls._fast_sym_cache.get(cache_key)

        if base_syms is None:
            inflight = cls._get_inflight_lock(cache_key)
            with inflight:
                with cls._lock:
                    base_syms = cls._fast_sym_cache.get(cache_key)
                if base_syms is None:
                    base_syms = []
                    try:
                        proc = subprocess.Popen(
                            ["readelf", "-s", "-W", abs_path],
                            stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL,
                            text=True,
                            errors="replace",
                            preexec_fn=_low_priority_preexec if hasattr(os, "nice") else None,
                        )
                        sym_re = re.compile(
                            r"^\s*\d+:\s+([0-9a-fA-F]+)\s+(\d+|0x[0-9a-fA-F]+)\s+(OBJECT|FUNC)\s+(GLOBAL|LOCAL|WEAK)\s+\S+\s+(\S+)\s+(.+)$"
                        )
                        seen = set()
                        assert proc.stdout is not None
                        for raw_line in proc.stdout:
                            line = raw_line.rstrip("\r\n")
                            m = sym_re.match(line)
                            if not m:
                                continue
                            addr_hex, sz_str, stype, bind, ndx, raw_name = m.groups()
                            if ndx == "UND":
                                continue
                            addr = int(addr_hex, 16)
                            if addr == 0:
                                continue
                            sz = int(sz_str, 16) if sz_str.startswith("0x") else int(sz_str)
                            name = raw_name.strip().split("@")[0]
                            if not name or name.startswith("_"):
                                continue
                            if (name, addr) in seen:
                                continue
                            seen.add((name, addr))
                            base_syms.append({
                                "name": name,
                                "symbol_type": stype,
                                "binding": bind,
                                "link_time_address_int": addr,
                                "link_time_address": f"0x{addr:x}",
                                "size": sz,
                            })
                        proc.stdout.close()
                        proc.wait(timeout=15)
                    except Exception:
                        base_syms = []

                    with cls._lock:
                        cls._fast_sym_cache[cache_key] = base_syms

        out: List[Dict[str, Any]] = []
        for s in base_syms:
            lt_addr = s["link_time_address_int"]
            rt_addr = (load_bias + lt_addr) if is_dyn else lt_addr
            out.append({
                **s,
                "runtime_address_int": rt_addr,
                "runtime_address": f"0x{rt_addr:x}",
            })
        return out

    @classmethod
    def clear_cache(cls) -> None:
        """Clear cached DwarfIndex instances (used in test teardown)."""
        with cls._lock:
            cls._cache.clear()
            cls._fast_sym_cache.clear()

    @classmethod
    def _clean_str(cls, val: str) -> str:
        if "): " in val:
            val = val.split("): ", 1)[1]
        val = val.strip()
        if val.startswith('"') and val.endswith('"') and len(val) >= 2:
            val = val[1:-1]
        return val

    @classmethod
    def _parse_offset(cls, val: str) -> Optional[int]:
        if "): " in val:
            val = val.split("): ", 1)[1]
        m = re.search(r"<0?x?([0-9a-fA-F]+)>", val)
        if m:
            return int(m.group(1), 16)
        m = re.search(r"0x([0-9a-fA-F]+)", val)
        if m:
            return int(m.group(1), 16)
        return None

    @classmethod
    def _parse_addr(cls, val: str) -> Optional[int]:
        if "): " in val:
            val = val.split("): ", 1)[1]
        m = re.search(r"DW_OP_addr:\s*([0-9a-fA-F]+)", val)
        if m:
            return int(m.group(1), 16)
        return None

    @classmethod
    def _read_tls_symbols(cls, path: str) -> Dict[str, int]:
        """{symbol name: st_value} of the STT_TLS symbols (offsets inside the PT_TLS segment)."""
        out: Dict[str, int] = {}
        try:
            res = subprocess.run(["readelf", "-s", "-W", path], capture_output=True, text=True,
                                 errors="replace", check=False, timeout=30)
        except Exception:
            return out
        sym_re = re.compile(r"^\s*\d+:\s+([0-9a-fA-F]+)\s+\S+\s+TLS\s+\S+\s+\S+\s+(\S+)\s+(\S+)")
        for line in res.stdout.splitlines():
            m = sym_re.match(line)
            if m and m.group(2) != "UND":
                out.setdefault(m.group(3).split("@")[0], int(m.group(1), 16))
        return out

    @classmethod
    def _parse_tls_offset(cls, val: str) -> Optional[int]:
        if "DW_OP_form_tls_address" not in val and "DW_OP_gnu_push_tls_address" not in val:
            return None
        if "): " in val:
            val = val.split("): ", 1)[1]
        m = re.search(r"DW_OP_const[0-9a-z_]*:\s*(0x[0-9a-fA-F]+|-?\d+)", val)
        if m:
            raw = m.group(1)
            return int(raw, 16) if raw.startswith("0x") else int(raw)
        if "DW_OP_lit" in val:
            m_lit = re.search(r"DW_OP_lit(\d+)", val)
            if m_lit:
                return int(m_lit.group(1))
        return 0

    @classmethod
    def _parse_int(cls, val: str) -> int:
        # binutils < 2.39 prints DW_FORM_addrx values as bare hex: "(addr_index: 0x0): 401000"
        m_ax = re.match(r"^\s*\((?:addr_)?index: [^)]*\):\s*([0-9a-fA-F]+)\s*$", val)
        if m_ax:
            return int(m_ax.group(1), 16)
        if "): " in val:
            val = val.split("): ", 1)[1]
        m = re.search(r"DW_OP_plus_uconst\s*(\d+)", val)
        if m:
            return int(m.group(1))
        m = re.search(r"0x([0-9a-fA-F]+)", val)
        if m:
            return int(m.group(1), 16)
        m = re.match(r"^\s*(-?\d+)", val)
        if m:
            return int(m.group(1))
        return 0

    @classmethod
    def _parse_line_file_table(cls, path: str, per_unit: Optional[Dict[int, Dict[int, str]]] = None) -> Dict[int, str]:
        """Extract the File Name Table and Directory Table from .debug_line via streaming Popen.

        Returns the merged table (later units overwrite earlier indices; kept for callers that only know a file
        index).  ``per_unit``, when given, receives one table per line-program unit keyed by its .debug_line offset
        (a compilation unit's ``DW_AT_stmt_list``): ``DW_AT_decl_file`` indices are local to their unit, so a
        multi-file program needs the unit's own table."""
        files: Dict[int, str] = {}
        dirs: Dict[int, str] = {}
        unit: Optional[Dict[int, str]] = None
        try:
            cmd = ["readelf", "--debug-dump=line", path]
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                errors="replace",
                preexec_fn=_low_priority_preexec if hasattr(os, "nice") else None,
            )
            try:
                assert proc.stdout is not None
                in_dir = False
                in_file = False
                _lt_timeout_s = float(os.environ.get("DYNAMICSTATE_DWARF_LINE_TIMEOUT_S", "8.0"))
                _lt_deadline = time.monotonic() + max(1.0, _lt_timeout_s)
                _lt_lines = 0
                for raw_line in proc.stdout:
                    _lt_lines += 1
                    if (_lt_lines & 2047) == 0 and time.monotonic() > _lt_deadline:
                        try:
                            proc.terminate()
                        except Exception:
                            pass
                        break
                    line = raw_line.rstrip("\r\n")
                    m_off = re.match(r"^\s*Offset:\s+(0x[0-9a-fA-F]+|\d+)\s*$", line)
                    if m_off:
                        dirs = {}
                        unit = {}
                        if per_unit is not None:
                            per_unit[int(m_off.group(1), 0)] = unit
                        continue
                    if "The Directory Table" in line:
                        in_dir = True
                        in_file = False
                        continue
                    elif "The File Name Table" in line:
                        in_dir = False
                        in_file = True
                        continue
                    elif line.startswith(" Line Number Statements") or line.startswith(" Opcodes:"):
                        in_dir = False
                        in_file = False
                        continue

                    if not in_dir and not in_file:
                        continue

                    parts = line.strip().split()
                    if in_dir and len(parts) >= 2 and parts[0].isdigit():
                        idx = int(parts[0])
                        name = line.split("):")[-1].strip() if "):" in line else parts[-1]
                        dirs[idx] = name
                    elif in_file and len(parts) >= 3 and parts[0].isdigit():
                        idx = int(parts[0])
                        dir_idx = int(parts[1]) if parts[1].isdigit() else 0
                        name = line.split("):")[-1].strip() if "):" in line else parts[-1]
                        dir_name = dirs.get(dir_idx, "")
                        full_path = f"{dir_name}/{name}" if dir_name else name
                        files[idx] = full_path
                        if unit is not None:
                            unit[idx] = full_path
            finally:
                try:
                    proc.stdout.close()  # type: ignore[union-attr]
                except Exception:
                    pass
                proc.wait(timeout=15)
        except Exception:
            pass
        return files

    @classmethod
    def _build_index(cls, path: str, elf_info: BinaryIdentity) -> DwarfIndex:
        from concurrent.futures import ThreadPoolExecutor
        pointer_size = 8 if elf_info.elf_class == "ELF64" else 4
        endianness = elf_info.endianness
        unit_tables: Dict[int, Dict[int, str]] = {}
        _line_pool = ThreadPoolExecutor(max_workers=2)
        _line_fut = _line_pool.submit(cls._parse_line_file_table, path, unit_tables)
        _cfi_fut = _line_pool.submit(parse_cfi_table, path, elf_info.architecture)

        index = DwarfIndex(
            artifact_path=path,
            build_id=elf_info.build_id,
            pointer_size=pointer_size,
            endianness=endianness,
            elf_class=elf_info.elf_class,
            architecture=elf_info.architecture,
            elf_type=elf_info.elf_type or "ET_DYN",
            pt_loads=elf_info.pt_loads,
            pt_tls=elf_info.pt_tls,
            file_table={},
        )

        die_regex = re.compile(r"^\s*<(\d+)><([0-9a-fA-F]+)>:\s*Abbrev Number:\s*(\d+)(?:\s*\((DW_TAG_[a-zA-Z0-9_]+)\))?")
        attr_regex = re.compile(r"^\s*<([0-9a-fA-F]+)>\s*(DW_AT_[a-zA-Z0-9_]+)\s*:\s*(.*)$")

        max_dies = int(os.environ.get("DYNAMICSTATE_MAX_DWARF_DIES", "250000"))
        info_timeout_s = float(os.environ.get("DYNAMICSTATE_DWARF_INFO_TIMEOUT_S", "8.0"))
        info_deadline = time.monotonic() + max(1.0, info_timeout_s)
        dies: List[Dict[str, Any]] = []

        # Stream readelf --debug-dump=info line-by-line with strict wall-clock bound
        cmd = ["readelf", "--debug-dump=info", path]
        try:
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                errors="replace",
                preexec_fn=_low_priority_preexec if hasattr(os, "nice") else None,
            )
            try:
                assert proc.stdout is not None
                _line_cnt = 0
                for raw_line in proc.stdout:
                    _line_cnt += 1
                    if (_line_cnt & 1023) == 0 and time.monotonic() > info_deadline:
                        index.truncated = True
                        index.truncation_reason = f"dwarf_info_timeout_{info_timeout_s:.1f}s"
                        try:
                            proc.terminate()
                        except Exception:
                            pass
                        break
                    if "<" not in raw_line:
                        continue
                    line = raw_line.rstrip("\r\n")
                    m_die = die_regex.match(line)
                    if m_die:
                        if len(dies) >= max_dies:
                            index.truncated = True
                            index.truncation_reason = f"max_dies_{max_dies}"
                            try:
                                proc.terminate()
                            except Exception:
                                pass
                            break
                        depth = int(m_die.group(1))
                        offset = int(m_die.group(2), 16)
                        tag = m_die.group(4) or ""
                        dies.append({
                            "depth": depth,
                            "offset": offset,
                            "tag": tag,
                            "attrs": {}
                        })
                        continue

                    m_attr = attr_regex.match(line)
                    if m_attr and dies:
                        attr_name = m_attr.group(2)
                        attr_val = m_attr.group(3).strip()
                        dies[-1]["attrs"][attr_name] = attr_val
            finally:
                try:
                    proc.stdout.close()  # type: ignore[union-attr]
                except Exception:
                    pass
                try:
                    rc = proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    try:
                        proc.kill()
                    except Exception:
                        pass
                    rc = proc.wait(timeout=2)
                if rc != 0 and not dies:
                    return index
        except Exception:
            return index

        try:
            file_table = _line_fut.result(timeout=20)
        except Exception:
            file_table = {}
        index.file_table = file_table
        by_offset: Dict[int, Dict[str, Any]] = {d["offset"]: d for d in dies}

        # DW_AT_decl_file is an index into the file table of the DIE's own compilation unit (its DW_AT_stmt_list).
        # One merged table attributed every function of a multi-file program to a file of the last unit.
        unit_ft: Dict[int, Dict[int, str]] = {}      # id(die attrs) -> file table of its unit
        cur_ft: Dict[int, str] = file_table
        for d in dies:
            if d["depth"] == 0:
                sl = d["attrs"].get("DW_AT_stmt_list")
                cur_ft = unit_tables.get(cls._parse_int(sl), file_table) if sl is not None else file_table
            unit_ft[id(d["attrs"])] = cur_ft

        def ft(a: Dict[str, Any]) -> Dict[int, str]:
            return unit_ft.get(id(a), file_table)

        # First pass: parse all types
        i = 0
        while i < len(dies):
            d = dies[i]
            tag = d["tag"]
            offset = d["offset"]
            attrs = d["attrs"]
            name = cls._clean_str(attrs.get("DW_AT_name", ""))
            byte_size = cls._parse_int(attrs.get("DW_AT_byte_size", "0"))

            if tag in (
                "DW_TAG_structure_type",
                "DW_TAG_class_type",
                "DW_TAG_union_type",
                "DW_TAG_base_type",
                "DW_TAG_pointer_type",
                "DW_TAG_reference_type",
                "DW_TAG_rvalue_reference_type",
                "DW_TAG_typedef",
                "DW_TAG_const_type",
                "DW_TAG_volatile_type",
                "DW_TAG_array_type",
                "DW_TAG_enumeration_type",
            ):
                target_type_offset = cls._parse_offset(attrs.get("DW_AT_type", ""))
                t_file_idx = cls._parse_int(attrs.get("DW_AT_decl_file", "0"))
                t_file = ft(attrs).get(t_file_idx) or (cls._clean_str(attrs.get("DW_AT_decl_file", "")) if attrs.get("DW_AT_decl_file") else None)
                t_line = cls._parse_int(attrs.get("DW_AT_decl_line", "0")) or None

                d_type = DwarfType(
                    die_offset=offset,
                    tag=tag,
                    name=name,
                    byte_size=byte_size,
                    target_type_offset=target_type_offset,
                    decl_file=t_file,
                    decl_line=t_line,
                )

                # Process children if compound type
                if tag in ("DW_TAG_structure_type", "DW_TAG_class_type", "DW_TAG_union_type"):
                    j = i + 1
                    while j < len(dies) and dies[j]["depth"] > d["depth"]:
                        child = dies[j]
                        if child["depth"] == d["depth"] + 1:
                            c_tag = child["tag"]
                            c_attrs = child["attrs"]
                            if c_tag == "DW_TAG_member":
                                m_name = cls._clean_str(c_attrs.get("DW_AT_name", ""))
                                m_loc = cls._parse_int(c_attrs.get("DW_AT_data_member_location", "0"))
                                m_type = cls._parse_offset(c_attrs.get("DW_AT_type", ""))
                                m_access_val = c_attrs.get("DW_AT_accessibility", "1")
                                m_access = "public" if "1" in m_access_val else ("protected" if "2" in m_access_val else "private")
                                m_file_idx = cls._parse_int(c_attrs.get("DW_AT_decl_file", "0"))
                                m_file = ft(c_attrs).get(m_file_idx) or (cls._clean_str(c_attrs.get("DW_AT_decl_file", "")) if c_attrs.get("DW_AT_decl_file") else t_file)
                                m_line = cls._parse_int(c_attrs.get("DW_AT_decl_line", "0")) or None

                                d_type.members.append(DwarfMember(
                                    name=m_name,
                                    type_offset=m_type,
                                    offset=m_loc,
                                    accessibility=m_access,
                                    die_offset=child["offset"],
                                    decl_file=m_file,
                                    decl_line=m_line,
                                ))
                            elif c_tag == "DW_TAG_inheritance":
                                b_type = cls._parse_offset(c_attrs.get("DW_AT_type", ""))
                                b_loc = cls._parse_int(c_attrs.get("DW_AT_data_member_location", "0"))
                                b_access_val = c_attrs.get("DW_AT_accessibility", "1")
                                b_access = "public" if "1" in b_access_val else "protected"
                                if b_type is not None:
                                    d_type.base_classes.append(DwarfBaseClass(
                                        type_offset=b_type,
                                        offset=b_loc,
                                        accessibility=b_access,
                                    ))
                        j += 1

                elif tag == "DW_TAG_enumeration_type":
                    j = i + 1
                    while j < len(dies) and dies[j]["depth"] > d["depth"]:
                        child = dies[j]
                        if child["depth"] == d["depth"] + 1 and child["tag"] == "DW_TAG_enumerator":
                            c_name = cls._clean_str(child["attrs"].get("DW_AT_name", ""))
                            c_val = cls._parse_int(child["attrs"].get("DW_AT_const_value", "0"))
                            if c_name:
                                d_type.enum_values[c_val] = c_name
                        j += 1

                elif tag == "DW_TAG_array_type":
                    j = i + 1
                    while j < len(dies) and dies[j]["depth"] > d["depth"]:
                        child = dies[j]
                        if child["depth"] == d["depth"] + 1 and child["tag"] == "DW_TAG_subrange_type":
                            if "DW_AT_upper_bound" in child["attrs"]:
                                ub = cls._parse_int(child["attrs"]["DW_AT_upper_bound"])
                                d_type.array_count = ub + 1
                            elif "DW_AT_count" in child["attrs"]:
                                d_type.array_count = cls._parse_int(child["attrs"]["DW_AT_count"])
                        j += 1

                index.types_by_die[offset] = d_type
                if name:
                    index.types_by_name.setdefault(name, []).append(d_type)

            i += 1

        # Second pass: parse variables and subprograms
        try:
            cfi_table = _cfi_fut.result(timeout=20)
        except Exception:
            cfi_table = {}
        finally:
            _line_pool.shutdown(wait=False)
        # Location lists read from the section bytes: binutils < 2.39 cannot decode DW_FORM_loclistx (clang 14+,
        # DWARF 5) and prints an empty DW_AT_location, so DIEs without readable text fall back to this map.
        binary_loclists: Optional[Dict[int, int]] = None
        # aarch64 gcc/clang emit no DW_AT_location for __thread variables (no DTPREL relocation in .debug_info);
        # their offset inside the PT_TLS segment is the st_value of the STT_TLS symbol of the same name.
        tls_symbols: Optional[Dict[str, int]] = None

        for die_idx, d in enumerate(dies):
            if d["tag"] == "DW_TAG_variable":
                attrs = d["attrs"]
                name = cls._clean_str(attrs.get("DW_AT_name", ""))
                linkage_name = cls._clean_str(attrs.get("DW_AT_linkage_name", ""))
                type_offset = cls._parse_offset(attrs.get("DW_AT_type", ""))
                loc_raw = attrs.get("DW_AT_location", "")
                loc_addr = cls._parse_addr(loc_raw)
                tls_off = cls._parse_tls_offset(loc_raw)
                is_tls_var = (tls_off is not None)
                is_ext = attrs.get("DW_AT_external") == "1"
                is_decl = attrs.get("DW_AT_declaration") == "1"
                spec_offset = cls._parse_offset(attrs.get("DW_AT_specification", ""))
                v_file_idx = cls._parse_int(attrs.get("DW_AT_decl_file", "0"))
                v_file = ft(attrs).get(v_file_idx) or (cls._clean_str(attrs.get("DW_AT_decl_file", "")) if attrs.get("DW_AT_decl_file") else None)
                v_line = cls._parse_int(attrs.get("DW_AT_decl_line", "0")) or None

                # If this variable is an out-of-line definition referring to a specification
                if spec_offset and spec_offset in by_offset:
                    spec_die = by_offset[spec_offset]
                    if not name:
                        name = cls._clean_str(spec_die["attrs"].get("DW_AT_name", ""))
                    if not linkage_name:
                        linkage_name = cls._clean_str(spec_die["attrs"].get("DW_AT_linkage_name", ""))
                    if type_offset is None:
                        type_offset = cls._parse_offset(spec_die["attrs"].get("DW_AT_type", ""))
                    if not is_ext and spec_die["attrs"].get("DW_AT_external") == "1":
                        is_ext = True
                    if not v_file:
                        sf_idx = cls._parse_int(spec_die["attrs"].get("DW_AT_decl_file", "0"))
                        v_file = ft(spec_die["attrs"]).get(sf_idx) or (cls._clean_str(spec_die["attrs"].get("DW_AT_decl_file", "")) if spec_die["attrs"].get("DW_AT_decl_file") else None)
                    if not v_line:
                        v_line = cls._parse_int(spec_die["attrs"].get("DW_AT_decl_line", "0")) or None

                if not loc_raw and not is_decl and not is_tls_var and (name or linkage_name):
                    if tls_symbols is None:
                        tls_symbols = cls._read_tls_symbols(path)
                    sym_off = tls_symbols.get(linkage_name) if linkage_name else None
                    if sym_off is None and name:
                        sym_off = tls_symbols.get(name)
                    if sym_off is not None:
                        tls_off, is_tls_var = sym_off, True

                var = DwarfVariable(
                    die_offset=d["offset"],
                    name=name,
                    linkage_name=linkage_name if linkage_name else None,
                    type_offset=type_offset,
                    link_time_address=loc_addr,
                    is_external=is_ext,
                    is_declaration=is_decl,
                    specification_offset=spec_offset,
                    decl_file=v_file,
                    decl_line=v_line,
                    tls_offset=tls_off,
                    is_tls=is_tls_var,
                )

                if name:
                    index.variables_by_name.setdefault(name, []).append(var)
                index.variables.append(var)

                # Classify into TLS vs global vs static
                if is_tls_var and tls_off is not None and not is_decl and name:
                    index.tls_variables.append(var)
                elif loc_addr is not None and not is_decl and name:
                    if is_ext:
                        index.global_variables.append(var)
                    else:
                        index.static_variables.append(var)

            elif d["tag"] == "DW_TAG_subprogram":
                attrs = d["attrs"]
                name = cls._clean_str(attrs.get("DW_AT_name", ""))
                linkage_name = cls._clean_str(attrs.get("DW_AT_linkage_name", ""))
                low_pc = cls._parse_int(attrs.get("DW_AT_low_pc", "0")) or None
                high_pc_raw = cls._parse_int(attrs.get("DW_AT_high_pc", "0")) or None
                high_pc = (low_pc + high_pc_raw) if (low_pc is not None and high_pc_raw is not None and high_pc_raw < low_pc) else high_pc_raw
                frame_base_raw = attrs.get("DW_AT_frame_base", "")
                frame_base = None
                if frame_base_raw:
                    m_fb = re.search(r"\((DW_OP_[^)]+)\)", frame_base_raw)
                    frame_base = m_fb.group(1).strip() if m_fb else frame_base_raw.strip()
                is_ext = attrs.get("DW_AT_external") == "1"
                is_decl = attrs.get("DW_AT_declaration") == "1"
                spec_offset = cls._parse_offset(attrs.get("DW_AT_specification", ""))
                sp_file_idx = cls._parse_int(attrs.get("DW_AT_decl_file", "0"))
                sp_file = ft(attrs).get(sp_file_idx) or (cls._clean_str(attrs.get("DW_AT_decl_file", "")) if attrs.get("DW_AT_decl_file") else None)
                sp_line = cls._parse_int(attrs.get("DW_AT_decl_line", "0")) or None

                if spec_offset and spec_offset in by_offset:
                    spec_die = by_offset[spec_offset]
                    if not name:
                        name = cls._clean_str(spec_die["attrs"].get("DW_AT_name", ""))
                    if not linkage_name:
                        linkage_name = cls._clean_str(spec_die["attrs"].get("DW_AT_linkage_name", ""))
                    if not sp_file:
                        sf_idx = cls._parse_int(spec_die["attrs"].get("DW_AT_decl_file", "0"))
                        sp_file = ft(spec_die["attrs"]).get(sf_idx)
                    if not sp_line:
                        sp_line = cls._parse_int(spec_die["attrs"].get("DW_AT_decl_line", "0")) or None

                if name:
                    subp_has_fp = None
                    subp_est_pc = None
                    subp_dest_pc = None
                    subp_fp_cfa_off = None
                    subp_cfa_rules = []
                    subp_unsupported_cfi = False
                    if low_pc is not None and low_pc in cfi_table:
                        cfi_info = cfi_table[low_pc]
                        subp_has_fp = cfi_info.get("has_frame_pointer")
                        subp_est_pc = cfi_info.get("frame_established_pc")
                        subp_dest_pc = cfi_info.get("frame_destroyed_pc")
                        subp_fp_cfa_off = cfi_info.get("fp_offset_from_cfa")
                        subp_cfa_rules = cfi_info.get("cfa_rules", [])
                        subp_unsupported_cfi = cfi_info.get("has_unsupported_cfi", False)

                    subp = DwarfSubprogram(
                        die_offset=d["offset"],
                        name=name,
                        linkage_name=linkage_name if linkage_name else None,
                        low_pc=low_pc,
                        high_pc=high_pc,
                        frame_base=frame_base,
                        decl_file=sp_file,
                        decl_line=sp_line,
                        is_external=is_ext,
                        is_declaration=is_decl,
                        specification_offset=spec_offset,
                        has_frame_pointer=subp_has_fp,
                        frame_established_pc=subp_est_pc,
                        frame_destroyed_pc=subp_dest_pc,
                        fp_offset_from_cfa=subp_fp_cfa_off,
                        cfa_rules=subp_cfa_rules,
                        has_unsupported_cfi=subp_unsupported_cfi,
                    )
                    # Extract parameters and local variables in subprogram subtree
                    j = die_idx + 1
                    while j < len(dies) and dies[j]["depth"] > d["depth"]:
                        child = dies[j]
                        c_tag = child["tag"]
                        if c_tag in ("DW_TAG_variable", "DW_TAG_formal_parameter"):
                            c_attrs = child["attrs"]
                            c_name = cls._clean_str(c_attrs.get("DW_AT_name", ""))
                            c_type = cls._parse_offset(c_attrs.get("DW_AT_type", ""))
                            c_loc_raw = c_attrs.get("DW_AT_location", "")
                            c_loc_expr = None
                            c_loc_list = None
                            if not c_loc_raw:
                                if binary_loclists is None:
                                    from .dwarf_loclists_binary import read_location_lists
                                    binary_loclists = read_location_lists(path).by_die
                                c_loc_list = binary_loclists.get(child["offset"])
                            if c_loc_raw:
                                if "(location list)" in c_loc_raw:
                                    m_off = re.search(r"(?:^|:\s*|[\s(])(?:0x)?([0-9a-fA-F]+)\s+\(location list\)", c_loc_raw)
                                    if m_off:
                                        c_loc_list = int(m_off.group(1), 16)
                                else:
                                    m_expr = re.search(r"\((DW_OP_[^)]+)\)", c_loc_raw)
                                    c_loc_expr = m_expr.group(1).strip() if m_expr else c_loc_raw.strip()
                            c_file_idx = cls._parse_int(c_attrs.get("DW_AT_decl_file", "0"))
                            c_file = ft(c_attrs).get(c_file_idx) or (cls._clean_str(c_attrs.get("DW_AT_decl_file", "")) if c_attrs.get("DW_AT_decl_file") else None)
                            c_line = cls._parse_int(c_attrs.get("DW_AT_decl_line", "0")) or None
                            if c_name:
                                subp.variables.append(DwarfVariable(
                                    die_offset=child["offset"],
                                    name=c_name,
                                    type_offset=c_type,
                                    location_expr=c_loc_expr,
                                    location_list_offset=c_loc_list,
                                    is_parameter=(c_tag == "DW_TAG_formal_parameter"),
                                    decl_file=c_file,
                                    decl_line=c_line,
                                ))
                        j += 1

                    index.subprograms.append(subp)
                    index.subprograms_by_name.setdefault(name, []).append(subp)
                    if linkage_name and linkage_name != name:
                        index.subprograms_by_name.setdefault(linkage_name, []).append(subp)

        # Infer byte size for compound types that missed DW_AT_byte_size
        for d_type in index.types_by_die.values():
            if d_type.byte_size == 0:
                if d_type.tag == "DW_TAG_pointer_type":
                    d_type.byte_size = pointer_size
                elif d_type.tag in ("DW_TAG_reference_type", "DW_TAG_rvalue_reference_type"):
                    d_type.byte_size = pointer_size
                elif d_type.tag == "DW_TAG_array_type" and d_type.array_count and d_type.target_type_offset:
                    elem_t = index.resolve_canonical_type(d_type.target_type_offset)
                    if elem_t and elem_t.byte_size:
                        d_type.byte_size = d_type.array_count * elem_t.byte_size
                elif d_type.tag in ("DW_TAG_structure_type", "DW_TAG_class_type") and d_type.members:
                    # Estimate from last member
                    max_end = 0
                    for m in d_type.members:
                        m_t = index.resolve_canonical_type(m.type_offset)
                        m_sz = m.byte_size or (m_t.byte_size if m_t else pointer_size)
                        max_end = max(max_end, m.offset + m_sz)
                    d_type.byte_size = max_end

        if index.truncated:
            try:
                fast_syms = cls.get_fast_symbol_table(path, load_bias=0)
                for sym in fast_syms:
                    sname = str(sym.get("name") or "").strip()
                    if sym.get("symbol_type") != "OBJECT":
                        continue
                    saddr = int(sym.get("link_time_address_int") or 0)
                    if not sname or saddr <= 0:
                        continue
                    if sname not in index.variables_by_name:
                        dv = DwarfVariable(
                            die_offset=0,
                            name=sname,
                            type_offset=0,
                            link_time_address=saddr,
                            location_expr=f"DW_OP_addr: {saddr:x}",
                            is_external=True,
                        )
                        index.variables.append(dv)
                        index.global_variables.append(dv)
                        index.variables_by_name.setdefault(sname, []).append(dv)
            except Exception:  # noqa: BLE001
                pass

        return index
