"""Phase 1 — Static Companion ELF Preflight, Runtime Binding Validation, and Focus Selection Contract.

Provides:
1. Bounded, cache-aware static companion ELF analysis reusing ``inspect_elf``, ``DwarfIndexer``,
   ``DwarfStaticAnalysisProvider``, and ``CppStructuralDiscovery`` (never a second DWARF parser).
2. Lightweight asynchronous ``StaticPreflightJobManager`` isolated from ``DiagnoseJobManager``.
3. Strict runtime binding validation (Build ID + architecture + process identity) before any
   runtime memory reads.
4. Versioned, digest-verified ``focus_selection`` schema and pre-diagnosis revalidation.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import threading
import time
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Dict, List, Optional, Tuple

from .debug_image import ELFInspectionError, compute_elf_sha256, inspect_elf

FOCUS_SELECTION_SCHEMA_VERSION = "1.0"
PREFLIGHT_MANIFEST_SCHEMA_VERSION = "1.0"

_RAW_HEX_ADDR_RE = re.compile(r"^0x[0-9a-fA-F]+$")
_POOL_OR_BUF_KEYWORDS = ("pool", "buf", "buffer", "slot", "ring", "queue", "slab", "arena", "cache", "chunk", "mem")
_PTR_FIELD_KEYWORDS = ("data", "ptr", "buf", "buffer", "items", "elements", "slots", "blocks", "storage", "base")
_LEN_FIELD_KEYWORDS = ("len", "length", "size", "used", "active", "occupied")
_CAP_FIELD_KEYWORDS = ("cap", "capacity", "max", "total", "limit")
_CNT_FIELD_KEYWORDS = ("count", "cnt", "num", "ref_count", "refcount", "active_buffers", "total_buffers")
_OWNER_FIELD_KEYWORDS = ("owner", "tid", "thread", "worker", "holder")
_STATUS_FIELD_KEYWORDS = ("in_use", "used", "status", "state", "allocated", "free", "active", "valid")
_ALLOC_FUNC_KEYWORDS = (
    "alloc", "malloc", "calloc", "realloc", "free", "dealloc", "release", "acquire",
    "pool", "buffer", "buf", "slot", "push", "pop", "enqueue", "dequeue", "hold_buffer",
)
_THREAD_FUNC_KEYWORDS = ("worker", "thread", "loop", "run", "dispatch", "serve", "consumer", "producer")
_WORKER_TYPE_KEYWORDS = ("worker", "thread", "context", "ctx", "session", "task", "job")

_STATIC_CACHE_LOCK = threading.Lock()
_STATIC_CACHE: "OrderedDict[Tuple[str, int, int], Dict[str, Any]]" = OrderedDict()
_STATIC_CACHE_MAX = 16


class FocusSelectionError(ValueError):
    """Raised when a focus_selection payload is malformed, stale, or mismatched."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def compute_focus_digest(selection: Dict[str, Any]) -> str:
    """Compute a stable SHA-256 digest over the canonical focus_selection payload."""
    body = {k: v for k, v in selection.items() if k != "selection_digest"}
    return hashlib.sha256(_canonical_json(body).encode("utf-8")).hexdigest()


def _normalize_expr(value: Any) -> str:
    s = str(value or "").strip()
    if not s or len(s) > 512:
        return ""
    if _RAW_HEX_ADDR_RE.match(s):
        return ""
    return s


def normalize_and_validate_focus_selection(raw: Any) -> Dict[str, Any]:
    """Validate and normalize a versioned focus_selection object.

    Raises FocusSelectionError if schema, expressions, TIDs, or digest are invalid.
    """
    if not isinstance(raw, dict):
        raise FocusSelectionError("INVALID_FOCUS_SELECTION", "focus_selection must be a JSON object")

    schema_version = str(raw.get("schema_version") or FOCUS_SELECTION_SCHEMA_VERSION).strip()
    if schema_version != FOCUS_SELECTION_SCHEMA_VERSION:
        raise FocusSelectionError(
            "UNSUPPORTED_FOCUS_SCHEMA",
            f"Unsupported focus_selection schema_version '{schema_version}' (expected '{FOCUS_SELECTION_SCHEMA_VERSION}')",
        )

    raw_target = raw.get("target")
    if raw_target is not None and not isinstance(raw_target, dict):
        raise FocusSelectionError("INVALID_FOCUS_SELECTION", "focus_selection.target must be an object")
    raw_target = dict(raw_target or {})

    raw_pi = raw_target.get("process_identity")
    if raw_pi is not None and not isinstance(raw_pi, dict):
        raise FocusSelectionError("INVALID_FOCUS_SELECTION", "focus_selection.target.process_identity must be an object")
    process_identity = {
        k: raw_pi[k]
        for k in ("host_identity", "boot_id", "pid", "process_start_time", "executable", "process_name")
        if isinstance(raw_pi, dict) and raw_pi.get(k) not in (None, "")
    }

    target_pid = raw_target.get("pid")
    if target_pid is not None:
        if isinstance(target_pid, bool) or not str(target_pid).strip().isdigit() or int(str(target_pid).strip()) <= 1:
            raise FocusSelectionError("INVALID_FOCUS_SELECTION", "focus_selection.target.pid must be an integer > 1")
        target_pid = int(str(target_pid).strip())
    elif process_identity.get("pid") is not None:
        target_pid = int(process_identity["pid"])

    target_norm = {
        "host": str(raw_target.get("host") or "localhost").strip() or "localhost",
        "transport": str(raw_target.get("transport") or "local").strip().lower() or "local",
        "pid": target_pid,
        "process_identity": process_identity,
    }

    raw_dbg = raw.get("debug_image")
    if raw_dbg is not None and not isinstance(raw_dbg, dict):
        raise FocusSelectionError("INVALID_FOCUS_SELECTION", "focus_selection.debug_image must be an object")
    raw_dbg = dict(raw_dbg or {})
    mod_bids_raw = raw_dbg.get("module_build_ids")
    mod_bids: Dict[str, str] = {}
    if isinstance(mod_bids_raw, dict):
        for k, v in mod_bids_raw.items():
            if str(k).strip() and str(v or "").strip():
                mod_bids[str(k).strip()] = str(v).strip().lower()
    debug_image_norm = {
        "companion_elf": str(raw_dbg.get("companion_elf") or "").strip(),
        "build_id": str(raw_dbg.get("build_id") or "").strip().lower(),
        "arch": str(raw_dbg.get("arch") or "").strip(),
        "module_build_ids": mod_bids,
    }

    raw_buffers = raw.get("buffers") or []
    if not isinstance(raw_buffers, list):
        raise FocusSelectionError("INVALID_FOCUS_SELECTION", "focus_selection.buffers must be a list")
    buffers_norm: List[Dict[str, Any]] = []
    seen_buf_keys = set()
    for idx, item in enumerate(raw_buffers):
        if not isinstance(item, dict):
            raise FocusSelectionError("INVALID_FOCUS_SELECTION", f"buffers[{idx}] must be an object")
        expr_raw = item.get("expression") or item.get("symbol_path") or ""
        if isinstance(expr_raw, str) and _RAW_HEX_ADDR_RE.match(expr_raw.strip()):
            raise FocusSelectionError(
                "RAW_ADDRESS_NOT_ALLOWED",
                f"buffers[{idx}] cannot use a raw hex address '{expr_raw.strip()}' as selection authority; provide a symbol/expression path",
            )
        expr = _normalize_expr(expr_raw)
        sym_path = _normalize_expr(item.get("symbol_path") or expr)
        if not expr:
            raise FocusSelectionError(
                "INVALID_BUFFER_EXPRESSION",
                f"buffers[{idx}] requires a non-empty validated symbol/expression path",
            )
        slot_index = item.get("slot_index")
        if slot_index is not None:
            if isinstance(slot_index, bool) or not str(slot_index).strip().lstrip("-").isdigit() or int(str(slot_index).strip()) < 0:
                raise FocusSelectionError("INVALID_SLOT_INDEX", f"buffers[{idx}].slot_index must be a non-negative integer")
            slot_index = int(str(slot_index).strip())
        pool_expr = _normalize_expr(item.get("pool_expression") or "")
        addr_ref = str(item.get("runtime_address_ref") or "").strip() or None
        origin = str(item.get("origin") or "RUNTIME_POOL_SCAN").strip()
        basis = str(item.get("evidence_basis") or "RUNTIME_XRAY").strip()
        if basis.upper() == "STATIC_ONLY":
            raise FocusSelectionError(
                "STATIC_ONLY_NOT_SELECTABLE_AS_RUNTIME",
                f"buffers[{idx}] ('{expr}') is STATIC_ONLY and cannot be selected as a confirmed runtime instance",
            )
        key = (expr, pool_expr, slot_index)
        if key in seen_buf_keys:
            continue
        seen_buf_keys.add(key)
        entry: Dict[str, Any] = {
            "expression": expr,
            "symbol_path": sym_path or expr,
            "type_name": str(item.get("type_name") or "").strip(),
            "origin": origin,
            "evidence_basis": basis,
        }
        if pool_expr:
            entry["pool_expression"] = pool_expr
        if slot_index is not None:
            entry["slot_index"] = slot_index
        if addr_ref:
            entry["runtime_address_ref"] = addr_ref
        buffers_norm.append(entry)

    raw_threads = raw.get("threads") or []
    if not isinstance(raw_threads, list):
        raise FocusSelectionError("INVALID_FOCUS_SELECTION", "focus_selection.threads must be a list")
    threads_norm: List[Dict[str, Any]] = []
    seen_tids = set()
    for idx, item in enumerate(raw_threads):
        if not isinstance(item, dict):
            raise FocusSelectionError("INVALID_FOCUS_SELECTION", f"threads[{idx}] must be an object")
        raw_tid = item.get("tid")
        if isinstance(raw_tid, bool) or raw_tid is None or not str(raw_tid).strip().isdigit() or int(str(raw_tid).strip()) <= 0:
            raise FocusSelectionError("INVALID_THREAD_TID", f"threads[{idx}].tid must be a positive integer")
        tid = int(str(raw_tid).strip())
        basis = str(item.get("evidence_basis") or "RUNTIME_THREAD_INSPECT").strip()
        if basis.upper() in ("STATIC_CANDIDATE", "STATIC_ONLY"):
            raise FocusSelectionError(
                "STATIC_TID_NOT_ALLOWED",
                f"threads[{idx}] (tid={tid}) cannot use static-only basis; a live TID must come from runtime inspection",
            )
        if tid in seen_tids:
            continue
        seen_tids.add(tid)
        t_entry: Dict[str, Any] = {
            "tid": tid,
            "origin": str(item.get("origin") or "RUNTIME_THREAD_LIST").strip(),
            "evidence_basis": basis,
        }
        if item.get("thread_name"):
            t_entry["thread_name"] = str(item["thread_name"]).strip()
        if item.get("state"):
            t_entry["state"] = str(item["state"]).strip()
        threads_norm.append(t_entry)

    if threads_norm and not process_identity and target_pid is None:
        raise FocusSelectionError(
            "MISSING_THREAD_TARGET_IDENTITY",
            "Thread focus selection requires validated target process identity (pid / process_identity)",
        )

    if buffers_norm and threads_norm:
        inferred_mode = "combined"
    elif buffers_norm:
        inferred_mode = "buffers"
    elif threads_norm:
        inferred_mode = "threads"
    else:
        inferred_mode = "auto"

    raw_mode = str(raw.get("mode") or inferred_mode).strip().lower()
    if raw_mode not in ("auto", "buffers", "threads", "combined"):
        raise FocusSelectionError("INVALID_FOCUS_MODE", f"Invalid focus_selection.mode '{raw_mode}'")
    if raw_mode == "auto" and (buffers_norm or threads_norm):
        raw_mode = inferred_mode

    basis_set: List[str] = []
    for b in list(raw.get("evidence_basis") or []):
        bs = str(b).strip()
        if bs and bs not in basis_set:
            basis_set.append(bs)
    for b_item in buffers_norm:
        if b_item["evidence_basis"] not in basis_set:
            basis_set.append(b_item["evidence_basis"])
    for t_item in threads_norm:
        if t_item["evidence_basis"] not in basis_set:
            basis_set.append(t_item["evidence_basis"])

    normalized: Dict[str, Any] = {
        "schema_version": FOCUS_SELECTION_SCHEMA_VERSION,
        "mode": raw_mode,
        "target": target_norm,
        "debug_image": debug_image_norm,
        "buffers": buffers_norm,
        "threads": threads_norm,
        "selection_origin": str(raw.get("selection_origin") or "web_ui_preflight").strip(),
        "evidence_basis": basis_set,
    }
    expected_digest = compute_focus_digest(normalized)
    supplied_digest = str(raw.get("selection_digest") or "").strip().lower()
    if supplied_digest and supplied_digest != expected_digest:
        raise FocusSelectionError(
            "FOCUS_DIGEST_MISMATCH",
            "focus_selection.selection_digest does not match canonical selection contents",
        )
    normalized["selection_digest"] = expected_digest
    return normalized


def _read_live_process_identity(adapter: Any, pid: int) -> Dict[str, Any]:
    """Best-effort read of live process identity through the target adapter (never mutates target)."""
    ident: Dict[str, Any] = {"pid": int(pid)}
    if hasattr(adapter, "get_process_identity"):
        try:
            pi = adapter.get_process_identity(int(pid))
            if pi is not None:
                if hasattr(pi, "to_dict"):
                    d = pi.to_dict()
                elif isinstance(pi, dict):
                    d = dict(pi)
                else:
                    d = {
                        "host_identity": getattr(pi, "host_identity", None),
                        "boot_id": getattr(pi, "boot_id", None),
                        "pid": getattr(pi, "pid", int(pid)),
                        "process_start_time": getattr(pi, "process_start_time", None),
                    }
                for k in ("host_identity", "boot_id", "pid", "process_start_time", "executable", "process_name"):
                    if d.get(k) not in (None, ""):
                        ident[k] = d[k]
        except Exception:
            pass
    if "process_start_time" not in ident and hasattr(adapter, "read_target_file"):
        try:
            stat_txt = adapter.read_target_file(f"/proc/{int(pid)}/stat")
            if isinstance(stat_txt, str) and ")" in stat_txt:
                fields = stat_txt.rsplit(")", 1)[1].split()
                if len(fields) > 19 and fields[19].isdigit():
                    ident["process_start_time"] = int(fields[19])
        except Exception:
            pass
    if "process_start_time" not in ident and not (hasattr(adapter, "is_remote") and adapter.is_remote()):
        try:
            from .trust_store import resolve_process_start_time
            st_val = resolve_process_start_time(int(pid))
            if st_val is not None:
                ident["process_start_time"] = int(st_val)
        except Exception:
            try:
                with open(f"/proc/{int(pid)}/stat", "r", encoding="utf-8", errors="replace") as sf:
                    txt = sf.read()
                if ")" in txt:
                    fields = txt.rsplit(")", 1)[1].split()
                    if len(fields) > 19 and fields[19].isdigit():
                        ident["process_start_time"] = int(fields[19])
            except OSError:
                pass
    if "process_name" not in ident and hasattr(adapter, "read_target_file"):
        try:
            comm = adapter.read_target_file(f"/proc/{int(pid)}/comm")
            if isinstance(comm, str) and comm.strip():
                ident["process_name"] = comm.strip()
        except Exception:
            pass
    if "executable" not in ident and hasattr(adapter, "is_remote") and not adapter.is_remote():
        try:
            ident["executable"] = os.path.realpath(f"/proc/{int(pid)}/exe")
        except OSError:
            pass
    return ident


def _extract_target_executable_build_id(adapter: Any, pid: int, companion_elf: Optional[str] = None) -> Tuple[Optional[str], Optional[str], Dict[str, str], Optional[int]]:
    """Inspect target executable/module Build IDs and load bias without using unverified static addresses."""
    exe_build_id: Optional[str] = None
    exe_arch: Optional[str] = None
    module_build_ids: Dict[str, str] = {}
    load_bias: Optional[int] = None
    is_remote = bool(hasattr(adapter, "is_remote") and adapter.is_remote())

    if not is_remote:
        exe_path = f"/proc/{int(pid)}/exe"
        if os.path.exists(exe_path):
            try:
                t_ident = inspect_elf(exe_path)
                exe_build_id = (t_ident.build_id or "").strip().lower() or None
                exe_arch = getattr(t_ident, 'architecture', '') or None
                real_exe = os.path.realpath(exe_path)
                if exe_build_id:
                    module_build_ids[real_exe] = exe_build_id
            except Exception:
                pass
    else:
        # Remote target: check cached/remote identity metadata if exposed by adapter
        if hasattr(adapter, "get_target_binary_identity"):
            try:
                t_ident = adapter.get_target_binary_identity(int(pid))
                if t_ident is not None:
                    exe_build_id = (getattr(t_ident, "build_id", None) or "").strip().lower() or None
                    exe_arch = getattr(t_ident, "arch", None) or None
            except Exception:
                pass

    # Parse maps for load_bias and loaded modules
    if hasattr(adapter, "get_proc_maps"):
        try:
            maps = adapter.get_proc_maps(int(pid)) or []
            exe_real = ""
            if not is_remote:
                try:
                    exe_real = os.path.realpath(f"/proc/{int(pid)}/exe")
                except OSError:
                    exe_real = ""
            for m in maps:
                m_path = getattr(m, "pathname", None) or (m.get("pathname") if isinstance(m, dict) else None) or ""
                m_start = getattr(m, "start", None) if not isinstance(m, dict) else m.get("start")
                m_off = getattr(m, "offset", 0) if not isinstance(m, dict) else m.get("offset", 0)
                if not m_path or m_path.startswith("["):
                    continue
                if load_bias is None and exe_real and os.path.realpath(m_path) == exe_real and m_start is not None:
                    load_bias = int(m_start) - int(m_off or 0)
                if not is_remote and os.path.isfile(m_path) and m_path not in module_build_ids and len(module_build_ids) < 16:
                    if companion_elf and os.path.basename(m_path) == os.path.basename(companion_elf):
                        try:
                            mi = inspect_elf(m_path)
                            if mi.build_id:
                                module_build_ids[m_path] = mi.build_id.strip().lower()
                        except Exception:
                            pass
        except Exception:
            pass
    return exe_build_id, exe_arch, module_build_ids, load_bias


def validate_companion_elf_binding(
    adapter: Any,
    pid: int,
    companion_elf: str,
) -> Dict[str, Any]:
    """Strictly verify companion ELF against the live target process before runtime reads.

    Never accepts architecture-only compatibility as proof of memory-layout compatibility when
    Build IDs disagree.
    """
    if not companion_elf or not os.path.isfile(companion_elf):
        return {
            "valid": False,
            "error_code": "MISSING_COMPANION_ELF",
            "error": f"Companion ELF not found on host: {companion_elf}",
        }
    try:
        elf_ident = inspect_elf(companion_elf)
    except (ELFInspectionError, OSError, ValueError) as exc:
        return {
            "valid": False,
            "error_code": "MALFORMED_ELF",
            "error": f"Failed to inspect companion ELF: {exc}",
        }

    # Verify target process liveness
    if hasattr(adapter, "check_liveness"):
        try:
            if not adapter.check_liveness(int(pid)):
                return {
                    "valid": False,
                    "error_code": "TARGET_NOT_FOUND",
                    "error": f"Target PID {pid} is not running or not accessible",
                }
        except Exception as exc:
            return {
                "valid": False,
                "error_code": "TARGET_UNREADABLE",
                "error": f"Cannot verify liveness of PID {pid}: {exc}",
            }

    proc_identity = _read_live_process_identity(adapter, int(pid))
    exe_bid, exe_arch, module_bids, load_bias = _extract_target_executable_build_id(adapter, int(pid), companion_elf)

    elf_bid = (elf_ident.build_id or "").strip().lower()
    elf_arch = (getattr(elf_ident, 'architecture', '') or "").strip()

    if exe_arch and elf_arch and exe_arch.lower() != elf_arch.lower():
        return {
            "valid": False,
            "error_code": "ARCHITECTURE_MISMATCH",
            "error": f"Architecture mismatch: companion ELF is '{elf_arch}', target process is '{exe_arch}'",
            "process_identity": proc_identity,
            "elf_identity": {
                "arch": elf_arch,
                "build_id": elf_bid,
                "has_dwarf": bool(getattr(elf_ident, 'has_debug_info', False)),
                "is_stripped": bool(elf_ident.is_stripped),
            },
        }

    matched_module = proc_identity.get("executable") or ""
    if exe_bid:
        if not elf_bid:
            return {
                "valid": False,
                "error_code": "BUILD_ID_MISMATCH",
                "error": (
                    f"Target executable has GNU Build ID '{exe_bid}', but companion ELF has no Build ID; "
                    "architecture-only compatibility is insufficient for memory layout binding"
                ),
                "process_identity": proc_identity,
            }
        if elf_bid != exe_bid and elf_bid not in set(module_bids.values()):
            return {
                "valid": False,
                "error_code": "BUILD_ID_MISMATCH",
                "error": (
                    f"GNU Build ID mismatch: companion ELF '{elf_bid}' does not match target '{exe_bid}'. "
                    "Architecture-only match is rejected."
                ),
                "process_identity": proc_identity,
                "elf_identity": {"arch": elf_arch, "build_id": elf_bid},
                "target_build_id": exe_bid,
            }
        for mp, mbid in module_bids.items():
            if mbid == elf_bid:
                matched_module = mp
                break

    return {
        "valid": True,
        "process_identity": proc_identity,
        "elf_identity": {
            "companion_elf": companion_elf,
            "arch": elf_arch,
            "elf_class": elf_ident.elf_class,
            "endianness": elf_ident.endianness,
            "abi": getattr(elf_ident, "os_abi", None) or "SYSV",
            "build_id": elf_bid,
            "has_dwarf": bool(getattr(elf_ident, 'has_debug_info', False)),
            "is_stripped": bool(elf_ident.is_stripped),
        },
        "matched_module": matched_module,
        "module_build_ids": module_bids,
        "load_bias": load_bias,
    }


def revalidate_focus_selection_against_target(
    raw_focus: Dict[str, Any],
    *,
    adapter: Any,
    pid: int,
    debug_image: Optional[str] = None,
) -> Tuple[bool, Optional[str], Dict[str, Any]]:
    """Revalidate a focus_selection immediately before diagnosis.

    Returns (ok, error_message, normalized_focus_or_details).
    Rejects stale PID reuse, process identity mismatch, Build ID mismatch, or invalid expressions.
    """
    try:
        focus = normalize_and_validate_focus_selection(raw_focus)
    except FocusSelectionError as exc:
        return False, f"{exc.code}: {exc.message}", {"error_code": exc.code, "error": exc.message}

    sel_pid = focus["target"].get("pid")
    if sel_pid is not None and int(sel_pid) != int(pid):
        return (
            False,
            f"STALE_FOCUS_PID: focus_selection targets PID {sel_pid}, but diagnosis requested PID {pid}",
            {"error_code": "STALE_FOCUS_PID", "focus_digest": focus["selection_digest"]},
        )

    sel_pi = focus["target"].get("process_identity") or {}
    if sel_pi:
        live_pi = _read_live_process_identity(adapter, int(pid))
        sel_start = sel_pi.get("process_start_time")
        live_start = live_pi.get("process_start_time")
        if sel_start is not None and live_start is not None and int(sel_start) != int(live_start):
            return (
                False,
                (
                    f"STALE_PROCESS_IDENTITY: PID {pid} start_time changed "
                    f"({sel_start} -> {live_start}); rejecting stale focus selection"
                ),
                {"error_code": "STALE_PROCESS_IDENTITY", "focus_digest": focus["selection_digest"]},
            )
        sel_boot = sel_pi.get("boot_id")
        live_boot = live_pi.get("boot_id")
        if sel_boot and live_boot and str(sel_boot) != str(live_boot):
            return (
                False,
                f"STALE_PROCESS_IDENTITY: boot_id mismatch ({sel_boot} != {live_boot})",
                {"error_code": "STALE_PROCESS_IDENTITY", "focus_digest": focus["selection_digest"]},
            )

    sel_bid = (focus["debug_image"].get("build_id") or "").strip().lower()
    eff_elf = debug_image or focus["debug_image"].get("companion_elf") or None
    if sel_bid and eff_elf and os.path.isfile(eff_elf):
        try:
            cur_elf = inspect_elf(eff_elf)
            cur_bid = (cur_elf.build_id or "").strip().lower()
            if cur_bid and cur_bid != sel_bid:
                return (
                    False,
                    f"STALE_BUILD_ID: focus_selection Build ID '{sel_bid}' does not match companion ELF '{cur_bid}'",
                    {"error_code": "STALE_BUILD_ID", "focus_digest": focus["selection_digest"]},
                )
        except Exception as exc:
            return (
                False,
                f"MALFORMED_ELF: failed to revalidate companion ELF: {exc}",
                {"error_code": "MALFORMED_ELF", "focus_digest": focus["selection_digest"]},
            )

    return True, None, focus


def _classify_struct_fields(members: List[Dict[str, Any]]) -> Dict[str, List[str]]:
    classified: Dict[str, List[str]] = {
        "pointer_fields": [],
        "length_fields": [],
        "capacity_fields": [],
        "count_fields": [],
        "owner_fields": [],
        "status_fields": [],
    }
    for m in members:
        nm = str(m.get("name") or "").lower()
        tn = str(m.get("type_name") or "").lower()
        if any(k in nm for k in _PTR_FIELD_KEYWORDS) or "*" in tn or "[" in tn:
            classified["pointer_fields"].append(m["name"])
        if any(k in nm for k in _LEN_FIELD_KEYWORDS):
            classified["length_fields"].append(m["name"])
        if any(k in nm for k in _CAP_FIELD_KEYWORDS):
            classified["capacity_fields"].append(m["name"])
        if any(k in nm for k in _CNT_FIELD_KEYWORDS):
            classified["count_fields"].append(m["name"])
        if any(k in nm for k in _OWNER_FIELD_KEYWORDS):
            classified["owner_fields"].append(m["name"])
        if any(k in nm for k in _STATUS_FIELD_KEYWORDS):
            classified["status_fields"].append(m["name"])
    return classified


def analyze_companion_elf_static(
    companion_elf: str,
    *,
    max_globals: int = 256,
    max_types: int = 256,
    max_functions: int = 256,
) -> Dict[str, Any]:
    """Perform bounded, cache-aware static analysis of a non-stripped companion ELF.

    Reuses ``inspect_elf``, ``DwarfIndexer``, ``DwarfStaticAnalysisProvider``, and
    ``CppStructuralDiscovery`` without building a second DWARF parser.
    All static-only findings are explicitly labeled ``STATIC_CANDIDATE`` / ``STATIC_ONLY``.
    """
    if not companion_elf or not isinstance(companion_elf, str) or not os.path.isfile(companion_elf):
        return {
            "success": False,
            "error": {"code": "MISSING_COMPANION_ELF", "message": f"Companion ELF not found: {companion_elf}"},
        }

    real_path = os.path.realpath(companion_elf)
    try:
        st = os.stat(real_path)
    except OSError as exc:
        return {
            "success": False,
            "error": {"code": "ELF_STAT_ERROR", "message": str(exc)},
        }

    cache_key = (real_path, st.st_mtime_ns, st.st_size)
    with _STATIC_CACHE_LOCK:
        cached = _STATIC_CACHE.get(cache_key)
        if cached is not None:
            _STATIC_CACHE.move_to_end(cache_key)
            return dict(cached)

    t0 = time.monotonic()
    try:
        elf_ident = inspect_elf(real_path)
    except (ELFInspectionError, OSError, ValueError) as exc:
        return {
            "success": False,
            "error": {"code": "MALFORMED_ELF", "message": f"Malformed or unreadable ELF: {exc}"},
        }

    sha256 = compute_elf_sha256(real_path) or ""
    warnings: List[str] = []
    dwarf_available = bool(getattr(elf_ident, 'has_debug_info', False))
    if not dwarf_available:
        warnings.append("DWARF debug information is missing or stripped; only ELF metadata/symtab candidates are available.")

    from .cpp_structural_discovery import CppStructuralDiscovery
    from .dwarf_indexer import DwarfIndexer
    from .static_analyzer import DwarfStaticAnalysisProvider

    dwarf_idx = None
    if dwarf_available:
        try:
            dwarf_idx = DwarfIndexer.get_index(real_path, use_disk_cache=True)
        except Exception as exc:
            warnings.append(f"DWARF indexing incomplete: {type(exc).__name__}: {exc}")
            dwarf_idx = None

    # Also consult DwarfStaticAnalysisProvider for subprogram/function metadata where available
    static_provider = None
    if dwarf_available:
        try:
            static_provider = DwarfStaticAnalysisProvider(real_path)
        except Exception:
            static_provider = None

    global_roots: List[Dict[str, Any]] = []
    types_list: List[Dict[str, Any]] = []
    types_by_name: Dict[str, Dict[str, Any]] = {}
    buffer_pool_candidates: List[Dict[str, Any]] = []
    relationships: List[Dict[str, Any]] = []
    allocator_funcs: List[Dict[str, Any]] = []
    thread_entry_candidates: List[Dict[str, Any]] = []

    truncated = bool(getattr(dwarf_idx, "truncated", False)) if dwarf_idx is not None else False
    truncation_reason = getattr(dwarf_idx, "truncation_reason", None) if dwarf_idx is not None else None
    if truncated and truncation_reason:
        warnings.append(f"DWARF index truncated: {truncation_reason}")

    if dwarf_idx is not None:
        disc = CppStructuralDiscovery()
        # 1. Struct / class / type definitions (types_by_name maps name -> List[DwarfType])
        seen_types = set()
        for tname_key, dt_list in list(getattr(dwarf_idx, "types_by_name", {}).items()):
            if len(types_list) >= max_types:
                break
            if not dt_list:
                continue
            # Prefer the definition with members/non-zero size
            dt = max(dt_list, key=lambda x: (len(getattr(x, "members", []) or []), int(getattr(x, "byte_size", 0) or 0)))
            tname = str(getattr(dt, "name", "") or tname_key or "").strip()
            if not tname or tname in seen_types:
                continue
            tag = str(getattr(dt, "tag", "") or "")
            raw_members = list(getattr(dt, "members", []) or [])
            if not raw_members and tag not in ("DW_TAG_structure_type", "DW_TAG_class_type", "DW_TAG_union_type"):
                continue
            seen_types.add(tname)
            members_out: List[Dict[str, Any]] = []
            for m in raw_members[:64]:
                m_tname = ""
                if getattr(m, "type_offset", None) is not None:
                    try:
                        m_tname = dwarf_idx.get_type_name(m.type_offset)
                    except Exception:
                        m_tname = ""
                members_out.append({
                    "name": str(getattr(m, "name", "") or ""),
                    "type_name": str(m_tname or ""),
                    "offset": int(getattr(m, "offset", 0) or 0),
                    "size": int(getattr(m, "byte_size", 0) or 0),
                })
            t_rec = {
                "name": tname,
                "kind": tag.replace("DW_TAG_", "").replace("_type", "") if tag else "struct",
                "size": int(getattr(dt, "byte_size", 0) or 0),
                "members": members_out,
                "origin": "DWARF_TYPE",
                "basis": "STATIC_CANDIDATE",
                "confidence": "HIGH" if members_out else "MEDIUM",
            }
            types_list.append(t_rec)
            types_by_name[tname] = t_rec

            # Classify type-level buffer/pool candidates
            low_name = tname.lower()
            field_cls = _classify_struct_fields(members_out)
            is_pool_like = any(k in low_name for k in _POOL_OR_BUF_KEYWORDS) or (
                bool(field_cls["pointer_fields"]) and bool(field_cls["length_fields"] or field_cls["capacity_fields"] or field_cls["count_fields"])
            )
            if is_pool_like and members_out:
                buffer_pool_candidates.append({
                    "name": tname,
                    "kind": "TYPE_POOL" if any(k in low_name for k in ("pool", "slab", "arena", "ring", "queue")) else "TYPE_BUFFER",
                    "type_name": tname,
                    "size": t_rec["size"],
                    **field_cls,
                    "origin": "DWARF_TYPE",
                    "basis": "STATIC_CANDIDATE",
                    "runtime_status": "STATIC_ONLY",
                    "confidence": "HIGH" if (field_cls["pointer_fields"] and (field_cls["count_fields"] or field_cls["status_fields"])) else "MEDIUM",
                })

            # Discover capacity/length/ownership relationships via CppStructuralDiscovery
            if len(members_out) >= 2 and len(relationships) < 128:
                try:
                    for m_a in members_out:
                        for m_b in members_out:
                            if m_a["name"] >= m_b["name"]:
                                continue
                            if disc.are_types_capacity_length_compatible(m_a["type_name"], m_b["type_name"]) and disc.are_counters_compatible(m_a["name"], m_b["name"]):
                                relationships.append({
                                    "struct_type": tname,
                                    "relationship_type": "CAPACITY_LENGTH_OR_COUNTER_PAIR",
                                    "field_a": m_a["name"],
                                    "field_b": m_b["name"],
                                    "origin": "CPP_STRUCTURAL_DISCOVERY",
                                    "basis": "STATIC_CANDIDATE",
                                    "confidence": "MEDIUM",
                                })
                                if len(relationships) >= 128:
                                    break
                        if len(relationships) >= 128:
                            break
                except Exception:
                    pass
                if field_cls["pointer_fields"] and field_cls["owner_fields"] and len(relationships) < 128:
                    relationships.append({
                        "struct_type": tname,
                        "relationship_type": "BUFFER_OWNER_RELATIONSHIP",
                        "pointer_fields": field_cls["pointer_fields"][:4],
                        "owner_fields": field_cls["owner_fields"][:4],
                        "origin": "CPP_STRUCTURAL_DISCOVERY",
                        "basis": "STATIC_CANDIDATE",
                        "confidence": "HIGH",
                    })

            # Worker-context type candidates
            if any(k in low_name for k in _WORKER_TYPE_KEYWORDS) and members_out:
                thread_entry_candidates.append({
                    "name": tname,
                    "kind": "WORKER_CONTEXT_TYPE",
                    "type_name": tname,
                    "owner_fields": field_cls["owner_fields"],
                    "pointer_fields": field_cls["pointer_fields"],
                    "origin": "DWARF_TYPE",
                    "basis": "STATIC_CANDIDATE",
                    "runtime_status": "STATIC_ONLY",
                    "confidence": "MEDIUM",
                })

        # 2. Global/static variables and object roots
        raw_vars = list(getattr(dwarf_idx, "global_variables", []) or []) + list(getattr(dwarf_idx, "static_variables", []) or [])
        if not raw_vars:
            for vlist in getattr(dwarf_idx, "variables_by_name", {}).values():
                raw_vars.extend(vlist or [])
        seen_vars = set()
        for dv in raw_vars:
            if len(global_roots) >= max_globals:
                break
            vname = str(getattr(dv, "name", "") or "").strip()
            if not vname or vname.startswith("__") or vname in seen_vars:
                continue
            seen_vars.add(vname)
            vtype = ""
            vsize = 0
            arr_len = None
            toff = getattr(dv, "type_offset", None)
            if toff is not None:
                try:
                    vtype = dwarf_idx.get_type_name(toff)
                    ct = dwarf_idx.resolve_canonical_type(toff)
                    if ct is not None:
                        vsize = int(getattr(ct, "byte_size", 0) or 0)
                        if getattr(ct, "array_count", None):
                            arr_len = int(ct.array_count)
                except Exception:
                    pass
            vaddr = getattr(dv, "link_time_address", None)
            vfile = str(getattr(dv, "decl_file", "") or "")
            vline = int(getattr(dv, "decl_line", 0) or 0)
            origin = "DWARF_GLOBAL"
            g_rec: Dict[str, Any] = {
                "name": vname,
                "type_name": vtype,
                "size": vsize,
                "static_address_unverified": hex(vaddr) if isinstance(vaddr, int) and vaddr > 0 else None,
                "file": vfile or None,
                "line": vline or None,
                "origin": origin,
                "basis": "STATIC_CANDIDATE",
                "runtime_status": "STATIC_ONLY",
                "confidence": "HIGH" if vtype else "MEDIUM",
            }
            global_roots.append(g_rec)

            # Check if global is a buffer/pool/array root candidate
            base_tname = vtype.replace("*", "").replace("const", "").split("[")[0].strip()
            low_v = f"{vname} {vtype}".lower()
            if arr_len is None:
                arr_match = re.search(r"\[(\d+)\]", vtype)
                arr_len = int(arr_match.group(1)) if arr_match else None
            t_info = types_by_name.get(base_tname)
            field_cls = _classify_struct_fields(t_info["members"]) if t_info else {
                "pointer_fields": [], "length_fields": [], "capacity_fields": [],
                "count_fields": [], "owner_fields": [], "status_fields": [],
            }
            if any(k in low_v for k in _POOL_OR_BUF_KEYWORDS) or arr_len is not None or (
                t_info and field_cls["pointer_fields"] and (field_cls["count_fields"] or field_cls["length_fields"])
            ):
                buffer_pool_candidates.append({
                    "name": vname,
                    "expression_hint": vname,
                    "kind": "GLOBAL_POOL" if any(k in low_v for k in ("pool", "mem", "slab", "arena", "ring", "queue")) else "GLOBAL_BUFFER",
                    "type_name": vtype,
                    "array_length": arr_len,
                    "file": vfile or None,
                    "line": vline or None,
                    **field_cls,
                    "origin": origin,
                    "basis": "STATIC_CANDIDATE",
                    "runtime_status": "STATIC_ONLY",
                    "confidence": "HIGH" if (arr_len is not None or t_info is not None) else "MEDIUM",
                })

            if any(k in low_v for k in _WORKER_TYPE_KEYWORDS):
                thread_entry_candidates.append({
                    "name": vname,
                    "kind": "GLOBAL_WORKER_TABLE",
                    "type_name": vtype,
                    "array_length": arr_len,
                    "file": vfile or None,
                    "line": vline or None,
                    "origin": origin,
                    "basis": "STATIC_CANDIDATE",
                    "runtime_status": "STATIC_ONLY",
                    "confidence": "HIGH" if arr_len is not None else "MEDIUM",
                })

        # 4. Functions: allocator/buffer ops and thread entry candidates
        raw_subprogs = list(getattr(dwarf_idx, "subprograms", []) or [])
        if not raw_subprogs and hasattr(dwarf_idx, "subprograms_by_name"):
            raw_subprogs = list(getattr(dwarf_idx, "subprograms_by_name", {}).values())
        for sp in raw_subprogs[:max_functions]:
            fname = str(getattr(sp, "name", "") or "").strip()
            if not fname or fname.startswith("_"):
                continue
            low_f = fname.lower()
            ffile = str(getattr(sp, "decl_file", "") or "")
            fline = int(getattr(sp, "decl_line", 0) or 0)
            if any(k in low_f for k in _ALLOC_FUNC_KEYWORDS):
                allocator_funcs.append({
                    "name": fname,
                    "file": ffile or None,
                    "line": fline or None,
                    "origin": "DWARF_SUBPROGRAM",
                    "basis": "STATIC_CANDIDATE",
                    "confidence": "MEDIUM",
                })
            if any(k in low_f for k in _THREAD_FUNC_KEYWORDS):
                thread_entry_candidates.append({
                    "name": fname,
                    "kind": "THREAD_ENTRY_FUNCTION",
                    "file": ffile or None,
                    "line": fline or None,
                    "origin": "DWARF_SUBPROGRAM",
                    "basis": "STATIC_CANDIDATE",
                    "runtime_status": "STATIC_ONLY",
                    "confidence": "MEDIUM",
                })

    if static_provider is not None and not allocator_funcs and hasattr(static_provider, "list_functions"):
        try:
            for fn in (static_provider.list_functions() or [])[:max_functions]:
                fname = str(fn.get("name") if isinstance(fn, dict) else getattr(fn, "name", "") or "").strip()
                if fname and any(k in fname.lower() for k in _ALLOC_FUNC_KEYWORDS):
                    allocator_funcs.append({
                        "name": fname,
                        "origin": "STATIC_ANALYSIS_PROVIDER",
                        "basis": "STATIC_CANDIDATE",
                        "confidence": "LOW",
                    })
        except Exception:
            pass

    elapsed_ms = round((time.monotonic() - t0) * 1000.0, 2)
    manifest: Dict[str, Any] = {
        "success": True,
        "schema_version": PREFLIGHT_MANIFEST_SCHEMA_VERSION,
        "companion_elf": real_path,
        "elapsed_ms": elapsed_ms,
        "elf_identity": {
            "arch": getattr(elf_ident, 'architecture', ''),
            "elf_class": elf_ident.elf_class,
            "endianness": elf_ident.endianness,
            "abi": getattr(elf_ident, "os_abi", None) or "SYSV",
            "build_id": (elf_ident.build_id or "").strip().lower(),
            "build_id_source": getattr(elf_ident, "build_id_source", None) or ("gnu_build_id" if elf_ident.build_id else "absent"),
            "is_stripped": bool(elf_ident.is_stripped),
            "has_dwarf": dwarf_available,
            "file_size": st.st_size,
            "sha256": sha256,
        },
        "dwarf": {
            "available": dwarf_available,
            "complete": bool(dwarf_available and dwarf_idx is not None and not truncated),
            "truncated": truncated,
            "truncation_reason": truncation_reason,
            "variable_count": len(getattr(dwarf_idx, "variables_by_name", {})) if dwarf_idx is not None else 0,
            "type_count": len(getattr(dwarf_idx, "types_by_name", {})) if dwarf_idx is not None else 0,
            "subprogram_count": len(getattr(dwarf_idx, "subprograms", []) or []) if dwarf_idx is not None else 0,
        },
        "global_roots": global_roots,
        "types": types_list,
        "buffer_pool_candidates": buffer_pool_candidates,
        "relationships": relationships,
        "allocator_and_buffer_functions": allocator_funcs,
        "thread_entry_candidates": thread_entry_candidates,
        "warnings": warnings,
    }

    with _STATIC_CACHE_LOCK:
        _STATIC_CACHE[cache_key] = manifest
        _STATIC_CACHE.move_to_end(cache_key)
        while len(_STATIC_CACHE) > _STATIC_CACHE_MAX:
            _STATIC_CACHE.popitem(last=False)

    return dict(manifest)


class StaticPreflightJobManager:
    """Lightweight asynchronous job manager for static companion ELF preflight analysis.

    Intentionally separate from ``DiagnoseJobManager`` so static ELF indexing never overloads
    diagnosis job semantics or blocks HTTP worker threads on large binaries.
    """

    MAX_JOBS = 32

    def __init__(self, max_workers: int = 2):
        self._lock = threading.Lock()
        self._jobs: "OrderedDict[str, Dict[str, Any]]" = OrderedDict()
        self._pool = ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="ds-preflight")

    def submit(self, companion_elf: str, *, run_async: bool = False) -> Dict[str, Any]:
        if not companion_elf or not isinstance(companion_elf, str):
            return {
                "success": False,
                "error": {"code": "INVALID_PARAM", "message": "companion_elf must be a non-empty file path"},
            }
        if not run_async:
            res = analyze_companion_elf_static(companion_elf)
            if not res.get("success"):
                return res
            job_id = secrets.token_urlsafe(12)
            rec = {
                "job_id": job_id,
                "status": "completed",
                "companion_elf": companion_elf,
                "created_at": time.time(),
                "completed_at": time.time(),
                "manifest": res,
            }
            with self._lock:
                self._jobs[job_id] = rec
                while len(self._jobs) > self.MAX_JOBS:
                    self._jobs.popitem(last=False)
            return {"success": True, "job_id": job_id, "status": "completed", "manifest": res}

        job_id = secrets.token_urlsafe(12)
        rec = {
            "job_id": job_id,
            "status": "running",
            "companion_elf": companion_elf,
            "created_at": time.time(),
            "completed_at": None,
            "manifest": None,
            "error": None,
        }
        with self._lock:
            self._jobs[job_id] = rec
            while len(self._jobs) > self.MAX_JOBS:
                self._jobs.popitem(last=False)

        def _worker() -> None:
            try:
                res = analyze_companion_elf_static(companion_elf)
                with self._lock:
                    cur = self._jobs.get(job_id)
                    if cur is not None:
                        cur["completed_at"] = time.time()
                        if res.get("success"):
                            cur["status"] = "completed"
                            cur["manifest"] = res
                        else:
                            cur["status"] = "error"
                            cur["error"] = res.get("error")
            except Exception as exc:
                with self._lock:
                    cur = self._jobs.get(job_id)
                    if cur is not None:
                        cur["completed_at"] = time.time()
                        cur["status"] = "error"
                        cur["error"] = {"code": "PREFLIGHT_ERROR", "message": str(exc)}

        self._pool.submit(_worker)
        return {"success": True, "job_id": job_id, "status": "running"}

    def get(self, job_id: str) -> Dict[str, Any]:
        with self._lock:
            rec = self._jobs.get(str(job_id))
            if rec is None:
                return {
                    "success": False,
                    "error": {"code": "PREFLIGHT_JOB_NOT_FOUND", "message": f"Unknown preflight job '{job_id}'"},
                }
            out: Dict[str, Any] = {
                "success": rec["status"] != "error",
                "job_id": rec["job_id"],
                "status": rec["status"],
                "companion_elf": rec["companion_elf"],
            }
            if rec.get("manifest") is not None:
                out["manifest"] = rec["manifest"]
            if rec.get("error") is not None:
                out["error"] = rec["error"]
            return out
