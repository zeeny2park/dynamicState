"""Phase 1.1 — Static Companion ELF Preflight, Fail-Closed Runtime Identity Binding,
Server-Issued Provenance Registry, and Focus Selection Contract.

Provides:
1. Bounded, cache-aware static companion ELF analysis reusing ``inspect_elf``, ``DwarfIndexer``,
   ``DwarfStaticAnalysisProvider``, and ``CppStructuralDiscovery`` (never a second DWARF parser),
   with strengthened cache identity (dev, inode, mtime_ns, size, build_id/sha256).
2. Bounded asynchronous ``StaticPreflightJobManager`` (caps pending queue + deduplicates in-flight
   jobs for the same ELF; isolated from ``DiagnoseJobManager``).
3. Fail-closed runtime identity binding validation (``VERIFIED`` / ``UNVERIFIED`` / ``MISMATCHED``)
   verifying exact module association, Build ID, architecture, ELF class, endianness, and full
   process identity tuple across Local and Remote adapters.
4. Versioned, digest-verified ``focus_selection`` contract rejecting ``STATIC_CANDIDATE``,
   ``STATIC_ONLY``, raw hex addresses, invalid origins/basis, pool/slot mismatches, foreign/exited
   TIDs, and forged client provenance via server-issued ``PreflightSessionRegistry`` tokens.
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
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from .debug_image import ELFInspectionError, compute_elf_sha256, inspect_elf

FOCUS_SELECTION_SCHEMA_VERSION = "1.0"
PREFLIGHT_MANIFEST_SCHEMA_VERSION = "1.0"

VERIFICATION_VERIFIED = "VERIFIED"
VERIFICATION_UNVERIFIED = "UNVERIFIED"
VERIFICATION_MISMATCHED = "MISMATCHED"

ALLOWED_SELECTION_ORIGINS = frozenset({
    "web_ui_preflight",
    "api",
    "cli",
    "mcp",
})
ALLOWED_BUFFER_BASES = frozenset({
    "RUNTIME_XRAY",
    "POOL_SCAN",
    "RUNTIME_SYMBOL_EVAL",
})
ALLOWED_THREAD_BASES = frozenset({
    "OWNER_TID",
    "GLOBAL_WORKER_TABLE",
    "STACK_POINTER_REFERENCE",
    "RUNTIME_THREAD_INSPECT",
})
FORBIDDEN_STATIC_BASES = frozenset({
    "STATIC_ONLY",
    "STATIC_CANDIDATE",
    "DWARF_GLOBAL",
    "DWARF_TYPE",
    "DWARF_SUBPROGRAM",
})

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
_STATIC_CACHE: "OrderedDict[Tuple[str, int, int, int, int, str], Dict[str, Any]]" = OrderedDict()
_STATIC_CACHE_MAX = 16


class FocusSelectionError(ValueError):
    """Raised when a focus_selection payload is malformed, stale, forged, or mismatched."""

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


def _pool_base_token(expr: str) -> str:
    return expr.lstrip("*&").split("->")[0].split(".")[0].split("[")[0].strip()


class PreflightSessionRegistry:
    """Server-side bounded registry binding preflight tokens to verified runtime observations.

    Prevents a client from forging ``evidence_basis`` or ``selection_origin`` strings to fabricate
    a runtime-confirmed selection without an actual server-side X-Ray / Pool / Owner / Thread read.
    """

    MAX_SESSIONS = 64
    TTL_S = 1800.0

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._sessions: "OrderedDict[str, Dict[str, Any]]" = OrderedDict()

    def _prune_locked(self) -> None:
        now = time.time()
        expired = [k for k, v in self._sessions.items() if (now - float(v.get("updated_at") or 0.0)) > self.TTL_S]
        for k in expired:
            self._sessions.pop(k, None)
        while len(self._sessions) > self.MAX_SESSIONS:
            self._sessions.popitem(last=False)

    def record_observation(
        self,
        *,
        token: Optional[str] = None,
        pid: int,
        process_identity: Dict[str, Any],
        build_id: str,
        expressions: Iterable[str] = (),
        tids: Iterable[int] = (),
    ) -> str:
        with self._lock:
            self._prune_locked()
            tok = str(token or "").strip()
            rec = self._sessions.get(tok) if tok else None
            if rec is None or int(rec.get("pid") or 0) != int(pid) or str(rec.get("build_id") or "") != str(build_id or "").lower():
                tok = secrets.token_urlsafe(18)
                rec = {
                    "token": tok,
                    "pid": int(pid),
                    "process_identity": dict(process_identity or {}),
                    "build_id": str(build_id or "").lower(),
                    "expressions": set(),
                    "pool_bases": set(),
                    "tids": set(),
                    "created_at": time.time(),
                    "updated_at": time.time(),
                }
            for e in expressions:
                ne = _normalize_expr(e)
                if ne:
                    rec["expressions"].add(ne)
                    base = _pool_base_token(ne)
                    if base:
                        rec["pool_bases"].add(base)
            for t in tids:
                try:
                    ti = int(t)
                    if ti > 0:
                        rec["tids"].add(ti)
                except (TypeError, ValueError):
                    pass
            rec["updated_at"] = time.time()
            self._sessions[tok] = rec
            self._sessions.move_to_end(tok)
            self._prune_locked()
            return tok

    def verify_selection(self, focus: Dict[str, Any]) -> Tuple[bool, Optional[str]]:
        """Verify that a focus_selection referencing a preflight_token matches server-observed runtime items."""
        tok = str(focus.get("preflight_token") or "").strip()
        if not tok:
            return False, "MISSING_PREFLIGHT_TOKEN: focus_selection lacks a server-issued preflight_token"
        with self._lock:
            self._prune_locked()
            rec = self._sessions.get(tok)
            if rec is None:
                return False, "INVALID_PREFLIGHT_TOKEN: unknown or expired server preflight_token"
            sel_pid = (focus.get("target") or {}).get("pid")
            if sel_pid is not None and int(sel_pid) != int(rec["pid"]):
                return False, f"PREFLIGHT_TOKEN_PID_MISMATCH: token bound to PID {rec['pid']}, got {sel_pid}"
            sel_bid = str((focus.get("debug_image") or {}).get("build_id") or "").strip().lower()
            if rec["build_id"] and sel_bid and sel_bid != rec["build_id"]:
                return False, f"PREFLIGHT_TOKEN_BUILD_ID_MISMATCH: token bound to {rec['build_id']}, got {sel_bid}"
            for b in focus.get("buffers") or []:
                expr = str(b.get("expression") or "").strip()
                base = _pool_base_token(expr)
                if expr not in rec["expressions"] and base not in rec["pool_bases"]:
                    return (
                        False,
                        f"UNOBSERVED_BUFFER_SELECTION: expression '{expr}' was not observed in server preflight token",
                    )
            for t in focus.get("threads") or []:
                tid = int(t.get("tid") or 0)
                if tid not in rec["tids"]:
                    return (
                        False,
                        f"UNOBSERVED_THREAD_SELECTION: TID {tid} was not observed in server preflight token",
                    )
            return True, None


def normalize_and_validate_focus_selection(raw: Any) -> Dict[str, Any]:
    """Validate and normalize a versioned focus_selection object.

    Strictly rejects:
    - STATIC_CANDIDATE and STATIC_ONLY buffer or thread selections
    - Raw hex addresses as selection authority
    - Unknown selection_origin or evidence_basis values
    - Inconsistent target.pid vs target.process_identity.pid
    - Inconsistent pool_expression / slot_index vs expression
    - Tampered selection_digest
    """
    if not isinstance(raw, dict):
        raise FocusSelectionError("INVALID_FOCUS_SELECTION", "focus_selection must be a JSON object")

    schema_version = str(raw.get("schema_version") or FOCUS_SELECTION_SCHEMA_VERSION).strip()
    if schema_version != FOCUS_SELECTION_SCHEMA_VERSION:
        raise FocusSelectionError(
            "UNSUPPORTED_FOCUS_SCHEMA",
            f"Unsupported focus_selection schema_version '{schema_version}' (expected '{FOCUS_SELECTION_SCHEMA_VERSION}')",
        )

    selection_origin = str(raw.get("selection_origin") or "web_ui_preflight").strip()
    if selection_origin not in ALLOWED_SELECTION_ORIGINS:
        raise FocusSelectionError(
            "INVALID_SELECTION_ORIGIN",
            f"Unsupported selection_origin '{selection_origin}' (allowed: {sorted(ALLOWED_SELECTION_ORIGINS)})",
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

    pi_pid = process_identity.get("pid")
    if pi_pid is not None:
        if isinstance(pi_pid, bool) or not str(pi_pid).strip().isdigit() or int(str(pi_pid).strip()) <= 1:
            raise FocusSelectionError("INVALID_FOCUS_SELECTION", "focus_selection.target.process_identity.pid must be an integer > 1")
        pi_pid = int(str(pi_pid).strip())
        process_identity["pid"] = pi_pid

    if target_pid is not None and pi_pid is not None and target_pid != pi_pid:
        raise FocusSelectionError(
            "TARGET_PID_MISMATCH",
            f"Inconsistent PID in focus_selection: target.pid={target_pid} != target.process_identity.pid={pi_pid}",
        )
    if target_pid is None and pi_pid is not None:
        target_pid = pi_pid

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
        if pool_expr:
            if _pool_base_token(pool_expr) != _pool_base_token(expr):
                raise FocusSelectionError(
                    "INCONSISTENT_POOL_EXPRESSION",
                    f"buffers[{idx}] pool_expression '{pool_expr}' does not match expression '{expr}'",
                )
        if slot_index is not None:
            if f"[{slot_index}]" not in expr:
                raise FocusSelectionError(
                    "INCONSISTENT_SLOT_INDEX",
                    f"buffers[{idx}] slot_index {slot_index} is inconsistent with expression '{expr}'",
                )
        addr_ref = str(item.get("runtime_address_ref") or "").strip() or None
        origin = str(item.get("origin") or "RUNTIME_POOL_SCAN").strip()
        basis = str(item.get("evidence_basis") or "RUNTIME_XRAY").strip().upper()
        if basis in FORBIDDEN_STATIC_BASES or origin.upper() in FORBIDDEN_STATIC_BASES:
            raise FocusSelectionError(
                "STATIC_CANDIDATE_NOT_ALLOWED",
                f"buffers[{idx}] ('{expr}') has static-only basis/origin ('{basis}'/'{origin}') and cannot be selected as a confirmed runtime buffer",
            )
        if basis not in ALLOWED_BUFFER_BASES:
            raise FocusSelectionError(
                "INVALID_EVIDENCE_BASIS",
                f"buffers[{idx}] has unsupported evidence_basis '{basis}' (allowed: {sorted(ALLOWED_BUFFER_BASES)})",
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
        origin = str(item.get("origin") or "RUNTIME_THREAD_LIST").strip()
        basis = str(item.get("evidence_basis") or "RUNTIME_THREAD_INSPECT").strip().upper()
        if basis in FORBIDDEN_STATIC_BASES or origin.upper() in FORBIDDEN_STATIC_BASES:
            raise FocusSelectionError(
                "STATIC_TID_NOT_ALLOWED",
                f"threads[{idx}] (tid={tid}) cannot use static-only basis/origin ('{basis}'/'{origin}')",
            )
        if basis not in ALLOWED_THREAD_BASES:
            raise FocusSelectionError(
                "INVALID_EVIDENCE_BASIS",
                f"threads[{idx}] has unsupported evidence_basis '{basis}' (allowed: {sorted(ALLOWED_THREAD_BASES)})",
            )
        if tid in seen_tids:
            continue
        seen_tids.add(tid)
        t_entry: Dict[str, Any] = {
            "tid": tid,
            "origin": origin,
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
        bs = str(b).strip().upper()
        if bs in FORBIDDEN_STATIC_BASES:
            raise FocusSelectionError("STATIC_CANDIDATE_NOT_ALLOWED", f"evidence_basis cannot contain '{bs}'")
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
        "selection_origin": selection_origin,
        "evidence_basis": basis_set,
    }
    pf_tok = str(raw.get("preflight_token") or "").strip()
    if pf_tok:
        normalized["preflight_token"] = pf_tok

    expected_digest = compute_focus_digest(normalized)
    supplied_digest = str(raw.get("selection_digest") or "").strip().lower()
    if supplied_digest and supplied_digest != expected_digest:
        raise FocusSelectionError(
            "FOCUS_DIGEST_MISMATCH",
            "focus_selection.selection_digest does not match canonical selection contents",
        )
    normalized["selection_digest"] = expected_digest
    return normalized


def _read_live_process_identity(adapter: Any, pid: int, *, force: bool = False) -> Dict[str, Any]:
    """Read live process identity tuple via adapter (Local or Remote SSH) without mutating target."""
    ident: Dict[str, Any] = {"pid": int(pid)}
    is_remote = bool(hasattr(adapter, "is_remote") and adapter.is_remote())
    if hasattr(adapter, "get_process_identity"):
        try:
            if force:
                try:
                    pi = adapter.get_process_identity(int(pid), force=True)
                except TypeError:
                    pi = adapter.get_process_identity(int(pid))
            else:
                pi = adapter.get_process_identity(int(pid))
            if pi is not None:
                if isinstance(pi, (str, bytes, int, float, bool, list, tuple, set)):
                    ident["_identity_error"] = "malformed_identity_response"
                    return ident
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
                        "start_time": getattr(pi, "start_time", None),
                        "exe_path": getattr(pi, "exe_path", None),
                        "executable": getattr(pi, "executable", None),
                        "process_name": getattr(pi, "process_name", None),
                        "build_id": getattr(pi, "build_id", None),
                        "exe_build_id": getattr(pi, "exe_build_id", None),
                        "arch": getattr(pi, "arch", None),
                        "architecture": getattr(pi, "architecture", None),
                    }
                if d.get("process_start_time") is None and d.get("start_time") is not None:
                    d["process_start_time"] = d["start_time"]
                if d.get("executable") is None and d.get("exe_path") is not None:
                    d["executable"] = d["exe_path"]
                if d.get("build_id") is None and d.get("exe_build_id") is not None:
                    d["build_id"] = d["exe_build_id"]
                if d.get("architecture") is None and d.get("arch") is not None:
                    d["architecture"] = d["arch"]
                for k in (
                    "host_identity", "boot_id", "pid", "process_start_time",
                    "executable", "executable_identity", "process_name", "build_id", "architecture",
                    "elf_class", "endianness",
                ):
                    if d.get(k) not in (None, ""):
                        ident[k] = d[k]
        except Exception as exc:
            ident["_identity_error"] = f"{type(exc).__name__}"

    if "process_start_time" not in ident and hasattr(adapter, "read_target_file"):
        try:
            raw_stat = adapter.read_target_file(int(pid), f"/proc/{int(pid)}/stat", 4096)
            if isinstance(raw_stat, bytes):
                raw_stat = raw_stat.decode("utf-8", errors="replace")
            if isinstance(raw_stat, str) and ")" in raw_stat:
                fields = raw_stat.rsplit(")", 1)[1].split()
                if len(fields) > 19 and fields[19].isdigit():
                    ident["process_start_time"] = int(fields[19])
        except Exception:
            pass

    if not is_remote:
        if "process_start_time" not in ident:
            try:
                from .trust_store import resolve_process_start_time
                st_val = resolve_process_start_time(int(pid))
                if st_val is not None:
                    ident["process_start_time"] = int(st_val)
            except Exception:
                pass
        if "boot_id" not in ident:
            try:
                from .trust_store import resolve_current_boot_id
                ident["boot_id"] = resolve_current_boot_id()
            except Exception:
                pass
        if "host_identity" not in ident:
            try:
                from .trust_store import resolve_machine_id
                ident["host_identity"] = resolve_machine_id()
            except Exception:
                pass
        if "process_name" not in ident:
            try:
                with open(f"/proc/{int(pid)}/comm", "r", encoding="utf-8", errors="replace") as cf:
                    cm = cf.read().strip()
                if cm:
                    ident["process_name"] = cm
            except OSError:
                pass
        if "executable" not in ident:
            try:
                ident["executable"] = os.path.realpath(f"/proc/{int(pid)}/exe")
            except OSError:
                pass
    else:
        if "host_identity" not in ident and hasattr(adapter, "target_host"):
            try:
                ident["host_identity"] = str(adapter.target_host())
            except Exception:
                pass

    return ident




_HEX_BUILD_ID_RE = re.compile(r"^[0-9a-f]{8,128}$")
CANONICAL_TARGET_IDENTITY_SCHEMA_VERSION = "1.0"


def _norm_build_id(val: Any) -> Optional[str]:
    if val is None or isinstance(val, bool):
        return None
    if not isinstance(val, (str, bytes)):
        return None
    if isinstance(val, bytes):
        val = val.decode("utf-8", errors="replace")
    s = val.strip().lower()
    return s if s else None


def _parse_positive_int(val: Any) -> Optional[int]:
    if val is None or isinstance(val, bool):
        return None
    if isinstance(val, int):
        return val if val > 0 else None
    if isinstance(val, str):
        s = val.strip()
        if s.isdigit():
            v = int(s)
            return v if v > 0 else None
    return None


def _norm_start_time(val: Any) -> Tuple[Optional[str], bool]:
    """Return (normalized_digits_str_or_None, is_malformed)."""
    if val is None:
        return None, False
    if isinstance(val, bool):
        return None, True
    s = str(val).strip()
    if not s:
        return None, False
    if not s.isdigit() or int(s) <= 0:
        return s, True
    return s, False


def build_canonical_target_identity(
    *,
    pid: Optional[int] = None,
    host_identity: Optional[str] = None,
    boot_id: Optional[str] = None,
    process_start_time: Optional[str] = None,
    executable_path: Optional[str] = None,
    executable_identity: Optional[str] = None,
    live_build_id: Optional[str] = None,
    companion_build_id: Optional[str] = None,
    selection_build_id: Optional[str] = None,
    capture_epoch: Optional[Any] = None,
) -> Dict[str, Any]:
    """Build the single canonical target identity representation (10 mandatory fields).

    Explicitly separates ``live_build_id`` (actual running target executable Build ID),
    ``companion_build_id`` (companion ELF Build ID), and ``selection_build_id`` (Focus
    selection Build ID). For backward compatibility with existing receipt/ledger APIs that
    read ``build_id``, ``build_id`` ALWAYS represents ``live_build_id`` ONLY and is NEVER
    populated from ``companion_build_id`` or ``selection_build_id``. Missing fields remain ``None``.
    """
    eff_pid = _parse_positive_int(pid)
    eff_host = str(host_identity).strip() if isinstance(host_identity, str) and host_identity.strip() else None
    eff_boot = str(boot_id).strip() if isinstance(boot_id, str) and boot_id.strip() else None
    eff_start, start_bad = _norm_start_time(process_start_time)
    if start_bad:
        eff_start = None
    eff_live_bid = _norm_build_id(live_build_id)
    eff_comp_bid = _norm_build_id(companion_build_id)
    eff_sel_bid = _norm_build_id(selection_build_id)
    eff_exe_path = str(executable_path).strip() if isinstance(executable_path, str) and executable_path.strip() else None
    eff_exe = str(executable_identity).strip() if isinstance(executable_identity, str) and executable_identity.strip() else None
    eff_epoch: Optional[int] = None
    if capture_epoch is not None and not isinstance(capture_epoch, bool):
        try:
            eff_epoch = int(capture_epoch)
        except (ValueError, TypeError):
            eff_epoch = None

    proc_ident = (
        f"{eff_pid}:{eff_start}:{eff_boot}"
        if (eff_pid is not None and eff_start is not None and eff_boot is not None)
        else None
    )

    return {
        "schema_version": CANONICAL_TARGET_IDENTITY_SCHEMA_VERSION,
        "pid": eff_pid,
        "host_identity": eff_host,
        "boot_id": eff_boot,
        "process_start_time": eff_start,
        "executable_path": eff_exe_path,
        "executable_identity": eff_exe,
        "live_build_id": eff_live_bid,
        "companion_build_id": eff_comp_bid,
        "selection_build_id": eff_sel_bid,
        "capture_epoch": eff_epoch,
        # Compatibility projections (strictly live-target scoped; never substituted from companion ELF)
        "process_identity": proc_ident,
        "build_id": eff_live_bid,
    }


def migrate_target_identity(raw: Any) -> Optional[Dict[str, Any]]:
    """Versioned migration for persisted legacy target_identity dicts.

    Preserves existing legacy keys without fabricating missing fields or substituting
    companion ELF identity for an unavailable live target identity.
    """
    if not isinstance(raw, dict):
        return None
    if raw.get("schema_version") == CANONICAL_TARGET_IDENTITY_SCHEMA_VERSION and "live_build_id" in raw:
        return dict(raw)
    migrated = dict(raw)
    migrated.setdefault("schema_version", CANONICAL_TARGET_IDENTITY_SCHEMA_VERSION)
    if "live_build_id" not in migrated:
        # P0-1: Legacy records with only an ambiguous build_id MUST NOT be promoted to live_build_id.
        # Preserve the historical value under legacy_unverified_build_id while keeping live_build_id=None.
        migrated["live_build_id"] = None
        legacy_bid = _norm_build_id(migrated.get("build_id"))
        if legacy_bid is not None:
            migrated["legacy_unverified_build_id"] = legacy_bid
        migrated["legacy_identity_migrated"] = True
    migrated.setdefault("companion_build_id", None)
    migrated.setdefault("selection_build_id", None)
    if "executable_path" not in migrated:
        exe_raw = migrated.get("executable")
        if not exe_raw and isinstance(migrated.get("executable_identity"), str):
            exe_raw = migrated["executable_identity"].split(":")[0] or None
        migrated["executable_path"] = exe_raw if isinstance(exe_raw, str) and exe_raw.strip() else None
    return migrated


def verify_focus_target_identity(
    adapter: Any,
    pid: Any,
    focus_selection: Optional[Dict[str, Any]],
    companion_elf: Optional[str] = None,
    *,
    live_identity: Optional[Dict[str, Any]] = None,
    companion_build_id: Optional[str] = None,
    capture_epoch: Optional[Any] = None,
    force_live: bool = True,
) -> Tuple[bool, Optional[str], Dict[str, Any]]:
    """Total, fail-closed target identity verification for authoritative Focus capture.

    Never raises on malformed inputs, missing fields, adapter errors, or process termination.
    Requires ALL mandatory fields to be present, well-formed, and consistent:
      1. PID
      2. host_identity
      3. boot_id
      4. process_start_time (positive integer jiffies)
      5. live_build_id (actual running target executable Build ID — NEVER substituted from companion ELF)
      6. companion_build_id (companion ELF Build ID)

    Returns (ok, rejection_reason, canonical_identity_snapshot).
    """
    try:
        fs = focus_selection if isinstance(focus_selection, dict) else {}
        fs_target = fs.get("target") if isinstance(fs.get("target"), dict) else {}
        fs_pi = fs_target.get("process_identity") if isinstance(fs_target.get("process_identity"), dict) else {}
        fs_dbg = fs.get("debug_image") if isinstance(fs.get("debug_image"), dict) else {}

        sess_pid = _parse_positive_int(pid)
        if sess_pid is None or sess_pid <= 1:
            snap = build_canonical_target_identity(capture_epoch=capture_epoch)
            return False, "invalid_session_pid", snap

        # Query fresh live identity from adapter unless explicitly provided
        live_pi: Dict[str, Any] = {}
        adapter_err: Optional[str] = None
        if isinstance(live_identity, dict):
            live_pi = dict(live_identity)
        elif adapter is not None:
            try:
                live_pi = _read_live_process_identity(adapter, sess_pid, force=force_live)
                if not isinstance(live_pi, dict):
                    live_pi = {}
                    adapter_err = "malformed_adapter_identity_response"
            except Exception as exc:
                live_pi = {}
                adapter_err = f"adapter_identity_error:{type(exc).__name__}"

        # Resolve companion ELF Build ID independently (never substituted into live_build_id)
        comp_bid_raw = companion_build_id
        if comp_bid_raw is None and companion_elf and isinstance(companion_elf, str) and os.path.exists(companion_elf):
            try:
                from .target_adapter import inspect_elf
                c_info = inspect_elf(companion_elf)
                comp_bid_raw = getattr(c_info, "build_id", None)
            except Exception:
                comp_bid_raw = None

        live_pid_raw = live_pi.get("pid")
        live_pid = _parse_positive_int(live_pid_raw)
        sel_pid_raw = fs_target.get("pid") if fs_target.get("pid") is not None else fs_pi.get("pid")
        sel_pid = _parse_positive_int(sel_pid_raw)

        sel_host = str(fs_pi.get("host_identity")).strip() if isinstance(fs_pi.get("host_identity"), str) else ""
        live_host_raw = live_pi.get("host_identity") or live_pi.get("host")
        live_host = str(live_host_raw).strip() if isinstance(live_host_raw, str) else ""

        sel_boot = str(fs_pi.get("boot_id")).strip() if isinstance(fs_pi.get("boot_id"), str) else ""
        live_boot = str(live_pi.get("boot_id")).strip() if isinstance(live_pi.get("boot_id"), str) else ""

        sel_start, sel_start_bad = _norm_start_time(fs_pi.get("process_start_time"))
        live_start_raw = (
            live_pi.get("process_start_time")
            if live_pi.get("process_start_time") is not None
            else live_pi.get("start_time")
        )
        live_start, live_start_bad = _norm_start_time(live_start_raw)

        sel_bid = _norm_build_id(fs_dbg.get("build_id") or fs_target.get("build_id"))
        live_bid = _norm_build_id(live_pi.get("build_id") or live_pi.get("exe_build_id"))
        comp_bid = _norm_build_id(comp_bid_raw)
        live_exe_path = live_pi.get("executable")
        live_exe_id = live_pi.get("executable_identity") or live_exe_path

        snapshot = build_canonical_target_identity(
            pid=live_pid if live_pid is not None else sess_pid,
            host_identity=live_host or None,
            boot_id=live_boot or None,
            process_start_time=live_start if not live_start_bad else None,
            executable_path=live_exe_path if isinstance(live_exe_path, str) else None,
            executable_identity=live_exe_id if isinstance(live_exe_id, str) else None,
            live_build_id=live_bid if (live_bid and _HEX_BUILD_ID_RE.match(live_bid)) else None,
            companion_build_id=comp_bid if (comp_bid and _HEX_BUILD_ID_RE.match(comp_bid)) else None,
            selection_build_id=sel_bid if (sel_bid and _HEX_BUILD_ID_RE.match(sel_bid)) else None,
            capture_epoch=capture_epoch,
        )

        if adapter_err is None and live_pi.get("_identity_error"):
            adapter_err = f"adapter_identity_error:{live_pi['_identity_error']}"
        if adapter_err is not None:
            return False, adapter_err, snapshot

        # 1. PID checks (reject booleans, non-numeric strings, mismatches)
        if sel_pid_raw is None:
            return False, "missing_selection_pid", snapshot
        if sel_pid is None or sel_pid <= 1:
            return False, f"malformed_selection_pid:{sel_pid_raw!r}", snapshot
        if sel_pid != sess_pid:
            return False, f"target_pid_mismatch:selection={sel_pid}:session={sess_pid}", snapshot
        if live_pid_raw is None:
            return False, "missing_live_pid", snapshot
        if live_pid is None or live_pid <= 1:
            return False, f"malformed_live_pid:{live_pid_raw!r}", snapshot
        if live_pid != sess_pid:
            return False, f"live_pid_mismatch:live={live_pid}:session={sess_pid}", snapshot

        # 2. Host identity
        if not sel_host:
            return False, "missing_selection_host_identity", snapshot
        if not live_host:
            return False, "missing_live_host_identity", snapshot
        if sel_host != live_host:
            return False, f"host_identity_mismatch:selection={sel_host}:live={live_host}", snapshot

        # 3. Boot ID
        if not sel_boot:
            return False, "missing_selection_boot_id", snapshot
        if not live_boot:
            return False, "missing_live_boot_id", snapshot
        if sel_boot != live_boot:
            return False, f"boot_id_mismatch:selection={sel_boot}:live={live_boot}", snapshot

        # 4. Process start time
        if sel_start_bad:
            return False, f"malformed_selection_process_start_time:{sel_start!r}", snapshot
        if not sel_start:
            return False, "missing_selection_process_start_time", snapshot
        if live_start_bad:
            return False, f"malformed_live_process_start_time:{live_start!r}", snapshot
        if not live_start:
            return False, "missing_live_process_start_time", snapshot
        if sel_start != live_start:
            return False, f"process_start_time_mismatch:selection={sel_start}:live={live_start}", snapshot

        # 5. Live target executable Build ID (NEVER substituted from companion ELF)
        if not live_bid:
            return False, "missing_live_target_build_id", snapshot
        if not _HEX_BUILD_ID_RE.match(live_bid):
            return False, f"malformed_live_target_build_id:{live_bid}", snapshot

        # 6. Selection Build ID & Companion ELF Build ID
        if not sel_bid:
            return False, "missing_selection_build_id", snapshot
        if not _HEX_BUILD_ID_RE.match(sel_bid):
            return False, f"malformed_selection_build_id:{sel_bid}", snapshot
        if not comp_bid:
            return False, "missing_companion_elf_build_id", snapshot
        if not _HEX_BUILD_ID_RE.match(comp_bid):
            return False, f"malformed_companion_elf_build_id:{comp_bid}", snapshot

        if sel_bid != live_bid:
            return False, f"build_id_mismatch:selection={sel_bid}:live={live_bid}", snapshot
        if comp_bid != live_bid:
            return False, f"build_id_mismatch:companion={comp_bid}:live={live_bid}", snapshot

        return True, None, snapshot
    except Exception as exc:
        return False, f"identity_verification_exception:{type(exc).__name__}", build_canonical_target_identity(
            capture_epoch=capture_epoch
        )


def list_live_process_tids(adapter: Any, pid: int) -> Tuple[Optional[Set[int]], Optional[str]]:
    """Return the set of live TIDs belonging to ``pid`` through the target adapter."""
    tids: Set[int] = set()
    if hasattr(adapter, "get_threads"):
        try:
            rows = adapter.get_threads(int(pid)) or []
            for r in rows:
                t = r.get("tid") if isinstance(r, dict) else getattr(r, "tid", None)
                if t is not None and str(t).isdigit():
                    tids.add(int(t))
            if tids:
                return tids, None
        except Exception:
            pass
    if hasattr(adapter, "read_thread_samples"):
        try:
            samples = adapter.read_thread_samples(int(pid)) or []
            for s in samples:
                t = s.get("tid") if isinstance(s, dict) else getattr(s, "tid", None)
                if t is not None and str(t).isdigit():
                    tids.add(int(t))
            if tids:
                return tids, None
        except Exception:
            pass
    is_remote = bool(hasattr(adapter, "is_remote") and adapter.is_remote())
    if not is_remote:
        task_dir = f"/proc/{int(pid)}/task"
        if os.path.isdir(task_dir):
            try:
                for ent in os.listdir(task_dir):
                    if ent.isdigit():
                        tids.add(int(ent))
                return tids, None
            except OSError as exc:
                return None, f"Cannot enumerate {task_dir}: {exc}"
        return None, f"Process task directory missing: {task_dir}"
    return None, "Unable to enumerate live TIDs on remote target"


def validate_live_tids(adapter: Any, pid: int, tids: Iterable[int]) -> Tuple[List[int], List[int], Optional[str]]:
    """Validate that every requested TID belongs to live process ``pid``."""
    requested = [int(t) for t in tids]
    if not requested:
        return [], [], None
    live_set, err = list_live_process_tids(adapter, pid)
    if live_set is None:
        return [], requested, err or "Live TID enumeration unavailable"
    valid = [t for t in requested if t in live_set]
    invalid = [t for t in requested if t not in live_set]
    return valid, invalid, None


def _is_shared_library_name(path: str) -> bool:
    base = os.path.basename(path or "")
    return ".so" in base


def _extract_target_binary_metadata(
    adapter: Any,
    pid: int,
    companion_elf: str,
    proc_identity: Dict[str, Any],
) -> Dict[str, Any]:
    """Inspect target executable and exact matching loaded module metadata (Build ID, arch, class, endianness, load_bias)."""
    is_remote = bool(hasattr(adapter, "is_remote") and adapter.is_remote())
    exe_build_id: Optional[str] = (str(proc_identity.get("build_id") or "").strip().lower() or None)
    exe_arch: Optional[str] = (str(proc_identity.get("architecture") or "").strip() or None)
    exe_class: Optional[str] = (str(proc_identity.get("elf_class") or "").strip() or None)
    exe_endian: Optional[str] = (str(proc_identity.get("endianness") or "").strip() or None)
    exe_path_real: str = str(proc_identity.get("executable") or "")
    module_build_ids: Dict[str, str] = {}
    matched_module_path: str = ""
    matched_module_bid: Optional[str] = None
    load_bias: Optional[int] = None
    companion_is_shlib = _is_shared_library_name(companion_elf)
    companion_base = os.path.basename(companion_elf)

    if not is_remote:
        exe_link = f"/proc/{int(pid)}/exe"
        if os.path.exists(exe_link):
            try:
                t_ident = inspect_elf(exe_link)
                exe_build_id = (t_ident.build_id or "").strip().lower() or exe_build_id
                exe_arch = getattr(t_ident, "architecture", "") or exe_arch
                exe_class = getattr(t_ident, "elf_class", "") or exe_class
                exe_endian = getattr(t_ident, "endianness", "") or exe_endian
                exe_path_real = os.path.realpath(exe_link)
                if exe_build_id:
                    module_build_ids[exe_path_real] = exe_build_id
            except Exception:
                pass
    else:
        if hasattr(adapter, "get_target_binary_identity"):
            try:
                t_ident = adapter.get_target_binary_identity(int(pid))
                if t_ident is not None:
                    exe_build_id = (getattr(t_ident, "build_id", None) or "").strip().lower() or exe_build_id
                    exe_arch = getattr(t_ident, "architecture", None) or getattr(t_ident, "arch", None) or exe_arch
                    exe_class = getattr(t_ident, "elf_class", None) or exe_class
                    exe_endian = getattr(t_ident, "endianness", None) or exe_endian
            except Exception:
                pass

    if hasattr(adapter, "get_proc_maps"):
        try:
            maps = adapter.get_proc_maps(int(pid)) or []
            seen_mods: Set[str] = set()
            for m in maps:
                m_path = getattr(m, "pathname", None) or (m.get("pathname") if isinstance(m, dict) else None) or ""
                m_start = getattr(m, "start", None) if not isinstance(m, dict) else m.get("start")
                m_off = getattr(m, "offset", 0) if not isinstance(m, dict) else m.get("offset", 0)
                if not m_path or m_path.startswith("["):
                    continue
                if load_bias is None and exe_path_real and (m_path == exe_path_real or (not is_remote and os.path.realpath(m_path) == exe_path_real)) and m_start is not None:
                    load_bias = int(m_start) - int(m_off or 0)
                if m_path in seen_mods:
                    continue
                seen_mods.add(m_path)
                # Exact shared-library module association check
                if companion_is_shlib and os.path.basename(m_path) == companion_base:
                    if not is_remote and os.path.isfile(m_path):
                        try:
                            mi = inspect_elf(m_path)
                            mbid = (mi.build_id or "").strip().lower()
                            if mbid:
                                module_build_ids[m_path] = mbid
                                matched_module_path = m_path
                                matched_module_bid = mbid
                        except Exception:
                            pass
                    elif is_remote:
                        matched_module_path = m_path
        except Exception:
            pass

    return {
        "exe_build_id": exe_build_id,
        "exe_arch": exe_arch,
        "exe_class": exe_class,
        "exe_endian": exe_endian,
        "exe_path": exe_path_real,
        "companion_is_shlib": companion_is_shlib,
        "matched_module_path": matched_module_path,
        "matched_module_bid": matched_module_bid,
        "module_build_ids": module_build_ids,
        "load_bias": load_bias,
    }


def validate_companion_elf_binding(
    adapter: Any,
    pid: int,
    companion_elf: str,
) -> Dict[str, Any]:
    """Fail-closed verification of companion ELF against the live target process.

    Returns explicit ``verification_status`` in {``VERIFIED``, ``UNVERIFIED``, ``MISMATCHED``}
    with machine-readable ``reasons``:
    - Exact module association (main executable OR exact matching loaded shared library).
    - Architecture, ELF class, and endianness compatibility.
    - GNU Build ID strict equality (architecture-only match is NEVER sufficient).
    - Full process identity availability (``process_start_time`` must be present for ``VERIFIED``).
    """
    if not companion_elf or not os.path.isfile(companion_elf):
        return {
            "valid": False,
            "verification_status": VERIFICATION_UNVERIFIED,
            "error_code": "MISSING_COMPANION_ELF",
            "reasons": ["MISSING_COMPANION_ELF"],
            "error": f"Companion ELF not found on host: {companion_elf}",
        }
    try:
        elf_ident = inspect_elf(companion_elf)
    except (ELFInspectionError, OSError, ValueError) as exc:
        return {
            "valid": False,
            "verification_status": VERIFICATION_MISMATCHED,
            "error_code": "MALFORMED_ELF",
            "reasons": ["MALFORMED_ELF"],
            "error": f"Failed to inspect companion ELF: {exc}",
        }

    if hasattr(adapter, "check_liveness"):
        try:
            if not adapter.check_liveness(int(pid)):
                return {
                    "valid": False,
                    "verification_status": VERIFICATION_UNVERIFIED,
                    "error_code": "TARGET_NOT_FOUND",
                    "reasons": ["TARGET_NOT_FOUND"],
                    "error": f"Target PID {pid} is not running or not accessible",
                }
        except Exception as exc:
            return {
                "valid": False,
                "verification_status": VERIFICATION_UNVERIFIED,
                "error_code": "TARGET_UNREADABLE",
                "reasons": ["TARGET_UNREADABLE"],
                "error": f"Cannot verify liveness of PID {pid}: {exc}",
            }

    proc_identity = _read_live_process_identity(adapter, int(pid))
    meta = _extract_target_binary_metadata(adapter, int(pid), companion_elf, proc_identity)

    elf_bid = (elf_ident.build_id or "").strip().lower()
    elf_arch = (getattr(elf_ident, "architecture", "") or "").strip()
    elf_class = (getattr(elf_ident, "elf_class", "") or "").strip()
    elf_endian = (getattr(elf_ident, "endianness", "") or "").strip()

    elf_summary = {
        "companion_elf": companion_elf,
        "arch": elf_arch,
        "elf_class": elf_class,
        "endianness": elf_endian,
        "abi": getattr(elf_ident, "os_abi", None) or "SYSV",
        "build_id": elf_bid,
        "has_dwarf": bool(getattr(elf_ident, "has_debug_info", False)),
        "is_stripped": bool(elf_ident.is_stripped),
    }

    # 1. Check architecture, ELF class, endianness
    if meta["exe_arch"] and elf_arch and meta["exe_arch"].lower() != elf_arch.lower():
        return {
            "valid": False,
            "verification_status": VERIFICATION_MISMATCHED,
            "error_code": "ARCHITECTURE_MISMATCH",
            "reasons": ["ARCHITECTURE_MISMATCH"],
            "error": f"Architecture mismatch: companion ELF is '{elf_arch}', target process is '{meta['exe_arch']}'",
            "process_identity": proc_identity,
            "elf_identity": elf_summary,
        }
    if meta["exe_class"] and elf_class and meta["exe_class"].lower() != elf_class.lower():
        return {
            "valid": False,
            "verification_status": VERIFICATION_MISMATCHED,
            "error_code": "ELF_CLASS_MISMATCH",
            "reasons": ["ELF_CLASS_MISMATCH"],
            "error": f"ELF class mismatch: companion ELF is '{elf_class}', target is '{meta['exe_class']}'",
            "process_identity": proc_identity,
            "elf_identity": elf_summary,
        }
    if meta["exe_endian"] and elf_endian and meta["exe_endian"].lower() != elf_endian.lower():
        return {
            "valid": False,
            "verification_status": VERIFICATION_MISMATCHED,
            "error_code": "ENDIANNESS_MISMATCH",
            "reasons": ["ENDIANNESS_MISMATCH"],
            "error": f"Endianness mismatch: companion ELF is '{elf_endian}', target is '{meta['exe_endian']}'",
            "process_identity": proc_identity,
            "elf_identity": elf_summary,
        }

    # 2. Exact module association and GNU Build ID verification (fail-closed)
    expected_bid: Optional[str] = None
    matched_module: str = ""
    if meta["companion_is_shlib"]:
        if not meta["matched_module_path"]:
            return {
                "valid": False,
                "verification_status": VERIFICATION_MISMATCHED,
                "error_code": "MODULE_NOT_LOADED",
                "reasons": ["MODULE_NOT_LOADED"],
                "error": f"Shared-library companion '{os.path.basename(companion_elf)}' is not loaded in PID {pid}",
                "process_identity": proc_identity,
                "elf_identity": elf_summary,
            }
        matched_module = meta["matched_module_path"]
        expected_bid = meta["matched_module_bid"]
    else:
        matched_module = meta["exe_path"]
        expected_bid = meta["exe_build_id"]

    if not expected_bid:
        return {
            "valid": False,
            "verification_status": VERIFICATION_UNVERIFIED,
            "error_code": "TARGET_BUILD_ID_UNAVAILABLE",
            "reasons": ["TARGET_BUILD_ID_UNAVAILABLE"],
            "error": (
                f"Cannot verify target GNU Build ID for PID {pid} ({matched_module or 'executable'}); "
                "refusing to treat unverified binary layout as VERIFIED"
            ),
            "process_identity": proc_identity,
            "elf_identity": elf_summary,
        }
    if not elf_bid:
        return {
            "valid": False,
            "verification_status": VERIFICATION_UNVERIFIED,
            "error_code": "COMPANION_BUILD_ID_MISSING",
            "reasons": ["COMPANION_BUILD_ID_MISSING"],
            "error": (
                f"Target has GNU Build ID '{expected_bid}', but companion ELF has no GNU Build ID; "
                "architecture-only compatibility is insufficient"
            ),
            "process_identity": proc_identity,
            "elf_identity": elf_summary,
            "target_build_id": expected_bid,
        }
    if elf_bid != expected_bid:
        return {
            "valid": False,
            "verification_status": VERIFICATION_MISMATCHED,
            "error_code": "BUILD_ID_MISMATCH",
            "reasons": ["BUILD_ID_MISMATCH"],
            "error": (
                f"GNU Build ID mismatch: companion ELF '{elf_bid}' does not match target '{expected_bid}' "
                f"for module '{matched_module or 'executable'}'. Architecture-only match is rejected."
            ),
            "process_identity": proc_identity,
            "elf_identity": elf_summary,
            "target_build_id": expected_bid,
        }

    # 3. Require process_start_time to prevent PID reuse race
    if proc_identity.get("process_start_time") is None:
        return {
            "valid": False,
            "verification_status": VERIFICATION_UNVERIFIED,
            "error_code": "PROCESS_START_TIME_UNAVAILABLE",
            "reasons": ["PROCESS_START_TIME_UNAVAILABLE"],
            "error": f"Process start time unavailable for PID {pid}; cannot bind against PID reuse",
            "process_identity": proc_identity,
            "elf_identity": elf_summary,
            "target_build_id": expected_bid,
        }

    return {
        "valid": True,
        "verification_status": VERIFICATION_VERIFIED,
        "reasons": ["BUILD_ID_EXACT_MATCH", "ARCH_MATCH", "PROCESS_IDENTITY_BOUND"],
        "process_identity": proc_identity,
        "elf_identity": elf_summary,
        "matched_module": matched_module,
        "module_build_ids": meta["module_build_ids"],
        "load_bias": meta["load_bias"],
    }


def revalidate_focus_selection_against_target(
    raw_focus: Dict[str, Any],
    *,
    adapter: Any,
    pid: int,
    debug_image: Optional[str] = None,
    preflight_registry: Optional[PreflightSessionRegistry] = None,
) -> Tuple[bool, Optional[str], Dict[str, Any]]:
    """Fail-closed revalidation of a focus_selection immediately before diagnosis.

    Checks:
    1. Schema, static-basis rejection, pool/slot consistency, PID consistency, digest integrity.
    2. Optional server-issued ``PreflightSessionRegistry`` provenance binding.
    3. Live target companion ELF binding (Build ID, module association, arch, process_start_time).
    4. Live process_identity continuity (PID, start_time, boot_id, host_identity).
    5. Live TID membership in ``pid`` (rejects exited or foreign TIDs).
    """
    try:
        focus = normalize_and_validate_focus_selection(raw_focus)
    except FocusSelectionError as exc:
        return False, f"{exc.code}: {exc.message}", {
            "verification_status": VERIFICATION_MISMATCHED,
            "error_code": exc.code,
            "error": exc.message,
        }

    if preflight_registry is not None and focus.get("preflight_token"):
        tok_ok, tok_err = preflight_registry.verify_selection(focus)
        if not tok_ok:
            return False, str(tok_err), {
                "verification_status": VERIFICATION_MISMATCHED,
                "error_code": "FORGED_OR_STALE_PREFLIGHT_PROVENANCE",
                "focus_digest": focus["selection_digest"],
            }

    sel_pid = focus["target"].get("pid")
    if sel_pid is not None and int(sel_pid) != int(pid):
        return (
            False,
            f"STALE_FOCUS_PID: focus_selection targets PID {sel_pid}, but diagnosis requested PID {pid}",
            {
                "verification_status": VERIFICATION_MISMATCHED,
                "error_code": "STALE_FOCUS_PID",
                "focus_digest": focus["selection_digest"],
            },
        )

    eff_elf = debug_image or focus["debug_image"].get("companion_elf") or ""
    binding = validate_companion_elf_binding(adapter, int(pid), eff_elf)
    if not binding.get("valid") or binding.get("verification_status") != VERIFICATION_VERIFIED:
        return (
            False,
            f"{binding.get('error_code', 'BINDING_UNVERIFIED')}: {binding.get('error', 'Target binding not VERIFIED')}",
            {
                "verification_status": binding.get("verification_status", VERIFICATION_UNVERIFIED),
                "error_code": binding.get("error_code", "BINDING_UNVERIFIED"),
                "reasons": binding.get("reasons") or [],
                "focus_digest": focus["selection_digest"],
            },
        )

    sel_bid = (focus["debug_image"].get("build_id") or "").strip().lower()
    live_bid = (binding.get("elf_identity") or {}).get("build_id") or ""
    if sel_bid and live_bid and sel_bid != live_bid:
        return (
            False,
            f"STALE_BUILD_ID: focus_selection Build ID '{sel_bid}' does not match live target Build ID '{live_bid}'",
            {
                "verification_status": VERIFICATION_MISMATCHED,
                "error_code": "STALE_BUILD_ID",
                "focus_digest": focus["selection_digest"],
            },
        )

    live_pi = binding.get("process_identity") or {}
    sel_pi = focus["target"].get("process_identity") or {}
    if sel_pi:
        sel_start = sel_pi.get("process_start_time")
        live_start = live_pi.get("process_start_time")
        if sel_start is not None and live_start is not None and int(sel_start) != int(live_start):
            return (
                False,
                f"STALE_PROCESS_IDENTITY: PID {pid} start_time changed ({sel_start} -> {live_start}); rejecting stale focus selection",
                {
                    "verification_status": VERIFICATION_MISMATCHED,
                    "error_code": "STALE_PROCESS_IDENTITY",
                    "focus_digest": focus["selection_digest"],
                },
            )
        sel_boot = sel_pi.get("boot_id")
        live_boot = live_pi.get("boot_id")
        if sel_boot and live_boot and str(sel_boot) != str(live_boot):
            return (
                False,
                f"STALE_PROCESS_IDENTITY: boot_id mismatch ({sel_boot} != {live_boot})",
                {
                    "verification_status": VERIFICATION_MISMATCHED,
                    "error_code": "STALE_PROCESS_IDENTITY",
                    "focus_digest": focus["selection_digest"],
                },
            )
        sel_host = sel_pi.get("host_identity")
        live_host = live_pi.get("host_identity")
        if sel_host and live_host and str(sel_host) != str(live_host):
            return (
                False,
                f"STALE_PROCESS_IDENTITY: host_identity mismatch ({sel_host} != {live_host})",
                {
                    "verification_status": VERIFICATION_MISMATCHED,
                    "error_code": "STALE_PROCESS_IDENTITY",
                    "focus_digest": focus["selection_digest"],
                },
            )

    # Validate selected TIDs still belong to the live target process
    sel_tids = [int(t["tid"]) for t in (focus.get("threads") or [])]
    if sel_tids:
        _valid_tids, invalid_tids, tid_err = validate_live_tids(adapter, int(pid), sel_tids)
        if tid_err:
            return (
                False,
                f"THREAD_VALIDATION_UNAVAILABLE: {tid_err}",
                {
                    "verification_status": VERIFICATION_UNVERIFIED,
                    "error_code": "THREAD_VALIDATION_UNAVAILABLE",
                    "focus_digest": focus["selection_digest"],
                },
            )
        if invalid_tids:
            return (
                False,
                f"STALE_OR_FOREIGN_TID: selected TID(s) {invalid_tids} do not belong to live PID {pid}",
                {
                    "verification_status": VERIFICATION_MISMATCHED,
                    "error_code": "STALE_OR_FOREIGN_TID",
                    "invalid_tids": invalid_tids,
                    "focus_digest": focus["selection_digest"],
                },
            )

    focus_with_binding = dict(focus)
    focus_with_binding["_binding_verification"] = {
        "verification_status": VERIFICATION_VERIFIED,
        "reasons": binding.get("reasons") or [],
        "matched_module": binding.get("matched_module") or "",
        "build_id": live_bid,
        "process_identity": live_pi,
    }
    return True, None, focus_with_binding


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

    Cache identity includes (realpath, st_dev, st_ino, st_mtime_ns, st_size, build_id/sha256)
    so replaced binaries never reuse stale manifests.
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

    t0 = time.monotonic()
    try:
        elf_ident = inspect_elf(real_path)
    except (ELFInspectionError, OSError, ValueError) as exc:
        return {
            "success": False,
            "error": {"code": "MALFORMED_ELF", "message": f"Malformed or unreadable ELF: {exc}"},
        }

    sha256 = compute_elf_sha256(real_path) or ""
    bid_key = (elf_ident.build_id or "").strip().lower() or sha256[:16]
    cache_key = (real_path, st.st_dev, st.st_ino, st.st_mtime_ns, st.st_size, bid_key)
    with _STATIC_CACHE_LOCK:
        cached = _STATIC_CACHE.get(cache_key)
        if cached is not None:
            _STATIC_CACHE.move_to_end(cache_key)
            return dict(cached)

    warnings: List[str] = []
    dwarf_available = bool(getattr(elf_ident, "has_debug_info", False))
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
        seen_types = set()
        for tname_key, dt_list in list(getattr(dwarf_idx, "types_by_name", {}).items()):
            if len(types_list) >= max_types:
                break
            if not dt_list:
                continue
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
            "arch": getattr(elf_ident, "architecture", ""),
            "elf_class": elf_ident.elf_class,
            "endianness": elf_ident.endianness,
            "abi": getattr(elf_ident, "os_abi", None) or "SYSV",
            "build_id": (elf_ident.build_id or "").strip().lower(),
            "build_id_source": getattr(elf_ident, "build_id_source", None) or ("gnu_build_id" if elf_ident.build_id else "absent"),
            "is_stripped": bool(elf_ident.is_stripped),
            "has_dwarf": dwarf_available,
            "file_size": st.st_size,
            "inode": st.st_ino,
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
    """Bounded asynchronous job manager for static companion ELF preflight analysis.

    Caps both stored jobs (``MAX_JOBS``) and active/pending worker queue depth (``MAX_PENDING_JOBS``),
    and deduplicates in-flight submissions for the same file identity.
    """

    MAX_JOBS = 32
    MAX_PENDING_JOBS = 8

    def __init__(self, max_workers: int = 2):
        self._lock = threading.Lock()
        self._jobs: "OrderedDict[str, Dict[str, Any]]" = OrderedDict()
        self._inflight_by_key: Dict[Tuple[str, int, int, int], str] = {}
        self._active_count = 0
        self._pool = ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="ds-preflight")

    def _file_dedup_key(self, path: str) -> Optional[Tuple[str, int, int, int]]:
        try:
            rp = os.path.realpath(path)
            st = os.stat(rp)
            return (rp, st.st_ino, st.st_mtime_ns, st.st_size)
        except OSError:
            return None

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

        dkey = self._file_dedup_key(companion_elf)
        with self._lock:
            if dkey is not None and dkey in self._inflight_by_key:
                existing_id = self._inflight_by_key[dkey]
                existing = self._jobs.get(existing_id)
                if existing is not None and existing.get("status") == "running":
                    return {"success": True, "job_id": existing_id, "status": "running", "deduplicated": True}
            if self._active_count >= self.MAX_PENDING_JOBS:
                return {
                    "success": False,
                    "error": {
                        "code": "PREFLIGHT_BUSY",
                        "message": f"At most {self.MAX_PENDING_JOBS} pending/running static preflight jobs allowed",
                    },
                }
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
            self._jobs[job_id] = rec
            if dkey is not None:
                self._inflight_by_key[dkey] = job_id
            self._active_count += 1
            while len(self._jobs) > self.MAX_JOBS:
                evicted_id, evicted = self._jobs.popitem(last=False)
                if evicted.get("status") == "running":
                    self._jobs[evicted_id] = evicted
                    break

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
            finally:
                with self._lock:
                    self._active_count = max(0, self._active_count - 1)
                    if dkey is not None and self._inflight_by_key.get(dkey) == job_id:
                        self._inflight_by_key.pop(dkey, None)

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


MAX_FOCUS_TIME_LIMIT_S = 3600.0

ALLOWED_FOCUS_BLOCK_KEYS = frozenset({
    "schema_version",
    "target",
    "debug_image",
    "buffers",
    "threads",
    "selection_origin",
    "mode",
    "evidence_basis",
    "preflight_token",
    "selection_digest",
    "generated_at",
})

ALLOWED_ROUTINE_TOP_LEVEL_KEYS = ALLOWED_FOCUS_BLOCK_KEYS | frozenset({
    "symptom",
    "time_limit_s",
    "focus",
    "focus_selection",
})


def validate_focus_time_limit(value: Any) -> float:
    """Validate time_limit_s as a finite positive number within supported limits."""
    import math
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise FocusSelectionError(
            "INVALID_TIME_LIMIT",
            f"time_limit_s must be a positive finite number <= {int(MAX_FOCUS_TIME_LIMIT_S)}s, got {value!r}",
        )
    fval = float(value)
    if not math.isfinite(fval) or fval <= 0.0 or fval > MAX_FOCUS_TIME_LIMIT_S:
        raise FocusSelectionError(
            "INVALID_TIME_LIMIT",
            f"time_limit_s must be a positive finite number in (0, {int(MAX_FOCUS_TIME_LIMIT_S)}], got {value!r}",
        )
    return fval


def _strip_yaml_comment(raw_line: str, line_no: int) -> str:
    """Strip inline YAML `#` comment only when outside single/double quotes; reject unclosed quotes."""
    in_single = False
    in_double = False
    escaped = False
    out_chars: List[str] = []
    i = 0
    n = len(raw_line)
    while i < n:
        ch = raw_line[i]
        if in_double:
            out_chars.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
        elif in_single:
            out_chars.append(ch)
            if ch == "'":
                if i + 1 < n and raw_line[i + 1] == "'":
                    out_chars.append("'")
                    i += 1
                else:
                    in_single = False
        else:
            if ch == '"':
                in_double = True
                out_chars.append(ch)
            elif ch == "'":
                in_single = True
                out_chars.append(ch)
            elif ch == "#" and (i == 0 or raw_line[i - 1].isspace()):
                break
            else:
                out_chars.append(ch)
        i += 1
    if in_single or in_double:
        raise FocusSelectionError(
            "INVALID_FOCUS_YAML",
            f"Malformed YAML at line {line_no}: unclosed quoted string",
        )
    return "".join(out_chars).rstrip()


def _split_yaml_key_value(s: str, line_no: int) -> Optional[Tuple[str, str]]:
    """Split `key: value` outside quotes. Returns None if no unquoted mapping colon exists."""
    in_single = False
    in_double = False
    escaped = False
    for i, ch in enumerate(s):
        if in_double:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
        elif in_single:
            if ch == "'":
                in_single = False
        else:
            if ch == '"':
                in_double = True
            elif ch == "'":
                in_single = True
            elif ch == ":" and (i + 1 == len(s) or s[i + 1].isspace()):
                key_raw = s[:i].strip()
                val_raw = s[i + 1:].strip()
                if not key_raw:
                    raise FocusSelectionError(
                        "INVALID_FOCUS_YAML",
                        f"Malformed YAML at line {line_no}: empty mapping key",
                    )
                key_parsed = _parse_yaml_scalar(key_raw, line_no, key_mode=True)
                if not isinstance(key_parsed, str) or not key_parsed.strip():
                    raise FocusSelectionError(
                        "INVALID_FOCUS_YAML",
                        f"Malformed YAML at line {line_no}: mapping key must be a non-empty string",
                    )
                return key_parsed, val_raw
    return None


def _parse_yaml_scalar(val: str, line_no: int, *, key_mode: bool = False) -> Any:
    """Parse a single YAML scalar strictly; reject unsupported flow/anchor/tag/block-scalar syntax."""
    s = val.strip()
    if s == "":
        return ""
    if s[0] == '"':
        if len(s) < 2 or s[-1] != '"':
            raise FocusSelectionError(
                "INVALID_FOCUS_YAML",
                f"Malformed YAML at line {line_no}: invalid double-quoted scalar {s!r}",
            )
        try:
            return json.loads(s)
        except Exception as exc:
            raise FocusSelectionError(
                "INVALID_FOCUS_YAML",
                f"Malformed YAML at line {line_no}: invalid escape in double-quoted string: {exc}",
            ) from exc
    if s[0] == "'":
        if len(s) < 2 or s[-1] != "'":
            raise FocusSelectionError(
                "INVALID_FOCUS_YAML",
                f"Malformed YAML at line {line_no}: invalid single-quoted scalar {s!r}",
            )
        inner = s[1:-1]
        # Verify no stray unescaped single quotes remain
        if "'" in inner.replace("''", ""):
            raise FocusSelectionError(
                "INVALID_FOCUS_YAML",
                f"Malformed YAML at line {line_no}: unescaped single quote in {s!r}",
            )
        return inner.replace("''", "'")

    if not key_mode:
        if s == "[]":
            return []
        if s == "{}":
            return {}
        if s[0] in ("{", "[", "&", "*", "!", "|", ">", "%", "@", "`"):
            raise FocusSelectionError(
                "INVALID_FOCUS_YAML",
                f"Unsupported or malformed YAML construct at line {line_no}: {s!r}",
            )
        if s in ("null", "Null", "NULL", "~"):
            return None
        if s in ("true", "True", "TRUE"):
            return True
        if s in ("false", "False", "FALSE"):
            return False
        if re.match(r"^[+-]?[0-9]+$", s):
            return int(s)
        if re.match(r"^[+-]?(?:[0-9]+\.[0-9]*|\.[0-9]+)(?:[eE][+-]?[0-9]+)?$", s) or re.match(
            r"^[+-]?[0-9]+[eE][+-]?[0-9]+$", s
        ):
            return float(s)
        if s.lower() in (".nan", ".inf", "+.inf", "-.inf", "nan", "inf", "+inf", "-inf"):
            return float(s.lstrip(".")) if s.lower().startswith(".") else float(s)
    return s


def _parse_simple_yaml_fallback(text: str) -> Dict[str, Any]:
    """Strict zero-dependency fallback YAML parser for Focus configuration files.

    Supports:
    - Arbitrary nested block mappings (`key: value` / `key:\n  child: ...`)
    - Block sequences of scalars or mappings (`- value`, `- key: val\n  key2: val2`)
    - Single/double-quoted strings containing `#`, `:`, `[`, `]`, spaces, and escapes
    - Empty inline `[]` / `{}` collections, ints, floats, booleans, and null

    Explicitly rejects (raising ``FocusSelectionError``):
    - Tabs in indentation, unclosed quotes, duplicate keys, non-mapping roots
    - Multi-document streams, anchors/aliases (`&`/`*`), tags (`!`), block scalars (`|`/`>`),
      and non-empty flow collections (`{a: 1}`, `[1, 2]`)
    """
    tokens: List[Tuple[int, int, str]] = []  # (line_no, indent, stripped)
    seen_doc_start = False
    for idx, raw_line in enumerate(text.splitlines(), start=1):
        leading = raw_line[: len(raw_line) - len(raw_line.lstrip(" \t"))]
        if "\t" in leading:
            raise FocusSelectionError(
                "INVALID_FOCUS_YAML",
                f"Malformed YAML at line {idx}: tab indentation is not allowed",
            )
        cleaned = _strip_yaml_comment(raw_line, idx)
        stripped = cleaned.strip()
        if not stripped:
            continue
        if stripped == "---":
            if seen_doc_start or tokens:
                raise FocusSelectionError(
                    "INVALID_FOCUS_YAML",
                    f"Unsupported multi-document YAML stream at line {idx}",
                )
            seen_doc_start = True
            continue
        if stripped == "...":
            break
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        tokens.append((idx, indent, stripped))

    if not tokens:
        raise FocusSelectionError("INVALID_FOCUS_FILE", "Focus YAML file is empty")

    pos = 0
    n_tok = len(tokens)

    def _parse_block(min_indent: int) -> Any:
        nonlocal pos
        if pos >= n_tok:
            return None
        line_no, indent, stripped = tokens[pos]
        if indent < min_indent:
            return None
        if stripped == "-" or stripped.startswith("- "):
            return _parse_seq(indent)
        return _parse_map(indent)

    def _parse_seq(seq_indent: int) -> List[Any]:
        nonlocal pos
        items: List[Any] = []
        while pos < n_tok:
            line_no, indent, stripped = tokens[pos]
            if indent < seq_indent:
                break
            if indent > seq_indent:
                raise FocusSelectionError(
                    "INVALID_FOCUS_YAML",
                    f"Malformed YAML indentation at line {line_no}",
                )
            if not (stripped == "-" or stripped.startswith("- ")):
                break
            rest = stripped[1:].strip() if stripped == "-" else stripped[2:].strip()
            pos += 1
            if rest == "":
                if pos < n_tok and tokens[pos][1] > seq_indent:
                    items.append(_parse_block(tokens[pos][1]))
                else:
                    items.append(None)
                continue
            kv = _split_yaml_key_value(rest, line_no)
            if kv is not None:
                k, v_raw = kv
                item_map: Dict[str, Any] = {}
                if v_raw == "":
                    if pos < n_tok and tokens[pos][1] > seq_indent:
                        item_map[k] = _parse_block(tokens[pos][1])
                    else:
                        item_map[k] = None
                else:
                    item_map[k] = _parse_yaml_scalar(v_raw, line_no)
                # Consume any continuation keys indented deeper than `- `
                if pos < n_tok and tokens[pos][1] > seq_indent:
                    cont_indent = tokens[pos][1]
                    if tokens[pos][2] == "-" or tokens[pos][2].startswith("- "):
                        raise FocusSelectionError(
                            "INVALID_FOCUS_YAML",
                            f"Malformed YAML sequence item continuation at line {tokens[pos][0]}",
                        )
                    extra_map = _parse_map(cont_indent)
                    for ek, ev in extra_map.items():
                        if ek in item_map:
                            raise FocusSelectionError(
                                "DUPLICATE_YAML_KEY",
                                f"Duplicate YAML key '{ek}' in sequence item near line {line_no}",
                            )
                        item_map[ek] = ev
                items.append(item_map)
            else:
                items.append(_parse_yaml_scalar(rest, line_no))
        return items

    def _parse_map(map_indent: int) -> Dict[str, Any]:
        nonlocal pos
        mapping: Dict[str, Any] = {}
        while pos < n_tok:
            line_no, indent, stripped = tokens[pos]
            if indent < map_indent:
                break
            if indent > map_indent:
                raise FocusSelectionError(
                    "INVALID_FOCUS_YAML",
                    f"Malformed YAML indentation at line {line_no}",
                )
            if stripped == "-" or stripped.startswith("- "):
                break
            kv = _split_yaml_key_value(stripped, line_no)
            if kv is None:
                raise FocusSelectionError(
                    "INVALID_FOCUS_YAML",
                    f"Malformed YAML mapping entry at line {line_no}: {stripped!r}",
                )
            k, v_raw = kv
            if k in mapping:
                raise FocusSelectionError(
                    "DUPLICATE_YAML_KEY",
                    f"Duplicate YAML key '{k}' at line {line_no}",
                )
            pos += 1
            if v_raw == "":
                if pos < n_tok and tokens[pos][1] > map_indent:
                    mapping[k] = _parse_block(tokens[pos][1])
                else:
                    mapping[k] = None
            else:
                mapping[k] = _parse_yaml_scalar(v_raw, line_no)
        return mapping

    first_line, first_indent, first_stripped = tokens[0]
    if first_indent != 0 or first_stripped == "-" or first_stripped.startswith("- "):
        raise FocusSelectionError(
            "INVALID_FOCUS_FILE",
            f"Focus YAML root must be a mapping/object at indent 0 (line {first_line})",
        )
    result = _parse_map(0)
    if pos < n_tok:
        raise FocusSelectionError(
            "INVALID_FOCUS_YAML",
            f"Unexpected trailing YAML content at line {tokens[pos][0]}: {tokens[pos][2]!r}",
        )
    if not isinstance(result, dict):
        raise FocusSelectionError("INVALID_FOCUS_FILE", "Focus YAML root must decode to a mapping/object")
    return result


def _json_unique_pairs_hook(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise FocusSelectionError("DUPLICATE_JSON_KEY", f"Duplicate JSON key '{k}' in focus file")
        out[k] = v
    return out


def load_focus_selection_file(path: str) -> Dict[str, Any]:
    """Load a routine focus configuration file in YAML (.yaml/.yml) or JSON (.json) format.

    Detects duplicate keys, malformed syntax, and non-object roots deterministically across
    both PyYAML and the zero-dependency fallback parser.
    """
    if not path or not isinstance(path, str) or not path.strip():
        raise FocusSelectionError("INVALID_FOCUS_FILE", "focus_file path must be a non-empty string")
    if not os.path.exists(path):
        raise FocusSelectionError("FOCUS_FILE_NOT_FOUND", f"Focus file not found: '{path}'")
    if os.path.isdir(path):
        raise FocusSelectionError("INVALID_FOCUS_FILE", f"Focus file path is a directory: '{path}'")
    try:
        raw_text = open(path, "r", encoding="utf-8").read()
    except OSError as exc:
        raise FocusSelectionError("FOCUS_FILE_READ_ERROR", f"Unable to read focus file '{path}': {exc}") from exc

    if not raw_text.strip():
        raise FocusSelectionError("INVALID_FOCUS_FILE", f"Focus file '{path}' is empty")

    ext = os.path.splitext(path)[1].lower()
    data: Any = None
    if ext == ".json" or raw_text.lstrip().startswith(("{", "[")):
        try:
            data = json.loads(raw_text, object_pairs_hook=_json_unique_pairs_hook)
        except FocusSelectionError:
            raise
        except Exception as exc:
            raise FocusSelectionError("INVALID_FOCUS_JSON", f"Malformed JSON in focus file '{path}': {exc}") from exc
    else:
        try:
            import yaml  # type: ignore

            class _UniqueKeySafeLoader(yaml.SafeLoader):
                pass

            def _construct_mapping(loader: Any, node: Any, deep: bool = False) -> Dict[str, Any]:
                mapping: Dict[str, Any] = {}
                for key_node, value_node in node.value:
                    key = loader.construct_object(key_node, deep=deep)
                    if not isinstance(key, str):
                        raise FocusSelectionError(
                            "INVALID_FOCUS_YAML",
                            f"YAML mapping key must be a string, got {key!r}",
                        )
                    if key in mapping:
                        raise FocusSelectionError(
                            "DUPLICATE_YAML_KEY",
                            f"Duplicate YAML key '{key}' in focus file '{path}'",
                        )
                    mapping[key] = loader.construct_object(value_node, deep=deep)
                return mapping

            _UniqueKeySafeLoader.add_constructor(
                yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
                _construct_mapping,
            )
            data = yaml.load(raw_text, Loader=_UniqueKeySafeLoader)
        except ImportError:
            data = _parse_simple_yaml_fallback(raw_text)
        except FocusSelectionError:
            raise
        except Exception as exc:
            raise FocusSelectionError("INVALID_FOCUS_YAML", f"Malformed YAML in focus file '{path}': {exc}") from exc

    if not isinstance(data, dict):
        raise FocusSelectionError("INVALID_FOCUS_FILE", f"Focus file '{path}' must decode to a mapping/object")
    return data


def _coerce_buffer_entry(item: Any) -> Dict[str, Any]:
    if isinstance(item, str):
        expr = item.strip()
        if not expr:
            raise FocusSelectionError("INVALID_BUFFER_EXPRESSION", "Buffer expression cannot be empty")
        return {"expression": expr, "symbol_path": expr, "evidence_basis": "RUNTIME_SYMBOL_EVAL"}
    if isinstance(item, dict):
        d = dict(item)
        if not d.get("evidence_basis"):
            d["evidence_basis"] = (
                "POOL_SCAN"
                if d.get("pool_expression") or d.get("slot_index") is not None
                else "RUNTIME_SYMBOL_EVAL"
            )
        return d
    raise FocusSelectionError("INVALID_BUFFER_EXPRESSION", f"Unsupported buffer entry: {item!r}")


def _coerce_thread_entry(item: Any) -> Dict[str, Any]:
    if isinstance(item, bool):
        raise FocusSelectionError("INVALID_THREAD_TID", f"Invalid thread TID: {item!r}")
    if isinstance(item, int):
        if item <= 0:
            raise FocusSelectionError("INVALID_THREAD_TID", f"Thread TID must be a positive integer, got {item!r}")
        return {"tid": int(item), "evidence_basis": "RUNTIME_THREAD_INSPECT"}
    if isinstance(item, str) and item.strip().isdigit():
        iv = int(item.strip())
        if iv <= 0:
            raise FocusSelectionError("INVALID_THREAD_TID", f"Thread TID must be a positive integer, got {item!r}")
        return {"tid": iv, "evidence_basis": "RUNTIME_THREAD_INSPECT"}
    if isinstance(item, dict):
        d = dict(item)
        if "tid" in d:
            tv = d["tid"]
            if isinstance(tv, bool) or not (isinstance(tv, int) or (isinstance(tv, str) and tv.strip().isdigit())):
                raise FocusSelectionError("INVALID_THREAD_TID", f"Invalid thread TID: {tv!r}")
            if int(str(tv).strip()) <= 0:
                raise FocusSelectionError("INVALID_THREAD_TID", f"Thread TID must be a positive integer, got {tv!r}")
        if not d.get("evidence_basis"):
            d["evidence_basis"] = "RUNTIME_THREAD_INSPECT"
        return d
    raise FocusSelectionError("INVALID_THREAD_TID", f"Unsupported thread entry: {item!r}")


def _dedupe_buffer_entries(entries: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Deterministically deduplicate buffers while rejecting conflicting pool/slot metadata."""
    by_expr: Dict[str, Dict[str, Any]] = {}
    ordered: List[Dict[str, Any]] = []
    for entry in entries:
        raw_expr = str(entry.get("expression") or entry.get("symbol_path") or "").strip()
        key = _normalize_expr(raw_expr) or raw_expr
        if key in by_expr:
            prev = by_expr[key]
            for meta_k in ("pool_expression", "slot_index"):
                pv = prev.get(meta_k)
                nv = entry.get(meta_k)
                if pv is not None and nv is not None and str(pv) != str(nv):
                    raise FocusSelectionError(
                        "CONFLICTING_BUFFER_ENTRY",
                        f"Conflicting {meta_k} for duplicate buffer '{raw_expr}': {pv!r} vs {nv!r}",
                    )
                if pv is None and nv is not None:
                    prev[meta_k] = nv
            continue
        by_expr[key] = entry
        ordered.append(entry)
    return ordered


def _dedupe_thread_entries(entries: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    seen: Set[int] = set()
    ordered: List[Dict[str, Any]] = []
    for entry in entries:
        tid_raw = entry.get("tid")
        if tid_raw is not None and str(tid_raw).strip().isdigit():
            tid_int = int(str(tid_raw).strip())
            if tid_int in seen:
                continue
            seen.add(tid_int)
        ordered.append(entry)
    return ordered


def _classify_identity_lookup_exception(exc: Exception, *, is_remote: bool) -> str:
    msg = str(exc).lower()
    if isinstance(exc, TimeoutError) or type(exc).__name__ == "TimeoutExpired" or "timed out" in msg or "timeout" in msg:
        return "ssh_timeout" if is_remote else "local_identity_lookup_timeout"
    if (
        isinstance(exc, (ProcessLookupError, FileNotFoundError))
        or "no such process" in msg
        or "exited" in msg
        or "not running" in msg
        or "esrch" in msg
    ):
        return "remote_process_exited" if is_remote else "local_process_not_found"
    prefix = "remote_identity_lookup_failed" if is_remote else "local_identity_lookup_failed"
    return f"{prefix}:{type(exc).__name__}"


def build_focus_selection_from_inputs(
    pid: int,
    *,
    debug_image: Optional[str] = None,
    symptom: Optional[str] = None,
    time_limit_s: Optional[float] = None,
    adapter: Any = None,
    target: Any = None,
    focus_file: Optional[str] = None,
    focus_selection: Optional[Dict[str, Any]] = None,
    focus_buffers: Optional[List[Any]] = None,
    focus_tids: Optional[List[Any]] = None,
    selection_origin: str = "cli",
) -> Tuple[Optional[Dict[str, Any]], Dict[str, Any]]:
    """Build and validate a canonical focus_selection from YAML/JSON file, dict, and/or CLI/MCP flags.

    Deterministic precedence (highest to lowest):
      1. Explicit CLI/MCP direct parameters (`debug_image`, `symptom`, `time_limit_s`, `focus_buffers`, `focus_tids`)
      2. Explicit `focus_selection` dict parameter
      3. `focus_file` YAML/JSON defaults

    State distinction guarantee:
      Parsing & normalizing a Focus Selection NEVER sets ``identity_verified = True``.
      Any adapter initialization failure, live identity lookup error, SSH timeout, remote exit,
      malformed response, missing live Build ID, or companion Build ID mismatch is recorded
      explicitly in ``file_defaults["identity_resolution"]`` (never silently swallowed), while
      preserving safe fail-closed downstream verification.

    Returns ``(normalized_focus_selection_or_None, resolved_defaults_and_metadata_dict)``.
    """
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 1:
        raise FocusSelectionError("INVALID_TARGET_PID", f"Target PID must be an integer > 1, got {pid!r}")

    if time_limit_s is not None:
        validate_focus_time_limit(time_limit_s)
    if debug_image is not None and not isinstance(debug_image, str):
        raise FocusSelectionError("INVALID_FOCUS_SCHEMA", f"debug_image must be a string, got {type(debug_image).__name__}")
    if symptom is not None and not isinstance(symptom, str):
        raise FocusSelectionError("INVALID_FOCUS_SCHEMA", f"symptom must be a string, got {type(symptom).__name__}")
    if focus_buffers is not None and not isinstance(focus_buffers, (list, tuple)):
        raise FocusSelectionError("INVALID_BUFFER_EXPRESSION", "focus_buffers must be a list of buffer expressions")
    if focus_tids is not None and not isinstance(focus_tids, (list, tuple)):
        raise FocusSelectionError("INVALID_THREAD_TID", "focus_tids must be a list of positive integer TIDs")

    file_defaults: Dict[str, Any] = {}
    file_merged: Dict[str, Any] = {}

    if focus_file is not None:
        file_data = load_focus_selection_file(focus_file)
        unknown_top = sorted(set(file_data.keys()) - ALLOWED_ROUTINE_TOP_LEVEL_KEYS)
        if unknown_top:
            raise FocusSelectionError(
                "INVALID_FOCUS_SCHEMA",
                f"Unsupported top-level key(s) in focus file: {', '.join(unknown_top)}",
            )
        if "focus" in file_data and "focus_selection" in file_data:
            raise FocusSelectionError(
                "INVALID_FOCUS_SCHEMA",
                "Focus file cannot specify both 'focus' and 'focus_selection' simultaneously",
            )
        if "focus_selection" in file_data:
            if not isinstance(file_data["focus_selection"], dict):
                raise FocusSelectionError("INVALID_FOCUS_SCHEMA", "'focus_selection' in focus file must be an object")
            unknown_nested = sorted(set(file_data["focus_selection"].keys()) - ALLOWED_FOCUS_BLOCK_KEYS)
            if unknown_nested:
                raise FocusSelectionError(
                    "INVALID_FOCUS_SCHEMA",
                    f"Unsupported key(s) in focus_selection: {', '.join(unknown_nested)}",
                )
            file_merged = dict(file_data["focus_selection"])
        elif "focus" in file_data:
            if not isinstance(file_data["focus"], dict):
                raise FocusSelectionError("INVALID_FOCUS_SCHEMA", "'focus' in focus file must be an object")
            unknown_nested = sorted(set(file_data["focus"].keys()) - ALLOWED_FOCUS_BLOCK_KEYS)
            if unknown_nested:
                raise FocusSelectionError(
                    "INVALID_FOCUS_SCHEMA",
                    f"Unsupported key(s) in focus: {', '.join(unknown_nested)}",
                )
            file_merged = dict(file_data["focus"])
        else:
            file_merged = dict(file_data)

        if "symptom" in file_data and file_data["symptom"] is not None:
            if not isinstance(file_data["symptom"], str):
                raise FocusSelectionError("INVALID_FOCUS_SCHEMA", "'symptom' in focus file must be a string")
            if file_data["symptom"].strip():
                file_defaults["symptom"] = file_data["symptom"]
        if "time_limit_s" in file_data and file_data["time_limit_s"] is not None:
            file_defaults["time_limit_s"] = validate_focus_time_limit(file_data["time_limit_s"])
        if "debug_image" in file_data and file_data["debug_image"] is not None:
            raw_fdbg = file_data["debug_image"]
            if isinstance(raw_fdbg, str):
                if raw_fdbg.strip():
                    file_defaults["debug_image"] = raw_fdbg.strip()
            elif isinstance(raw_fdbg, dict):
                comp_p = raw_fdbg.get("companion_elf")
                if comp_p is not None and not isinstance(comp_p, str):
                    raise FocusSelectionError("INVALID_FOCUS_SCHEMA", "'debug_image.companion_elf' must be a string")
                if comp_p and comp_p.strip():
                    file_defaults["debug_image"] = comp_p.strip()
            else:
                raise FocusSelectionError(
                    "INVALID_FOCUS_SCHEMA",
                    "'debug_image' in focus file must be a path string or object",
                )

    if focus_selection is not None:
        if not isinstance(focus_selection, dict):
            raise FocusSelectionError("INVALID_FOCUS_SELECTION", "focus_selection must be a JSON object")
        unknown_fs = sorted(set(focus_selection.keys()) - ALLOWED_FOCUS_BLOCK_KEYS)
        if unknown_fs:
            raise FocusSelectionError(
                "INVALID_FOCUS_SCHEMA",
                f"Unsupported key(s) in focus_selection: {', '.join(unknown_fs)}",
            )

    has_any = bool(
        focus_file is not None
        or focus_selection is not None
        or focus_buffers is not None
        or focus_tids is not None
    )
    if not has_any:
        return None, file_defaults

    # Merge file_merged and focus_selection with deterministic precedence (focus_selection > file_merged)
    merged: Dict[str, Any] = dict(file_merged)
    if focus_selection is not None:
        for k, v in focus_selection.items():
            if k in ("buffers", "threads"):
                continue  # combined deterministically below
            merged[k] = v

    # Validate nested `target` and `debug_image` types strictly before use
    raw_tgt = merged.get("target")
    if raw_tgt is not None and not isinstance(raw_tgt, dict):
        raise FocusSelectionError("INVALID_FOCUS_SCHEMA", "'target' must be an object")
    tgt_dict = dict(raw_tgt) if isinstance(raw_tgt, dict) else {}

    raw_pi = tgt_dict.get("process_identity")
    if raw_pi is not None and not isinstance(raw_pi, dict):
        raise FocusSelectionError("INVALID_FOCUS_SCHEMA", "'target.process_identity' must be an object")
    pi_dict = dict(raw_pi) if isinstance(raw_pi, dict) else {}

    # Explicit PID mismatch check against requested PID
    for pid_field, raw_p in (("target.pid", tgt_dict.get("pid")), ("target.process_identity.pid", pi_dict.get("pid"))):
        if raw_p is not None:
            if isinstance(raw_p, bool) or not str(raw_p).strip().isdigit() or int(str(raw_p).strip()) <= 1:
                raise FocusSelectionError("INVALID_TARGET_PID", f"{pid_field} must be an integer > 1, got {raw_p!r}")
            if int(str(raw_p).strip()) != int(pid):
                raise FocusSelectionError(
                    "TARGET_PID_MISMATCH",
                    f"Focus selection {pid_field}={int(str(raw_p).strip())} does not match requested pid={pid}",
                )

    raw_dbg_merged = merged.get("debug_image")
    if raw_dbg_merged is not None and not isinstance(raw_dbg_merged, (str, dict)):
        raise FocusSelectionError("INVALID_FOCUS_SCHEMA", "'debug_image' must be a path string or object")
    dbg_dict = dict(raw_dbg_merged) if isinstance(raw_dbg_merged, dict) else {}

    # Deterministic debug_image precedence: explicit arg > focus_selection > focus_file
    fs_debug_image: Optional[str] = None
    if isinstance(focus_selection, dict) and focus_selection.get("debug_image") is not None:
        fs_dbg_val = focus_selection["debug_image"]
        if isinstance(fs_dbg_val, str) and fs_dbg_val.strip():
            fs_debug_image = fs_dbg_val.strip()
        elif isinstance(fs_dbg_val, dict) and isinstance(fs_dbg_val.get("companion_elf"), str) and fs_dbg_val["companion_elf"].strip():
            fs_debug_image = fs_dbg_val["companion_elf"].strip()
    elif isinstance(raw_dbg_merged, str) and raw_dbg_merged.strip():
        fs_debug_image = raw_dbg_merged.strip()
    elif isinstance(dbg_dict.get("companion_elf"), str) and dbg_dict["companion_elf"].strip():
        fs_debug_image = dbg_dict["companion_elf"].strip()

    explicit_dbg_override = bool(debug_image and debug_image.strip())
    eff_debug_image = (
        debug_image.strip()
        if explicit_dbg_override
        else (fs_debug_image or file_defaults.get("debug_image"))
    )
    if eff_debug_image:
        file_defaults["debug_image"] = eff_debug_image
    if symptom is not None and symptom.strip():
        file_defaults["symptom"] = symptom
    if time_limit_s is not None:
        file_defaults["time_limit_s"] = float(time_limit_s)

    # Validate & combine buffers in deterministic order: focus_file -> focus_selection -> explicit focus_buffers
    raw_buffers: List[Any] = []
    for src_name, src_val in (
        ("focus_file.buffers", file_merged.get("buffers")),
        ("focus_selection.buffers", focus_selection.get("buffers") if isinstance(focus_selection, dict) else None),
        ("focus_buffers", list(focus_buffers) if focus_buffers is not None else None),
    ):
        if src_val is None:
            continue
        if not isinstance(src_val, list):
            raise FocusSelectionError("INVALID_BUFFER_EXPRESSION", f"{src_name} must be a list")
        raw_buffers.extend(src_val)
    coerced_buffers = _dedupe_buffer_entries([_coerce_buffer_entry(b) for b in raw_buffers])

    # Validate & combine threads in deterministic order: focus_file -> focus_selection -> explicit focus_tids
    raw_threads: List[Any] = []
    for src_name, src_val in (
        ("focus_file.threads", file_merged.get("threads")),
        ("focus_selection.threads", focus_selection.get("threads") if isinstance(focus_selection, dict) else None),
        ("focus_tids", list(focus_tids) if focus_tids is not None else None),
    ):
        if src_val is None:
            continue
        if not isinstance(src_val, list):
            raise FocusSelectionError("INVALID_THREAD_TID", f"{src_name} must be a list")
        raw_threads.extend(src_val)
    coerced_threads = _dedupe_thread_entries([_coerce_thread_entry(t) for t in raw_threads])

    if not coerced_buffers and not coerced_threads and not merged.get("mode"):
        raise FocusSelectionError(
            "EMPTY_FOCUS_SELECTION",
            "Focus configuration must specify at least one buffer expression or thread TID",
        )

    # Explicit identity resolution tracking (NEVER claims identity_verified=True here)
    is_remote_req = bool(isinstance(target, dict) and target.get("remote_host")) or bool(
        adapter is not None and hasattr(adapter, "is_remote") and adapter.is_remote()
    )
    identity_resolution: Dict[str, Any] = {
        "config_parsed": True,
        "focus_normalized": False,
        "identity_verified": False,
        "status": "unverified",
        "reason": None,
        "live_build_id": None,
        "companion_build_id": None,
    }

    eff_adapter = adapter
    if eff_adapter is None and (not pi_dict or not dbg_dict.get("build_id") or explicit_dbg_override):
        try:
            if isinstance(target, dict) and target.get("remote_host"):
                from .target_adapter import RemoteSshTargetAdapter
                eff_adapter = RemoteSshTargetAdapter(
                    host=target["remote_host"],
                    user=target.get("ssh_user"),
                    port=int(target.get("ssh_port") or 22),
                    ssh_key=target.get("ssh_key"),
                    proxy_jump=target.get("ssh_proxy_jump"),
                    collector_path=target.get("collector_path"),
                )
            else:
                from .target_adapter import LocalTargetAdapter
                eff_adapter = LocalTargetAdapter()
        except Exception as exc:
            eff_adapter = None
            identity_resolution["status"] = "failed"
            identity_resolution["reason"] = f"adapter_init_failed:{type(exc).__name__}"

    live_pi: Dict[str, Any] = {}
    if eff_adapter is not None and identity_resolution["reason"] is None:
        try:
            raw_live = _read_live_process_identity(eff_adapter, int(pid), force=True)
            if not isinstance(raw_live, dict):
                identity_resolution["status"] = "failed"
                identity_resolution["reason"] = "malformed_identity_response"
            elif raw_live.get("_identity_error"):
                err_tok = str(raw_live["_identity_error"])
                err_low = err_tok.lower()
                identity_resolution["status"] = "failed"
                if "timeout" in err_low:
                    identity_resolution["reason"] = "ssh_timeout" if is_remote_req else "local_identity_lookup_timeout"
                elif any(k in err_low for k in ("processlookup", "filenotfound", "exited", "notfound", "esrch")):
                    identity_resolution["reason"] = "remote_process_exited" if is_remote_req else "local_process_not_found"
                elif "malformed" in err_low:
                    identity_resolution["reason"] = "malformed_identity_response"
                else:
                    prefix = "remote_identity_lookup_failed" if is_remote_req else "local_identity_lookup_failed"
                    identity_resolution["reason"] = f"{prefix}:{err_tok}"
            else:
                live_pi = raw_live
        except Exception as exc:
            identity_resolution["status"] = "failed"
            identity_resolution["reason"] = _classify_identity_lookup_exception(exc, is_remote=is_remote_req)

    # Check live PID consistency before copying any live_pi fields
    if live_pi:
        live_pid_val = _parse_positive_int(live_pi.get("pid"))
        if live_pid_val is not None and live_pid_val != int(pid):
            identity_resolution["status"] = "mismatch"
            identity_resolution["reason"] = "live_pid_mismatch"
            live_pi = {}

    if "pid" not in tgt_dict or tgt_dict["pid"] is None:
        tgt_dict["pid"] = int(pid)
    if "transport" not in tgt_dict:
        tgt_dict["transport"] = "ssh" if is_remote_req else "local"
    if "host" not in tgt_dict:
        tgt_dict["host"] = (
            str(target["remote_host"])
            if isinstance(target, dict) and target.get("remote_host")
            else "localhost"
        )

    if not pi_dict and live_pi:
        for pk in ("host_identity", "boot_id", "pid", "process_start_time", "executable", "process_name"):
            if live_pi.get(pk) not in (None, ""):
                pi_dict[pk] = live_pi[pk]
    tgt_dict["process_identity"] = pi_dict

    live_bid = _norm_build_id(live_pi.get("build_id") or live_pi.get("exe_build_id")) if live_pi else None
    identity_resolution["live_build_id"] = live_bid

    # Handle companion ELF path and Build ID (never substituting companion Build ID for live_build_id)
    if explicit_dbg_override:
        dbg_dict["companion_elf"] = str(eff_debug_image)
        dbg_dict.pop("build_id", None)
    elif eff_debug_image and not dbg_dict.get("companion_elf"):
        dbg_dict["companion_elf"] = str(eff_debug_image)

    comp_bid: Optional[str] = None
    if eff_debug_image and os.path.isfile(str(eff_debug_image)):
        try:
            c_info = inspect_elf(str(eff_debug_image))
            comp_bid = _norm_build_id(getattr(c_info, "build_id", None))
            if getattr(c_info, "architecture", None) and (explicit_dbg_override or not dbg_dict.get("arch")):
                dbg_dict["arch"] = str(c_info.architecture)
        except Exception:
            comp_bid = None
    identity_resolution["companion_build_id"] = comp_bid

    if not dbg_dict.get("build_id"):
        if comp_bid:
            dbg_dict["build_id"] = comp_bid
        elif live_bid:
            dbg_dict["build_id"] = live_bid

    # Classify non-failure identity resolution outcome explicitly (always identity_verified=False)
    if identity_resolution["reason"] is None:
        if not live_pi and not pi_dict:
            identity_resolution["status"] = "unverified"
            identity_resolution["reason"] = "missing_live_process_identity"
        elif live_pi and not live_bid:
            identity_resolution["status"] = "unverified"
            identity_resolution["reason"] = "missing_live_build_id"
        elif comp_bid and live_bid and comp_bid != live_bid:
            identity_resolution["status"] = "mismatch"
            identity_resolution["reason"] = "companion_build_id_mismatch"
        elif eff_debug_image and os.path.isfile(str(eff_debug_image)) and not comp_bid:
            identity_resolution["status"] = "unverified"
            identity_resolution["reason"] = "missing_companion_build_id"
        elif live_pi and all(live_pi.get(k) for k in ("host_identity", "boot_id", "process_start_time")) and live_bid:
            identity_resolution["status"] = "resolved"
            identity_resolution["reason"] = None
        else:
            identity_resolution["status"] = "unverified"
            identity_resolution["reason"] = "incomplete_live_identity"

    payload: Dict[str, Any] = {
        "schema_version": merged.get("schema_version") or FOCUS_SELECTION_SCHEMA_VERSION,
        "target": tgt_dict,
        "debug_image": dbg_dict,
        "buffers": coerced_buffers,
        "threads": coerced_threads,
        "selection_origin": merged.get("selection_origin") or selection_origin,
    }
    if merged.get("mode"):
        payload["mode"] = merged["mode"]
    if merged.get("evidence_basis"):
        payload["evidence_basis"] = merged["evidence_basis"]
    if merged.get("preflight_token"):
        payload["preflight_token"] = merged["preflight_token"]
    if (
        merged.get("selection_digest")
        and not focus_buffers
        and not focus_tids
        and not explicit_dbg_override
        and focus_selection is not None
    ):
        payload["selection_digest"] = merged["selection_digest"]

    normalized = normalize_and_validate_focus_selection(payload)
    identity_resolution["focus_normalized"] = True
    file_defaults["identity_resolution"] = identity_resolution
    return normalized, file_defaults
