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


def _parse_simple_yaml_fallback(text: str) -> Dict[str, Any]:
    """Minimal zero-dependency fallback parser for simple routine focus YAML files."""
    out: Dict[str, Any] = {}
    cur_list_key: Optional[str] = None
    cur_item: Optional[Dict[str, Any]] = None
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].rstrip()
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip(" "))
        stripped = line.strip()
        if indent == 0 and ":" in stripped and not stripped.startswith("-"):
            k, v = stripped.split(":", 1)
            k = k.strip()
            v = v.strip().strip('"').strip("'")
            cur_item = None
            if v == "":
                out[k] = []
                cur_list_key = k
            else:
                cur_list_key = None
                if v.isdigit():
                    out[k] = int(v)
                else:
                    try:
                        out[k] = float(v)
                    except ValueError:
                        out[k] = v
        elif stripped.startswith("- ") and cur_list_key is not None:
            val_s = stripped[2:].strip()
            if ":" in val_s and not val_s.startswith(("'", '"')):
                mk, mv = val_s.split(":", 1)
                mv_c = mv.strip().strip('"').strip("'")
                cur_item = {mk.strip(): (int(mv_c) if mv_c.isdigit() else mv_c)}
                out[cur_list_key].append(cur_item)
            else:
                v_c = val_s.strip('"').strip("'")
                cur_item = None
                out[cur_list_key].append(int(v_c) if v_c.isdigit() else v_c)
        elif cur_item is not None and ":" in stripped:
            mk, mv = stripped.split(":", 1)
            mv_c = mv.strip().strip('"').strip("'")
            cur_item[mk.strip()] = int(mv_c) if mv_c.isdigit() else mv_c
    return out


def load_focus_selection_file(path: str) -> Dict[str, Any]:
    """Load a routine focus configuration file in YAML (.yaml/.yml) or JSON (.json) format."""
    if not path or not isinstance(path, str):
        raise FocusSelectionError("INVALID_FOCUS_FILE", "focus_file path must be a non-empty string")
    if not os.path.exists(path):
        raise FocusSelectionError("FOCUS_FILE_NOT_FOUND", f"Focus file not found: '{path}'")
    try:
        raw_text = open(path, "r", encoding="utf-8").read()
    except OSError as exc:
        raise FocusSelectionError("FOCUS_FILE_READ_ERROR", f"Unable to read focus file '{path}': {exc}") from exc

    ext = os.path.splitext(path)[1].lower()
    data: Any = None
    if ext == ".json" or raw_text.lstrip().startswith("{"):
        try:
            data = json.loads(raw_text)
        except Exception as exc:
            raise FocusSelectionError("INVALID_FOCUS_JSON", f"Malformed JSON in focus file '{path}': {exc}") from exc
    else:
        try:
            import yaml  # type: ignore
            data = yaml.safe_load(raw_text)
        except ImportError:
            data = _parse_simple_yaml_fallback(raw_text)
        except Exception as exc:
            raise FocusSelectionError("INVALID_FOCUS_YAML", f"Malformed YAML in focus file '{path}': {exc}") from exc

    if not isinstance(data, dict):
        raise FocusSelectionError("INVALID_FOCUS_FILE", f"Focus file '{path}' must decode to a mapping/object")
    return data


def _coerce_buffer_entry(item: Any) -> Dict[str, Any]:
    if isinstance(item, str):
        expr = item.strip()
        return {"expression": expr, "symbol_path": expr, "evidence_basis": "RUNTIME_SYMBOL_EVAL"}
    if isinstance(item, dict):
        d = dict(item)
        if not d.get("evidence_basis"):
            d["evidence_basis"] = "POOL_SCAN" if d.get("pool_expression") or d.get("slot_index") is not None else "RUNTIME_SYMBOL_EVAL"
        return d
    raise FocusSelectionError("INVALID_BUFFER_EXPRESSION", f"Unsupported buffer entry: {item!r}")


def _coerce_thread_entry(item: Any) -> Dict[str, Any]:
    if isinstance(item, bool):
        raise FocusSelectionError("INVALID_THREAD_TID", f"Invalid thread TID: {item!r}")
    if isinstance(item, int) or (isinstance(item, str) and item.strip().isdigit()):
        return {"tid": int(str(item).strip()), "evidence_basis": "RUNTIME_THREAD_INSPECT"}
    if isinstance(item, dict):
        d = dict(item)
        if not d.get("evidence_basis"):
            d["evidence_basis"] = "RUNTIME_THREAD_INSPECT"
        return d
    raise FocusSelectionError("INVALID_THREAD_TID", f"Unsupported thread entry: {item!r}")


def build_focus_selection_from_inputs(
    pid: int,
    *,
    debug_image: Optional[str] = None,
    adapter: Any = None,
    target: Any = None,
    focus_file: Optional[str] = None,
    focus_selection: Optional[Dict[str, Any]] = None,
    focus_buffers: Optional[List[Any]] = None,
    focus_tids: Optional[List[Any]] = None,
    selection_origin: str = "cli",
) -> Tuple[Optional[Dict[str, Any]], Dict[str, Any]]:
    """Build and validate a canonical focus_selection from YAML/JSON file, dict, and/or CLI/MCP flags.

    Supports both full canonical ``focus_selection`` payloads and concise routine YAML files:
        symptom: "worker pool check"
        debug_image: /path/to/app_nostrip
        buffers:
          - gpMem->buffers[9]
        threads:
          - 12345

    When ``target.process_identity`` or ``debug_image.build_id`` is omitted in concise routine inputs,
    live target identity is resolved directly from the live adapter (never substituting companion ELF
    Build ID for an unavailable live target Build ID).

    Returns ``(normalized_focus_selection_or_None, file_defaults_dict)``.
    """
    file_defaults: Dict[str, Any] = {}
    merged: Dict[str, Any] = {}

    if focus_file:
        file_data = load_focus_selection_file(focus_file)
        # Allow either nested `focus:` / `focus_selection:` or top-level routine YAML keys
        if isinstance(file_data.get("focus_selection"), dict):
            merged = dict(file_data["focus_selection"])
        elif isinstance(file_data.get("focus"), dict):
            merged = dict(file_data["focus"])
        else:
            merged = dict(file_data)
        for dk in ("symptom", "debug_image", "time_limit_s"):
            if dk in file_data and file_data[dk] not in (None, ""):
                if dk == "debug_image" and isinstance(file_data[dk], dict):
                    comp_p = file_data[dk].get("companion_elf")
                    if comp_p:
                        file_defaults["debug_image"] = str(comp_p)
                else:
                    file_defaults[dk] = file_data[dk]

    if focus_selection is not None:
        if not isinstance(focus_selection, dict):
            raise FocusSelectionError("INVALID_FOCUS_SELECTION", "focus_selection must be a JSON object")
        merged = {**merged, **focus_selection}

    has_any = bool(merged or focus_buffers or focus_tids)
    if not has_any:
        return None, file_defaults

    eff_debug_image = debug_image or file_defaults.get("debug_image")
    if isinstance(merged.get("debug_image"), str) and not eff_debug_image:
        eff_debug_image = merged["debug_image"]

    raw_buffers = list(merged.get("buffers") or [])
    if focus_buffers:
        raw_buffers.extend(focus_buffers)
    coerced_buffers = [_coerce_buffer_entry(b) for b in raw_buffers]

    raw_threads = list(merged.get("threads") or [])
    if focus_tids:
        raw_threads.extend(focus_tids)
    coerced_threads = [_coerce_thread_entry(t) for t in raw_threads]

    if not coerced_buffers and not coerced_threads and not merged.get("mode"):
        raise FocusSelectionError(
            "EMPTY_FOCUS_SELECTION",
            "Focus configuration must specify at least one buffer expression or thread TID",
        )

    # Resolve live target identity only when concise routine input omits target.process_identity
    tgt_dict = dict(merged.get("target")) if isinstance(merged.get("target"), dict) else {}
    pi_dict = dict(tgt_dict.get("process_identity")) if isinstance(tgt_dict.get("process_identity"), dict) else {}
    dbg_dict = dict(merged.get("debug_image")) if isinstance(merged.get("debug_image"), dict) else {}

    eff_adapter = adapter
    if eff_adapter is None and (not pi_dict or not dbg_dict.get("build_id")):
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
        except Exception:
            eff_adapter = None

    live_pi: Dict[str, Any] = {}
    if eff_adapter is not None and isinstance(pid, int) and not isinstance(pid, bool) and pid > 1:
        try:
            live_pi = _read_live_process_identity(eff_adapter, int(pid), force=True)
        except Exception:
            live_pi = {}

    if "pid" not in tgt_dict or tgt_dict["pid"] is None:
        tgt_dict["pid"] = int(pid)
    if "transport" not in tgt_dict:
        is_rem = bool(isinstance(target, dict) and target.get("remote_host")) or bool(
            eff_adapter is not None and hasattr(eff_adapter, "is_remote") and eff_adapter.is_remote()
        )
        tgt_dict["transport"] = "ssh" if is_rem else "local"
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

    if eff_debug_image and not dbg_dict.get("companion_elf"):
        dbg_dict["companion_elf"] = str(eff_debug_image)
    if not dbg_dict.get("build_id"):
        # Populate selection build_id from companion ELF only if explicitly provided, else from live_pi
        if eff_debug_image and os.path.exists(str(eff_debug_image)):
            try:
                c_info = inspect_elf(str(eff_debug_image))
                if getattr(c_info, "build_id", None):
                    dbg_dict["build_id"] = str(c_info.build_id).strip().lower()
                if getattr(c_info, "architecture", None) and not dbg_dict.get("arch"):
                    dbg_dict["arch"] = str(c_info.architecture)
            except Exception:
                pass
        elif live_pi.get("build_id"):
            dbg_dict["build_id"] = str(live_pi["build_id"]).strip().lower()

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
    if merged.get("selection_digest") and not focus_buffers and not focus_tids and focus_selection is not None:
        payload["selection_digest"] = merged["selection_digest"]

    return normalize_and_validate_focus_selection(payload), file_defaults
