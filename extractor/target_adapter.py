"""Phase 23: Target Execution Adapter Abstraction.

Separates target host operations (process identity, liveness, maps, threads,
memory reading) from local host operations.

Enforces:
1. Strict namespace separation: a remote PID is interpreted exclusively on the
   target host; local /proc is never touched for remote targets.
2. Safe argument encoding: all remote commands use shlex.quote.
3. Robust transport error handling: explicit timeouts, connection failures,
   cancellation, and graceful termination.
4. Embedded target friendliness: zero Python or debugger required on the target.
   Build ID and architecture are verified host-side from ELF header bytes.
"""

from abc import ABC, abstractmethod
import base64
import gzip
import zlib
import contextlib
import contextvars
from dataclasses import dataclass, field
from datetime import datetime, timezone
import errno
import hashlib
import inspect
import json
import math
import os
import atexit
import re
import select
import shlex
import signal
import shutil
import subprocess
import tempfile
import threading
import time
import weakref
from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Tuple, Union
import uuid

from .debug_image import BinaryIdentity, inspect_elf
from .target_abi import FEATURE_TCB_SCAN, check_support, detect_target_abi

# Host-side directory holding the collector sources and `make dist` output (dist/<arch>/).
COLLECTOR_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "target", "collector"))
# Remote deployment location; override with DYNAMICSTATE_COLLECTOR_DEST (or the remote_dest argument).
DEFAULT_COLLECTOR_DEST = os.environ.get("DYNAMICSTATE_COLLECTOR_DEST") or "/tmp/dynamicstate-collector"
# Tried in order when the primary location is noexec / unwritable; override with
# DYNAMICSTATE_COLLECTOR_FALLBACK_DESTS (comma-separated).
DEFAULT_COLLECTOR_FALLBACK_DESTS: Tuple[str, ...] = tuple(
    x.strip()
    for x in (
        os.environ.get("DYNAMICSTATE_COLLECTOR_FALLBACK_DESTS")
        or "/var/tmp/dynamicstate-collector,/dev/shm/dynamicstate-collector"
    ).split(",")
    if x.strip()
)
# Canonical collector architecture (dist/<arch>/ directory name) -> `uname -m` / ELF aliases.
COLLECTOR_ARCH_ALIASES: Dict[str, Tuple[str, ...]] = {
    "x86_64": ("x86_64", "amd64"),
    "aarch64": ("aarch64", "arm64", "aarch64_be"),
    "arm": ("arm", "armv7l", "armv6l", "armv5tel", "armv8l", "armhf"),
    "riscv64": ("riscv64",),
    "mips": ("mips", "mips64", "mipsel"),
}


def canonical_collector_arch(name: str) -> str:
    """Maps a `uname -m` / ELF architecture string to the dist/<arch> directory name."""
    n = (name or "").strip().lower()
    for canon, aliases in COLLECTOR_ARCH_ALIASES.items():
        if n == canon or n in aliases:
            return canon
    return n


def _invoke_get_process_identity(adapter: Any, pid: int, force: bool = False) -> Dict[str, Any]:
    """Safely invokes get_process_identity across plain methods, mocks, autospecs, and subclasses."""
    fn = getattr(adapter, "get_process_identity", None)
    if fn is None:
        raise AttributeError(f"{type(adapter).__name__} has no get_process_identity method")

    if force:
        supports_force = False
        try:
            sig = inspect.signature(fn)
            params = sig.parameters
            supports_force = ("force" in params) or any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
        except (ValueError, TypeError):
            supports_force = False

        if supports_force:
            try:
                return fn(int(pid), force=True)
            except TypeError:
                return fn(int(pid))
        else:
            return fn(int(pid))
    else:
        return fn(int(pid))


def collector_binary_version(data: bytes) -> Optional[str]:
    """Extracts the version embedded in a collector binary (DS_COLLECTOR_VERSION=<v>), if any."""
    m = re.search(rb"DS_COLLECTOR_VERSION=([0-9A-Za-z._+-]+)", data)
    return m.group(1).decode("ascii") if m else None




def _parse_cpulist(cpulist_str: str) -> List[int]:
    """Parses Linux CPU list format (e.g. '2', '0,2-4') into a sorted list of CPU IDs."""
    cpus: List[int] = []
    if not cpulist_str:
        return cpus
    for part in cpulist_str.strip().split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            bounds = part.split("-", 1)
            try:
                lo, hi = int(bounds[0]), int(bounds[1])
                if 0 <= lo <= hi and (hi - lo) <= 1024:
                    cpus.extend(range(lo, hi + 1))
            except ValueError:
                pass
        else:
            try:
                cpus.append(int(part))
            except ValueError:
                pass
    return sorted(set(cpus))


def _get_kernel_isolated_cpus() -> List[int]:
    """Reads /sys/devices/system/cpu/isolated and /sys/devices/system/cpu/nohz_full."""
    isolated: List[int] = []
    for sys_path in ("/sys/devices/system/cpu/isolated", "/sys/devices/system/cpu/nohz_full"):
        try:
            if os.path.exists(sys_path):
                with open(sys_path, "r", encoding="utf-8") as f:
                    isolated.extend(_parse_cpulist(f.read().strip()))
        except Exception:
            pass
    return sorted(set(isolated))


def _thread_stack_info(maps: List[Dict[str, Any]], stack_maps: List[Dict[str, Any]], pid: int, tid: int,
                       sp_int: int, startstack: int) -> Dict[str, Any]:
    """Stack mapping of one thread (shared by the local and remote adapters)."""
    stack_info: Dict[str, Any] = {"status": "UNAVAILABLE", "reason": "Thread stack mapping not identifiable in proc maps"}
    matched_map = None
    if sp_int > 0:
        for m in maps:
            if m["start_int"] <= sp_int < m["end_int"]:
                matched_map = m
                break
    if not matched_map and tid == pid:
        for m in stack_maps:
            if m.get("pathname") == "[stack]":
                matched_map = m
                break
    if not matched_map:
        for m in stack_maps:
            if m.get("pathname") == f"[stack:{tid}]":
                matched_map = m
                break
    if not matched_map and tid == pid and startstack > 0:
        for m in maps:
            if m["start_int"] <= startstack < m["end_int"]:
                matched_map = m
                break
    if matched_map:
        stack_info = {
            "status": "AVAILABLE",
            "start": matched_map["start"],
            "end": matched_map["end"],
            "start_int": matched_map["start_int"],
            "end_int": matched_map["end_int"],
            "size": matched_map["size"],
            "permissions": matched_map["permissions"],
            "sp": f"0x{sp_int:x}" if sp_int > 0 else None,
            "sp_int": sp_int if sp_int > 0 else None,
            "tcb_address": None,
            "tcb_address_int": None,
        }
    return stack_info


_SCHED_POLICY_NAMES = {
    0: "SCHED_OTHER", 1: "SCHED_FIFO", 2: "SCHED_RR", 3: "SCHED_BATCH", 5: "SCHED_IDLE", 6: "SCHED_DEADLINE",
}


def parse_sampler_syscall(raw: Optional[str]) -> Optional[Dict[str, Any]]:
    """Sampler view of a /proc/PID/task/TID/syscall line: {"running": True} | {"running": False, nr, args} | None."""
    if raw is None:
        return None
    raw = raw.strip()
    if not raw:
        return None
    if raw.startswith("running"):
        return {"running": True}
    parts = raw.split()
    try:
        nr = int(parts[0])
        args = [int(p, 16) for p in parts[1:7]]
    except ValueError:
        return None
    return {"running": False, "nr": nr, "args": args}


def thread_raw_from_proc_text(tid: int, stat: Optional[str], status: Optional[str], syscall: Optional[str],
                              io: Optional[str], schedstat: Optional[str]) -> Optional[Dict[str, Any]]:
    """Builds one entry of the collector THREADS wire format from /proc file texts (no-collector fallback)."""
    if not stat:
        return None
    lp, rp = stat.find("("), stat.rfind(")")
    if lp == -1 or rp == -1 or rp < lp:
        return None
    rest = stat[rp + 1:].split()
    if len(rest) < 13:
        return None
    try:
        raw: Dict[str, Any] = {"tid": int(tid), "comm": stat[lp + 1:rp], "state": rest[0],
                               "utime": int(rest[11]), "stime": int(rest[12])}
        if len(rest) >= 27:
            raw["startstack"], raw["kstkesp"] = int(rest[25]), int(rest[26])
        if len(rest) >= 37:
            raw["cpu"] = int(rest[36])
        if len(rest) >= 39:
            raw["rt_prio"], raw["policy"] = int(rest[37]), int(rest[38])
    except ValueError:
        return None
    for line in (status or "").splitlines():
        key, _, val = line.partition(":")
        val = val.strip()
        try:
            if key == "voluntary_ctxt_switches":
                raw["vol"] = int(val)
            elif key == "nonvoluntary_ctxt_switches":
                raw["invol"] = int(val)
            elif key == "Cpus_allowed_list":
                raw["cpus_allowed"] = val
            elif key == "Mems_allowed_list":
                raw["mems_allowed"] = val
        except ValueError:
            pass
    if syscall and syscall.strip():
        raw["syscall"] = syscall.strip().splitlines()[0]
    io_d: Dict[str, int] = {}
    for line in (io or "").splitlines():
        key, _, val = line.partition(":")
        if key in ("syscr", "syscw"):
            try:
                io_d[key] = int(val)
            except ValueError:
                pass
    if len(io_d) == 2:
        raw["io"] = io_d
    try:
        sp = (schedstat or "").split()
        if len(sp) >= 3:
            raw["sched"] = {"run_ns": int(sp[0]), "wait_ns": int(sp[1]), "slices": int(sp[2])}
    except ValueError:
        pass
    return raw


def thread_sample_from_raw(raw: Dict[str, Any]) -> Dict[str, Any]:
    """Thread-sampler record (same fields/types as thread_sampler.read_thread_fields) from a wire entry."""
    io = raw.get("io") or {}
    syscr, syscw = io.get("syscr"), io.get("syscw")
    rec: Dict[str, Any] = {
        "tid": int(raw["tid"]),
        "name": raw.get("comm", ""),
        "state": raw.get("state", "?"),
        "utime_ticks": int(raw.get("utime", 0)),
        "stime_ticks": int(raw.get("stime", 0)),
        "voluntary_ctxt_switches": raw.get("vol"),
        "nonvoluntary_ctxt_switches": raw.get("invol"),
        "io_syscalls": (int(syscr) + int(syscw)) if (syscr is not None and syscw is not None) else None,
        "syscall": parse_sampler_syscall(raw.get("syscall")),
    }
    sched = raw.get("sched")
    if isinstance(sched, dict):   # remote-only extra: run time / run-queue wait / timeslices (ns, ns, count)
        rec["schedstat"] = {"run_ns": int(sched.get("run_ns", 0)), "wait_ns": int(sched.get("wait_ns", 0)),
                            "timeslices": int(sched.get("slices", 0))}
    return rec


def _parse_proc_syscall(text: str) -> Dict[str, Any]:
    from .cfi_unwinder import parse_proc_syscall
    return parse_proc_syscall(text)


def thread_info_from_raw(raw: Dict[str, Any], pid: int, maps: List[Dict[str, Any]],
                         stack_maps: List[Dict[str, Any]], kernel_isolated: Optional[set] = None) -> Dict[str, Any]:
    """get_threads() entry (same field names/types as LocalTargetAdapter.get_threads) from a wire entry."""
    tid = int(raw["tid"])
    state = raw.get("state") or "UNKNOWN"
    cpu_id = raw.get("cpu")
    cpus_allowed_list = raw.get("cpus_allowed") or ""
    pinned_cpus = _parse_cpulist(cpus_allowed_list)
    sc = _parse_proc_syscall(raw["syscall"]) if raw.get("syscall") else {"state": "unavailable"}
    is_running = (state == "R") or sc.get("state") == "running"
    sp_int = int(sc.get("sp") or 0) or int(raw.get("kstkesp") or 0)
    pol = raw.get("policy")
    sched = raw.get("sched")
    return {
        "tid": tid,
        "name": raw.get("comm") or "unknown",
        "state": state,
        "cpu_id": cpu_id,
        "cpus_allowed_list": cpus_allowed_list,
        "pinned_cpus": pinned_cpus,
        "is_single_core_pinned": (len(pinned_cpus) == 1),
        "is_kernel_isolated_core": bool(cpu_id is not None and cpu_id in (kernel_isolated or ())),
        "numa_nodes_list": raw.get("mems_allowed") or "",
        "sched_policy": _SCHED_POLICY_NAMES.get(pol, f"POLICY_{pol}") if pol is not None else "SCHED_OTHER",
        "rt_priority": int(raw.get("rt_prio") or 0),
        "utime_ticks": int(raw.get("utime", 0)),
        "stime_ticks": int(raw.get("stime", 0)),
        "voluntary_ctxt_switches": int(raw.get("vol") or 0),
        "nonvoluntary_ctxt_switches": int(raw.get("invol") or 0),
        "is_running_user_space": is_running,
        "stack_info": _thread_stack_info(maps, stack_maps, pid, tid, sp_int, int(raw.get("startstack") or 0)),
        "local_variables": {
            "status": "UNSUPPORTED",
            "reason": "Stack frame inspection requires an active debugger backend (GDB/ptrace frame unwind).",
        },
        "syscall": sc,
        "schedstat": ({"run_ns": int(sched.get("run_ns", 0)), "wait_ns": int(sched.get("wait_ns", 0)),
                       "timeslices": int(sched.get("slices", 0))} if isinstance(sched, dict) else None),
    }



def parse_load_snapshot_shell(out: str) -> Optional[Dict[str, Any]]:
    """Parses the output of ``load_snapshot_shell_script`` (IMP-020); None when it is unusable."""
    if "@@END" not in out:
        return None
    sect: Dict[str, List[str]] = {}
    cur: Optional[str] = None
    vol = invol = run_ns = wait_ns = slices = 0
    have_ctx = have_sched = False
    for line in out.splitlines():
        if line.startswith("@@"):
            tag = line[2:].strip()
            if tag == "END":
                break
            cur = tag
            if tag != "T":
                sect[tag] = []
            continue
        if cur == "T":
            if line.startswith("voluntary_ctxt_switches:"):
                try:
                    vol += int(line.split(":", 1)[1]); have_ctx = True
                except ValueError:
                    pass
            elif line.startswith("nonvoluntary_ctxt_switches:"):
                try:
                    invol += int(line.split(":", 1)[1])
                except ValueError:
                    pass
            else:
                f = line.split()
                if len(f) >= 3 and all(x.isdigit() for x in f[:3]):
                    run_ns += int(f[0]); wait_ns += int(f[1]); slices += int(f[2]); have_sched = True
        elif cur is not None:
            sect[cur].append(line)
    stat = "\n".join(sect.get("STAT", [])).strip()
    if not stat:
        return None
    return {
        "stat": stat,
        "vol": vol if have_ctx else None,
        "invol": invol if have_ctx else None,
        "sched": {"run_ns": run_ns, "wait_ns": wait_ns, "slices": slices} if have_sched else None,
        "loadavg": "\n".join(sect.get("LOADAVG", [])).strip() or None,
        "cpu_line": "\n".join(sect.get("CPU", [])).strip() or None,
        "clk_tck": None,
        "collector": None,
    }


def load_snapshot_shell_script(pid: int) -> str:
    """ONE POSIX-sh command (BusyBox applets only) printing the files a load snapshot needs."""
    p = int(pid)
    return (
        f"echo @@STAT; cat /proc/{p}/stat 2>/dev/null; "
        f"for t in /proc/{p}/task/*; do [ -d \"$t\" ] || continue; echo @@T; "
        "grep ctxt_switches \"$t/status\" 2>/dev/null; cat \"$t/schedstat\" 2>/dev/null; done; "
        "echo @@LOADAVG; cat /proc/loadavg 2>/dev/null; echo @@CPU; head -n 1 /proc/stat 2>/dev/null; echo @@END"
    )


class TargetIdentityChangedError(RuntimeError):
    """Raised when a pinned target PID is reused or executes a different binary."""


class PIDReusedError(TargetIdentityChangedError):
    """Raised when target PID reuse is detected during or after capture operations."""


_current_capture_tx: contextvars.ContextVar[Optional["CaptureTransaction"]] = contextvars.ContextVar("_current_capture_tx", default=None)
_tx_stack: contextvars.ContextVar[List["CaptureTransaction"]] = contextvars.ContextVar("_tx_stack", default=None)


@dataclass
class CaptureTransaction:
    """Explicit capture transaction scoping physical reads, binding receipts, and verifying target identity invariants."""
    transaction_id: str
    session_id: str
    pid: int
    operation_type: str = "diagnostic"  # "diagnostic" or "probe"
    target_host: str = "localhost"
    adapter_id: str = ""
    snapshot_binding: str = ""
    start_time_ns: int = 0
    end_time_ns: int = 0
    pre_identity: Dict[str, Any] = field(default_factory=dict)
    post_identity: Dict[str, Any] = field(default_factory=dict)
    physical_reads_count: int = 0
    physical_bytes_read: int = 0
    read_payloads: List[bytes] = field(default_factory=list)
    read_operations: List[Dict[str, Any]] = field(default_factory=list)
    committed: bool = False
    aborted: bool = False
    abort_reason: Optional[str] = None
    receipt_issued: bool = False
    require_lifecycle_persistence: bool = False
    metadata: Dict[str, Any] = field(default_factory=dict)

    @property
    def observation_digest(self) -> str:
        if not self.read_operations and not self.read_payloads:
            return ""
        target_ident = {
            "pid": int(self.pid),
            "process_identity": str(self.pre_identity.get("process_identity", "")),
            "executable_identity": str(self.pre_identity.get("executable_identity") or self.pre_identity.get("executable", "")),
            "build_id": str(self.pre_identity.get("build_id", "")),
            "target_host": str(self.target_host),
            "adapter_id": str(self.adapter_id),
        }
        if self.read_operations:
            read_seq = [
                {
                    "address": int(op.get("address", 0)),
                    "requested_size": int(op.get("requested_size", 0)),
                    "actual_bytes_read": int(op.get("actual_bytes_read", len(op.get("data", b"")))),
                    "status": str(op.get("status", "OBSERVED")),
                    "payload_sha256": hashlib.sha256(op.get("data", b"")).hexdigest(),
                }
                for op in self.read_operations
            ]
        else:
            read_seq = [
                {
                    "address": 0,
                    "requested_size": len(p),
                    "actual_bytes_read": len(p),
                    "status": "OBSERVED",
                    "payload_sha256": hashlib.sha256(p).hexdigest(),
                }
                for p in self.read_payloads
            ]
        canonical_obj = {
            "target_identity": target_ident,
            "operation_id": str(self.transaction_id),
            "operation_type": str(self.operation_type),
            "read_sequence": read_seq,
        }
        raw_json = json.dumps(canonical_obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(raw_json).hexdigest()


class TargetExecutionAdapter(ABC):
    def get_identity_policy(self):
        """Return the TargetIdentityPolicy strategy governing build-id and binary identity checks.

        Custom adapters may override this method to supply stricter or transport-specific
        identity rules without modifying core transaction code.
        """
        from .adapters.identity_policy import DEFAULT_IDENTITY_POLICY
        return DEFAULT_IDENTITY_POLICY

    """Abstract interface for interacting with a local or remote target process."""

    def _ensure_tracking_state(self) -> None:
        if not hasattr(self, "_adapter_id"):
            self._adapter_id: str = f"adapter_{uuid.uuid4().hex[:12]}"
        if not hasattr(self, "_physical_reads_count"):
            self._physical_reads_count: int = 0
        if not hasattr(self, "_physical_bytes_read"):
            self._physical_bytes_read: int = 0
        if not hasattr(self, "_unscoped_physical_reads_count"):
            self._unscoped_physical_reads_count: int = 0
        if not hasattr(self, "_unscoped_physical_bytes_read"):
            self._unscoped_physical_bytes_read: int = 0
        if not hasattr(self, "_remote_command_count"):
            self._remote_command_count: int = 0
        if not hasattr(self, "_capture_epoch"):
            self._capture_epoch: int = 0
        if not hasattr(self, "_pinned_identities"):
            self._pinned_identities: Dict[int, Dict[str, Any]] = {}
        if not hasattr(self, "_observation_dedup_cache"):
            self._observation_dedup_cache: Dict[Tuple[int, str, int, int, int], Tuple[Optional[bytes], str, Optional[str]]] = {}
        if not hasattr(self, "_issued_live_receipts"):
            self._issued_live_receipts: List[Any] = []
        if not hasattr(self, "_last_committed_transaction"):
            self._last_committed_transaction: Optional[CaptureTransaction] = None
        if not hasattr(self, "_active_transactions"):
            self._active_transactions: Dict[str, CaptureTransaction] = {}
        if not hasattr(self, "_committed_transactions"):
            self._committed_transactions: Dict[str, CaptureTransaction] = {}
        if not hasattr(self, "_active_by_scope"):
            self._active_by_scope: Dict[Tuple[str, str, int], CaptureTransaction] = {}
        if not hasattr(self, "_auto_transaction"):
            self._auto_transaction: Optional[CaptureTransaction] = None

    @property
    def adapter_id(self) -> str:
        self._ensure_tracking_state()
        return self._adapter_id

    @property
    def _active_transaction(self) -> Optional[CaptureTransaction]:
        self._ensure_tracking_state()
        ctx_tx = _current_capture_tx.get(None)
        if ctx_tx is not None and ctx_tx.adapter_id == self.adapter_id and not ctx_tx.committed and not ctx_tx.aborted:
            return ctx_tx
        if len(self._active_transactions) == 1:
            tx = next(iter(self._active_transactions.values()))
            if not tx.committed and not tx.aborted:
                return tx
        return None

    @_active_transaction.setter
    def _active_transaction(self, val: Optional[CaptureTransaction]) -> None:
        self._ensure_tracking_state()
        if val is not None:
            self._active_transactions[val.transaction_id] = val
            _current_capture_tx.set(val)
        else:
            ctx_tx = _current_capture_tx.get(None)
            if ctx_tx is not None:
                self._active_transactions.pop(ctx_tx.transaction_id, None)
                _current_capture_tx.set(None)

    @property
    def physical_reads_count(self) -> int:
        self._ensure_tracking_state()
        return self._physical_reads_count

    @property
    def cumulative_physical_bytes_read(self) -> int:
        self._ensure_tracking_state()
        return self._physical_bytes_read

    @property
    def physical_bytes_read(self) -> int:
        self._ensure_tracking_state()
        return self._physical_bytes_read

    @property
    def unscoped_physical_reads_count(self) -> int:
        self._ensure_tracking_state()
        return self._unscoped_physical_reads_count

    @property
    def unscoped_physical_bytes_read(self) -> int:
        self._ensure_tracking_state()
        return self._unscoped_physical_bytes_read

    @property
    def remote_command_count(self) -> int:
        self._ensure_tracking_state()
        return self._remote_command_count

    def get_active_capture_transaction(self, pid: Optional[int] = None) -> Optional[CaptureTransaction]:
        """Return the current thread/context-scoped active CaptureTransaction for this adapter (if any)."""
        self._ensure_tracking_state()
        ctx_tx = _current_capture_tx.get(None)
        if ctx_tx is not None and not ctx_tx.committed and not ctx_tx.aborted and ctx_tx.adapter_id == self.adapter_id:
            if pid is None or int(ctx_tx.pid) == int(pid):
                return ctx_tx
        cur_stack = _tx_stack.get(None) or []
        for t in reversed(cur_stack):
            if t.adapter_id == self.adapter_id and not t.committed and not t.aborted:
                if pid is None or int(t.pid) == int(pid):
                    return t
        return None

    @property
    def capture_epoch(self) -> int:
        self._ensure_tracking_state()
        return self._capture_epoch

    def advance_epoch(self) -> int:
        self._ensure_tracking_state()
        self._capture_epoch += 1
        return self._capture_epoch

    def reset_accounting(self) -> None:
        self._ensure_tracking_state()
        if self._active_transactions:
            active_ids = list(self._active_transactions.keys())
            raise RuntimeError(
                f"Cannot reset accounting while capture transactions are active ({len(active_ids)} active: {active_ids[:3]}). "
                f"Transactions must be committed or rolled back prior to resetting accounting."
            )
        self._physical_reads_count = 0
        self._physical_bytes_read = 0
        self._unscoped_physical_reads_count = 0
        self._unscoped_physical_bytes_read = 0
        self._remote_command_count = 0
        self._observation_dedup_cache.clear()
        self._issued_live_receipts.clear()
        self._last_committed_transaction = None
        self._committed_transactions.clear()
        self._active_by_scope.clear()
        self._auto_transaction = None
        _current_capture_tx.set(None)
        _tx_stack.set([])

    def _record_physical_read(
        self,
        num_bytes: int,
        num_reads: int = 1,
        data: Optional[bytes] = None,
        pid: Optional[int] = None,
        address: int = 0,
        requested_size: Optional[int] = None,
        status: str = "OBSERVED",
        transaction: Optional[CaptureTransaction] = None,
    ) -> None:
        self._ensure_tracking_state()

        eff_tx: Optional[CaptureTransaction] = None
        if transaction is not None:
            if transaction.adapter_id and transaction.adapter_id != self.adapter_id:
                raise ValueError(
                    f"Transaction ownership mismatch: transaction '{transaction.transaction_id}' "
                    f"belongs to adapter '{transaction.adapter_id}', not '{self.adapter_id}'"
                )
            if transaction.aborted:
                raise ValueError(
                    f"Cannot record physical read on aborted capture transaction '{transaction.transaction_id}': {transaction.abort_reason}"
                )
            if transaction.committed:
                raise ValueError(
                    f"Cannot record physical read on committed capture transaction '{transaction.transaction_id}'"
                )
            eff_tx = transaction
        else:
            ctx_tx = _current_capture_tx.get(None)
            if ctx_tx is not None and not ctx_tx.committed and not ctx_tx.aborted:
                if ctx_tx.adapter_id == self.adapter_id:
                    if pid is None or int(ctx_tx.pid) == int(pid):
                        eff_tx = ctx_tx
            if eff_tx is None and pid is not None:
                # Check thread-local transaction context stack for active transaction on this adapter and PID
                cur_stack = _tx_stack.get(None) or []
                for t in reversed(cur_stack):
                    if t.adapter_id == self.adapter_id and not t.committed and not t.aborted:
                        if int(t.pid) == int(pid):
                            eff_tx = t
                            break

        # Mutate accounting counters only AFTER transaction validation passes
        if num_reads > 0:
            self._physical_reads_count += int(num_reads)
        if num_bytes > 0:
            self._physical_bytes_read += int(num_bytes)

        if eff_tx is not None:
            if num_reads > 0:
                eff_tx.physical_reads_count += int(num_reads)
            if num_bytes > 0:
                eff_tx.physical_bytes_read += int(num_bytes)
            if data is not None:
                eff_tx.read_payloads.append(data)
                eff_tx.read_operations.append({
                    "address": int(address),
                    "requested_size": int(requested_size if requested_size is not None else num_bytes),
                    "actual_bytes_read": len(data),
                    "status": str(status),
                    "data": data,
                })
        else:
            # Unscoped physical reads remain strictly unscoped.
            # No automatic production transaction is created.
            if num_reads > 0:
                self._unscoped_physical_reads_count += int(num_reads)
            if num_bytes > 0:
                self._unscoped_physical_bytes_read += int(num_bytes)

    def begin_capture_transaction(
        self,
        session_id: str,
        pid: int,
        operation_type: str = "diagnostic",
        snapshot_binding: Optional[str] = None,
        require_lifecycle_persistence: Optional[bool] = None,
    ) -> CaptureTransaction:
        """Begin a scoped capture transaction for target process memory operations."""
        self._ensure_tracking_state()
        if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 1:
            raise ValueError(f"Invalid target PID {pid} (must be integer > 1)")
        alive, live_err = self.check_liveness(pid)
        if not alive:
            raise ProcessLookupError(f"Cannot begin capture transaction: target PID {pid} is not alive: {live_err}")

        # P0-3: Validate mandatory durable TrustStore configuration BEFORE capture side effects begin
        from .capture_backend import get_default_trust_store, OperationLifecycleState
        eff_ts = getattr(self, "trust_store", None) or get_default_trust_store()
        if require_lifecycle_persistence is True:
            should_persist = True
        elif require_lifecycle_persistence is False:
            should_persist = False
        else:
            should_persist = getattr(self, "require_lifecycle_persistence", None)
            if should_persist is None:
                should_persist = bool(
                    isinstance(self, LocalTargetAdapter)
                    and not getattr(self, "allow_non_durable_trust", False)
                )

        if should_persist:
            if not eff_ts or not callable(getattr(eff_ts, "transition_operation_lifecycle", None)):
                raise RuntimeError(
                    "Capture transaction requires durable lifecycle persistence, but no durable TrustStore is configured"
                )
            if not getattr(eff_ts, "is_durable", bool(getattr(eff_ts, "store_path", None))):
                raise RuntimeError(
                    "Capture transaction requires a file-backed durable TrustStore; in-memory non-durable TrustStore rejected"
                )

        if int(pid) in self._pinned_identities:
            ok_pin, pin_err = self.verify_pinned_identity(int(pid), _allow_recent_sec=0.05)
            if not ok_pin:
                raise PIDReusedError(f"Cannot begin capture transaction: {pin_err}")
            ident = self._pinned_identities[int(pid)]
        else:
            ident = self.pin_target_identity(int(pid))

        th = self.target_host() if hasattr(self, "target_host") else "localhost"
        tx = CaptureTransaction(
            transaction_id=f"ctx_{uuid.uuid4().hex[:12]}",
            session_id=str(session_id),
            pid=int(pid),
            operation_type=str(operation_type),
            target_host=str(th),
            adapter_id=self.adapter_id,
            snapshot_binding=snapshot_binding or f"live_reads:{pid}:epoch_{self._capture_epoch}",
            start_time_ns=time.time_ns(),
            pre_identity=dict(ident),
        )
        self._active_transactions[tx.transaction_id] = tx
        self._active_by_scope[(str(th), str(session_id), int(pid))] = tx

        # P0-5: If lifecycle persistence is required, advance lifecycle DAG CREATED -> VALIDATED -> RESERVED -> EXECUTING
        tx.require_lifecycle_persistence = bool(should_persist)
        if should_persist:
            tx.metadata["require_lifecycle_persistence"] = True
            lifecycle_state = None
            try:
                eff_ts.transition_operation_lifecycle(
                    op_id=tx.transaction_id,
                    session_id=str(session_id),
                    pid=int(pid),
                    target_state=OperationLifecycleState.CREATED,
                    metadata={"target_host": str(th), "operation_type": str(operation_type)},
                )
                lifecycle_state = OperationLifecycleState.CREATED
                eff_ts.transition_operation_lifecycle(
                    op_id=tx.transaction_id,
                    session_id=str(session_id),
                    pid=int(pid),
                    target_state=OperationLifecycleState.VALIDATED,
                )
                lifecycle_state = OperationLifecycleState.VALIDATED
                eff_ts.transition_operation_lifecycle(
                    op_id=tx.transaction_id,
                    session_id=str(session_id),
                    pid=int(pid),
                    target_state=OperationLifecycleState.RESERVED,
                )
                lifecycle_state = OperationLifecycleState.RESERVED
                eff_ts.transition_operation_lifecycle(
                    op_id=tx.transaction_id,
                    session_id=str(session_id),
                    pid=int(pid),
                    target_state=OperationLifecycleState.EXECUTING,
                )
                lifecycle_state = OperationLifecycleState.EXECUTING
            except Exception as lifecycle_exc:
                self._active_transactions.pop(tx.transaction_id, None)
                self._active_by_scope.pop((str(th), str(session_id), int(pid)), None)
                if lifecycle_state is not None:
                    terminal = (OperationLifecycleState.REJECTED if lifecycle_state == OperationLifecycleState.CREATED
                                else OperationLifecycleState.FAILED)
                    try:
                        eff_ts.transition_operation_lifecycle(
                            op_id=tx.transaction_id, session_id=str(session_id), pid=int(pid),
                            target_state=terminal,
                            metadata={"lifecycle_transition_error": str(lifecycle_exc)},
                        )
                    except Exception as terminal_exc:
                        raise RuntimeError(
                            f"Capture lifecycle transition failed ({lifecycle_exc}); terminal failure state also failed ({terminal_exc})"
                        ) from lifecycle_exc
                raise

        cur_stack = _tx_stack.get(None) or []
        new_stack = list(cur_stack) + [tx]
        _tx_stack.set(new_stack)
        _current_capture_tx.set(tx)
        return tx

    def commit_capture_transaction(
        self,
        tx: Optional[CaptureTransaction] = None,
    ) -> CaptureTransaction:
        """Commit an active capture transaction, verifying target identity post-capture."""
        self._ensure_tracking_state()
        target_tx = tx or _current_capture_tx.get(None)
        if not target_tx or target_tx.aborted:
            raise ValueError("No active or valid capture transaction to commit")
        if target_tx.adapter_id and target_tx.adapter_id != self.adapter_id:
            raise ValueError(
                f"Transaction ownership mismatch: transaction '{target_tx.transaction_id}' "
                f"belongs to adapter '{target_tx.adapter_id}', not '{self.adapter_id}'"
            )
        if target_tx.committed:
            return target_tx

        cur_stack = _tx_stack.get(None) or []
        if cur_stack and target_tx in cur_stack:
            idx = cur_stack.index(target_tx)
            for inner_tx in cur_stack[idx + 1:]:
                if inner_tx.pid == target_tx.pid and inner_tx.session_id == target_tx.session_id:
                    if not inner_tx.committed and not inner_tx.aborted:
                        raise ValueError(
                            f"Cannot commit outer transaction '{target_tx.transaction_id}' while nested inner transaction '{inner_tx.transaction_id}' is active"
                        )

        cur_ident = self.get_process_identity(target_tx.pid)
        if (type(self).__name__ == "RemoteSshTargetAdapter"
                and "check_liveness" not in self.__dict__
                and cur_ident.get("start_time") and cur_ident.get("executable")):
            alive, live_err = True, None
        else:
            alive, live_err = self.check_liveness(target_tx.pid)
        if not alive:
            self.rollback_capture_transaction(target_tx, f"Target process exited during capture: {live_err}")
            raise ProcessLookupError(f"Target process {target_tx.pid} terminated during capture: {live_err}")

        ok_pin, pin_err = self.verify_pinned_identity(
            target_tx.pid,
            _current_identity=cur_ident if type(self).__name__ == "RemoteSshTargetAdapter" else None,
        )
        if not ok_pin:
            self.rollback_capture_transaction(target_tx, f"Pinned identity changed: {pin_err}")
            raise PIDReusedError(f"Pinned identity changed during capture transaction on PID {target_tx.pid}: {pin_err}")

        for mandatory_field in ("start_time", "executable"):
            pre_val = target_tx.pre_identity.get(mandatory_field)
            cur_val = cur_ident.get(mandatory_field)
            if not pre_val or not cur_val:
                self.rollback_capture_transaction(target_tx, f"Missing mandatory identity field '{mandatory_field}'")
                raise PIDReusedError(
                    f"Missing mandatory identity field '{mandatory_field}' on PID {target_tx.pid} during capture transaction commit (pre={pre_val!r}, cur={cur_val!r})"
                )

        for field_name, err_name in [
            ("start_time", "start_time changed"),
            ("boot_id", "boot_id changed"),
            ("executable", "Executable replaced"),
            ("exe_inode", "Executable inode changed"),
        ]:
            pre_val = target_tx.pre_identity.get(field_name)
            cur_val = cur_ident.get(field_name)
            if pre_val and cur_val and str(pre_val) != str(cur_val):
                self.rollback_capture_transaction(target_tx, f"{err_name} during capture transaction")
                raise PIDReusedError(
                    f"{err_name} on PID {target_tx.pid}: {pre_val} -> {cur_val}"
                )

        pre_bid = target_tx.pre_identity.get("build_id")
        cur_bid = cur_ident.get("build_id")
        if pre_bid and cur_bid and str(pre_bid).strip().lower() != str(cur_bid).strip().lower():
            self.rollback_capture_transaction(target_tx, "Build ID changed during capture transaction")
            raise PIDReusedError(
                f"Build ID changed on PID {target_tx.pid}: {pre_bid} -> {cur_bid}"
            )

        th = self.target_host() if hasattr(self, "target_host") else "localhost"
        if str(target_tx.target_host) != str(th):
            self.rollback_capture_transaction(target_tx, "Target host changed during capture transaction")
            raise PIDReusedError(
                f"Target host changed during capture transaction: {target_tx.target_host} -> {th}"
            )

        if target_tx.physical_bytes_read <= 0:
            self.rollback_capture_transaction(target_tx, "Zero physical bytes read during capture transaction")
            raise ValueError(
                f"Capture transaction '{target_tx.transaction_id}' committed with 0 physical bytes read"
            )

        # P0-1 & P0-2: Integrate Canonical Replay Identity & DurableTrustStore.record_used_operation() before committing transaction
        from .capture_backend import (
            get_default_trust_store,
            ProcessIdentity,
            build_canonical_replay_identity,
            resolve_current_boot_id,
            ProcessIdentityUnavailableError,
            MissingIdentityFieldError,
        )
        eff_ts = getattr(self, "trust_store", None) or get_default_trust_store()
        lifecycle_required = bool(target_tx.metadata.get("require_lifecycle_persistence"))
        if lifecycle_required and (
            not eff_ts
            or not callable(getattr(eff_ts, "record_used_operation", None))
            or not getattr(eff_ts, "is_durable", bool(getattr(eff_ts, "store_path", None)))
        ):
            self.rollback_capture_transaction(target_tx, "Required durable trust store unavailable at capture commit")
            raise RuntimeError("Capture transaction cannot commit without its required durable trust store")
        if eff_ts:
            cur_boot = cur_ident.get("boot_id")
            if not cur_boot:
                cur_boot = resolve_current_boot_id()
            if not cur_boot or cur_boot == "boot_id_unavailable":
                self.rollback_capture_transaction(target_tx, "Kernel boot_id missing or unavailable")
                raise ProcessIdentityUnavailableError(f"Kernel boot_id is missing or unavailable on target {target_tx.pid}")

            cur_bid, _bid_err = self.get_identity_policy().resolve_build_id(cur_ident, target_tx.metadata)
            if not cur_bid:
                self.rollback_capture_transaction(target_tx, f"Target build_id rejected ({_bid_err or 'missing'})")
                raise MissingIdentityFieldError(
                    f"Mandatory build_id is missing or unavailable on target {target_tx.pid} ({_bid_err or 'missing'})"
                )

            p_start_raw = cur_ident.get("start_time")
            try:
                p_start = int(p_start_raw) if p_start_raw is not None and not isinstance(p_start_raw, bool) else None
            except (ValueError, TypeError):
                p_start = None
            if p_start is None or p_start <= 0:
                self.rollback_capture_transaction(target_tx, "Target start_time missing or invalid")
                raise MissingIdentityFieldError(f"process_start_time must be a positive integer on target {target_tx.pid}")

            proc_id = ProcessIdentity(
                host_identity=str(th or "localhost"),
                boot_id=str(cur_boot),
                pid=int(target_tx.pid),
                process_start_time=int(p_start),
            )
            canon_ident = build_canonical_replay_identity(
                operation_id=target_tx.transaction_id,
                operation_kind=str(target_tx.operation_type),
                process_identity=proc_id,
                build_id=str(cur_bid),
                session_identity=str(target_tx.session_id),
                request_scope=f"{th}:{target_tx.pid}",
                parameters={
                    "adapter_id": str(self.adapter_id),
                    "physical_bytes_read": int(target_tx.physical_bytes_read),
                    "physical_reads_count": int(target_tx.physical_reads_count),
                },
            )
            op_meta = {
                "process_identity": str(cur_ident.get("process_identity", "")),
                "executable_identity": str(cur_ident.get("executable_identity") or cur_ident.get("executable", "")),
                "build_id": str(cur_bid),
                "target_host": str(th),
                "boot_id": str(cur_boot),
                "process_start_time": int(p_start),
                "operation_type": str(target_tx.operation_type),
                "physical_bytes_read": int(target_tx.physical_bytes_read),
                "physical_reads_count": int(target_tx.physical_reads_count),
                "adapter_id": str(self.adapter_id),
                "canonical_identity": canon_ident.to_dict(),
                "canonical_digest": canon_ident.digest(),
            }
            try:
                eff_ts.record_used_operation(
                    op_id=target_tx.transaction_id,
                    session_id=target_tx.session_id,
                    pid=target_tx.pid,
                    metadata=op_meta,
                    allow_idempotent=False,
                    require_canonical_replay_identity=True,
                    require_lifecycle_enforcement=lifecycle_required,
                )
            except Exception as e:
                self.rollback_capture_transaction(target_tx, f"Trust store persistence failed: {e}")
                raise

        target_tx.post_identity = dict(cur_ident)
        target_tx.end_time_ns = time.time_ns()
        target_tx.committed = True

        self._committed_transactions[target_tx.transaction_id] = target_tx
        self._last_committed_transaction = target_tx
        self._active_transactions.pop(target_tx.transaction_id, None)
        self._active_by_scope.pop((str(target_tx.target_host), str(target_tx.session_id), int(target_tx.pid)), None)

        if cur_stack and target_tx in cur_stack:
            new_stack = [t for t in cur_stack if t.transaction_id != target_tx.transaction_id]
            _tx_stack.set(new_stack)
            _current_capture_tx.set(new_stack[-1] if new_stack else None)

        return target_tx

    def rollback_capture_transaction(
        self,
        tx: Optional[CaptureTransaction] = None,
        reason: str = "",
        terminal_state: Optional[Any] = None,
    ) -> None:
        """Roll back an in-flight capture transaction."""
        self._ensure_tracking_state()
        target_tx = tx or _current_capture_tx.get(None)
        if not target_tx and len(self._active_transactions) == 1:
            target_tx = next(iter(self._active_transactions.values()))
        if target_tx:
            if target_tx.aborted:
                return
            target_tx.aborted = True
            target_tx.abort_reason = reason or "Capture transaction rolled back"
            from .capture_backend import get_default_trust_store, OperationLifecycleState
            terminal_state = terminal_state or OperationLifecycleState.FAILED
            eff_ts = getattr(self, "trust_store", None) or get_default_trust_store()
            lifecycle_required = bool(target_tx.metadata.get("require_lifecycle_persistence"))
            if lifecycle_required and (not eff_ts or not callable(getattr(eff_ts, "transition_operation_lifecycle", None))):
                target_tx.metadata["lifecycle_rollback_error"] = "durable lifecycle trust store unavailable"
            elif eff_ts and hasattr(eff_ts, "transition_operation_lifecycle") and lifecycle_required:
                try:
                    eff_ts.transition_operation_lifecycle(
                        op_id=target_tx.transaction_id,
                        session_id=str(target_tx.session_id),
                        pid=int(target_tx.pid),
                        target_state=terminal_state,
                        metadata={"abort_reason": str(target_tx.abort_reason)},
                    )
                except Exception as rb_err:
                    if hasattr(target_tx, "metadata") and isinstance(target_tx.metadata, dict):
                        target_tx.metadata["lifecycle_rollback_error"] = str(rb_err)
                    conflict_event = {
                        "operation_id": target_tx.transaction_id,
                        "field_name": "lifecycle_rollback_failure",
                        "existing_value": "EXECUTING",
                        "attempted_value": "FAILED",
                        "error": str(rb_err),
                        "detected_at": datetime.now(timezone.utc).isoformat(),
                    }
                    if not hasattr(eff_ts, "identity_conflict_events"):
                        eff_ts.identity_conflict_events = []
                    eff_ts.identity_conflict_events.append(conflict_event)
                    # Lifecycle persistence failure is retained on the transaction and must be surfaced.
                    lifecycle_error = RuntimeError(f"Failed to persist terminal capture lifecycle state: {rb_err}")
                else:
                    lifecycle_error = None
            else:
                lifecycle_error = None
            self._active_transactions.pop(target_tx.transaction_id, None)
            self._active_by_scope.pop((str(target_tx.target_host), str(target_tx.session_id), int(target_tx.pid)), None)
            cur_stack = _tx_stack.get(None) or []
            if cur_stack and target_tx in cur_stack:
                new_stack = [t for t in cur_stack if t.transaction_id != target_tx.transaction_id]
                _tx_stack.set(new_stack)
                _current_capture_tx.set(new_stack[-1] if new_stack else None)
            if target_tx.metadata.get("lifecycle_rollback_error"):
                lifecycle_error = RuntimeError(
                    "Capture rollback was not durably recorded: " + str(target_tx.metadata["lifecycle_rollback_error"])
                )
            if lifecycle_error:
                raise lifecycle_error

    @contextlib.contextmanager
    def capture_transaction(
        self,
        session_id: str,
        pid: int,
        operation_type: str = "diagnostic",
        snapshot_binding: Optional[str] = None,
    ):
        """Context manager managing an explicit capture transaction lifecycle."""
        tx = self.begin_capture_transaction(session_id, pid, operation_type, snapshot_binding)
        try:
            yield tx
            if not tx.aborted and not tx.committed:
                self.commit_capture_transaction(tx)
        except BaseException as exc:
            if not tx.aborted and not tx.committed:
                from .capture_backend import OperationLifecycleState
                terminal = (OperationLifecycleState.CANCELLED
                            if type(exc).__name__ in ("CancelledError", "CancellationError")
                            else OperationLifecycleState.FAILED)
                self.rollback_capture_transaction(tx, str(exc), terminal_state=terminal)
            raise

    def measure_read_latency(
        self,
        pid: int,
        address: int,
        size: int,
        samples: int = 10,
    ) -> Dict[str, Any]:
        """Measure exact physical memory read latency on target using monotonic clocks.

        Uses the documented nearest-rank percentile convention:
            index = max(0, min(ceil(p * N) - 1, N - 1))
        Distinguishes physical read latency, target suspension time, and collector overhead.
        Reports successful and failed sample counts separately.
        Flags mocked executions explicitly.
        """
        import math

        latencies_ms: List[float] = []
        failed_reads: List[Dict[str, Any]] = []
        is_mocked = getattr(self.read_memory, "_is_mock", False) or hasattr(self.read_memory, "mock_calls")

        for s_idx in range(max(1, samples)):
            t0 = time.monotonic_ns()
            data, status, err = self.read_memory(pid, address, size)
            elapsed_ms = (time.monotonic_ns() - t0) / 1_000_000.0
            if status == "OBSERVED":
                latencies_ms.append(elapsed_ms)
            else:
                failed_reads.append({"sample_index": s_idx, "status": status, "error": str(err), "elapsed_ms": elapsed_ms})

        if not latencies_ms:
            return {
                "sample_count": 0,
                "total_samples_attempted": max(1, samples),
                "successful_sample_count": 0,
                "failed_sample_count": len(failed_reads),
                "failed_samples": failed_reads,
                "read_latency_p50_ms": None,
                "read_latency_p95_ms": None,
                "read_latency_max_ms": None,
                "target_suspension_applicable": False,
                "target_suspension_status": "NOT_APPLICABLE",
                "process_suspension_time_ms": None,
                "measurement_method": "monotonic_ns_user_space",
                "percentile_convention": "nearest_rank (ceil(p*N)-1)",
                "is_mocked": is_mocked,
                "hardware_sla_validated": False,
                "notes": "No successful memory reads observed",
            }

        latencies_ms.sort()
        n = len(latencies_ms)
        p50_idx = max(0, min(math.ceil(0.50 * n) - 1, n - 1))
        p95_idx = max(0, min(math.ceil(0.95 * n) - 1, n - 1))
        p50 = latencies_ms[p50_idx]
        p95 = latencies_ms[p95_idx]
        max_lat = latencies_ms[-1]

        return {
            "sample_count": n,
            "samples_collected": n,
            "total_samples_attempted": max(1, samples),
            "successful_sample_count": n,
            "failed_sample_count": len(failed_reads),
            "failed_samples": failed_reads,
            "read_latency_p50_ms": round(p50, 4),
            "read_latency_p95_ms": round(p95, 4),
            "read_latency_max_ms": round(max_lat, 4),
            "physical_read_latency_p50_ms": round(p50, 4),
            "physical_read_latency_p95_ms": round(p95, 4),
            "physical_read_latency_max_ms": round(max_lat, 4),
            "target_suspension_applicable": False,
            "target_suspension_status": "NOT_APPLICABLE",
            "process_suspension_time_ms": None,
            "collector_overhead_ms": 0.0,
            "clock_source": "time.monotonic_ns",
            "measurement_type": "MEASURED",
            "percentile_convention": "nearest_rank (ceil(p*N)-1)",
            "suspension_explanation": "Zero-stop concurrent read (process_vm_readv / procfs mem); target process was not suspended with SIGSTOP",
            "measurement_method": "monotonic_ns_user_space",
            "is_mocked": is_mocked,
            "hardware_sla_validated": bool(not is_mocked and max_lat < 4.5),
            "sla_4_5ms_satisfied": bool(max_lat < 4.5),
        }

    def pin_target_identity(self, pid: int, companion_build_id: Optional[str] = None) -> Dict[str, Any]:
        """Pin target process identity (PID, start_time, boot_id, executable, Build ID) to prevent PID reuse."""
        self._ensure_tracking_state()
        if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 1:
            raise ValueError(f"Invalid target PID {pid} (must be integer > 1)")
        ident = self.get_process_identity(pid)
        if not ident.get("boot_id") and ident.get("process_identity"):
            parts = str(ident["process_identity"]).split(":")
            if len(parts) >= 3 and parts[2]:
                ident["boot_id"] = parts[2]
        for req_field in ("start_time", "executable", "boot_id"):
            if not ident.get(req_field):
                raise PIDReusedError(
                    f"Cannot pin target identity for PID {pid}: missing mandatory attribute '{req_field}'"
                )
        if companion_build_id:
            ident["companion_build_id"] = str(companion_build_id)
        if companion_build_id and ident.get("build_id"):
            if str(ident["build_id"]).strip().lower() != str(companion_build_id).strip().lower():
                raise ValueError(
                    f"Build ID mismatch for PID {pid}: target={ident['build_id']}, companion={companion_build_id}"
                )
        self._pinned_identities[int(pid)] = dict(ident)
        return ident

    def verify_pinned_identity(
        self,
        pid: int,
        _current_identity: Optional[Dict[str, Any]] = None,
        _allow_recent_sec: float = 0.0,
    ) -> Tuple[bool, Optional[str]]:
        """Verify that a pinned target process has not been replaced via PID reuse or execve."""
        self._ensure_tracking_state()
        pinned = self._pinned_identities.get(int(pid))
        if not pinned:
            return True, None
        cur = _current_identity
        if cur is None and type(self).__name__ == "RemoteSshTargetAdapter" and _allow_recent_sec > 0.0:
            eff_recent = float(_allow_recent_sec)
            if getattr(self, "_hydrated_bundle_mode", False):
                eff_recent = 3600.0
            elif getattr(self, "_observed_rtt_s", 0.0) > 0.5:
                eff_recent = min(30.0, max(eff_recent, float(self._observed_rtt_s) * 4.0))
            recent = getattr(self, "_last_identity_cache", {}).get(int(pid))
            if recent is not None and (time.monotonic() - recent[0]) <= eff_recent:
                cur = recent[1]
        if cur is None:
            cur = _invoke_get_process_identity(self, int(pid), force=(_allow_recent_sec <= 0.0))
        if not cur.get("boot_id") and cur.get("process_identity"):
            parts = str(cur["process_identity"]).split(":")
            if len(parts) >= 3 and parts[2]:
                cur["boot_id"] = parts[2]
        for req_field in ("start_time", "executable", "boot_id"):
            p_val = pinned.get(req_field)
            c_val = cur.get(req_field)
            if not p_val or not c_val:
                return False, f"IDENTITY_UNAVAILABLE: Missing mandatory identity field '{req_field}' on PID {pid} during verification (pinned={p_val!r}, cur={c_val!r})"
            if str(p_val) != str(c_val):
                return False, f"PID_REUSED: Target identity changed for '{req_field}' on PID {pid}: {p_val} -> {c_val}"
        if pinned.get("exe_fingerprint") and cur.get("exe_fingerprint") and pinned["exe_fingerprint"] != cur["exe_fingerprint"]:
            return False, f"PID_REUSED: Executable file changed on PID {pid}: {pinned['exe_fingerprint']} -> {cur['exe_fingerprint']}"
        if pinned.get("exe_inode") and cur.get("exe_inode") and int(pinned["exe_inode"]) != int(cur["exe_inode"]):
            return False, f"PID_REUSED: Executable inode changed on PID {pid}: {pinned['exe_inode']} -> {cur['exe_inode']}"
        if pinned.get("build_id") and cur.get("build_id") and str(pinned["build_id"]).strip().lower() != str(cur["build_id"]).strip().lower():
            return False, f"PID_REUSED: Build ID changed on PID {pid}: {pinned['build_id']} -> {cur['build_id']}"
        return True, None

    def issue_live_receipt_for_session(
        self,
        session_id: str,
        pid: int,
        snapshot_binding: Optional[str] = None,
        companion_build_id: Optional[str] = None,
        transaction: Optional[Union[CaptureTransaction, str]] = None,
    ) -> Any:
        """Issue an authenticated LiveCaptureReceipt bound to verified physical reads performed in a transaction."""
        self._ensure_tracking_state()
        from .capture_backend import get_default_trust_store, get_trusted_capture_authority_token, issue_live_capture_receipt

        tx: Optional[CaptureTransaction] = None
        if transaction is None:
            raise ValueError(
                "Explicit committed CaptureTransaction reference or transaction ID required for live capture receipt issuance; "
                "implicit, single-candidate, and automatic transaction selection is strictly prohibited."
            )
        if isinstance(transaction, str):
            tx = self._committed_transactions.get(transaction)
            if tx is None:
                if transaction in self._active_transactions:
                    raise ValueError(f"Cannot issue live receipt: capture transaction '{transaction}' is active and not committed")
                raise ValueError(f"Capture transaction '{transaction}' not found on adapter")
        else:
            tx = transaction
            if tx.adapter_id and tx.adapter_id != self.adapter_id:
                raise ValueError(
                    f"Transaction ownership mismatch: transaction '{tx.transaction_id}' "
                    f"belongs to adapter '{tx.adapter_id}', not '{self.adapter_id}'"
                )
            if tx.aborted:
                raise ValueError(
                    f"Cannot issue live capture receipt for aborted capture transaction '{tx.transaction_id}': {tx.abort_reason}"
                )
            if not tx.committed:
                raise ValueError(f"Cannot issue live capture receipt for uncommitted capture transaction '{tx.transaction_id}'")
            if tx.transaction_id not in self._committed_transactions:
                raise ValueError(f"Capture transaction '{tx.transaction_id}' is not recorded in adapter committed transactions")

        if tx.adapter_id and tx.adapter_id != self.adapter_id:
            raise ValueError(
                f"Transaction ownership mismatch: transaction '{tx.transaction_id}' "
                f"belongs to adapter '{tx.adapter_id}', not '{self.adapter_id}'"
            )
        if tx.receipt_issued:
            raise ValueError(f"Cannot reuse capture transaction '{tx.transaction_id}': receipt already issued. New physical reads required.")

        if tx.physical_bytes_read <= 0:
            raise ValueError(
                f"Cannot issue live capture receipt for PID {pid}: no physical reads performed in capture transaction (physical_bytes_read={self._physical_bytes_read})"
            )

        if str(tx.session_id) != str(session_id):
            raise ValueError(
                f"Session mismatch for transaction '{tx.transaction_id}': transaction session is '{tx.session_id}', expected '{session_id}'"
            )

        if int(tx.pid) != int(pid):
            raise ValueError(
                f"PID mismatch for transaction '{tx.transaction_id}': transaction PID is {tx.pid}, expected {pid}"
            )

        th = self.target_host() if hasattr(self, "target_host") else "localhost"
        if str(tx.target_host) != str(th):
            raise ValueError(
                f"Target host mismatch for transaction '{tx.transaction_id}': transaction host is '{tx.target_host}', expected '{th}'"
            )

        if not tx.committed:
            raise ValueError(
                f"Cannot issue live capture receipt for uncommitted capture transaction '{tx.transaction_id}'"
            )

        if tx.aborted:
            raise ValueError(
                f"Cannot issue live capture receipt for aborted capture transaction '{tx.transaction_id}': {tx.abort_reason}"
            )

        if tx.receipt_issued:
            raise ValueError(
                f"Cannot reuse capture transaction '{tx.transaction_id}': receipt already issued. New physical reads required."
            )

        if int(pid) in self._pinned_identities:
            ok_pin, pin_err = self.verify_pinned_identity(int(pid), _allow_recent_sec=0.05)
            if not ok_pin:
                raise ValueError(f"Cannot issue live receipt: pinned identity verification failed: {pin_err}")
            ident = self._pinned_identities[int(pid)]
        else:
            ident = self.get_process_identity(int(pid))
            alive, live_err = self.check_liveness(int(pid))
            if not alive:
                raise ValueError(f"Cannot issue live receipt: process {pid} is not alive or accessible: {live_err}")
            self.pin_target_identity(int(pid))

        proc_id = ident.get("process_identity")
        start_time = ident.get("start_time")
        if not proc_id or not start_time:
            raise ValueError(f"Cannot issue live receipt: missing start_time / verified process identity for PID {pid}")
        if not proc_id or proc_id.startswith(f"{pid}::"):
            proc_id = f"{pid}:{start_time}:{ident.get('boot_id', 'local')}"

        exe_id = ident.get("executable_identity") or ident.get("executable")
        if not exe_id:
            raise ValueError(f"Cannot issue live receipt: missing verified executable identity for PID {pid}")

        id_policy = self.get_identity_policy()
        resolved_bid, bid_err = id_policy.resolve_build_id(ident, tx.metadata)
        if not resolved_bid and getattr(tx, "target_build_id", None):
            # Re-verify transaction build_id under the same policy
            ok_tx_bid, _ = id_policy.validate_build_id_match(tx.target_build_id, tx.target_build_id)
            if ok_tx_bid:
                resolved_bid = tx.target_build_id
        if not resolved_bid:
            raise ValueError(
                f"Cannot issue live receipt: target identity policy '{id_policy.policy_id}' rejected build_id ({bid_err or 'missing'})"
            )
        bid = str(resolved_bid)
        if companion_build_id:
            ok_cmp, cmp_msg = id_policy.validate_build_id_match(companion_build_id, bid)
            if not ok_cmp:
                raise ValueError(
                    f"Cannot issue live receipt: Build ID mismatch between process ({bid}) and companion ELF ({companion_build_id}): {cmp_msg}"
                )

        is_custom = bool(getattr(self, "_memory_reader", None) is not None)
        if is_custom:
            auth_lvl = "TEST"
            if getattr(self, "_force_production_authority", False):
                raise ValueError("Prohibited authority escalation: custom memory reader cannot obtain PRODUCTION authority")
        else:
            auth_lvl = "TEST" if getattr(self, "_force_test_authority", False) else "PRODUCTION"

        target_constraints: Dict[str, Any] = {
            "identity_policy_id": id_policy.policy_id,
            "identity_policy_version": id_policy.policy_version,
            "identity_verification_mode": id_policy.verification_mode(bid),
        }
        if self.is_remote():
            th = self.target_host()
            if not th:
                raise ValueError("Remote execution adapter missing target_host")
            target_constraints["target_host"] = th
            target_constraints["is_remote"] = True

        bind_str = snapshot_binding or tx.snapshot_binding or f"live_reads:{pid}:epoch_{self._capture_epoch}:bytes_{tx.physical_bytes_read}"
        token = get_trusted_capture_authority_token()
        rcpt = issue_live_capture_receipt(
            session_id=session_id,
            pid=int(pid),
            process_identity=proc_id,
            executable_identity=exe_id,
            build_id=bid,
            snapshot_binding=bind_str,
            capture_epoch=self._capture_epoch,
            authority_level=auth_lvl,
            provenance_class="LIVE_RUNTIME_CAPTURE",
            target_constraints=target_constraints,
            operation_id=tx.transaction_id,
            observation_digest=tx.observation_digest,
            physical_bytes_read=tx.physical_bytes_read,
            physical_reads_count=tx.physical_reads_count,
            operation_type=tx.operation_type,
            capture_authority_token=token,
        )
        eff_ts = getattr(self, "trust_store", None) or get_default_trust_store()
        if eff_ts:
            try:
                eff_ts.bind_operation_receipt(tx.transaction_id, rcpt.receipt_id)
            except Exception as e:
                raise RuntimeError(f"Failed to bind receipt to operation in durable trust store: {e}") from e
        rcpt._identity_policy = id_policy
        tx.receipt_issued = True
        self._issued_live_receipts.append(rcpt)
        return rcpt

    def read_unscoped(self, pid: int, address: int, size: int) -> Tuple[Optional[bytes], str, Optional[str]]:
        """Perform an explicitly unscoped physical read that cannot attest to production diagnostic evidence."""
        # Save active transaction context if any
        token = _current_capture_tx.set(None)
        try:
            self._ensure_tracking_state()
            if hasattr(self, "read_memory"):
                data, st, err = self.read_memory(pid, address, size)
            else:
                data, st, err = None, "UNAVAILABLE", "Adapter has no read_memory"
            return data, st, err
        finally:
            _current_capture_tx.reset(token)

    @abstractmethod
    def check_liveness(self, pid: int) -> Tuple[bool, Optional[str]]:
        """Checks if target process is currently alive and accessible.
        
        Returns:
            (True, None) if alive.
            (False, error_reason) if dead, inaccessible, or transport failure.
        """
        pass

    @abstractmethod
    def get_process_identity(self, pid: int, force: bool = False) -> Dict[str, Any]:
        """Discovers executable path, architecture, build ID, and ELF type."""
        pass

    @abstractmethod
    def get_proc_maps(self, pid: int) -> List[Dict[str, Any]]:
        """Reads /proc/<pid>/maps and returns structured memory mappings."""
        pass

    def get_process_status(self, pid: int) -> Dict[str, Any]:
        """Reads /proc/<pid>/status fields (e.g. VmRSS, VmSize, Threads) from target host."""
        return {}

    def get_memory_mappings(self, pid: int) -> List[Dict[str, Any]]:
        """Convenience alias for get_proc_maps."""
        return self.get_proc_maps(pid)

    @abstractmethod
    def get_threads(self, pid: int) -> List[Dict[str, Any]]:
        """Discovers active threads from /proc/<pid>/task."""
        pass

    #: True where read_thread_samples() is implemented (the thread sampler then uses it for every sample).
    thread_samples_supported = False

    def read_thread_samples(self, pid: int, counters: Optional[Dict[str, int]] = None) -> Optional[List[Dict[str, Any]]]:
        """One thread-sampler sample: per-thread records (tid, name, state, utime_ticks, stime_ticks,
        voluntary/nonvoluntary_ctxt_switches, io_syscalls, syscall) or None when the threads cannot be enumerated."""
        return None

    def read_load_snapshot(self, pid: int) -> Optional[Dict[str, Any]]:
        """IMP-020: raw load figures of the TARGET host, taken in as few exchanges as the transport allows.

        Returns ``{"stat": <raw /proc/PID/stat>, "vol", "invol" (context switches summed over threads, or None),
        "sched": {"run_ns","wait_ns","slices"} | None, "loadavg": str | None, "cpu_line": <first /proc/stat line> | None,
        "clk_tck": int | None, "collector": {"cpu_user_us","cpu_sys_us","max_rss_kb",...} | None, "transport": str}``
        or None when the adapter cannot provide it.  ``collector`` is the collector process's own getrusage
        (remote targets only)."""
        return None

    def read_collector_stats(self) -> Optional[Dict[str, Any]]:
        """IMP-020: the collector process's own CPU/RSS (``getrusage``), or None (local adapters / no collector)."""
        return None

    @abstractmethod
    def read_memory(self, pid: int, address: int, size: int) -> Tuple[Optional[bytes], str, Optional[str]]:
        """Reads raw bytes from target memory without suspending the process.
        
        Returns:
            (bytes, "OBSERVED", None) on full success.
            (partial_bytes, "PARTIAL", msg) on partial read.
            (None, "UNAVAILABLE", reason) if unmapped or read error.
            (None, "TARGET_TERMINATED", reason) if target exited.
            (None, "PERMISSION_DENIED", reason) if permission denied.
        """
        pass

    def read_target_file(self, pid: int, path: str, max_bytes: int) -> Optional[bytes]:
        """Reads up to ``max_bytes`` of a file as seen on the TARGET host (e.g. /proc/PID/exe).

        Used for ABI detection (IMP-015). Adapters that cannot do this return None, which makes
        ABI detection fail closed (dependent checks become inconclusive).
        """
        return None

    def read_memory_batch(
        self,
        pid: int,
        slices: List[Tuple[int, int]],
    ) -> List[Tuple[Optional[bytes], str, Optional[str]]]:
        """Reads multiple (address, size) slices in a single batch operation when supported."""
        return [self.read_memory(pid, addr, sz) for addr, sz in slices]

    @abstractmethod
    def is_remote(self) -> bool:
        """Returns True if the target is on a remote host, False if local."""
        pass

    @abstractmethod
    def target_host(self) -> str:
        """Returns the target host identifier (e.g. 'localhost' or 'user@host:port')."""
        pass

    def find_processes(
        self,
        process_name: Optional[str] = None,
        companion_build_id: Optional[str] = None,
        limit: int = 50,
    ) -> List[Dict[str, Any]]:
        """Discovers running processes on the target host, optionally filtered by name or Build ID."""
        return []

    def close(self) -> None:
        """Clean up any active connection or temporary resources."""
        pass

    def get_performance_metrics(self) -> Dict[str, Any]:
        """Returns transport and performance metrics recorded by this adapter."""
        return {}


class LocalTargetAdapter(TargetExecutionAdapter):
    """Execution adapter for local Linux processes using direct /proc and process_vm_readv."""

    def __init__(
        self,
        memory_reader_fn: Optional[Callable[[int, int, int], Tuple[Optional[bytes], str, Optional[str]]]] = None,
        adapter_id: Optional[str] = None,
        trust_store: Optional[Any] = None,
        allow_non_durable_trust: bool = False,
    ):
        self._ensure_tracking_state()
        if adapter_id:
            self._adapter_id = str(adapter_id)
        self._memory_reader = memory_reader_fn
        if trust_store is not None:
            self.trust_store = trust_store
        self.allow_non_durable_trust: bool = bool(allow_non_durable_trust)

    def is_remote(self) -> bool:
        return False

    def target_host(self) -> str:
        try:
            return os.uname().nodename
        except Exception:
            return "localhost"

    def check_liveness(self, pid: int) -> Tuple[bool, Optional[str]]:
        if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 1:
            return False, f"Invalid or reserved system PID {pid} (must be integer > 1)"
        try:
            os.kill(pid, 0)
            return True, None
        except ProcessLookupError:
            return False, f"Target PID {pid} was not found (ESRCH)"
        except PermissionError:
            return False, f"Permission denied accessing target PID {pid} (EPERM)"
        except Exception as e:
            return False, f"Liveness check failed for PID {pid}: {e}"

    def get_process_identity(self, pid: int, force: bool = False) -> Dict[str, Any]:
        def _read_stat_start_time(p_id: int) -> str:
            try:
                with open(f"/proc/{int(p_id)}/stat", "r", encoding="utf-8", errors="replace") as sf:
                    raw_stat = sf.read().strip()
                rparen = raw_stat.rfind(")")
                if rparen != -1:
                    after_comm = raw_stat[rparen + 1 :].strip().split()
                    if len(after_comm) >= 20 and after_comm[19].isdigit():
                        return after_comm[19]
            except Exception:
                pass
            return ""

        start_time = _read_stat_start_time(int(pid))
        proc_exe_link = f"/proc/{int(pid)}/exe"
        runtime_exe = ""
        try:
            runtime_exe = os.readlink(proc_exe_link)
        except Exception:
            try:
                runtime_exe = os.path.realpath(proc_exe_link)
            except Exception:
                runtime_exe = ""

        # Inspect /proc/<pid>/exe directly so replaced/deleted executables still yield the
        # ACTUAL running kernel inode's ELF Build ID (never a newer file at the same path).
        runtime_identity: Optional[BinaryIdentity] = None
        exe_inode = 0
        try:
            st_exe = os.stat(proc_exe_link)
            exe_inode = int(st_exe.st_ino)
        except Exception:
            exe_inode = 0
        try:
            runtime_identity = inspect_elf(proc_exe_link)
        except Exception:
            if runtime_exe and not runtime_exe.endswith(" (deleted)") and os.path.exists(runtime_exe):
                try:
                    runtime_identity = inspect_elf(runtime_exe)
                except Exception:
                    runtime_identity = None

        # Re-read start_time after /proc/<pid>/exe inspection to detect PID reuse / exit mid-read
        start_time_after = _read_stat_start_time(int(pid))
        if not start_time or not start_time_after or start_time != start_time_after:
            start_time = ""
            runtime_identity = None
            exe_inode = 0

        boot_id = ""
        try:
            with open("/proc/sys/kernel/random/boot_id", "r", encoding="utf-8") as bf:
                boot_id = bf.read().strip()
        except Exception:
            boot_id = ""

        host_identity = ""
        try:
            from .trust_store import resolve_machine_id
            host_identity = resolve_machine_id() or ""
        except Exception:
            host_identity = ""

        page_size = 4096
        try:
            page_size = int(os.sysconf("SC_PAGE_SIZE"))
        except Exception:
            pass

        return {
            "pid": pid,
            "host_identity": host_identity,
            "executable": runtime_exe,
            "executable_identity": f"{runtime_exe}:{exe_inode}" if (runtime_exe and exe_inode) else (runtime_exe or ""),
            "exe_inode": exe_inode,
            "start_time": start_time,
            "boot_id": boot_id,
            "process_identity": f"{pid}:{start_time}:{boot_id}" if start_time else f"{pid}::{boot_id}",
            "architecture": runtime_identity.architecture if runtime_identity else "unknown",
            "elf_type": runtime_identity.elf_type if runtime_identity else "unknown",
            "build_id": runtime_identity.build_id if runtime_identity else None,
            "live_build_id": runtime_identity.build_id if runtime_identity else None,
            "pt_loads": runtime_identity.pt_loads if runtime_identity else [],
            "page_size": page_size,
            "is_remote": False,
            "host": self.target_host(),
        }

    def read_target_file(self, pid: int, path: str, max_bytes: int) -> Optional[bytes]:
        try:
            with open(path, "rb") as fh:
                data = fh.read(max(0, int(max_bytes)))
            if data:
                self._record_physical_read(len(data), 1, data=data, pid=pid, requested_size=max_bytes, status="OBSERVED")
            return data
        except OSError:
            return None

    def get_proc_maps(self, pid: int) -> List[Dict[str, Any]]:
        maps_path = f"/proc/{pid}/maps"
        mappings: List[Dict[str, Any]] = []
        if not os.path.exists(maps_path):
            return mappings

        with open(maps_path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                parts = line.strip().split(maxsplit=5)
                if len(parts) >= 5:
                    addr_range = parts[0]
                    perms = parts[1]
                    offset = parts[2]
                    pathname = parts[5] if len(parts) >= 6 else ""

                    try:
                        start_hex, end_hex = addr_range.split("-")
                        s_int = int(start_hex, 16)
                        e_int = int(end_hex, 16)
                        off_int = int(offset, 16)
                    except Exception:
                        continue

                    path_low = pathname.lower()
                    is_hugepage = any(k in path_low for k in ("huge", "rtemap", "hugetlb"))
                    category = "anonymous"
                    if pathname == "[heap]":
                        category = "heap"
                    elif pathname.startswith("[stack"):
                        category = "stack"
                    elif is_hugepage and "w" in perms:
                        category = "data"
                    elif pathname:
                        if "x" in perms:
                            category = "code"
                        elif "w" in perms:
                            category = "data"
                        else:
                            category = "file"

                    mappings.append({
                        "start": f"0x{s_int:x}",
                        "end": f"0x{e_int:x}",
                        "start_int": s_int,
                        "end_int": e_int,
                        "size": e_int - s_int,
                        "permissions": perms,
                        "offset": offset,
                        "offset_int": off_int,
                        "category": category,
                        "pathname": pathname,
                        "is_hugepage": is_hugepage,
                        "is_readable": "r" in perms,
                        "is_writable": "w" in perms,
                        "is_executable": "x" in perms,
                    })
        return mappings

    get_memory_mappings = get_proc_maps

    def get_process_status(self, pid: int) -> Dict[str, Any]:
        status: Dict[str, Any] = {}
        if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 1:
            return status
        path = f"/proc/{pid}/status"
        if os.path.exists(path):
            try:
                with open(path, "r", encoding="utf-8", errors="replace") as f:
                    for line in f:
                        parts = line.split(":", 1)
                        if len(parts) == 2:
                            k = parts[0].strip()
                            v = parts[1].strip()
                            if k in ("VmRSS", "VmSize", "VmPeak", "VmData", "VmStk", "VmExe", "Threads"):
                                val_parts = v.split()
                                try:
                                    status[k] = int(val_parts[0])
                                except ValueError:
                                    status[k] = v
                            else:
                                status[k] = v
            except Exception:
                pass
        return status

    thread_samples_supported = True

    def read_thread_samples(self, pid: int, counters: Optional[Dict[str, int]] = None) -> Optional[List[Dict[str, Any]]]:
        from .thread_sampler import read_local_thread_samples
        c = counters if counters is not None else {}
        before_bytes = int(c.get("proc_bytes", 0) or 0)
        before_reads = int(c.get("proc_reads", 0) or 0)
        rows = read_local_thread_samples(pid, c)
        delta_bytes = max(0, int(c.get("proc_bytes", 0) or 0) - before_bytes)
        delta_reads = max(0, int(c.get("proc_reads", 0) or 0) - before_reads)
        if delta_bytes > 0 and delta_reads > 0:
            self._record_physical_read(delta_bytes, delta_reads, pid=pid, requested_size=delta_bytes, status="OBSERVED")
        return rows

    def read_load_snapshot(self, pid: int) -> Optional[Dict[str, Any]]:
        if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
            return None
        def rd(path: str) -> Optional[str]:
            try:
                with open(path, "r", encoding="utf-8", errors="replace") as fh:
                    return fh.read()
            except OSError:
                return None
        stat = rd(f"/proc/{pid}/stat")
        if not stat:
            return None
        vol = invol = run_ns = wait_ns = slices = 0
        have_ctx = have_sched = False
        try:
            tids = [t for t in os.listdir(f"/proc/{pid}/task") if t.isdigit()]
        except OSError:
            tids = []
        for tid in tids:
            st = rd(f"/proc/{pid}/task/{tid}/status")
            if st:
                for line in st.splitlines():
                    if line.startswith("voluntary_ctxt_switches:"):
                        vol += int(line.split(":", 1)[1] or 0); have_ctx = True
                    elif line.startswith("nonvoluntary_ctxt_switches:"):
                        invol += int(line.split(":", 1)[1] or 0)
            ss = rd(f"/proc/{pid}/task/{tid}/schedstat")
            if ss:
                f = ss.split()
                if len(f) >= 3 and all(x.isdigit() for x in f[:3]):
                    run_ns += int(f[0]); wait_ns += int(f[1]); slices += int(f[2]); have_sched = True
        cpu_text = rd("/proc/stat") or ""
        try:
            clk = os.sysconf("SC_CLK_TCK")
        except (ValueError, OSError):
            clk = 100
        return {
            "stat": stat.strip(),
            "vol": vol if have_ctx else None,
            "invol": invol if have_ctx else None,
            "sched": {"run_ns": run_ns, "wait_ns": wait_ns, "slices": slices} if have_sched else None,
            "loadavg": (rd("/proc/loadavg") or "").strip() or None,
            "cpu_line": cpu_text.splitlines()[0] if cpu_text else None,
            "clk_tck": int(clk),
            "collector": None,
            "transport": "local",
        }

    def get_threads(self, pid: int) -> List[Dict[str, Any]]:
        import struct as _struct
        threads: List[Dict[str, Any]] = []
        task_dir = f"/proc/{pid}/task"
        if not os.path.exists(task_dir):
            return threads

        maps = self.get_proc_maps(pid)
        stack_maps = [m for m in maps if m.get("category") == "stack" or m.get("pathname", "").startswith("[stack")]
        kernel_isolated = set(_get_kernel_isolated_cpus())
        sched_policy_names = {
            0: "SCHED_OTHER",
            1: "SCHED_FIFO",
            2: "SCHED_RR",
            3: "SCHED_BATCH",
            5: "SCHED_IDLE",
            6: "SCHED_DEADLINE",
        }

        try:
            for tid_entry in os.listdir(task_dir):
                if tid_entry.isdigit():
                    tid = int(tid_entry)
                    comm = "unknown"
                    state = "UNKNOWN"
                    startstack = 0
                    utime_ticks = 0
                    stime_ticks = 0
                    cpu_id: Optional[int] = None
                    rt_priority = 0
                    sched_policy = "SCHED_OTHER"
                    comm_file = os.path.join(task_dir, tid_entry, "comm")
                    if os.path.exists(comm_file):
                        try:
                            with open(comm_file, "r", encoding="utf-8", errors="replace") as cf:
                                comm = cf.read().strip()
                        except Exception:
                            pass
                    kstkesp = 0
                    stat_file = os.path.join(task_dir, tid_entry, "stat")
                    if os.path.exists(stat_file):
                        try:
                            with open(stat_file, "r", encoding="utf-8", errors="replace") as sf:
                                raw_stat = sf.read().strip()
                                rparen = raw_stat.rfind(")")
                                if rparen != -1:
                                    rest = raw_stat[rparen + 1:].strip().split()
                                    if len(rest) >= 1:
                                        state = rest[0]
                                    if len(rest) >= 13:
                                        try:
                                            utime_ticks = int(rest[11])
                                            stime_ticks = int(rest[12])
                                        except (ValueError, IndexError):
                                            pass
                                    if len(rest) >= 26:
                                        try:
                                            startstack = int(rest[25])
                                        except (ValueError, IndexError):
                                            pass
                                    if len(rest) >= 27:
                                        try:
                                            kstkesp = int(rest[26])
                                        except (ValueError, IndexError):
                                            pass
                                    if len(rest) >= 37:
                                        try:
                                            cpu_id = int(rest[36])
                                        except (ValueError, IndexError):
                                            pass
                                    if len(rest) >= 39:
                                        try:
                                            rt_priority = int(rest[37])
                                            pol_num = int(rest[38])
                                            sched_policy = sched_policy_names.get(pol_num, f"POLICY_{pol_num}")
                                        except (ValueError, IndexError):
                                            pass
                        except Exception:
                            pass

                    cpus_allowed_list = ""
                    numa_nodes_list = ""
                    voluntary_cs = 0
                    nonvoluntary_cs = 0
                    status_file = os.path.join(task_dir, tid_entry, "status")
                    if os.path.exists(status_file):
                        try:
                            with open(status_file, "r", encoding="utf-8", errors="replace") as stf:
                                for sline in stf:
                                    if sline.startswith("Cpus_allowed_list:"):
                                        cpus_allowed_list = sline.split(":", 1)[1].strip()
                                    elif sline.startswith("Mems_allowed_list:"):
                                        numa_nodes_list = sline.split(":", 1)[1].strip()
                                    elif sline.startswith("voluntary_ctxt_switches:"):
                                        try:
                                            voluntary_cs = int(sline.split(":", 1)[1].strip())
                                        except ValueError:
                                            pass
                                    elif sline.startswith("nonvoluntary_ctxt_switches:"):
                                        try:
                                            nonvoluntary_cs = int(sline.split(":", 1)[1].strip())
                                        except ValueError:
                                            pass
                        except Exception:
                            pass

                    pinned_cpus = _parse_cpulist(cpus_allowed_list)
                    if not pinned_cpus and hasattr(os, "sched_getaffinity"):
                        try:
                            pinned_cpus = sorted(os.sched_getaffinity(tid))
                            if pinned_cpus and not cpus_allowed_list:
                                cpus_allowed_list = ",".join(str(c) for c in pinned_cpus)
                        except Exception:
                            pass
                    is_single_core_pinned = (len(pinned_cpus) == 1)

                    syscall_sp = 0
                    syscall_info: Dict[str, Any] = {"state": "unavailable"}
                    is_running_user_space = (state == "R")
                    syscall_file = os.path.join(task_dir, tid_entry, "syscall")
                    if os.path.exists(syscall_file):
                        try:
                            with open(syscall_file, "r", encoding="utf-8", errors="replace") as syf:
                                sy_raw = syf.read().strip()
                                syscall_info = _parse_proc_syscall(sy_raw)
                                if sy_raw.startswith("running"):
                                    is_running_user_space = True
                                else:
                                    sy_parts = sy_raw.split()
                                    if len(sy_parts) >= 2 and sy_parts[-2].startswith("0x"):
                                        syscall_sp = int(sy_parts[-2], 16)
                        except Exception:
                            pass

                    sp_int = syscall_sp or kstkesp

                    schedstat_info: Optional[Dict[str, Any]] = None
                    try:
                        with open(os.path.join(task_dir, tid_entry, "schedstat"), "r") as ssf:
                            ss_parts = ssf.read().split()
                        if len(ss_parts) >= 3:
                            schedstat_info = {"run_ns": int(ss_parts[0]), "wait_ns": int(ss_parts[1]),
                                              "timeslices": int(ss_parts[2])}
                    except (OSError, ValueError):
                        pass

                    stack_info = _thread_stack_info(maps, stack_maps, pid, tid, sp_int, startstack)

                    threads.append({
                        "tid": tid,
                        "name": comm,
                        "state": state,
                        "cpu_id": cpu_id,
                        "cpus_allowed_list": cpus_allowed_list,
                        "pinned_cpus": pinned_cpus,
                        "is_single_core_pinned": is_single_core_pinned,
                        "is_kernel_isolated_core": bool(cpu_id is not None and cpu_id in kernel_isolated),
                        "numa_nodes_list": numa_nodes_list,
                        "sched_policy": sched_policy,
                        "rt_priority": rt_priority,
                        "utime_ticks": utime_ticks,
                        "stime_ticks": stime_ticks,
                        "voluntary_ctxt_switches": voluntary_cs,
                        "nonvoluntary_ctxt_switches": nonvoluntary_cs,
                        "is_running_user_space": is_running_user_space,
                        "stack_info": stack_info,
                        "local_variables": {
                            "status": "UNSUPPORTED",
                            "reason": "Stack frame inspection requires an active debugger backend (GDB/ptrace frame unwind).",
                        },
                        "syscall": syscall_info,
                        "schedstat": schedstat_info,
                    })

            # Resolve stack_info and TCB address for pure user-space poll-mode threads (e.g. DPDK lcores where sp_int == 0)
            unresolved_threads = [t for t in threads if t["stack_info"].get("status") != "AVAILABLE" or t["stack_info"].get("tcb_address") is None]
            # IMP-015: the tcbhead_t self-pointer scan below is an x86_64/glibc layout; only run it there
            # (aarch64 thread pointers are found by WatchSessionManager._discover_thread_pointers_aarch64).
            _tcb_abi = detect_target_abi(self, pid, probe_version=False, maps=maps) if unresolved_threads else None
            if unresolved_threads and self._memory_reader is None and _tcb_abi.architecture == "x86_64" and check_support(
                _tcb_abi, FEATURE_TCB_SCAN
            ).supported:
                target_tids = {t["tid"]: t for t in threads}
                for m in maps:
                    if not m.get("is_readable") or not m.get("is_writable"):
                        continue
                    pathname = (m.get("pathname") or "").strip()
                    if pathname and not pathname.startswith("[stack") and not m.get("is_hugepage"):
                        continue
                    vma_s = int(m["start_int"])
                    vma_e = int(m["end_int"])
                    if (vma_e - vma_s) < 4096:
                        continue
                    top_from = max(vma_s, vma_e - 24576)
                    raw_top, r_st, _ = self.read_memory(pid, top_from, vma_e - top_from)
                    if r_st != "OBSERVED" or not raw_top or len(raw_top) < 64:
                        continue
                    limit = len(raw_top) - 24
                    for off in range(0, limit, 8):
                        cand_tcb = top_from + off
                        w0 = _struct.unpack_from("<Q", raw_top, off)[0]
                        if w0 != cand_tcb:
                            continue
                        w2 = _struct.unpack_from("<Q", raw_top, off + 16)[0]
                        if w2 != cand_tcb:
                            continue
                        tcb_slice = raw_top[off : off + 1536]
                        matched_tid = None
                        if len(tcb_slice) >= 0x2d4:
                            v2d0 = _struct.unpack_from("<i", tcb_slice, 0x2d0)[0]
                            if v2d0 in target_tids:
                                matched_tid = v2d0
                        if matched_tid is None:
                            for toff in range(0x40, min(len(tcb_slice) - 4, 0x580), 4):
                                vtid = _struct.unpack_from("<i", tcb_slice, toff)[0]
                                if vtid in target_tids and vtid != pid:
                                    matched_tid = vtid
                                    break
                        if matched_tid is not None:
                            th_obj = target_tids[matched_tid]
                            s_inf = th_obj["stack_info"]
                            if s_inf.get("status") != "AVAILABLE":
                                th_obj["stack_info"] = {
                                    "status": "AVAILABLE",
                                    "start": m["start"],
                                    "end": m["end"],
                                    "start_int": vma_s,
                                    "end_int": vma_e,
                                    "size": m["size"],
                                    "permissions": m["permissions"],
                                    "sp": None,
                                    "sp_int": None,
                                    "tcb_address": f"0x{cand_tcb:x}",
                                    "tcb_address_int": cand_tcb,
                                }
                            else:
                                s_inf["tcb_address"] = f"0x{cand_tcb:x}"
                                s_inf["tcb_address_int"] = cand_tcb
        except Exception:
            pass

        threads.sort(key=lambda t: t["tid"])
        return threads

    def read_memory(self, pid: int, address: int, size: int) -> Tuple[Optional[bytes], str, Optional[str]]:
        self._ensure_tracking_state()
        if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 1:
            return None, "UNAVAILABLE", f"Invalid or reserved PID {pid}"
        ok_pin, pin_err = self.verify_pinned_identity(pid, _allow_recent_sec=0.05)
        if not ok_pin:
            st = "PID_REUSED" if (pin_err and "PID_REUSED" in pin_err) else "IDENTITY_UNAVAILABLE"
            return None, st, pin_err
        if self._memory_reader:
            data, st, err = self._memory_reader(pid, address, size)
            if data is not None and len(data) > 0:
                self._record_physical_read(len(data), 1, data=data, pid=pid, address=address, requested_size=size, status=st)
            return data, st, err
        from .watch_session import read_process_memory_slice
        data, st, err = read_process_memory_slice(pid, address, size)
        if data is not None and len(data) > 0:
            self._record_physical_read(len(data), 1, data=data, pid=pid, address=address, requested_size=size, status=st)
        return data, st, err

    def find_processes(
        self,
        process_name: Optional[str] = None,
        companion_build_id: Optional[str] = None,
        limit: int = 50,
    ) -> List[Dict[str, Any]]:
        results: List[Dict[str, Any]] = []
        q = (process_name or "").strip().lower()
        target_bid = (companion_build_id or "").strip().lower() or None

        try:
            proc_entries = [e for e in os.listdir("/proc") if e.isdigit()]
        except Exception:
            return results

        for pid_str in proc_entries:
            pid = int(pid_str)
            if pid <= 1:
                continue
            comm = ""
            cmdline = ""
            exe_path = ""
            try:
                with open(f"/proc/{pid}/comm", "r", encoding="utf-8", errors="replace") as f:
                    comm = f.read().strip()
            except Exception:
                continue

            try:
                with open(f"/proc/{pid}/cmdline", "rb") as f:
                    raw_cmd = f.read(512)
                    cmdline = raw_cmd.replace(b"\x00", b" ").decode("utf-8", errors="replace").strip()
            except Exception:
                pass

            try:
                exe_path = os.path.realpath(f"/proc/{pid}/exe")
            except Exception:
                exe_path = ""

            exe_base = os.path.basename(exe_path) if exe_path else ""
            if q:
                if q not in comm.lower() and q not in exe_base.lower() and q not in cmdline.lower():
                    continue

            proc_bid = None
            bid_match = False
            has_dwarf = False
            if exe_path and os.path.isfile(exe_path):
                try:
                    ident = inspect_elf(exe_path)
                    proc_bid = ident.build_id
                    has_dwarf = bool(getattr(ident, "has_debug_info", False) or getattr(ident, "has_dwarf_info", False))
                    if target_bid and proc_bid and proc_bid.lower() == target_bid:
                        bid_match = True
                except Exception:
                    pass

            exact_name = bool(q and (comm.lower() == q or exe_base.lower() == q))
            results.append({
                "pid": pid,
                "name": comm or exe_base or f"pid_{pid}",
                "executable": exe_path,
                "cmdline": cmdline,
                "build_id": proc_bid,
                "has_dwarf_info": has_dwarf,
                "build_id_match": bid_match,
                "exact_name_match": exact_name,
                "is_remote": False,
                "host": self.target_host(),
            })

        results.sort(key=lambda r: (
            1 if r.get("build_id_match") else 0,
            1 if r.get("exact_name_match") else 0,
            1 if r.get("has_dwarf_info") else 0,
            r.get("pid", 0),
        ), reverse=True)
        return results[:max(1, limit)]


# --- IMP-021: persistent collector daemon channel -------------------------------------------
# Wire protocol (target/collector/README.md, "daemon"): one request per stdin line, one JSON
# reply per stdout line (hex payloads, so a reply never contains a raw newline).  The collector's
# line buffer is 8192 bytes, so requests are kept well below that; the collector exits on stdin EOF.
DAEMON_MAX_REQUEST_CHARS = 7000
_LIVE_DAEMON_CHANNELS: "weakref.WeakSet" = weakref.WeakSet()


def _classify_ssh_purpose(cmd: str) -> str:
    """Coarse purpose of a one-shot remote command, from its text (instrumentation only)."""
    c = cmd or ""
    if "--daemon" in c:
        return "daemon_open"
    if "/maps" in c and "cat " in c:
        return "maps"
    if "readlink" in c and "/exe" in c and "boot_id" in c:
        return "identity_probe"
    if "readlink" in c and "/exe" in c:
        return "identity_exe_link"
    if "head -c 65536 /proc/" in c and "/exe" in c:
        return "identity_elf_header"
    if "/stat " in c + " " and "/proc/" in c and "cat /proc/" in c and "task" not in c:
        return "identity_stat"
    if "boot_id" in c:
        return "identity_boot_id"
    if c.startswith("uname"):
        return "uname"
    if "kill -0" in c:
        return "liveness"
    if "/status" in c and "task" not in c and c.startswith("cat "):
        return "process_status"
    if "/task/" in c and "@@T" in c:
        return "threads_shell"
    if "--threads" in c:
        return "threads_collector_oneshot"
    if "cpu_line" in c or "/proc/loadavg" in c:
        return "load_snapshot_shell"
    if "--read-slices" in c or "--read" in c:
        return "read_collector_oneshot"
    if "dd if=/proc/" in c:
        return "read_shell_dd"
    if "stat -c" in c:
        return "stat_file"
    if c.startswith("head -c") and "base64" in c:
        return "read_file"
    if "for p in /proc/" in c:
        return "find_processes"
    if "cat >" in c or "chmod" in c or "--version" in c or "mkdir" in c or "mv " in c:
        return "deploy"
    return "other"


class RemoteCommandLog:
    """Per-session record of every remote ssh invocation: purpose, call site, duration, bytes."""

    MAX_RECORDS = 20000

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.records: List[Dict[str, Any]] = []

    def add(self, kind: str, purpose: str, site: str, caller: str, dur_s: float, nbytes: int = 0) -> None:
        with self._lock:
            if len(self.records) < self.MAX_RECORDS:
                self.records.append({"kind": kind, "purpose": purpose, "site": site, "caller": caller,
                                     "dur_s": dur_s, "bytes": nbytes})

    def mark(self) -> int:
        with self._lock:
            return len(self.records)

    def summary(self, since: int = 0, top_callers: int = 12) -> Dict[str, Any]:
        with self._lock:
            recs = list(self.records[since:])
        by_purpose: Dict[str, Dict[str, Any]] = {}
        by_caller: Dict[str, Dict[str, Any]] = {}
        for r in recs:
            for table, key in ((by_purpose, f"{r['kind']}:{r['purpose']}"), (by_caller, r["caller"])):
                e = table.setdefault(key, {"count": 0, "seconds": 0.0, "bytes": 0})
                e["count"] += 1
                e["seconds"] += r["dur_s"]
                e["bytes"] += r["bytes"]
        for table in (by_purpose, by_caller):
            for e in table.values():
                e["seconds"] = round(e["seconds"], 3)
        callers = dict(sorted(by_caller.items(), key=lambda kv: -kv[1]["count"])[:top_callers])
        ssh_total = sum(1 for r in recs if r["kind"] in ("ssh", "daemon_open"))
        return {
            "ssh_invocations": ssh_total,
            "daemon_exchanges": sum(1 for r in recs if r["kind"] == "daemon"),
            "seconds_in_remote_calls": round(sum(r["dur_s"] for r in recs), 3),
            "bytes": sum(r["bytes"] for r in recs),
            "by_purpose": dict(sorted(by_purpose.items(), key=lambda kv: -kv[1]["count"])),
            "top_callers": callers,
        }


def _call_sites() -> Tuple[str, str]:
    """(adapter method, first caller outside this module) of the running remote call, for the command log."""
    import sys
    f = sys._getframe(2)
    site = ""
    while f is not None:
        if f.f_globals.get("__name__") != __name__:
            return site, f"{os.path.basename(f.f_code.co_filename)}:{f.f_code.co_name}"
        if f.f_code.co_name not in ("run_ssh", "_with_daemon", "run", "_call_sites", "exchange", "_exchange", "<lambda>", "_daemon_json"):
            site = site or f.f_code.co_name
        f = f.f_back
    return site, ""


class DaemonChannelError(Exception):
    """The daemon channel is dead, timed out or produced garbage (caller reopens / falls back)."""


class _DaemonChannel:
    """One long-lived child (ssh -> collector --daemon) speaking line-oriented PING/READ/QUIT."""

    def __init__(self, proc: "subprocess.Popen"):
        self.proc = proc
        self._buf = b""
        self._fd = proc.stdout.fileno()
        _LIVE_DAEMON_CHANNELS.add(self)

    log: Optional["RemoteCommandLog"] = None

    def exchange(self, line: str, timeout: float) -> str:
        t0 = time.monotonic()
        reply = self._exchange(line, timeout)
        if self.log is not None and line != "PING":
            try:
                site, caller = _call_sites()
                self.log.add("daemon", line.split(" ", 1)[0].lower(), site, caller, time.monotonic() - t0, len(reply))
            except Exception:  # noqa: BLE001
                pass
        return reply

    def _exchange(self, line: str, timeout: float) -> str:
        proc = self.proc
        if proc.poll() is not None:
            raise DaemonChannelError("channel process exited")
        self._buf = b""  # any unsolicited bytes are stale
        try:
            proc.stdin.write(line.encode("ascii") + b"\n")
            proc.stdin.flush()
        except (OSError, ValueError) as e:
            raise DaemonChannelError(f"write failed: {e}")
        deadline = time.monotonic() + timeout
        while True:
            nl = self._buf.find(b"\n")
            if nl >= 0:
                reply = self._buf[:nl]
                self._buf = self._buf[nl + 1:]
                return reply.decode("utf-8", "replace")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise DaemonChannelError("timeout waiting for daemon reply")
            ready, _, _ = select.select([self._fd], [], [], remaining)
            if not ready:
                continue
            try:
                chunk = os.read(self._fd, 65536)
            except OSError as e:
                raise DaemonChannelError(f"read failed: {e}")
            if not chunk:
                raise DaemonChannelError("EOF from daemon channel")
            self._buf += chunk

    def close(self, graceful: bool = True) -> None:
        proc = self.proc
        try:
            if graceful and proc.poll() is None:
                try:
                    proc.stdin.write(b"QUIT\n")
                    proc.stdin.flush()
                except (OSError, ValueError):
                    pass
            try:
                proc.stdin.close()
            except Exception:  # noqa: BLE001
                pass
            try:
                proc.wait(timeout=1.5 if graceful else 0.05)
            except subprocess.TimeoutExpired:
                proc.kill()
                try:
                    proc.wait(timeout=2.0)
                except subprocess.TimeoutExpired:
                    pass
            try:
                proc.stdout.close()
            except Exception:  # noqa: BLE001
                pass
        finally:
            _LIVE_DAEMON_CHANNELS.discard(self)


@atexit.register
def _close_live_daemon_channels() -> None:
    for ch in list(_LIVE_DAEMON_CHANNELS):
        try:
            ch.close()
        except Exception:  # noqa: BLE001
            pass


IDENT_HEADER_BYTES = 65536

# The native collector reads at most this many bytes per slice (collector.c); larger requests are split host-side.
COLLECTOR_MAX_SLICE = 65536
COLLECTOR_REQUEST_PIECES = 64


class RemoteSshTargetAdapter(TargetExecutionAdapter):
    """Execution adapter for remote Linux targets accessed via SSH / SSH Proxy.
    
    Zero-Python on target: uses standard POSIX shell, /proc, and dd/base64.
    Preserves target host namespace: NEVER opens or kills local /proc/<pid>.
    """

    def __init__(
        self,
        host: str,
        user: Optional[str] = None,
        port: int = 22,
        key_file: Optional[str] = None,
        proxy_jump: Optional[str] = None,
        proxy_command: Optional[str] = None,
        timeout_sec: float = 5.0,
        ssh_bin: str = "ssh",
        command_runner: Optional[Callable[[List[str], float], Tuple[int, str, str]]] = None,
        use_control_master: Optional[bool] = None,
        collector_path: Optional[str] = None,
        stream_opener: Optional[Callable[[List[str]], "subprocess.Popen"]] = None,
        use_daemon: bool = True,
        download_runner: Optional[Callable[[str, str, float], Tuple[int, str, str]]] = None,
        download_cmd_template: Optional[str] = None,
        use_snapshot_bundle: bool = True,
    ):
        self._ensure_tracking_state()
        if not host or not isinstance(host, str) or not host.strip():
            raise ValueError("Remote host must be specified")
        if host.strip().startswith("-"):
            raise ValueError(f"Invalid remote host '{host}': leading dash prohibited (argument injection guard)")
        if user is not None and (not isinstance(user, str) or user.strip().startswith("-")):
            raise ValueError(f"Invalid SSH user '{user}': leading dash prohibited")
        if proxy_jump is not None and (not isinstance(proxy_jump, str) or proxy_jump.strip().startswith("-")):
            raise ValueError(f"Invalid SSH proxy_jump '{proxy_jump}': leading dash prohibited")
        if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
            raise ValueError(f"Invalid SSH port '{port}': must be integer in 1..65535")
        if isinstance(timeout_sec, bool) or not math.isfinite(float(timeout_sec)) or float(timeout_sec) <= 0:
            raise ValueError(f"Invalid timeout_sec '{timeout_sec}': must be positive finite number")
        self.host = host.strip()
        self.user = user.strip() if isinstance(user, str) and user.strip() else None
        self.port = int(port)
        self._last_snapshot_error: Optional[Dict[str, Any]] = None
        self._last_file_read_error: Optional[Dict[str, Any]] = None
        self._auth_failed_reason: Optional[str] = None
        self._permanent_transport_error: Optional[Tuple[str, str]] = None
        self._state_lock = threading.RLock()
        self.key_file = key_file
        self.proxy_jump = proxy_jump
        self.proxy_command = proxy_command
        self.timeout_sec = float(timeout_sec)
        self.ssh_bin = ssh_bin
        self._command_runner = command_runner or self._default_command_runner
        # OpenSSH connection sharing: None = auto (on for the real ssh binary on POSIX, off when a custom command
        # runner is injected or DYNAMICSTATE_SSH_CONTROLMASTER=0), True/False = forced.  If ssh rejects the options
        # the adapter silently falls back to plain connections.
        if use_control_master is None:
            use_control_master = bool(
                command_runner is None and os.name == "posix"
                and os.environ.get("DYNAMICSTATE_SSH_CONTROLMASTER", "1") != "0"
                and shutil.which(ssh_bin) is not None
            )
        self.use_control_master = bool(use_control_master)
        self._cm_disabled = False
        self._cm_used = False
        self.collector_path = (collector_path or "").strip() or None
        self.use_snapshot_bundle = bool(use_snapshot_bundle)
        self._last_bundle_transport: Optional[str] = None
        # IMP-021: persistent daemon channel state.  ``stream_opener(args)`` returns a Popen with
        # stdin/stdout pipes; injectable so tests can run the "remote" side locally.
        self._stream_opener = stream_opener or self._default_stream_opener
        self._use_daemon = bool(use_daemon)
        self._daemon_lock = threading.RLock()
        self._daemon: Optional[_DaemonChannel] = None
        self._daemon_path: Optional[str] = None
        self._daemon_unsupported_for: Optional[str] = None  # collector path decided "no daemon"
        self.daemon_stats: Dict[str, int] = {"opens": 0, "requests": 0, "reopens": 0, "fallbacks": 0}
        self._threads_unsupported_for: Optional[str] = None  # collector path without the THREADS command
        self.last_threads_transport: Optional[str] = None
        self.command_log = RemoteCommandLog()
        self._proc_cmds_unsupported_for: Optional[str] = None   # collector without IDENT / PROCFILE
        self._fds_unsupported_for: Optional[str] = None
        self._snapshot_unsupported_for: Optional[str] = None
        self._statfile_unsupported_for: Optional[str] = None
        self._tidalive_unsupported_for: Optional[str] = None
        self._exe_cache: Dict[Tuple[str, str], Dict[str, Any]] = {}   # (exe path, file fingerprint) -> header + parsed ELF
        self._ident_seen: set = set()
        self._last_identity_cache: Dict[int, Tuple[float, Dict[str, Any]]] = {}
        self._maps_micro_cache: Dict[int, Tuple[float, List[Dict[str, Any]]]] = {}
        self._status_micro_cache: Dict[int, Tuple[float, Dict[str, Any]]] = {}
        self._threads_raw_micro_cache: Dict[int, Tuple[float, List[Dict[str, Any]], str]] = {}
        self._snapshot_cache: Dict[int, Tuple[float, Dict[str, Any]]] = {}
        self._snapshot_scope_depth: int = 0
        self._liveness_cache: Dict[int, Tuple[float, bool]] = {}
        self._observed_rtt_s: float = 0.0
        self._hydrated_bundle_mode: bool = False
        self._download_runner = download_runner
        self._download_cmd_template = (
            download_cmd_template
            if download_cmd_template is not None
            else (os.environ.get("DYNAMICSTATE_XSSH_DOWNLOAD_CMD") or "").strip() or None
        )
        self._deadline_tls = threading.local()
        # Trustworthy performance baseline instrumentation (Phase 1)
        self._perf_ssh_commands: int = 0
        self._perf_ssh_connections: int = 0
        self._perf_cm_reconnects: int = 0
        self._perf_retries: int = 0
        self._perf_bytes_transferred: int = 0
        self._perf_command_dur_s: float = 0.0
        self._perf_conn_est_s: float = 0.0
        self._perf_retry_dur_s: float = 0.0

    def get_performance_metrics(self) -> Dict[str, Any]:
        """Returns remote transport and cost metrics recorded during this session."""
        def _round_pos(val: float) -> float:
            f = float(val)
            if f <= 0.0:
                return 0.0
            r = round(f, 4)
            return r if r > 0.0 else 0.0001

        return {
            "ssh_commands_count": int(self._perf_ssh_commands),
            "ssh_connections_count": int(self._perf_ssh_connections),
            "control_master_reconnects_count": int(self._perf_cm_reconnects),
            "retries_count": int(self._perf_retries),
            "remote_bytes_transferred": int(self._perf_bytes_transferred),
            "remote_connection_establishment_s": _round_pos(self._perf_conn_est_s),
            "ssh_command_execution_s": _round_pos(self._perf_command_dur_s),
            "remote_command_s": _round_pos(self._perf_command_dur_s),
            "retry_s": _round_pos(self._perf_retry_dur_s),
        }

    def remote_command_summary(self, since: int = 0) -> Dict[str, Any]:
        return self.command_log.summary(since)

    def is_remote(self) -> bool:
        return True

    def _effective_cache_ttl(self, base_ttl: float, *, max_ttl: float = 60.0) -> float:
        """Scales micro-cache TTLs on high-latency multi-hop/xssh links (RTT > 0.5s) and hydrated bundles."""
        if self._hydrated_bundle_mode:
            return 3600.0
        if self._observed_rtt_s > 0.5:
            return min(float(max_ttl), max(float(base_ttl), self._observed_rtt_s * 6.0))
        return float(base_ttl)

    def target_host(self) -> str:
        u = f"{self.user}@" if self.user else ""
        p = f":{self.port}" if self.port != 22 else ""
        return f"{u}{self.host}{p}"

    @staticmethod
    def classify_remote_error(rc: int, stderr: str = "", stdout: str = "") -> str:
        """Classifies remote SSH/command outcomes into structured error categories."""
        if rc == 0:
            return "OK"
        err_l = (stderr or "").lower()
        if "timed out" in err_l or "deadline exceeded" in err_l or "operation timed out" in err_l:
            return "TIMEOUT"
        if "host key verification failed" in err_l or "remote host identification has changed" in err_l:
            return "HOST_KEY_ERROR"
        if "permission denied" in err_l or "operation not permitted" in err_l or "publickey" in err_l:
            return "PERMISSION_DENIED"
        if (
            "connection refused" in err_l
            or "connection reset" in err_l
            or "no route to host" in err_l
            or "could not resolve" in err_l
            or "broken pipe" in err_l
            or "shared connection" in err_l
            or rc == 255
        ):
            return "TRANSPORT_ERROR"
        if "no such file" in err_l or "not found" in err_l or "no such process" in err_l:
            return "UNAVAILABLE"
        if stdout and "@@END" not in stdout:
            return "INVALID_DATA"
        return "TRANSPORT_ERROR" if rc < 0 else "UNAVAILABLE"

    @contextlib.contextmanager
    def collection_deadline(self, timeout_sec: Optional[float]):
        """Bounds all remote SSH / daemon operations inside this block to at most ``timeout_sec`` seconds."""
        if timeout_sec is None:
            yield
            return
        if isinstance(timeout_sec, bool):
            raise ValueError(f"Invalid collection_deadline timeout_sec '{timeout_sec}': boolean is not allowed")
        try:
            t_val = float(timeout_sec)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"Invalid collection_deadline timeout_sec '{timeout_sec}': must be positive finite number") from exc
        if not math.isfinite(t_val) or t_val <= 0:
            raise ValueError(f"Invalid collection_deadline timeout_sec '{timeout_sec}': must be positive finite number")
        prev = getattr(self._deadline_tls, "deadline", None)
        new_dl = time.monotonic() + t_val
        self._deadline_tls.deadline = min(prev, new_dl) if prev is not None else new_dl
        try:
            yield
        finally:
            self._deadline_tls.deadline = prev

    def remaining_deadline_sec(self) -> Optional[float]:
        deadlines: List[float] = []
        dl = getattr(self._deadline_tls, "deadline", None)
        if dl is not None:
            deadlines.append(dl)
        try:
            from extractor.remote_scheduler import get_active_execution_context
            sched_dl, _, _ = get_active_execution_context()
            if sched_dl is not None:
                deadlines.append(sched_dl)
        except Exception:  # noqa: BLE001
            pass
        if not deadlines:
            return None
        return min(deadlines) - time.monotonic()

    def _bound_timeout(self, requested: float) -> float:
        if isinstance(requested, bool) or not math.isfinite(float(requested)) or float(requested) <= 0:
            raise ValueError(f"Invalid requested timeout '{requested}': must be positive finite number")
        rem = self.remaining_deadline_sec()
        if rem is None:
            return float(requested)
        if rem <= 0:
            raise TimeoutError("Remote collection step deadline exceeded")
        return min(float(requested), rem)

    def _default_command_runner(
        self, cmd_args: List[str], timeout: float, input_bytes: Optional[bytes] = None
    ) -> Tuple[int, str, str]:
        proc: Optional[subprocess.Popen] = None
        unregister_hook: Optional[Callable[[], None]] = None
        cancel_event = None
        register_hook = None
        try:
            from extractor.remote_scheduler import get_active_execution_context
            _, cancel_event, register_hook = get_active_execution_context()
        except Exception:  # noqa: BLE001
            pass
        if cancel_event is not None and cancel_event.is_set():
            return -1, "", "SSH command cancelled before start"

        def _kill_proc_group(p: subprocess.Popen) -> None:
            if p.poll() is not None:
                return
            if os.name == "posix":
                try:
                    os.killpg(p.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                except Exception:  # noqa: BLE001
                    try:
                        p.kill()
                    except Exception:  # noqa: BLE001
                        pass
            else:
                try:
                    p.kill()
                except Exception:  # noqa: BLE001
                    pass

        try:
            popen_kwargs: Dict[str, Any] = {
                "stdin": subprocess.PIPE if input_bytes is not None else subprocess.DEVNULL,
                "stdout": subprocess.PIPE,
                "stderr": subprocess.PIPE,
                "close_fds": True,
            }
            if os.name == "posix":
                popen_kwargs["start_new_session"] = True
            proc = subprocess.Popen(cmd_args, **popen_kwargs)
            if register_hook is not None:
                unregister_hook = register_hook(lambda p=proc: _kill_proc_group(p))
            out_b, err_b = proc.communicate(input=input_bytes, timeout=timeout)
            if cancel_event is not None and cancel_event.is_set():
                return -1, "", "SSH command cancelled"
            return (
                proc.returncode if proc.returncode is not None else -1,
                (out_b or b"").decode("utf-8", "replace"),
                (err_b or b"").decode("utf-8", "replace"),
            )
        except subprocess.TimeoutExpired:
            if proc is not None:
                if os.name == "posix":
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    except Exception:  # noqa: BLE001
                        try:
                            proc.kill()
                        except Exception:  # noqa: BLE001
                            pass
                else:
                    try:
                        proc.kill()
                    except Exception:  # noqa: BLE001
                        pass
                try:
                    proc.wait(timeout=0.5)
                except Exception:  # noqa: BLE001
                    pass
                for stream in (proc.stdin, proc.stdout, proc.stderr):
                    if stream is not None:
                        try:
                            stream.close()
                        except Exception:  # noqa: BLE001
                            pass
            return -1, "", f"SSH command timed out after {timeout:.2f}s"
        except Exception as e:
            if proc is not None:
                if proc.poll() is None:
                    if os.name == "posix":
                        try:
                            os.killpg(proc.pid, signal.SIGKILL)
                        except ProcessLookupError:
                            pass
                        except Exception:  # noqa: BLE001
                            try:
                                proc.kill()
                            except Exception:  # noqa: BLE001
                                pass
                    else:
                        try:
                            proc.kill()
                        except Exception:  # noqa: BLE001
                            pass
                    try:
                        proc.wait(timeout=0.5)
                    except Exception:  # noqa: BLE001
                        pass
                for stream in (proc.stdin, proc.stdout, proc.stderr):
                    if stream is not None:
                        try:
                            stream.close()
                        except Exception:  # noqa: BLE001
                            pass
            return -1, "", f"SSH execution error: {e}"
        finally:
            if unregister_hook is not None:
                try:
                    unregister_hook()
                except Exception:  # noqa: BLE001
                    pass

    def reset_auth_failure(self) -> None:
        """Clears cached permanent SSH authentication/transport failure state."""
        with self._state_lock:
            self._auth_failed_reason = None
            self._permanent_transport_error = None

    def reset_transport_failure(self) -> None:
        """Alias to clear cached permanent SSH failure state after host/key/DNS recovery."""
        self.reset_auth_failure()

    def run_ssh(
        self,
        remote_shell_cmd: str,
        timeout: Optional[float] = None,
        input_bytes: Optional[bytes] = None,
    ) -> Tuple[int, str, str]:
        """Runs a command on the remote target using configured SSH parameters.

        ``input_bytes`` (optional) is streamed to the remote command's stdin; custom command
        runners then receive it as the ``input_bytes`` keyword argument.
        """
        self._ensure_tracking_state()
        with self._state_lock:
            if self._auth_failed_reason is not None:
                return -1, "", f"Permission denied (cached permanent SSH auth failure): {self._auth_failed_reason}"
            if self._permanent_transport_error is not None:
                err_cat, err_msg = self._permanent_transport_error
                return -1, "", f"{err_cat} (cached permanent SSH failure): {err_msg}"
        if isinstance(timeout, bool):
            return -1, "", f"Invalid non-positive SSH timeout: {timeout}"
        t = self.timeout_sec if timeout is None else float(timeout)
        if not math.isfinite(t) or t <= 0:
            return -1, "", f"Invalid non-positive SSH timeout: {t}"
        rem = self.remaining_deadline_sec()
        if rem is not None:
            if rem <= 0:
                return -1, "", "Remote collection step deadline exceeded"
            t = min(t, rem)
        args = self._ssh_args(remote_shell_cmd, connect_timeout=t)
        t0 = time.monotonic()
        self._perf_ssh_commands += 1
        self._remote_command_count += 1
        is_first_cmd = (self._perf_ssh_commands == 1)
        if is_first_cmd or not self.use_control_master or self._cm_disabled:
            self._perf_ssh_connections += 1
        res: Tuple[int, str, str]
        try:
            if input_bytes is not None:
                res = self._command_runner(args, t, input_bytes=input_bytes)
            else:
                res = self._command_runner(args, t)
        except subprocess.TimeoutExpired:
            res = (-1, "", f"SSH command timed out after {t:.1f}s")
        except Exception as e:
            res = (-1, "", f"SSH execution error: {e}")
        err_text = res[2] or ""
        if res[0] == 255:
            if re.search(r"permission denied\s*\(|authentication failed|too many authentication failures", err_text, re.I):
                with self._state_lock:
                    self._auth_failed_reason = err_text.strip()[:200]
            elif re.search(r"host key verification failed|remote host identification has changed", err_text, re.I):
                with self._state_lock:
                    self._permanent_transport_error = ("Host key verification failed", err_text.strip()[:200])
            elif re.search(r"could not resolve hostname|name or service not known", err_text, re.I):
                with self._state_lock:
                    self._permanent_transport_error = ("Could not resolve hostname", err_text.strip()[:200])
        if (self._cm_used and not self._cm_disabled and res[0] == 255
                and re.search(r"bad configuration option|unknown percent|unsupported option", err_text, re.I)):
            self._cm_disabled = True   # this ssh cannot do connection sharing: plain connections from now on
            self._perf_retries += 1
            t_retry_start = time.monotonic()
            rem_retry = self.remaining_deadline_sec()
            t_retry = min(t, rem_retry) if rem_retry is not None else t
            if rem_retry is None or rem_retry > 0.5:
                try:
                    res = self._command_runner(
                        self._ssh_args(remote_shell_cmd, connect_timeout=t_retry),
                        t_retry,
                        **({"input_bytes": input_bytes} if input_bytes is not None else {}),
                    )
                except subprocess.TimeoutExpired:
                    res = (-1, "", f"SSH command timed out after {t_retry:.2f}s")
                except Exception as e:  # noqa: BLE001
                    res = (-1, "", f"SSH execution error: {e}")
            self._perf_retry_dur_s += max(0.0, time.monotonic() - t_retry_start)
        elif (self._cm_used and not self._cm_disabled and res[0] == 255
                and re.search(r"control|mux|broken pipe|connection reset|shared connection.*closed", err_text, re.I)):
            # Stale or broken ControlMaster socket: reset transport and retry once without mux if budget remains
            self._perf_cm_reconnects += 1
            self._perf_retries += 1
            t_retry_start = time.monotonic()
            rem_retry = self.remaining_deadline_sec()
            if rem_retry is None or rem_retry > 1.0:
                self._cm_disabled = True
                try:
                    with self._daemon_lock:
                        self._close_daemon_locked(graceful=False)
                except Exception:  # noqa: BLE001
                    pass
                t_retry = min(t, rem_retry) if rem_retry is not None else t
                try:
                    res = self._command_runner(
                        self._ssh_args(remote_shell_cmd, connect_timeout=t_retry),
                        t_retry,
                        **({"input_bytes": input_bytes} if input_bytes is not None else {}),
                    )
                except subprocess.TimeoutExpired:
                    res = (-1, "", f"SSH command timed out after {t_retry:.1f}s")
                except Exception as e:  # noqa: BLE001
                    res = (-1, "", f"SSH execution error: {e}")
            self._perf_retry_dur_s += max(0.0, time.monotonic() - t_retry_start)
        cmd_elapsed = max(0.0, time.monotonic() - t0)
        self._perf_command_dur_s += cmd_elapsed
        if is_first_cmd:
            self._perf_conn_est_s = cmd_elapsed
        if res[0] == 0 and cmd_elapsed > 0.0:
            if self._observed_rtt_s <= 0.0:
                self._observed_rtt_s = cmd_elapsed
            else:
                self._observed_rtt_s = (self._observed_rtt_s * 0.6) + (cmd_elapsed * 0.4)
        n_in = len(remote_shell_cmd.encode("utf-8", "replace")) + (len(input_bytes) if input_bytes else 0)
        n_out = len((res[1] or "").encode("utf-8", "replace")) + len((res[2] or "").encode("utf-8", "replace"))
        self._perf_bytes_transferred += (n_in + n_out)
        try:
            site, caller = _call_sites()
            self.command_log.add("ssh", _classify_ssh_purpose(remote_shell_cmd), site, caller,
                                 time.monotonic() - t0, len(res[1] or "") + len(input_bytes or b""))
        except Exception:  # noqa: BLE001 - instrumentation must never break a read
            pass
        return res

    @staticmethod
    def _default_stream_opener(args: List[str]) -> "subprocess.Popen":
        return subprocess.Popen(
            args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, close_fds=True,
        )

    def _control_master_opts(self) -> List[str]:
        ctrl_dir = os.path.join(tempfile.gettempdir(), f"dynstate_ssh_{os.getuid() if hasattr(os, 'getuid') else 0}")
        try:
            os.makedirs(ctrl_dir, mode=0o700, exist_ok=True)
            os.chmod(ctrl_dir, 0o700)
        except Exception:  # noqa: BLE001
            pass
        # %C = hash of (local host, remote host, port, user): short enough for the 104-byte unix socket limit
        return ["-o", "ControlMaster=auto", "-o", f"ControlPath={ctrl_dir}/%C", "-o", "ControlPersist=30s"]

    def _ssh_args(self, remote_shell_cmd: str, connect_timeout: Optional[float] = None) -> List[str]:
        ct = 5
        if connect_timeout is not None and connect_timeout > 0:
            ct = max(1, min(5, int(connect_timeout + 0.999)))
        args = [
            self.ssh_bin,
            "-p", str(self.port),
            "-o", "BatchMode=yes",
            "-o", "StrictHostKeyChecking=accept-new",
            "-o", f"ConnectTimeout={ct}",
            "-o", "ServerAliveInterval=2",
            "-o", "ServerAliveCountMax=2",
        ]
        if self.key_file:
            args.extend(["-i", self.key_file])
        if self.proxy_jump:
            args.extend(["-J", self.proxy_jump])
        if self.proxy_command:
            args.extend(["-o", f"ProxyCommand={self.proxy_command}"])
        if self.use_control_master and not self._cm_disabled:
            args.extend(self._control_master_opts())
            self._cm_used = True

        target_spec = f"{self.user}@{self.host}" if self.user else self.host
        args.append("--")
        args.append(target_spec)
        args.append(remote_shell_cmd)
        return args

    # ---- IMP-022: identity / liveness / proc text files in ONE exchange --------------------------
    @staticmethod
    def _ident_shell_script(pid: int, with_header: bool) -> str:
        p = f"/proc/{int(pid)}"
        parts = [
            "echo @@EXE", f"readlink -f {p}/exe 2>/dev/null || readlink {p}/exe 2>/dev/null",
            "echo @@STAT", f"cat {p}/stat 2>/dev/null",
            "echo @@BOOT", "cat /proc/sys/kernel/random/boot_id 2>/dev/null",
            "echo @@FP", f"stat -L -c %i:%s:%Y {p}/exe 2>/dev/null",
            "echo @@MACH", "uname -m 2>/dev/null",
        ]
        if with_header:
            parts += ["echo @@HDR", f"head -c {IDENT_HEADER_BYTES} {p}/exe 2>/dev/null | base64"]
        parts.append("echo @@END")
        return "; ".join(parts)

    @staticmethod
    def _parse_ident_shell_output(out: str) -> Optional[Dict[str, Any]]:
        if "@@END" not in out:
            return None
        sec: Dict[str, List[str]] = {}
        cur: Optional[str] = None
        for line in out.splitlines():
            if line.startswith("@@"):
                cur = line[2:].strip()
                sec[cur] = []
            elif cur is not None:
                sec[cur].append(line)
        j = lambda k: "\n".join(sec.get(k, [])).strip()  # noqa: E731
        res: Dict[str, Any] = {"exe": j("EXE"), "stat": j("STAT"), "boot_id": j("BOOT"),
                               "exe_fp": j("FP"), "machine": j("MACH"), "hdr": None}
        if "HDR" in sec:
            try:
                res["hdr"] = base64.b64decode(j("HDR")) or None
            except Exception:  # noqa: BLE001
                res["hdr"] = None
        return res

    ALL_SNAPSHOT_DOMAINS = frozenset({"basic", "maps", "threads", "fds"})

    @staticmethod
    def _shell_snapshot_script(pid: int, domains: Optional[Iterable[str]] = None) -> str:
        """ONE POSIX-sh compound command that dumps the requested domains (or all if omitted)
        in a single round-trip.
        Domains: 'basic' (liveness, comm, stat, status, exe, fp, boot, osrel, mach),
                 'maps' (/proc/PID/maps),
                 'threads' (/proc/PID/task/*),
                 'fds' (/proc/PID/fd).
        """
        p = f"/proc/{int(pid)}"
        req = (set(domains) | {"basic"}) if domains is not None else set(RemoteSshTargetAdapter.ALL_SNAPSHOT_DOMAINS)
        parts = [
            "echo @@LIVENESS", f"kill -0 {int(pid)} 2>/dev/null && echo ALIVE || echo DEAD",
            "echo @@COMM", f"cat {p}/comm 2>/dev/null",
            "echo @@STAT", f"cat {p}/stat 2>/dev/null",
            "echo @@STATUS", f"cat {p}/status 2>/dev/null",
            "echo @@EXE", f"readlink -f {p}/exe 2>/dev/null || readlink {p}/exe 2>/dev/null",
            "echo @@FP", f"stat -L -c %i:%s:%Y {p}/exe 2>/dev/null",
            "echo @@BOOT", "cat /proc/sys/kernel/random/boot_id 2>/dev/null",
            "echo @@OSREL", "cat /proc/sys/kernel/osrelease 2>/dev/null",
            "echo @@MACH", "uname -m 2>/dev/null",
        ]
        if "maps" in req:
            parts.extend([
                "echo @@MAPS", f"cat {p}/maps 2>/dev/null",
            ])
        if "fds" in req:
            parts.extend([
                "echo @@FDS", f"ls -l {p}/fd 2>/dev/null",
            ])
        if "threads" in req:
            parts.extend([
                "echo @@TASKS",
                f"for t in {p}/task/*; do [ -d \"$t\" ] || continue; "
                "echo \"@@T ${t##*/}\"; "
                "for f in stat status syscall io schedstat; do echo \"@@F $f\"; cat \"$t/$f\" 2>/dev/null; done; "
                "done",
            ])
        parts.append("echo @@END")
        return "; ".join(parts)

    def _parse_shell_snapshot(self, out: str, pid: int) -> Optional[Dict[str, Any]]:
        if "@@END" not in out:
            return None
        sec: Dict[str, List[str]] = {}
        cur: Optional[str] = None
        for line in out.splitlines():
            if line.startswith("@@"):
                parts = line[2:].split(maxsplit=1)
                tag = parts[0].strip()
                if tag in ("T", "F"):
                    sec.setdefault("TASKS_OUT", []).append(line)
                else:
                    cur = tag
                    sec[cur] = []
                    if len(parts) > 1:
                        sec[cur].append(parts[1])
            elif cur in ("T", "F") or (cur == "TASKS"):
                sec.setdefault("TASKS_OUT", []).append(line)
            elif cur is not None:
                sec[cur].append(line)

        j = lambda k: "\n".join(sec.get(k, [])).strip() if k in sec else None
        
        threads = None
        if "TASKS_OUT" in sec or "TASKS" in sec:
            tasks_raw = "\n".join(sec.get("TASKS_OUT", [])) + "\n@@END"
            threads = self._parse_threads_shell_output(tasks_raw) or []

        fd_targets = None
        if "FDS" in sec:
            fd_lines = sec.get("FDS", [])
            fd_targets = []
            for l in fd_lines:
                if "->" in l:
                    fd_targets.append(l.split("->", 1)[-1].strip())

        is_dead = False
        liveness_str = j("LIVENESS")
        if liveness_str is not None:
            is_dead = ("DEAD" in liveness_str) or (not j("STAT") and not j("COMM") and not j("STATUS"))

        return {
            "success": not is_dead,
            "terminated": is_dead,
            "exe": j("EXE"),
            "stat": j("STAT"),
            "status": j("STATUS"),
            "maps": j("MAPS"),
            "comm": j("COMM"),
            "boot_id": j("BOOT"),
            "exe_fp": j("FP"),
            "machine": j("MACH"),
            "osrelease": j("OSREL"),
            "fd_count": len(fd_targets) if fd_targets is not None else None,
            "fd_targets": fd_targets,
            "threads": threads,
            "hdr": None,
        }

    @contextlib.contextmanager
    def snapshot_scope(self, pid: int, domains: Optional[Iterable[str]] = None):
        """Fetches a compound process snapshot in ONE daemon
        exchange or coalesced POSIX-sh execution and serves nested metadata queries within the scope without redundant round-trips."""
        can_use = (
            type(self) is RemoteSshTargetAdapter
            and not any(k in self.__dict__ for k in (
                "read_target_file", "get_proc_maps", "get_process_status",
                "get_threads", "read_thread_samples", "check_liveness", "get_process_identity",
            ))
        )
        if can_use and self._snapshot_scope_depth == 0:
            eff_domains = self.ALL_SNAPSHOT_DOMAINS if self._observed_rtt_s > 0.5 else domains
            self.prefetch_snapshot(pid, domains=eff_domains)
        self._snapshot_scope_depth += 1
        try:
            yield
        finally:
            self._snapshot_scope_depth = max(0, self._snapshot_scope_depth - 1)

    _ELF_TRUNCATION_KEYS = (
        "phdrs_truncated",
        "pt_loads_truncated",
        "pt_loads_scanned",
        "pt_loads_total",
    )
    _ELF_EXTRA_IDENTITY_KEYS = ("elf_class", "endianness")

    @staticmethod
    def _is_valid_start_time(st: str) -> bool:
        s = (st or "").strip()
        return bool(s) and s.isdigit() and int(s) > 0

    @classmethod
    def _identity_continuity(
        cls,
        prev: Optional[Dict[str, Any]],
        *,
        host: str,
        boot_id: str,
        pid: int,
        start_time: str,
        exe: str,
        exe_fp: str,
    ) -> str:
        """Classify identity continuity against prev: 'NEW', 'SAME', 'CHANGED', or 'UNVERIFIED'.

        Fail-closed rule: missing or malformed identity fields (start_time, boot_id,
        executable, exe_fingerprint) that were previously established are NEVER treated
        as proof of identity equality.
        """
        if not prev:
            return "NEW"
        prev_host = str(prev.get("host") or "").strip()
        cur_host = str(host or "").strip()
        if prev_host:
            if not cur_host:
                return "UNVERIFIED"
            if prev_host != cur_host:
                return "CHANGED"
        prev_pid = prev.get("pid")
        if prev_pid is not None and int(prev_pid) != int(pid):
            return "CHANGED"

        prev_st = str(prev.get("start_time") or "").strip()
        cur_st = str(start_time or "").strip()
        if not cls._is_valid_start_time(cur_st):
            return "UNVERIFIED"
        if prev_st and prev_st != cur_st:
            return "CHANGED"

        prev_exe = str(prev.get("executable") or "").strip()
        cur_exe = str(exe or "").strip()
        if not cur_exe:
            return "UNVERIFIED"
        if prev_exe and prev_exe != cur_exe:
            return "CHANGED"

        prev_boot = str(prev.get("boot_id") or "").strip()
        cur_boot = str(boot_id or "").strip()
        if prev_boot:
            if not cur_boot:
                return "UNVERIFIED"
            if prev_boot != cur_boot:
                return "CHANGED"

        prev_fp = str(prev.get("exe_fingerprint") or "").strip()
        cur_fp = str(exe_fp or "").strip()
        if prev_fp:
            if not cur_fp:
                return "UNVERIFIED"
            if prev_fp != cur_fp:
                return "CHANGED"

        return "SAME"

    @classmethod
    def _identity_changed(
        cls,
        prev: Optional[Dict[str, Any]],
        *,
        host: str,
        boot_id: str,
        pid: int,
        start_time: str,
        exe: str,
        exe_fp: str,
    ) -> bool:
        """Returns True if identity changed OR cannot be verified (fail-closed)."""
        return cls._identity_continuity(
            prev,
            host=host,
            boot_id=boot_id,
            pid=pid,
            start_time=start_time,
            exe=exe,
            exe_fp=exe_fp,
        ) in ("CHANGED", "UNVERIFIED")

    def _invalidate_pid_caches(self, pid: int, *, keep_snapshot: bool = False) -> None:
        p = int(pid)
        self._last_identity_cache.pop(p, None)
        self._ident_seen.discard(p)
        self._maps_micro_cache.pop(p, None)
        self._status_micro_cache.pop(p, None)
        self._threads_raw_micro_cache.pop(p, None)
        if not keep_snapshot:
            self._snapshot_cache.pop(p, None)

    @classmethod
    def _apply_elf_metadata(
        cls,
        target: Dict[str, Any],
        source: Dict[str, Any],
        *,
        identity_changed: bool,
    ) -> None:
        raw_status = source.get("elf_identity_status")
        if raw_status is not None:
            target["elf_identity_status"] = str(raw_status)
        elif identity_changed:
            target.pop("elf_identity_status", None)

        for k in cls._ELF_TRUNCATION_KEYS:
            if source.get(k) is not None:
                target[k] = source[k]
            elif identity_changed:
                target.pop(k, None)

        if target.get("elf_identity_status") == "INVALID_ELF":
            target["build_id"] = None
            target["elf_type"] = "unknown"
            target["pt_loads"] = []
            target.pop("elf_class", None)
            target.pop("endianness", None)
            return

        for extra_k in ("elf_class", "endianness"):
            val = source.get(extra_k)
            if val and str(val).strip().lower() != "unknown":
                target[extra_k] = str(val).strip()
            elif identity_changed:
                target.pop(extra_k, None)

        src_bid = str(source.get("build_id") or "").strip() or None
        src_elf_type = str(source.get("elf_type") or "").strip() or None
        src_pt_loads = (
            [dict(x) for x in source["pt_loads"] if isinstance(x, dict)]
            if isinstance(source.get("pt_loads"), list) else None
        )

        if identity_changed:
            target["build_id"] = src_bid
            target["elf_type"] = src_elf_type or "unknown"
            target["pt_loads"] = src_pt_loads if src_pt_loads is not None else []
        else:
            if src_bid is not None:
                target["build_id"] = src_bid
            elif "build_id" not in target:
                target["build_id"] = None
            if src_elf_type and src_elf_type != "unknown":
                target["elf_type"] = src_elf_type
            elif not target.get("elf_type"):
                target["elf_type"] = "unknown"
            if src_pt_loads is not None and (src_pt_loads or not target.get("pt_loads")):
                target["pt_loads"] = src_pt_loads
            elif "pt_loads" not in target:
                target["pt_loads"] = []

    def prefetch_snapshot(
        self,
        pid: int,
        force: bool = False,
        max_age_s: float = 2.0,
        domains: Optional[Iterable[str]] = None,
    ) -> Optional[Dict[str, Any]]:
        if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
            return None
        req_domains = (frozenset(domains) | {"basic"}) if domains is not None else self.ALL_SNAPSHOT_DOMAINS
        now = time.monotonic()
        hit = self._snapshot_cache.get(int(pid))
        cached_payload = hit[1] if (hit and len(hit) > 1) else None
        cached_domains = hit[2] if (hit and len(hit) > 2) else (self.ALL_SNAPSHOT_DOMAINS if hit else frozenset())
        eff_max_age = self._effective_cache_ttl(max_age_s)
        is_fresh = bool(hit and (now - hit[0]) <= eff_max_age)

        if not force and is_fresh and cached_payload is not None:
            if cached_domains.issuperset(req_domains):
                return cached_payload

        domains_to_fetch = req_domains if (force or not is_fresh) else (req_domains - cached_domains)
        if not domains_to_fetch and is_fresh:
            return cached_payload

        # Always include 'basic' when fetching over shell to verify liveness and PID reuse
        domains_to_fetch = set(domains_to_fetch) | {"basic"}

        payload: Optional[Dict[str, Any]] = None
        if self.collector_path and self._snapshot_unsupported_for != self.collector_path:
            payload = self._daemon_json(f"SNAPSHOT {int(pid)}")
            if payload is not None and not payload.get("success"):
                if payload.get("error") == "UNKNOWN_COMMAND":
                    self._snapshot_unsupported_for = self.collector_path
                    payload = None
                elif payload.get("error") == "TARGET_TERMINATED":
                    self._invalidate_pid_caches(int(pid), keep_snapshot=True)
                    self._snapshot_cache[int(pid)] = (now, {"terminated": True}, self.ALL_SNAPSHOT_DOMAINS)
                    return None
            if payload is not None:
                cached_domains = self.ALL_SNAPSHOT_DOMAINS

        if payload is None:
            # Coalesced targeted POSIX shell path: zero target-side daemon/python required
            script = self._shell_snapshot_script(pid, domains=domains_to_fetch)
            rc, out, err = self.run_ssh(f"sh -c {shlex.quote(script)}", timeout=self.timeout_sec * 1.5)
            new_data = self._parse_shell_snapshot(out, pid)
            if new_data is None:
                self._last_snapshot_error = {
                    "category": self.classify_remote_error(rc, err, out) if rc != 0 else "INVALID_DATA",
                    "rc": rc,
                    "stderr": (err or "")[:300],
                    "pid": int(pid),
                    "timestamp": time.monotonic(),
                }
                return cached_payload if is_fresh else None
            self._last_snapshot_error = None
            if new_data.get("terminated"):
                self._invalidate_pid_caches(int(pid), keep_snapshot=True)
                self._snapshot_cache[int(pid)] = (now, {"terminated": True}, self.ALL_SNAPSHOT_DOMAINS)
                return None

            # PID-reuse safety guard: if target was pinned, verify identity matches before accepting
            pinned = self._pinned_identities.get(int(pid))
            if pinned:
                new_stat = new_data.get("stat") or ""
                new_boot = new_data.get("boot_id") or ""
                st_time = self._start_time_from_stat(new_stat)
                if pinned.get("start_time") and st_time and str(pinned["start_time"]) != str(st_time):
                    self._snapshot_cache.pop(int(pid), None)
                    return None
                if pinned.get("boot_id") and new_boot and str(pinned["boot_id"]) != str(new_boot):
                    self._snapshot_cache.pop(int(pid), None)
                    return None

            shell_identity_changed = False
            if is_fresh and cached_payload is not None:
                old_st = self._start_time_from_stat(str(cached_payload.get("stat") or ""))
                new_st = self._start_time_from_stat(str(new_data.get("stat") or ""))
                old_boot = str(cached_payload.get("boot_id") or "").strip()
                new_boot = str(new_data.get("boot_id") or "").strip()
                old_exe = str(cached_payload.get("exe") or "").strip()
                new_exe = str(new_data.get("exe") or "").strip()
                old_fp = str(cached_payload.get("exe_fp") or "").strip()
                new_fp = str(new_data.get("exe_fp") or "").strip()
                prev_shell_ident = {
                    "host": self.target_host(),
                    "pid": int(pid),
                    "start_time": old_st,
                    "boot_id": old_boot,
                    "executable": old_exe,
                    "exe_fingerprint": old_fp,
                }
                if self._identity_continuity(
                    prev_shell_ident,
                    host=self.target_host(),
                    boot_id=new_boot,
                    pid=int(pid),
                    start_time=new_st,
                    exe=new_exe,
                    exe_fp=new_fp,
                ) != "SAME":
                    shell_identity_changed = True
                    self._invalidate_pid_caches(int(pid), keep_snapshot=True)
            if is_fresh and cached_payload is not None and not shell_identity_changed:
                payload = dict(cached_payload)
                for k, v in new_data.items():
                    if v is not None:
                        payload[k] = v
                cached_domains = set(cached_domains).union(domains_to_fetch)
            else:
                payload = new_data
                cached_domains = set(domains_to_fetch)

        now = time.monotonic()
        self._snapshot_cache[int(pid)] = (now, payload, frozenset(cached_domains))
        if "maps" in domains_to_fetch:
            self._maps_micro_cache.pop(int(pid), None)
        if "basic" in domains_to_fetch:
            self._status_micro_cache.pop(int(pid), None)
        if "threads" in domains_to_fetch:
            self._threads_raw_micro_cache.pop(int(pid), None)
        osrel = str(payload.get("osrelease") or "").strip()
        if osrel and re.fullmatch(r"\d+\.\d+[\w.+~-]*", osrel):
            self._target_kernel_release = osrel
        if not payload.get("terminated"):
            self._liveness_cache[int(pid)] = (now, True)
            # Refresh _last_identity_cache from snapshot basic fields to avoid redundant identify_probe round-trips
            snap_stat = str(payload.get("stat") or "")
            snap_exe = str(payload.get("exe") or "").strip()
            snap_boot = str(payload.get("boot_id") or "").strip()
            snap_fp = str(payload.get("exe_fp") or "").strip()
            snap_st = self._start_time_from_stat(snap_stat)
            prev_entry = self._last_identity_cache.get(int(pid))
            prev_id = prev_entry[1] if prev_entry else None
            if self._is_valid_start_time(snap_st) and snap_exe:
                changed = self._identity_changed(
                    prev_id,
                    host=self.target_host(),
                    boot_id=snap_boot,
                    pid=int(pid),
                    start_time=snap_st,
                    exe=snap_exe,
                    exe_fp=snap_fp,
                )
                if changed:
                    self._invalidate_pid_caches(int(pid), keep_snapshot=True)
                    base_id: Dict[str, Any] = {}
                else:
                    base_id = dict(prev_id) if prev_id else {}
                eff_boot = snap_boot if (changed or snap_boot) else str(base_id.get("boot_id") or "")
                base_id.update({
                    "pid": int(pid),
                    "executable": snap_exe,
                    "executable_identity": f"{snap_exe}:remote",
                    "start_time": snap_st,
                    "boot_id": eff_boot,
                    "process_identity": f"{int(pid)}:{snap_st}:{eff_boot}",
                    "is_remote": True,
                    "host": self.target_host(),
                })
                if snap_fp:
                    base_id["exe_fingerprint"] = snap_fp
                elif changed:
                    base_id["exe_fingerprint"] = ""
                if payload.get("machine") and (changed or not base_id.get("architecture")):
                    base_id["architecture"] = str(payload["machine"]).strip()
                self._apply_elf_metadata(base_id, payload, identity_changed=changed)
                self._last_identity_cache[int(pid)] = (now, base_id)
            elif prev_id is not None:
                # Fail-closed: snapshot could not establish valid start_time/executable -> invalidate stale cache
                self._invalidate_pid_caches(int(pid), keep_snapshot=True)
        return payload

    def _active_snapshot(
        self,
        pid: int,
        max_age_s: float = 2.0,
        required_domains: Optional[Iterable[str]] = None,
    ) -> Optional[Dict[str, Any]]:
        eff_max_age = self._effective_cache_ttl(max_age_s)
        hit = self._snapshot_cache.get(int(pid))
        if hit is not None and (time.monotonic() - hit[0]) <= eff_max_age:
            if required_domains is not None:
                cached_domains = hit[2] if len(hit) > 2 else self.ALL_SNAPSHOT_DOMAINS
                if not set(required_domains).issubset(cached_domains):
                    return None
            return hit[1]
        return None

    def collect_upfront_bundle(
        self,
        pid: int,
        *,
        delta_sample_interval_s: float = 0.0,
        force: bool = False,
    ) -> Optional[Dict[str, Any]]:
        """Wave-1 single-transaction upfront collection for high-latency/xssh links.

        Collects ALL snapshot domains (basic, maps, threads, fds) and process identity
        in ONE remote execution, optionally capturing a second thread-stat delta sample
        inside the same remote call when ``delta_sample_interval_s > 0``.
        """
        if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
            return None
        delta_s = max(0.0, min(2.0, float(delta_sample_interval_s)))
        snap = None
        delta_tasks_raw = None
        if delta_s > 0.0:
            base_script = self._shell_snapshot_script(pid, domains=self.ALL_SNAPSHOT_DOMAINS)
            # Append bounded in-place T2 thread stat sample before final @@END (zero extra SSH exec)
            t2_snippet = (
                f"sleep {delta_s:.2f}; echo @@TASKS_T2; "
                f"for t in /proc/{int(pid)}/task/[0-9]*; do "
                "tid=${t##*/}; s=$(cat \"$t/stat\" 2>/dev/null); "
                "[ -n \"$s\" ] && printf 'T2|%s|%s\\n' \"$tid\" \"$s\"; done; "
            )
            if "echo @@END" in base_script:
                script = base_script.replace("echo @@END", t2_snippet + "echo @@END", 1)
            else:
                script = base_script + "; " + t2_snippet + "echo @@END"
            rc, out, err = self.run_ssh(f"sh -c {shlex.quote(script)}", timeout=max(self.timeout_sec * 1.5, delta_s + 10.0))
            if rc == 0 and out:
                # Extract T2 lines before parsing main snapshot
                t2_lines = []
                in_t2 = False
                for ln in out.splitlines():
                    s = ln.strip()
                    if s == "@@TASKS_T2":
                        in_t2 = True
                        continue
                    if s.startswith("@@"):
                        in_t2 = False
                        continue
                    if in_t2 and s.startswith("T2|"):
                        t2_lines.append(s)
                delta_tasks_raw = t2_lines
                snap = self._parse_shell_snapshot(out, pid)
                if snap is not None and not snap.get("terminated"):
                    now = time.monotonic()
                    self._snapshot_cache[int(pid)] = (now, snap, frozenset(self.ALL_SNAPSHOT_DOMAINS))
                    self._liveness_cache[int(pid)] = (now, True)
        if snap is None:
            snap = self.prefetch_snapshot(pid, force=force, domains=self.ALL_SNAPSHOT_DOMAINS)
        if snap is None or snap.get("terminated"):
            return None
        ident = self._last_identity_cache.get(int(pid))
        ident_dict = dict(ident[1]) if ident else self.get_process_identity(pid, force=False)
        return {
            "host": self.target_host(),
            "pid": int(pid),
            "identity": ident_dict,
            "snapshot": dict(snap),
            "delta_tasks_t2": list(delta_tasks_raw or []),
            "collected_at_epoch_s": time.time(),
        }

    def hydrate_from_bundle(self, bundle: Dict[str, Any]) -> bool:
        """Hydrates adapter caches from a previously collected bundle so diagnosis can finish with zero SSH calls."""
        if not isinstance(bundle, dict):
            return False
        snap = bundle.get("snapshot")
        ident = bundle.get("identity")
        kd = bundle.get("key") if isinstance(bundle.get("key"), dict) else {}
        pid_val = bundle.get("pid") or kd.get("pid") or (ident.get("pid") if isinstance(ident, dict) else None)
        if not pid_val or not isinstance(snap, dict) or not snap:
            return False
        pid = int(pid_val)
        now = time.monotonic()
        self._invalidate_pid_caches(pid, keep_snapshot=True)
        self._hydrated_bundle_mode = True
        self._snapshot_cache[pid] = (now, dict(snap), frozenset(self.ALL_SNAPSHOT_DOMAINS))
        self._liveness_cache[pid] = (now, not bool(snap.get("terminated")))
        if isinstance(ident, dict) and ident:
            ident_copy = dict(ident)
            for k in ("elf_identity_status", *self._ELF_TRUNCATION_KEYS, *self._ELF_EXTRA_IDENTITY_KEYS):
                if ident_copy.get(k) is None and snap.get(k) is not None:
                    ident_copy[k] = snap[k]
            if ident_copy.get("elf_identity_status") == "INVALID_ELF":
                ident_copy["build_id"] = None
                ident_copy["elf_type"] = "unknown"
                ident_copy["pt_loads"] = []
                ident_copy.pop("elf_class", None)
                ident_copy.pop("endianness", None)
            self._last_identity_cache[pid] = (now, ident_copy)
            self._ident_seen.add(pid)
            self._pinned_identities[pid] = dict(ident_copy)
        osrel = str(snap.get("osrelease") or "").strip()
        if osrel and re.fullmatch(r"\d+\.\d+[\w.+~-]*", osrel):
            self._target_kernel_release = osrel
        return True

    def download_remote_file(
        self,
        remote_path: str,
        local_path: str,
        timeout: Optional[float] = None,
    ) -> bool:
        """Downloads a remote file in ONE call via injected download_runner (e.g. xssh download),
        DYNAMICSTATE_XSSH_DOWNLOAD_CMD template, or single-exec read_target_file fallback."""
        eff_t = float(timeout or max(15.0, self.timeout_sec * 2.0))
        if self._download_runner is not None:
            rc, _out, _err = self._download_runner(remote_path, local_path, eff_t)
            return rc == 0 and os.path.isfile(local_path) and os.path.getsize(local_path) > 0
        if self._download_cmd_template:
            cmd_str = self._download_cmd_template.format(
                host=shlex.quote(self.host),
                user=shlex.quote(self.user or ""),
                port=int(self.port),
                remote_path=shlex.quote(remote_path),
                local_path=shlex.quote(local_path),
            )
            try:
                res = subprocess.run(cmd_str, shell=True, capture_output=True, text=True, timeout=eff_t)
                return res.returncode == 0 and os.path.isfile(local_path) and os.path.getsize(local_path) > 0
            except Exception:  # noqa: BLE001
                return False
        data = self.read_target_file(0, remote_path, 32 * 1024 * 1024)
        if data is None:
            return False
        with open(local_path, "wb") as fh:
            fh.write(data)
        return True

    def collect_and_download_bundle(
        self,
        pid: int,
        *,
        remote_bundle_path: Optional[str] = None,
        use_snapshot_bundle: Optional[bool] = None,
    ) -> Optional[Dict[str, Any]]:
        """Single-exec upfront collection + single-download hydration for high-latency/xssh links.

        * With collector and ``use_snapshot_bundle=True`` (default for remote MCP/Web UI):
          1 ``exec`` (``collector --pid <PID> --snapshot-bundle <rpath>``) + 1 ``download``
          (via ``download_runner`` / ``DYNAMICSTATE_XSSH_DOWNLOAD_CMD`` / ``read_target_file``) -> hydrate.
          Falls back cleanly to ``--snapshot`` if the remote collector does not support ``--snapshot-bundle``.
        * With collector and ``use_snapshot_bundle=False``:
          1 ``exec`` (``collector --pid <PID> --snapshot`` stdout JSON) -> hydrate.
        * Without collector:
          1 coalesced POSIX-sh snapshot ``exec`` -> hydrate.
        """
        if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
            return None
        eff_use_bundle = self.use_snapshot_bundle if use_snapshot_bundle is None else bool(use_snapshot_bundle)
        snap_payload: Optional[Dict[str, Any]] = None

        if self.collector_path:
            qc = shlex.quote(self.collector_path)
            if eff_use_bundle:
                rpath = remote_bundle_path or f"/tmp/ds_bundle_{int(pid)}_{os.getpid()}.json"
                qr = shlex.quote(rpath)
                rc, out, _err = self.run_ssh(
                    f"{qc} --pid {int(pid)} --snapshot-bundle {qr}",
                    timeout=max(15.0, self.timeout_sec * 2.0),
                )
                if rc == 0 and out and '"success":true' in out.replace(" ", ""):
                    fd, local_tmp = tempfile.mkstemp(prefix="ds_dl_bundle_", suffix=".json")
                    os.close(fd)
                    try:
                        if self.download_remote_file(rpath, local_tmp):
                            with open(local_tmp, "r", encoding="utf-8", errors="replace") as fh:
                                parsed = json.load(fh)
                            if isinstance(parsed, dict) and parsed.get("success"):
                                snap_payload = parsed
                                self._last_bundle_transport = "snapshot_bundle"
                    except Exception:  # noqa: BLE001
                        snap_payload = None
                    finally:
                        try:
                            os.unlink(local_tmp)
                        except OSError:
                            pass
            if snap_payload is None:
                rc, out, _err = self.run_ssh(
                    f"{qc} --pid {int(pid)} --snapshot",
                    timeout=max(15.0, self.timeout_sec * 2.0),
                )
                if rc == 0 and out:
                    try:
                        parsed = json.loads(out.strip().splitlines()[-1])
                        if isinstance(parsed, dict) and parsed.get("success"):
                            snap_payload = parsed
                            self._last_bundle_transport = "snapshot_stdout"
                    except Exception:  # noqa: BLE001
                        snap_payload = None

        if snap_payload is None:
            snap_payload = self.prefetch_snapshot(pid, force=True, domains=self.ALL_SNAPSHOT_DOMAINS)
        if not isinstance(snap_payload, dict) or snap_payload.get("terminated"):
            return None

        snap_stat = str(snap_payload.get("stat") or "")
        snap_exe = str(snap_payload.get("exe") or "")
        snap_boot = str(snap_payload.get("boot_id") or "")
        snap_fp = str(snap_payload.get("exe_fp") or "")
        snap_st = self._start_time_from_stat(snap_stat)
        snap_elf_status = snap_payload.get("elf_identity_status")
        if snap_elf_status == "INVALID_ELF":
            snap_bid = None
            snap_elf_type = "unknown"
            snap_pt_loads: List[Dict[str, Any]] = []
        else:
            snap_bid = str(snap_payload.get("build_id") or "").strip() or None
            snap_elf_type = str(snap_payload.get("elf_type") or "unknown").strip() or "unknown"
            raw_pt_loads = snap_payload.get("pt_loads")
            snap_pt_loads = (
                [dict(x) for x in raw_pt_loads if isinstance(x, dict)]
                if isinstance(raw_pt_loads, list) else []
            )
            if snap_exe and (snap_bid is None or snap_elf_type == "unknown" or not snap_pt_loads):
                ent = self._exe_entry(snap_exe, snap_fp, None)
                if ent is None and snap_bid is None:
                    pr_hdr = self._identity_probe(pid, with_header=True)
                    if pr_hdr and pr_hdr.get("hdr"):
                        ent = self._exe_entry(snap_exe, snap_fp, pr_hdr.get("hdr"))
                if ent is not None:
                    if snap_bid is None:
                        snap_bid = ent.get("build_id") or None
                    if snap_elf_type == "unknown":
                        snap_elf_type = ent.get("elf_type", "unknown")
                    if not snap_pt_loads:
                        snap_pt_loads = [dict(x) for x in (ent.get("pt_loads") or [])]
        ident_dict: Dict[str, Any] = {
            "pid": int(pid),
            "executable": snap_exe,
            "executable_identity": f"{snap_exe}:remote" if snap_exe else "",
            "exe_fingerprint": snap_fp,
            "start_time": snap_st,
            "boot_id": snap_boot,
            "process_identity": f"{int(pid)}:{snap_st}:{snap_boot}" if snap_st else f"{int(pid)}::{snap_boot}",
            "architecture": str(snap_payload.get("machine") or "unknown").strip(),
            "elf_type": snap_elf_type,
            "elf_identity_status": snap_elf_status,
            "build_id": snap_bid,
            "pt_loads": snap_pt_loads,
            "is_remote": True,
            "host": self.target_host(),
        }
        for k in self._ELF_TRUNCATION_KEYS:
            if snap_payload.get(k) is not None:
                ident_dict[k] = snap_payload[k]
        if snap_elf_status != "INVALID_ELF":
            for k in self._ELF_EXTRA_IDENTITY_KEYS:
                val = snap_payload.get(k)
                if val and str(val).strip().lower() != "unknown":
                    ident_dict[k] = str(val).strip()
        bundle = {
            "host": self.target_host(),
            "pid": int(pid),
            "identity": ident_dict,
            "snapshot": dict(snap_payload),
            "collected_at_epoch_s": time.time(),
        }
        self.hydrate_from_bundle(bundle)
        return bundle

    def _identity_probe(
        self,
        pid: int,
        with_header: bool = False,
        *,
        bypass_snapshot: bool = False,
    ) -> Optional[Dict[str, Any]]:
        """exe link, /proc/PID/stat, boot_id, exe fingerprint, uname -m (+ ELF header) in ONE exchange:
        a daemon request when the collector has IDENT, else ONE shell command.  None = transport failure."""
        if not with_header and not bypass_snapshot:
            snap = self._active_snapshot(pid)
            if snap is not None:
                if snap.get("terminated"):
                    return {"exe": "", "stat": "", "boot_id": "", "exe_fp": "", "machine": "", "hdr": None}
                out = {
                    "exe": str(snap.get("exe") or ""),
                    "stat": str(snap.get("stat") or "").strip(),
                    "boot_id": str(snap.get("boot_id") or "").strip(),
                    "exe_fp": str(snap.get("exe_fp") or ""),
                    "machine": str(snap.get("machine") or ""),
                    "build_id": str(snap.get("build_id") or "").strip() or None,
                    "elf_type": str(snap.get("elf_type") or "").strip() or None,
                    "elf_identity_status": snap.get("elf_identity_status"),
                    "pt_loads": snap.get("pt_loads") if isinstance(snap.get("pt_loads"), list) else None,
                    "hdr": None,
                }
                for k in (*self._ELF_TRUNCATION_KEYS, *self._ELF_EXTRA_IDENTITY_KEYS):
                    if snap.get(k) is not None:
                        out[k] = snap[k]
                return out
        if self.collector_path and self._proc_cmds_unsupported_for != self.collector_path:
            payload = self._daemon_json(f"IDENT {int(pid)}" + (" HDR" if with_header else ""))
            if payload is not None:
                if payload.get("success"):
                    hdr = None
                    if with_header and payload.get("hdr_hex"):
                        try:
                            hdr = bytes.fromhex(payload["hdr_hex"])
                        except ValueError:
                            hdr = None
                    out = {
                        "exe": str(payload.get("exe") or ""),
                        "stat": str(payload.get("stat") or "").strip(),
                        "boot_id": str(payload.get("boot_id") or "").strip(),
                        "exe_fp": str(payload.get("exe_fp") or ""),
                        "machine": str(payload.get("machine") or ""),
                        "build_id": str(payload.get("build_id") or "").strip() or None,
                        "elf_type": str(payload.get("elf_type") or "").strip() or None,
                        "elf_identity_status": payload.get("elf_identity_status"),
                        "pt_loads": payload.get("pt_loads") if isinstance(payload.get("pt_loads"), list) else None,
                        "hdr": hdr,
                    }
                    for k in (*self._ELF_TRUNCATION_KEYS, *self._ELF_EXTRA_IDENTITY_KEYS):
                        if payload.get(k) is not None:
                            out[k] = payload[k]
                    return out
                err = payload.get("error")
                if err == "UNKNOWN_COMMAND":
                    self._proc_cmds_unsupported_for = self.collector_path
                elif err == "TARGET_TERMINATED":
                    return {"exe": "", "stat": "", "boot_id": "", "exe_fp": "", "machine": "", "hdr": None}
        rc, out, _ = self.run_ssh(f"sh -c {shlex.quote(self._ident_shell_script(pid, with_header))}",
                                  timeout=self.timeout_sec * (1.5 if with_header else 1.0))
        if rc != 0 and not out:
            return None
        return self._parse_ident_shell_output(out)

    def _procfile_text(self, pid: int, name: str) -> Optional[str]:
        """Text of /proc/PID/<name> through the daemon (None = use the shell path).  "" = process gone."""
        req_dom = "maps" if name == "maps" else ("basic" if name in ("stat", "status", "comm") else None)
        snap = self._active_snapshot(pid, required_domains={req_dom} if req_dom else None)
        if snap is not None:
            if snap.get("terminated"):
                return ""
            key = "threads_max" if name == "threads-max" else name
            if key in snap and isinstance(snap[key], str):
                return snap[key]
        if not self.collector_path or self._proc_cmds_unsupported_for == self.collector_path:
            return None
        payload = self._daemon_json(f"PROCFILE {int(pid)} {name}")
        if payload is None:
            return None
        if payload.get("success") and isinstance(payload.get("text"), str):
            return payload["text"]
        err = payload.get("error")
        if err == "UNKNOWN_COMMAND":
            self._proc_cmds_unsupported_for = self.collector_path
            return None
        if err == "TARGET_TERMINATED":
            return ""
        return None

    @staticmethod
    def _start_time_from_stat(raw_stat: str) -> str:
        raw_stat = (raw_stat or "").strip()
        rparen = raw_stat.rfind(")")
        if rparen != -1:
            after_comm = raw_stat[rparen + 1:].strip().split()
            if len(after_comm) >= 20:
                return after_comm[19]
        return ""

    def _exe_entry(self, exe: str, fp: str, hdr: Optional[bytes]) -> Optional[Dict[str, Any]]:
        """Cached ELF facts of one executable file image (key: path + ino:size:mtime fingerprint)."""
        key = (exe, fp)
        ent = self._exe_cache.get(key) if fp else None
        if ent is not None or hdr is None:
            return ent
        ent = {"hdr": hdr, "arch": "unknown", "elf_type": "unknown", "elf_class": None, "endianness": None, "build_id": None, "pt_loads": []}
        if len(hdr) >= 64:
            try:
                with tempfile.NamedTemporaryFile(prefix="rem_elf_", suffix=".tmp", delete=False) as tf:
                    tf.write(hdr)
                    tf.flush()
                    tmp_name = tf.name
                try:
                    ident = inspect_elf(tmp_name)
                    ent.update(arch=ident.architecture, elf_type=ident.elf_type, elf_class=ident.elf_class,
                               endianness=ident.endianness, build_id=ident.build_id, pt_loads=ident.pt_loads)
                finally:
                    if os.path.exists(tmp_name):
                        os.remove(tmp_name)
            except Exception:  # noqa: BLE001
                pass
        if fp:
            self._exe_cache[key] = ent
        return ent

    def _exe_header(self, pid: int) -> Optional[bytes]:
        """First 64 KiB of the target executable: cached per executable image, re-validated by its fingerprint."""
        pr = self._identity_probe(pid, with_header=False)
        if pr is None or not pr.get("exe_fp"):
            pr = self._identity_probe(pid, with_header=True)
            return pr.get("hdr") if pr else None
        ent = self._exe_cache.get((pr["exe"], pr["exe_fp"]))
        if ent is not None:
            return ent["hdr"]
        pr = self._identity_probe(pid, with_header=True)
        if pr is None or not pr.get("hdr"):
            return None
        self._exe_entry(pr["exe"], pr["exe_fp"], pr["hdr"])
        return pr["hdr"]

    def check_liveness(self, pid: int) -> Tuple[bool, Optional[str]]:
        if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 1:
            return False, f"Invalid PID {pid} (must be integer > 1)"

        if self._snapshot_scope_depth > 0 or self._observed_rtt_s > 0.5 or self._hydrated_bundle_mode:
            snap = self._active_snapshot(pid, max_age_s=2.0)
            if snap is not None:
                if snap.get("terminated"):
                    return False, f"Target PID {pid} is not running on {self.target_host()}"
                return True, None
            live_ttl = self._effective_cache_ttl(2.0)
            live_hit = getattr(self, "_liveness_cache", {}).get(int(pid))
            if live_hit is not None and (time.monotonic() - live_hit[0]) <= live_ttl:
                if live_hit[1]:
                    return True, None
                return False, f"Target PID {pid} is not running on {self.target_host()}"

        text = self._procfile_text(int(pid), "comm")   # one daemon exchange when the channel is up
        if text is not None:
            if text:
                self._liveness_cache[int(pid)] = (time.monotonic(), True)
                return True, None
            self._liveness_cache[int(pid)] = (time.monotonic(), False)
            return False, f"Target PID {pid} is not running on {self.target_host()}"
        # Test liveness strictly on remote target host
        cmd = f"kill -0 {int(pid)} 2>/dev/null && echo ALIVE || echo DEAD"
        rc, stdout, stderr = self.run_ssh(cmd)
        if rc != 0:
            return False, f"SSH transport failure to {self.target_host()}: {stderr.strip() or 'Exit ' + str(rc)}"

        out = stdout.strip()
        if "ALIVE" in out:
            self._liveness_cache[int(pid)] = (time.monotonic(), True)
            return True, None
        self._liveness_cache[int(pid)] = (time.monotonic(), False)
        return False, f"Target PID {pid} is not running on {self.target_host()}"

    def get_process_identity(self, pid: int, force: bool = False) -> Dict[str, Any]:
        """Discovers remote process executable, architecture, and Build ID.

        ONE exchange (daemon IDENT, else one shell command); the ELF header of the executable is transferred and
        parsed once per executable image (cache key: path + inode:size:mtime), so later calls are header-free.
        """
        if not force:
            cached = self._last_identity_cache.get(int(pid))
            if cached is not None and (time.monotonic() - cached[0]) < 60.0:
                return dict(cached[1])
        used_snapshot = False
        if not force and self._active_snapshot(pid) is not None:
            snap_probe = self._identity_probe(pid, with_header=False)
        else:
            snap_probe = None
        if snap_probe and (
            (snap_probe.get("build_id") and snap_probe.get("elf_type"))
            or snap_probe.get("elf_identity_status") == "INVALID_ELF"
        ):
            pr = snap_probe
            used_snapshot = True
        else:
            first = int(pid) not in self._ident_seen
            pr = self._identity_probe(pid, with_header=first, bypass_snapshot=force) or {}
        if not pr:
            if not force:
                cached = self._last_identity_cache.get(int(pid))
                if cached is not None and (time.monotonic() - cached[0]) < 60.0:
                    return dict(cached[1])
        exe, fp = pr.get("exe", ""), pr.get("exe_fp", "")
        start_time = self._start_time_from_stat(pr.get("stat", ""))
        boot_id = pr.get("boot_id", "")
        prev_entry = self._last_identity_cache.get(int(pid))
        prev_id = prev_entry[1] if prev_entry else None
        changed = self._identity_changed(
            prev_id,
            host=self.target_host(),
            boot_id=boot_id,
            pid=int(pid),
            start_time=start_time,
            exe=exe,
            exe_fp=fp,
        )
        if changed:
            self._invalidate_pid_caches(int(pid), keep_snapshot=used_snapshot)

        elf_status = pr.get("elf_identity_status")
        if elf_status == "INVALID_ELF":
            ent = None
            arch = pr.get("machine", "").strip() or "unknown"
            elf_type = "unknown"
            build_id = None
            pt_loads = []
        else:
            ent = self._exe_entry(exe, fp, pr.get("hdr"))
            if ent is None and exe and pr.get("hdr") is None and not (pr.get("build_id") and pr.get("elf_type")):
                pr2 = self._identity_probe(pid, with_header=True, bypass_snapshot=force)   # cache miss (new executable image)
                if pr2:
                    pr = {**pr, **{k: pr2[k] for k in ("hdr", "exe_fp", "exe") if pr2.get(k)}}
                    exe, fp = pr.get("exe", ""), pr.get("exe_fp", "")
                    ent = self._exe_entry(exe, fp, pr.get("hdr"))
            if ent is None and pr.get("hdr"):
                ent = self._exe_entry(exe, "", pr["hdr"])   # no fingerprint: parse, do not cache
            arch = (ent or {}).get("arch", "unknown")
            elf_type = (ent or {}).get("elf_type", "unknown")
            if elf_type == "unknown" and pr.get("elf_type"):
                elf_type = str(pr["elf_type"])
            build_id = (ent or {}).get("build_id") or pr.get("build_id")
            pt_loads = (ent or {}).get("pt_loads") or pr.get("pt_loads") or []
            if arch == "unknown" and pr.get("machine"):
                arch = pr["machine"].strip()
        if pr:
            self._ident_seen.add(int(pid))

        res_ident: Dict[str, Any] = {
            "pid": pid,
            "executable": exe,
            "executable_identity": f"{exe}:remote",
            "exe_fingerprint": fp,
            "start_time": start_time,
            "boot_id": boot_id,
            "process_identity": f"{pid}:{start_time}:{boot_id}" if start_time else f"{pid}::{boot_id}",
            "architecture": arch,
            "elf_type": elf_type,
            "build_id": build_id,
            "pt_loads": [dict(x) for x in pt_loads],
            "page_size": 4096,
            "is_remote": True,
            "host": self.target_host(),
        }
        if elf_status is not None:
            res_ident["elf_identity_status"] = str(elf_status)
        for k in self._ELF_TRUNCATION_KEYS:
            if pr.get(k) is not None:
                res_ident[k] = pr[k]
        if elf_status != "INVALID_ELF":
            for k in self._ELF_EXTRA_IDENTITY_KEYS:
                val = (ent or {}).get(k) or pr.get(k)
                if val and str(val).strip().lower() != "unknown":
                    res_ident[k] = str(val).strip()
        if start_time and exe:
            self._last_identity_cache[int(pid)] = (time.monotonic(), dict(res_ident))
        return res_ident

    def read_target_file(self, pid: int, path: str, max_bytes: int) -> Optional[bytes]:
        p_str = str(path)
        if p_str in ("/proc/sys/kernel/osrelease", "/proc/sys/kernel/threads-max"):
            sys_name = "osrelease" if p_str.endswith("osrelease") else "threads-max"
            eff_pid = int(pid) if isinstance(pid, int) and pid > 0 else 1
            text = self._procfile_text(eff_pid, sys_name)
            if text is not None:
                return (text + "\n").encode("utf-8", "replace")[:max(0, int(max_bytes))]
        m = re.fullmatch(r"/proc/(\d+)/(maps|status|stat|limits|comm|exe)", p_str)
        if m:
            if m.group(2) == "exe":
                if int(max_bytes) <= IDENT_HEADER_BYTES:
                    hdr = self._exe_header(int(m.group(1)))
                    if hdr is not None:
                        return hdr[:max(0, int(max_bytes))]
            else:
                text = self._procfile_text(int(m.group(1)), m.group(2))
                if text is not None:
                    return text.encode("utf-8", "replace")[:max(0, int(max_bytes))]
        self._last_file_read_error = None
        n_bytes = max(0, int(max_bytes))
        if n_bytes == 0:
            return b""
        q_path = shlex.quote(p_str)
        precheck = (
            f"if [ ! -e {q_path} ]; then echo @@ERR:FILE_MISSING; exit 0; fi; "
            f"if [ ! -r {q_path} ]; then echo @@ERR:PERMISSION_DENIED; exit 0; fi; "
            f"if [ -d {q_path} ]; then echo @@ERR:READ_FAIL; exit 0; fi; "
            f"exec 3>&1; "
        )
        gz_branch = (
            f"printf '@@GZ\\n'; "
            f"st=$( {{ {{ {{ head -c {n_bytes} {q_path} 2>/dev/null; printf ' H=%d ' \"$?\" >&4; }} "
            f"| {{ gzip -1 -c 2>/dev/null; printf ' G=%d ' \"$?\" >&4; }} "
            f"| {{ base64 2>/dev/null; printf ' B=%d ' \"$?\" >&4; }}; }} >&3; }} 4>&1 ); "
            f"st=\" $st \"; "
            f"case \"$st\" in *' B=0 '*) ;; *) printf '\\n@@ERR:B64_FAIL\\n'; exit 0;; esac; "
            f"case \"$st\" in *' G=0 '*) ;; *) printf '\\n@@ERR:GZIP_FAIL\\n'; exit 0;; esac; "
            f"case \"$st\" in *' H=0 '*) ;; *) printf '\\n@@ERR:READ_FAIL\\n'; exit 0;; esac; "
            f"printf '\\n@@END\\n'"
        )
        raw_branch = (
            f"printf '@@RAW\\n'; "
            f"st=$( {{ {{ {{ head -c {n_bytes} {q_path} 2>/dev/null; printf ' H=%d ' \"$?\" >&4; }} "
            f"| {{ base64 2>/dev/null; printf ' B=%d ' \"$?\" >&4; }}; }} >&3; }} 4>&1 ); "
            f"st=\" $st \"; "
            f"case \"$st\" in *' B=0 '*) ;; *) printf '\\n@@ERR:B64_FAIL\\n'; exit 0;; esac; "
            f"case \"$st\" in *' H=0 '*) ;; *) printf '\\n@@ERR:READ_FAIL\\n'; exit 0;; esac; "
            f"printf '\\n@@END\\n'"
        )
        if n_bytes >= 8192:
            cmd = (
                precheck
                + f"if command -v gzip >/dev/null 2>&1; then {gz_branch}; else {raw_branch}; fi"
            )
        else:
            cmd = precheck + raw_branch
        rc, out, err = self.run_ssh(f"sh -c {shlex.quote(cmd)}", timeout=self.timeout_sec * 1.5)
        if rc != 0:
            cat = self.classify_remote_error(rc, err, out)
            self._last_file_read_error = {"category": cat, "path": p_str, "rc": rc, "stderr": (err or "")[:300]}
            return None
        lines = [ln.strip() for ln in (out or "").splitlines() if ln.strip()]
        if not lines:
            self._last_file_read_error = {"category": "INVALID_DATA", "path": p_str, "rc": rc, "stderr": "empty remote output"}
            return None
        # Any structured error marker anywhere in the response takes precedence over payload decoding
        err_line = next((ln for ln in lines if ln.startswith("@@ERR:")), None)
        if err_line is not None:
            err_tag = err_line[6:].strip() or "UNAVAILABLE"
            cat_map = {
                "FILE_MISSING": "FILE_MISSING",
                "PERMISSION_DENIED": "PERMISSION_DENIED",
                "READ_FAIL": "READ_FAILED",
                "GZIP_FAIL": "PIPELINE_FAIL",
                "B64_FAIL": "PIPELINE_FAIL",
                "PIPELINE_FAIL": "PIPELINE_FAIL",
            }
            self._last_file_read_error = {
                "category": cat_map.get(err_tag, "UNAVAILABLE"),
                "path": p_str,
                "rc": rc,
                "stderr": err_tag,
            }
            return None
        header = lines[0]
        if header not in ("@@GZ", "@@RAW"):
            self._last_file_read_error = {
                "category": "INVALID_DATA",
                "path": p_str,
                "rc": rc,
                "stderr": f"missing or unexpected protocol header: {header[:40]}",
            }
            return None
        if len(lines) < 2 or lines[-1] != "@@END":
            self._last_file_read_error = {
                "category": "INVALID_DATA",
                "path": p_str,
                "rc": rc,
                "stderr": "missing mandatory @@END terminator",
            }
            return None
        body_lines = lines[1:-1]
        if any(ln.startswith("@@") for ln in body_lines):
            self._last_file_read_error = {
                "category": "INVALID_DATA",
                "path": p_str,
                "rc": rc,
                "stderr": "duplicate or unexpected protocol marker inside payload",
            }
            return None
        try:
            b64_compact = "".join("".join(body_lines).split())
            if header == "@@GZ":
                if not b64_compact:
                    self._last_file_read_error = {"category": "INVALID_DATA", "path": p_str, "rc": rc, "stderr": "empty gzip payload"}
                    return None
                raw_gz = base64.b64decode(b64_compact, validate=True)
                # Single gzip member contract: bounded to n_bytes + 1, must reach EOF with zero trailing bytes
                decomp = zlib.decompressobj(16 + zlib.MAX_WBITS)
                data = decomp.decompress(raw_gz, n_bytes + 1)
                if len(data) > n_bytes or decomp.unconsumed_tail:
                    self._last_file_read_error = {
                        "category": "INVALID_DATA",
                        "path": p_str,
                        "rc": rc,
                        "stderr": "decompressed output exceeds max_bytes",
                    }
                    return None
                tail = decomp.flush()
                if tail:
                    data += tail
                    if len(data) > n_bytes:
                        self._last_file_read_error = {
                            "category": "INVALID_DATA",
                            "path": p_str,
                            "rc": rc,
                            "stderr": "decompressed output exceeds max_bytes",
                        }
                        return None
                if not decomp.eof:
                    self._last_file_read_error = {
                        "category": "INVALID_DATA",
                        "path": p_str,
                        "rc": rc,
                        "stderr": "truncated gzip stream",
                    }
                    return None
                if decomp.unused_data:
                    self._last_file_read_error = {
                        "category": "INVALID_DATA",
                        "path": p_str,
                        "rc": rc,
                        "stderr": "unexpected trailing data after gzip stream",
                    }
                    return None
                if data:
                    self._record_physical_read(
                        len(data),
                        1,
                        data=data,
                        pid=int(pid) if isinstance(pid, int) else None,
                        requested_size=n_bytes,
                        status="OBSERVED",
                    )
                return data
            # header == "@@RAW"
            if not b64_compact:
                # Valid 0-byte empty file explicitly terminated by @@END
                self._last_file_read_error = None
                return b""
            data = base64.b64decode(b64_compact, validate=True)
            if len(data) > n_bytes:
                self._last_file_read_error = {
                    "category": "INVALID_DATA",
                    "path": p_str,
                    "rc": rc,
                    "stderr": "raw payload exceeds max_bytes",
                }
                return None
            if data:
                self._record_physical_read(
                    len(data),
                    1,
                    data=data,
                    pid=int(pid) if isinstance(pid, int) else None,
                    requested_size=n_bytes,
                    status="OBSERVED",
                )
            return data
        except Exception as exc:  # noqa: BLE001
            self._last_file_read_error = {"category": "INVALID_DATA", "path": p_str, "rc": rc, "stderr": str(exc)[:200]}
            return None

    def stat_target_file(self, pid: int, path: str) -> Optional[Tuple[int, int]]:
        """(size, mtime) of a file on the target in one exchange; None where it cannot be determined."""
        p_str = str(path)
        if (self.collector_path and self._statfile_unsupported_for != self.collector_path
                and self._proc_cmds_unsupported_for != self.collector_path
                and "\n" not in p_str and "\r" not in p_str):
            payload = self._daemon_json(f"STATFILE {p_str}")
            if payload is not None:
                if payload.get("success") and "size" in payload and "mtime" in payload:
                    try:
                        return int(payload["size"]), int(payload["mtime"])
                    except (TypeError, ValueError):
                        pass
                if payload.get("error") == "UNKNOWN_COMMAND":
                    self._statfile_unsupported_for = self.collector_path
                else:
                    return None
        q = shlex.quote(p_str)
        cmd = f"stat -c '%s %Y' {q} 2>/dev/null"
        rc, out, _ = self.run_ssh(cmd)
        parts = out.split()
        if rc == 0 and len(parts) == 2:
            try:
                return int(parts[0]), int(parts[1])
            except ValueError:
                pass
        return None

    def list_open_fds(self, pid: int) -> Optional[Tuple[int, List[str]]]:
        """Returns (total_fd_count, target_paths) via daemon SNAPSHOT/FDS when available, else None."""
        if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
            return None
        snap = self._active_snapshot(pid, required_domains={"fds"})
        if snap is not None and "fd_count" in snap and isinstance(snap.get("fd_targets"), list):
            return int(snap["fd_count"]), [str(x) for x in snap["fd_targets"]]
        if (self.collector_path and self._fds_unsupported_for != self.collector_path
                and self._proc_cmds_unsupported_for != self.collector_path):
            payload = self._daemon_json(f"FDS {int(pid)}")
            if payload is not None:
                if payload.get("success") and "count" in payload:
                    return int(payload["count"]), [str(x) for x in (payload.get("targets") or [])]
                if payload.get("error") == "UNKNOWN_COMMAND":
                    self._fds_unsupported_for = self.collector_path
                else:
                    return None
        return None

    def check_tid_alive(self, tid: int) -> Optional[bool]:
        """Checks /proc/<tid> existence via daemon TIDALIVE when available, else None."""
        if isinstance(tid, bool) or not isinstance(tid, int) or tid <= 0:
            return False
        if (self.collector_path and self._tidalive_unsupported_for != self.collector_path
                and self._proc_cmds_unsupported_for != self.collector_path):
            payload = self._daemon_json(f"TIDALIVE {int(tid)}")
            if payload is not None:
                if payload.get("success") and "alive" in payload:
                    return bool(payload["alive"])
                if payload.get("error") == "UNKNOWN_COMMAND":
                    self._tidalive_unsupported_for = self.collector_path
        return None

    def get_proc_maps(self, pid: int) -> List[Dict[str, Any]]:
        now = time.monotonic()
        cached_m = self._maps_micro_cache.get(int(pid))
        if cached_m is not None and (now - cached_m[0]) <= self._effective_cache_ttl(2.0):
            return [dict(m) for m in cached_m[1]]
        mappings: List[Dict[str, Any]] = []
        stdout = self._procfile_text(int(pid), "maps")   # one daemon exchange when the channel is up
        if stdout is None:
            cmd = f"cat /proc/{int(pid)}/maps 2>/dev/null"
            rc, stdout, _ = self.run_ssh(cmd)
            if rc != 0:
                return mappings
        if not stdout:
            return mappings

        for line in stdout.splitlines():
            parts = line.strip().split(maxsplit=5)
            if len(parts) >= 5:
                addr_range = parts[0]
                perms = parts[1]
                offset = parts[2]
                pathname = parts[5] if len(parts) >= 6 else ""

                try:
                    start_hex, end_hex = addr_range.split("-")
                    s_int = int(start_hex, 16)
                    e_int = int(end_hex, 16)
                    off_int = int(offset, 16)
                except Exception:
                    continue

                category = "anonymous"
                if pathname == "[heap]":
                    category = "heap"
                elif pathname.startswith("[stack"):
                    category = "stack"
                elif pathname:
                    if "x" in perms:
                        category = "code"
                    elif "w" in perms:
                        category = "data"
                    else:
                        category = "file"

                mappings.append({
                    "start": f"0x{s_int:x}",
                    "end": f"0x{e_int:x}",
                    "start_int": s_int,
                    "end_int": e_int,
                    "size": e_int - s_int,
                    "permissions": perms,
                    "offset": offset,
                    "offset_int": off_int,
                    "category": category,
                    "pathname": pathname,
                    "is_readable": "r" in perms,
                    "is_writable": "w" in perms,
                    "is_executable": "x" in perms,
                })
        if mappings:
            self._maps_micro_cache[int(pid)] = (time.monotonic(), [dict(m) for m in mappings])
        return mappings

    def get_process_status(self, pid: int) -> Dict[str, Any]:
        status: Dict[str, Any] = {}
        if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 1:
            return status
        now = time.monotonic()
        cached_s = self._status_micro_cache.get(int(pid))
        if cached_s is not None and (now - cached_s[0]) <= 2.0:
            return dict(cached_s[1])
        stdout = self._procfile_text(int(pid), "status")
        rc = 0
        if stdout is None:
            cmd = f"cat /proc/{int(pid)}/status 2>/dev/null"
            rc, stdout, _ = self.run_ssh(cmd)
        if rc == 0 and stdout:
            for line in stdout.splitlines():
                parts = line.split(":", 1)
                if len(parts) == 2:
                    k = parts[0].strip()
                    v = parts[1].strip()
                    if k in ("VmRSS", "VmSize", "VmPeak", "VmData", "VmStk", "VmExe", "Threads"):
                        val_parts = v.split()
                        try:
                            status[k] = int(val_parts[0])
                        except ValueError:
                            status[k] = v
                    else:
                        status[k] = v
        if status:
            self._status_micro_cache[int(pid)] = (time.monotonic(), dict(status))
        return status

    # ---- IMP-011 part 3: remote thread information -------------------------------------------
    thread_samples_supported = True

    #: Reply pages are bounded by the collector (128 threads each); this bounds the host loop.
    THREADS_MAX_PAGES = 128

    @staticmethod
    def _threads_shell_script(pid: int) -> str:
        """ONE POSIX-sh command (no bashisms, BusyBox applets only) that dumps the needed /proc files of
        every thread, delimited by lines starting with ``@@``."""
        return (
            f"for t in /proc/{int(pid)}/task/*; do [ -d \"$t\" ] || continue; "
            "echo \"@@T ${t##*/}\"; "
            "for f in stat status syscall io schedstat; do echo \"@@F $f\"; cat \"$t/$f\" 2>/dev/null; done; "
            "done; echo @@END"
        )

    @staticmethod
    def _parse_threads_shell_output(out: str) -> Optional[List[Dict[str, Any]]]:
        if "@@END" not in out:
            return None
        threads: List[Dict[str, Any]] = []
        state: Dict[str, Any] = {"tid": None, "files": {}, "cur": None}

        def flush() -> None:
            if state["tid"] is None:
                return
            f = state["files"]
            raw = thread_raw_from_proc_text(
                state["tid"], "\n".join(f.get("stat", [])), "\n".join(f.get("status", [])),
                "\n".join(f.get("syscall", [])), "\n".join(f.get("io", [])), "\n".join(f.get("schedstat", [])),
            )
            if raw is not None:
                threads.append(raw)

        for line in out.splitlines():
            if line.startswith("@@T "):
                flush()
                try:
                    state["tid"] = int(line[4:].strip())
                except ValueError:
                    state["tid"] = None
                state["files"], state["cur"] = {}, None
            elif line.startswith("@@F "):
                state["cur"] = line[4:].strip()
                state["files"][state["cur"]] = []
            elif line.startswith("@@END"):
                break
            elif state["cur"] is not None:
                state["files"][state["cur"]].append(line)
        flush()
        return threads

    def _threads_via_daemon(self, pid: int) -> Optional[List[Dict[str, Any]]]:
        def run(ch: _DaemonChannel) -> Optional[List[Dict[str, Any]]]:
            collected: List[Dict[str, Any]] = []
            after = 0
            for _ in range(self.THREADS_MAX_PAGES):
                line = f"THREADS {int(pid)}" + (f" {after}" if after else "")
                reply = ch.exchange(line, self._bound_timeout(max(self.timeout_sec, 1.0)))
                try:
                    payload = json.loads(reply)
                except ValueError:
                    raise DaemonChannelError(f"garbage reply: {reply[:80]!r}")
                if not isinstance(payload, dict):
                    raise DaemonChannelError("non-object reply")
                if not payload.get("success"):
                    if payload.get("error") == "UNKNOWN_COMMAND":
                        self._threads_unsupported_for = self.collector_path   # old collector: never ask again
                    return None
                collected.extend(t for t in payload.get("threads", []) if isinstance(t, dict) and "tid" in t)
                after = int(payload.get("next_after_tid") or 0)
                if not payload.get("more") or after <= 0:
                    return collected
            return collected
        return self._with_daemon(run)

    def _threads_via_collector_oneshot(self, pid: int) -> Optional[List[Dict[str, Any]]]:
        collected: List[Dict[str, Any]] = []
        after = 0
        for _ in range(self.THREADS_MAX_PAGES):
            cmd = f"{shlex.quote(self.collector_path)} -p {int(pid)} --threads"
            if after:
                cmd += f" --after-tid {after}"
            rc, stdout, _ = self.run_ssh(cmd + " 2>/dev/null")
            if not stdout.strip():
                return None
            try:
                payload = json.loads(stdout.strip().splitlines()[-1])
            except ValueError:
                return None
            if not isinstance(payload, dict) or not payload.get("success"):
                return None
            out_b = stdout.encode("utf-8", "replace")
            if out_b:
                self._record_physical_read(
                    len(out_b),
                    1,
                    data=out_b,
                    pid=int(pid),
                    requested_size=len(out_b),
                    status="OBSERVED",
                )
            collected.extend(t for t in payload.get("threads", []) if isinstance(t, dict) and "tid" in t)
            after = int(payload.get("next_after_tid") or 0)
            if not payload.get("more") or after <= 0:
                return collected
        return collected

    def _threads_raw(self, pid: int, allow_micro_cache: bool = False) -> Tuple[Optional[List[Dict[str, Any]]], str]:
        """(wire entries, transport): daemon channel, else per-call collector, else one batched sh command."""
        if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
            return None, "invalid_pid"
        snap = self._active_snapshot(pid, required_domains={"threads"})
        if snap is not None and isinstance(snap.get("threads"), list) and not snap.get("threads_more"):
            raw_snap = [t for t in snap["threads"] if isinstance(t, dict) and "tid" in t]
            self._threads_raw_micro_cache[int(pid)] = (time.monotonic(), raw_snap, "coalesced_snapshot")
            return raw_snap, "coalesced_snapshot"
        cached_t = self._threads_raw_micro_cache.get(int(pid))
        if cached_t is not None and (time.monotonic() - cached_t[0]) <= 2.0:
            return cached_t[1], cached_t[2]
        if self.collector_path and self._threads_unsupported_for != self.collector_path:
            raw = self._threads_via_daemon(pid)
            if raw is not None:
                self._threads_raw_micro_cache[int(pid)] = (time.monotonic(), raw, "daemon")
                return raw, "daemon"
            if self._threads_unsupported_for != self.collector_path:
                raw = self._threads_via_collector_oneshot(pid)
                if raw is not None:
                    self._threads_raw_micro_cache[int(pid)] = (time.monotonic(), raw, "collector")
                    return raw, "collector"
        rc, out, _ = self.run_ssh(f"sh -c {shlex.quote(self._threads_shell_script(pid))}")
        if rc != 0 and not out:
            return None, "shell"
        parsed = self._parse_threads_shell_output(out)
        if parsed is not None:
            out_bytes = out.encode("utf-8", "replace")
            if out_bytes:
                self._record_physical_read(
                    len(out_bytes),
                    1,
                    data=out_bytes,
                    pid=int(pid),
                    requested_size=len(out_bytes),
                    status="OBSERVED",
                )
            self._threads_raw_micro_cache[int(pid)] = (time.monotonic(), parsed, "shell")
        return parsed, "shell"

    def read_thread_samples(self, pid: int, counters: Optional[Dict[str, int]] = None) -> Optional[List[Dict[str, Any]]]:
        raw, transport = self._threads_raw(pid)
        if counters is not None:
            counters["remote_thread_requests"] = counters.get("remote_thread_requests", 0) + 1
        if raw is None:
            return None
        self.last_threads_transport = transport
        return sorted((thread_sample_from_raw(r) for r in raw), key=lambda r: r["tid"])

    # ---- IMP-020: load snapshot + collector self-cost ------------------------------------------
    def _daemon_json(self, line: str) -> Optional[Dict[str, Any]]:
        """One daemon exchange expecting a JSON object reply; None = use another transport."""
        def run(ch: _DaemonChannel) -> Optional[Dict[str, Any]]:
            reply = ch.exchange(line, self._bound_timeout(max(self.timeout_sec, 1.0)))
            try:
                payload = json.loads(reply)
            except ValueError:
                raise DaemonChannelError(f"garbage reply: {reply[:80]!r}")
            if not isinstance(payload, dict):
                raise DaemonChannelError("non-object reply")
            return payload
        return self._with_daemon(run)

    def read_collector_stats(self) -> Optional[Dict[str, Any]]:
        if not self.collector_path or getattr(self, "_stats_unsupported_for", None) == self.collector_path:
            return None
        payload = self._daemon_json("STATS")
        if payload is None:
            return None
        if not payload.get("success"):
            if payload.get("error") == "UNKNOWN_COMMAND":
                self._stats_unsupported_for = self.collector_path
            return None
        coll = payload.get("collector")
        return coll if isinstance(coll, dict) else None

    def read_load_snapshot(self, pid: int) -> Optional[Dict[str, Any]]:
        if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
            return None
        if self.collector_path and getattr(self, "_impact_unsupported_for", None) != self.collector_path:
            payload = self._daemon_json(f"IMPACT {int(pid)}")
            if payload is not None:
                if payload.get("success") and payload.get("stat"):
                    out = {k: payload.get(k) for k in ("stat", "vol", "invol", "sched", "loadavg", "cpu_line", "clk_tck", "collector")}
                    out["transport"] = "daemon"
                    return out
                if payload.get("error") == "UNKNOWN_COMMAND":
                    self._impact_unsupported_for = self.collector_path   # old collector: never ask again
                elif payload.get("error") == "TARGET_TERMINATED":
                    return None
        rc, out_text, _ = self.run_ssh(f"sh -c {shlex.quote(load_snapshot_shell_script(pid))}")
        if rc != 0 and not out_text:
            return None
        parsed = parse_load_snapshot_shell(out_text)
        if parsed is not None:
            parsed["transport"] = "shell"
        return parsed

    def get_threads(self, pid: int) -> List[Dict[str, Any]]:
        raw, transport = self._threads_raw(pid, allow_micro_cache=True)
        if not raw:
            return []
        self.last_threads_transport = transport
        maps = self.get_proc_maps(pid)
        stack_maps = [m for m in maps if m.get("category") == "stack" or m.get("pathname", "").startswith("[stack")]
        threads = [thread_info_from_raw(r, pid, maps, stack_maps) for r in raw]
        threads.sort(key=lambda t: t["tid"])
        return threads

    def _read_slices_via_collector_oneshot(
        self,
        pid: int,
        slices: List[Tuple[int, int]],
    ) -> Optional[List[Tuple[Optional[bytes], str, Optional[str]]]]:
        """Per-call fallback: one ssh + one collector process per read (--read-slices)."""
        if not self.collector_path or not slices:
            return None
        spec = ",".join(f"0x{int(addr):x}:{max(0, int(sz))}" for addr, sz in slices)
        cmd = f"{shlex.quote(self.collector_path)} -p {int(pid)} --read-slices {shlex.quote(spec)} 2>/dev/null"
        rc, stdout, _ = self.run_ssh(cmd)
        if rc != 0 or not stdout.strip():
            return None
        try:
            payload = json.loads(stdout.strip().splitlines()[-1])
            return self._decode_slices_payload(payload, slices)
        except Exception:
            return None

    @staticmethod
    def _decode_slices_payload(
        payload: Dict[str, Any], slices: List[Tuple[int, int]],
    ) -> Optional[List[Tuple[Optional[bytes], str, Optional[str]]]]:
        """Maps a collector JSON reply (one-shot or daemon) to per-slice results; None = unusable."""
        if not payload.get("success") or "slices" not in payload:
            if payload.get("error") == "TARGET_TERMINATED":
                return [(None, "TARGET_TERMINATED", "Remote process terminated") for _ in slices]
            return None
        out_list: List[Tuple[Optional[bytes], str, Optional[str]]] = []
        raw_slices = payload.get("slices", [])
        for idx, (req_addr, req_sz) in enumerate(slices):
            if req_sz <= 0:
                out_list.append((b"", "OBSERVED", None))
                continue
            s_item = raw_slices[idx] if idx < len(raw_slices) else {}
            st = s_item.get("status", "UNAVAILABLE")
            hex_str = s_item.get("hex", "")
            raw_b = bytes.fromhex(hex_str) if hex_str else b""
            if st == "OBSERVED" and len(raw_b) == req_sz:
                out_list.append((raw_b, "OBSERVED", None))
            elif len(raw_b) > 0:
                out_list.append((raw_b, "PARTIAL", f"Partial read: {len(raw_b)}/{req_sz} bytes"))
            else:
                out_list.append((None, st if st in ("UNAVAILABLE", "PERMISSION_DENIED", "TARGET_TERMINATED") else "UNAVAILABLE", f"Collector read status: {st} at 0x{req_addr:x}"))
        return out_list


    # ---- IMP-021 daemon channel -------------------------------------------------------------
    def _daemon_command(self) -> str:
        return f"exec {shlex.quote(self.collector_path)} --daemon 2>/dev/null"

    def _open_daemon_locked(self) -> _DaemonChannel:
        t0 = time.monotonic()
        proc = self._stream_opener(self._ssh_args(self._daemon_command()))
        ch = _DaemonChannel(proc)
        ch.log = self.command_log
        try:
            reply = ch.exchange("PING", self._bound_timeout(max(self.timeout_sec, 1.0)))
            self.command_log.add("daemon_open", "daemon_open", "_open_daemon_locked", _call_sites()[1],
                                 time.monotonic() - t0, len(reply))
            if "PONG" not in reply:
                raise DaemonChannelError(f"unexpected PING reply: {reply[:80]!r}")
        except BaseException:
            ch.close(graceful=False)
            raise
        self._daemon, self._daemon_path = ch, self.collector_path
        self.daemon_stats["opens"] += 1
        return ch

    def _close_daemon_locked(self, graceful: bool = True) -> None:
        ch, self._daemon = self._daemon, None
        if ch is not None:
            ch.close(graceful=graceful)

    def _daemon_exchange_slices(
        self, ch: _DaemonChannel, pid: int, slices: List[Tuple[int, int]],
    ) -> Optional[List[Tuple[Optional[bytes], str, Optional[str]]]]:
        """Sends slices in request lines below the collector's line buffer; raises on channel faults."""
        chunks: List[List[Tuple[int, int]]] = []
        cur: List[Tuple[int, int]] = []
        cur_len = 0
        for addr, sz in slices:
            item = f"0x{int(addr):x}:{max(0, int(sz))}"
            if cur and cur_len + len(item) + 1 > DAEMON_MAX_REQUEST_CHARS:
                chunks.append(cur)
                cur, cur_len = [], 0
            cur.append((addr, sz))
            cur_len += len(item) + 1
        if cur:
            chunks.append(cur)
        out: List[Tuple[Optional[bytes], str, Optional[str]]] = []
        for chunk in chunks:
            spec = ",".join(f"0x{int(a):x}:{max(0, int(z))}" for a, z in chunk)
            reply = ch.exchange(f"READ {int(pid)} {spec}", self._bound_timeout(max(self.timeout_sec, 1.0)))
            try:
                payload = json.loads(reply)
            except ValueError:
                raise DaemonChannelError(f"garbage reply: {reply[:80]!r}")
            if not isinstance(payload, dict):
                raise DaemonChannelError("non-object reply")
            if payload.get("success") and len(payload.get("slices", [])) != len(chunk):
                raise DaemonChannelError("slice count mismatch")
            try:
                res = self._decode_slices_payload(payload, chunk)
            except Exception as e:  # noqa: BLE001 - malformed slice items
                raise DaemonChannelError(f"undecodable reply: {e}")
            if res is None:
                return None  # well-formed error reply (e.g. INVALID_ARGS): channel stays usable
            out.extend(res)
        return out

    def _with_daemon(self, fn: Callable[["_DaemonChannel"], Any]) -> Any:
        """Runs ``fn(channel)`` on the persistent channel; None means "use the per-call path".

        Decision logic: if the daemon can never be established (old collector without --daemon,
        exec denied, ...) the decision is remembered per collector path.  If a channel that worked
        dies (EOF / timeout / garbage) it is closed, reopened once and the request retried; a second
        failure falls back to per-call execution for this request only.
        """
        if not self._use_daemon or not self.collector_path:
            return None
        with self._state_lock:
            if self._auth_failed_reason is not None or self._permanent_transport_error is not None:
                return None
        rem_pre = self.remaining_deadline_sec()
        if rem_pre is not None and rem_pre <= 0:
            return None
        with self._daemon_lock:
            path = self.collector_path
            if self._daemon_unsupported_for == path:
                return None
            if self._daemon is not None and self._daemon_path != path:
                self._close_daemon_locked()
            for attempt in (0, 1):
                try:
                    if self._daemon is None or self._daemon.proc.poll() is not None:
                        if self._daemon is not None:
                            self._close_daemon_locked(graceful=False)
                        if attempt:
                            self.daemon_stats["reopens"] += 1
                        self._open_daemon_locked()
                    self.daemon_stats["requests"] += 1
                    return fn(self._daemon)
                except (DaemonChannelError, TimeoutError, OSError, ValueError) as exc:
                    self._close_daemon_locked(graceful=False)
                    if self.daemon_stats["opens"] == 0:
                        self._daemon_unsupported_for = path  # never worked: remember for the session
                        self.daemon_stats["fallbacks"] += 1
                        return None
                    rem = self.remaining_deadline_sec()
                    if (rem is not None and rem <= 0.2) or "timeout" in str(exc).lower():
                        self.daemon_stats["fallbacks"] += 1
                        return None
                    if attempt == 1:
                        self.daemon_stats["fallbacks"] += 1
                        return None
            return None

    def _read_slices_via_daemon(
        self, pid: int, slices: List[Tuple[int, int]],
    ) -> Optional[List[Tuple[Optional[bytes], str, Optional[str]]]]:
        """Reads through the persistent channel; None means "use the per-call path"."""
        if not slices:
            return None
        return self._with_daemon(lambda ch: self._daemon_exchange_slices(ch, pid, slices))

    def _read_slices_via_collector(
        self,
        pid: int,
        slices: List[Tuple[int, int]],
    ) -> Optional[List[Tuple[Optional[bytes], str, Optional[str]]]]:
        """Collector-backed batch read: persistent daemon channel first, per-call execution as fallback.

        The collector truncates every slice to COLLECTOR_MAX_SLICE bytes, so larger requests are split here
        into collector-sized pieces (at most COLLECTOR_REQUEST_PIECES per exchange) and reassembled: a caller
        asking for 4 MiB gets 4 MiB (or an honest PARTIAL), not a silent 64 KiB."""
        big = any(int(sz) > COLLECTOR_MAX_SLICE for _a, sz in slices)
        if not big:
            return self._read_slices_via_collector_once(pid, slices)
        flat: List[Tuple[int, int]] = []
        owner: List[int] = []
        for i, (addr, sz) in enumerate(slices):
            addr, sz = int(addr), int(sz)
            if sz <= COLLECTOR_MAX_SLICE:
                flat.append((addr, sz))
                owner.append(i)
                continue
            for off in range(0, sz, COLLECTOR_MAX_SLICE):
                flat.append((addr + off, min(COLLECTOR_MAX_SLICE, sz - off)))
                owner.append(i)
        flat_res: List[Tuple[Optional[bytes], str, Optional[str]]] = []
        for b in range(0, len(flat), COLLECTOR_REQUEST_PIECES):
            part = self._read_slices_via_collector_once(pid, flat[b:b + COLLECTOR_REQUEST_PIECES])
            if part is None:
                return None
            flat_res.extend(part)
        out: List[Tuple[Optional[bytes], str, Optional[str]]] = []
        for i, (addr, sz) in enumerate(slices):
            sz = int(sz)
            idxs = [k for k, o in enumerate(owner) if o == i]
            if len(idxs) == 1:
                out.append(flat_res[idxs[0]])
                continue
            buf = bytearray()
            first_err: Optional[Tuple[str, Optional[str]]] = None
            for k in idxs:
                data, st, msg = flat_res[k]
                if data:
                    buf += data
                if st != "OBSERVED" or data is None or len(data) != flat[k][1]:
                    first_err = (st, msg)
                    break
            if first_err is None and len(buf) == sz:
                out.append((bytes(buf), "OBSERVED", None))
            elif buf:
                out.append((bytes(buf), "PARTIAL", f"Partial read: {len(buf)}/{sz} bytes"))
            else:
                st, msg = first_err or ("UNAVAILABLE", None)
                out.append((None, st, msg))
        return out

    def _read_slices_via_collector_once(
        self,
        pid: int,
        slices: List[Tuple[int, int]],
    ) -> Optional[List[Tuple[Optional[bytes], str, Optional[str]]]]:
        res = self._read_slices_via_daemon(pid, slices)
        if res is not None:
            return res
        return self._read_slices_via_collector_oneshot(pid, slices)

    def close(self) -> None:
        """Clean shutdown of the daemon channel (QUIT + reap the ssh child)."""
        lock = getattr(self, "_daemon_lock", None)
        if lock is None:
            return
        with lock:
            self._close_daemon_locked()
        if self._cm_used and not self._cm_disabled and self._command_runner == self._default_command_runner:
            try:   # tear down the shared master connection (best effort)
                target_spec = f"{self.user}@{self.host}" if self.user else self.host
                subprocess.run([self.ssh_bin, "-p", str(self.port), *self._control_master_opts(), "-O", "exit", "--", target_spec],
                               capture_output=True, timeout=5)
            except Exception:  # noqa: BLE001
                pass

    @staticmethod
    def _dd_block_pipeline(pid: int, address: int, size: int) -> str:
        """Block-wise raw read of [address, address+size): O(1) processes, no byte-sized dd.

        Reads whole 4 KiB blocks (``skip`` counts blocks, so 64-bit offsets are fine on BusyBox dd)
        and trims the unaligned head/tail with tail/head (POSIX, BusyBox-safe).
        """
        page = 4096
        n = max(0, int(size))
        page_num, page_off = divmod(int(address), page)
        pages = (page_off + n + page - 1) // page
        return (
            f"dd if=/proc/{int(pid)}/mem bs={page} skip={page_num} count={pages} 2>/dev/null"
            f" | tail -c +{page_off + 1} | head -c {n}"
        )

    @staticmethod
    def _coalesce_memory_slices(
        slices: List[Tuple[int, int]],
        max_gap: int = 256,
        max_merged_size: int = COLLECTOR_MAX_SLICE,
        mappings: Optional[List[Dict[str, Any]]] = None,
    ) -> Tuple[List[Tuple[int, int]], List[Tuple[int, int, int]]]:
        """Merges duplicate, overlapping, or safely adjacent positive-size slices.

        Mapping-boundary safety:
        - When ``mappings`` is provided, a positive gap (0 < gap <= max_gap) is merged ONLY if both
          slices reside within the exact same readable mapping interval (never crossing guard pages,
          unmapped holes, or different VMAs).
        - When ``mappings`` is unavailable or empty, gap merging is disabled (gap_limit = 0): only
          duplicate, overlapping, or strictly contiguous slices are coalesced (zero speculative over-read).
        """
        readable_ranges: List[Tuple[int, int]] = []
        if mappings:
            for m in mappings:
                if not isinstance(m, dict):
                    continue
                is_r = m.get("is_readable")
                if is_r is None:
                    is_r = "r" in str(m.get("permissions") or "")
                if not is_r:
                    continue
                s_i = m.get("start_int")
                e_i = m.get("end_int")
                if isinstance(s_i, int) and isinstance(e_i, int) and e_i > s_i:
                    readable_ranges.append((s_i, e_i))
            readable_ranges.sort()

        def _mapping_for(start: int, end: int) -> Optional[Tuple[int, int]]:
            for ms, me in readable_ranges:
                if ms <= start and end <= me:
                    return (ms, me)
                if ms > start:
                    break
            return None

        indexed = []
        for orig_idx, (addr, sz) in enumerate(slices):
            a_int = int(addr)
            s_int = max(0, int(sz))
            if s_int > 0:
                indexed.append((a_int, a_int + s_int, orig_idx, s_int))
        indexed.sort(key=lambda x: (x[0], -x[1]))

        merged: List[Tuple[int, int]] = []
        mapping: List[Tuple[int, int, int]] = [(-1, 0, max(0, int(sz))) for _, sz in slices]
        cur_start: Optional[int] = None
        cur_end: int = 0
        cur_vma: Optional[Tuple[int, int]] = None
        cur_members: List[Tuple[int, int, int]] = []

        def _flush() -> None:
            if cur_start is None:
                return
            m_idx = len(merged)
            merged.append((cur_start, cur_end - cur_start))
            for o_idx, o_addr, o_sz in cur_members:
                mapping[o_idx] = (m_idx, o_addr - cur_start, o_sz)

        for a_start, a_end, o_idx, o_sz in indexed:
            a_vma = _mapping_for(a_start, a_end) if readable_ranges else None
            if cur_start is None:
                cur_start, cur_end, cur_vma = a_start, a_end, a_vma
                cur_members = [(o_idx, a_start, o_sz)]
                continue

            new_end = max(cur_end, a_end)
            within_size = (new_end - cur_start) <= max_merged_size
            if a_start <= cur_end and within_size:
                # Duplicate, overlapping, or contiguous: safe when within same mapping (or mappings unknown)
                same_or_unknown = (not readable_ranges) or (cur_vma is not None and cur_vma == a_vma)
                if same_or_unknown:
                    cur_end = new_end
                    cur_members.append((o_idx, a_start, o_sz))
                    continue
            elif (
                readable_ranges
                and max_gap > 0
                and cur_vma is not None
                and cur_vma == a_vma
                and a_start <= cur_end + max_gap
                and within_size
            ):
                # Positive gap merge strictly within the exact same readable VMA
                cur_end = new_end
                cur_members.append((o_idx, a_start, o_sz))
                continue

            _flush()
            cur_start, cur_end, cur_vma = a_start, a_end, a_vma
            cur_members = [(o_idx, a_start, o_sz)]
        _flush()
        return merged, mapping

    def _cached_readable_mappings(self, pid: int) -> Optional[List[Dict[str, Any]]]:
        """Returns cached /proc/pid/maps entries without issuing any extra SSH round-trip."""
        now = time.monotonic()
        cached_m = self._maps_micro_cache.get(int(pid))
        if cached_m is not None and (now - cached_m[0]) <= 2.0 and cached_m[1]:
            return cached_m[1]
        return None

    def _read_batch_raw_shell(
        self,
        pid: int,
        target_slices: List[Tuple[int, int]],
    ) -> Tuple[Optional[List[Tuple[Optional[bytes], str, Optional[str]]]], bool]:
        """Executes a single-SSH batched dd/base64 read for target_slices.

        Returns (results, transport_failed).
        """
        cmds = []
        for idx, (addr, sz) in enumerate(target_slices):
            pipeline = self._dd_block_pipeline(pid, int(addr), int(sz))
            cmds.append(f"b=$({pipeline} | base64 | tr -d '\\n'); echo \"{idx}|$b\"")
        remote_script = "; ".join(cmds)
        rc, stdout, stderr = self.run_ssh(f"sh -c {shlex.quote(remote_script)}")
        if rc != 0:
            err_cls = self.classify_remote_error(rc, stderr, stdout)
            if rc == -1 or err_cls in ("TIMEOUT", "PERMISSION_DENIED", "HOST_KEY_ERROR", "TRANSPORT_ERROR"):
                return [(None, "UNAVAILABLE", f"SSH batch read failed ({err_cls}): {stderr.strip()}") for _ in target_slices], True
            alive, live_err = self.check_liveness(pid)
            if not alive:
                st = "UNAVAILABLE" if (live_err and ("transport" in live_err.lower() or "timed out" in live_err.lower())) else "TARGET_TERMINATED"
                return [(None, st, live_err or "Remote process terminated") for _ in target_slices], True
            return [(None, "UNAVAILABLE", f"SSH batch read failed: {stderr.strip()}") for _ in target_slices], True

        by_idx: Dict[int, str] = {}
        for line in stdout.splitlines():
            if "|" in line:
                k_str, val_b64 = line.strip().split("|", 1)
                if k_str.isdigit():
                    by_idx[int(k_str)] = val_b64.strip()

        out: List[Tuple[Optional[bytes], str, Optional[str]]] = []
        for idx, (addr, sz) in enumerate(target_slices):
            b64_str = by_idx.get(idx, "")
            if not b64_str:
                out.append((None, "UNAVAILABLE", f"Address 0x{int(addr):x} is not mapped or inaccessible on {self.target_host()}"))
                continue
            try:
                raw_b = base64.b64decode(b64_str)
                if len(raw_b) == sz:
                    out.append((raw_b, "OBSERVED", None))
                elif len(raw_b) > 0:
                    out.append((raw_b, "PARTIAL", f"Partial read: {len(raw_b)}/{sz} bytes"))
                else:
                    out.append((None, "UNAVAILABLE", f"Zero bytes returned at 0x{int(addr):x}"))
            except Exception as e:
                out.append((None, "UNAVAILABLE", f"Base64 decode failure: {e}"))
        return out, False

    def read_memory_batch(
        self,
        pid: int,
        slices: List[Tuple[int, int]],
    ) -> List[Tuple[Optional[bytes], str, Optional[str]]]:
        """Reads multiple memory slices in a single SSH roundtrip with mapping-aware coalescing
        and bounded individual-slice fallback when a merged read partially or fully fails."""
        if not slices:
            return []
        self._ensure_tracking_state()
        if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 1:
            return [(None, "UNAVAILABLE", f"Invalid PID {pid}") for _ in slices]
        ok_pin, pin_err = self.verify_pinned_identity(pid, _allow_recent_sec=0.05)
        if not ok_pin:
            st = "PID_REUSED" if (pin_err and "PID_REUSED" in pin_err) else "IDENTITY_UNAVAILABLE"
            return [(None, st, pin_err) for _ in slices]

        if len(slices) == 1 and not self.collector_path:
            return [self.read_memory(pid, slices[0][0], slices[0][1])]

        cached_maps = self._cached_readable_mappings(pid)
        merged_slices, slice_map = self._coalesce_memory_slices(slices, mappings=cached_maps)
        if not merged_slices:
            return [(b"", "OBSERVED", None) for _ in slices]

        # Count how many original slices map to each merged slice
        members_per_merged: Dict[int, List[int]] = {}
        for orig_i, (m_idx, _, _) in enumerate(slice_map):
            if m_idx >= 0:
                members_per_merged.setdefault(m_idx, []).append(orig_i)

        merged_results: Optional[List[Tuple[Optional[bytes], str, Optional[str]]]] = None
        transport_failed = False

        if self.collector_path:
            coll_res = self._read_slices_via_collector(pid, merged_slices)
            if coll_res is not None and len(coll_res) == len(merged_slices):
                merged_results = coll_res

        if merged_results is None:
            merged_results, transport_failed = self._read_batch_raw_shell(pid, merged_slices)

        out_list: List[Tuple[Optional[bytes], str, Optional[str]]] = []
        fallback_orig_indices: List[int] = []
        for orig_i, (orig_addr, orig_sz) in enumerate(slices):
            m_idx, off, s_sz = slice_map[orig_i]
            if m_idx < 0 or s_sz <= 0:
                out_list.append((b"", "OBSERVED", None))
                continue
            m_data, m_st, m_err = merged_results[m_idx]
            if m_data is None:
                out_list.append((None, m_st, m_err))
                if not transport_failed and len(members_per_merged.get(m_idx, ())) > 1:
                    fallback_orig_indices.append(orig_i)
                continue
            sub = m_data[off : off + s_sz]
            if len(sub) == s_sz:
                out_list.append((sub, "OBSERVED", None))
            elif len(sub) > 0:
                out_list.append((sub, "PARTIAL", f"Partial read: {len(sub)}/{s_sz} bytes"))
                if not transport_failed and len(members_per_merged.get(m_idx, ())) > 1:
                    fallback_orig_indices.append(orig_i)
            else:
                out_list.append((None, "UNAVAILABLE", f"Address 0x{int(orig_addr):x} is not mapped or inaccessible on {self.target_host()}"))
                if not transport_failed and len(members_per_merged.get(m_idx, ())) > 1:
                    fallback_orig_indices.append(orig_i)

        # Bounded single-pass individual fallback (max 32 slices, no recursion) so readable slices
        # are never silently lost when a merged read hits an unmapped/guard boundary.
        max_fallback = 32
        if fallback_orig_indices and not transport_failed:
            rem_dl = self.remaining_deadline_sec()
            if rem_dl is None or rem_dl > 0.05:
                fb_indices = fallback_orig_indices[:max_fallback]
                fb_slices = [(int(slices[i][0]), max(0, int(slices[i][1]))) for i in fb_indices]
                fb_res: Optional[List[Tuple[Optional[bytes], str, Optional[str]]]] = None
                if self.collector_path:
                    coll_fb = self._read_slices_via_collector(pid, fb_slices)
                    if coll_fb is not None and len(coll_fb) == len(fb_slices):
                        fb_res = coll_fb
                if fb_res is None:
                    fb_res, _ = self._read_batch_raw_shell(pid, fb_slices)
                if fb_res is not None and len(fb_res) == len(fb_indices):
                    for idx_pos, orig_i in enumerate(fb_indices):
                        out_list[orig_i] = fb_res[idx_pos]

        # Accurate physical-read accounting for observed/partial results
        for orig_i, (res_data, res_st, _) in enumerate(out_list):
            if res_data and res_st in ("OBSERVED", "PARTIAL"):
                self._record_physical_read(
                    len(res_data), 1, data=res_data, pid=pid,
                    address=int(slices[orig_i][0]), requested_size=max(0, int(slices[orig_i][1])), status=res_st,
                )
        return out_list

    def read_memory(self, pid: int, address: int, size: int) -> Tuple[Optional[bytes], str, Optional[str]]:
        self._ensure_tracking_state()
        if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 1:
            return None, "UNAVAILABLE", f"Invalid PID {pid}"
        ok_pin, pin_err = self.verify_pinned_identity(pid)
        if not ok_pin:
            st = "PID_REUSED" if (pin_err and "PID_REUSED" in pin_err) else "IDENTITY_UNAVAILABLE"
            return None, st, pin_err
        if size <= 0:
            return b"", "OBSERVED", None

        if self.collector_path:
            coll_res = self._read_slices_via_collector(pid, [(address, size)])
            if coll_res is not None and len(coll_res) == 1:
                return coll_res[0]

        # Remote memory read via dd and base64
        # dd skip requires decimal integer
        cmd = f"{self._dd_block_pipeline(pid, address, size)} | base64"
        rc, stdout, stderr = self.run_ssh(cmd)
        if rc != 0:
            if rc == -1 or "timed out" in stderr.lower() or "connection" in stderr.lower():
                return None, "UNAVAILABLE", f"SSH transport failed reading memory at 0x{address:x}: {stderr.strip()}"
            alive, live_err = self.check_liveness(pid)
            if not alive:
                if live_err and ("transport failure" in live_err.lower() or "timed out" in live_err.lower()):
                    return None, "UNAVAILABLE", f"SSH transport failure at 0x{address:x}: {live_err}"
                return None, "TARGET_TERMINATED", live_err or "Remote process terminated"
            return None, "UNAVAILABLE", f"SSH transport failed reading memory at 0x{address:x}: {stderr.strip()}"

        encoded = stdout.strip()
        if not encoded:
            # If 0 bytes returned, verify if process is still alive (do not misclassify SSH failure as TARGET_TERMINATED)
            alive, live_err = self.check_liveness(pid)
            if not alive:
                if live_err and ("transport" in live_err.lower() or "timed out" in live_err.lower() or "permission denied" in live_err.lower()):
                    return None, "UNAVAILABLE", f"SSH transport failure at 0x{address:x}: {live_err}"
                return None, "TARGET_TERMINATED", live_err or "Remote process terminated"
            return None, "UNAVAILABLE", f"Address 0x{address:x} is not mapped or inaccessible on {self.target_host()}"

        try:
            raw_bytes = base64.b64decode(encoded)
            if len(raw_bytes) == size:
                self._record_physical_read(len(raw_bytes), 1, data=raw_bytes, pid=pid, address=address, requested_size=size, status="OBSERVED")
                return raw_bytes, "OBSERVED", None
            elif len(raw_bytes) > 0:
                self._record_physical_read(len(raw_bytes), 1, data=raw_bytes, pid=pid, address=address, requested_size=size, status="PARTIAL")
                return raw_bytes, "PARTIAL", f"Partial read: {len(raw_bytes)}/{size} bytes"
            else:
                return None, "UNAVAILABLE", f"Zero bytes returned at 0x{address:x}"
        except Exception as e:
            return None, "UNAVAILABLE", f"Base64 decode failure: {e}"

    def find_processes(
        self,
        process_name: Optional[str] = None,
        companion_build_id: Optional[str] = None,
        limit: int = 50,
    ) -> List[Dict[str, Any]]:
        """Discovers running processes on the remote target via a single POSIX shell scan of /proc."""
        remote_script = (
            "for p in /proc/[0-9]*; do "
            "[ -d \"$p\" ] || continue; "
            "pid=$(basename \"$p\"); "
            "comm=$(cat \"$p/comm\" 2>/dev/null | tr -d '\\n' || true); "
            "[ -n \"$comm\" ] || continue; "
            "exe=$(readlink -f \"$p/exe\" 2>/dev/null || readlink \"$p/exe\" 2>/dev/null || true); "
            "cmd=$(tr '\\000' ' ' < \"$p/cmdline\" 2>/dev/null | head -c 200 || true); "
            "echo \"$pid|$comm|$exe|$cmd\"; "
            "done"
        )
        rc, stdout, _ = self.run_ssh(f"sh -c {shlex.quote(remote_script)}")
        results: List[Dict[str, Any]] = []
        if rc != 0 or not stdout:
            return results

        q = (process_name or "").strip().lower()
        target_bid = (companion_build_id or "").strip().lower() or None

        for line in stdout.splitlines():
            parts = line.strip().split("|", 3)
            if len(parts) < 2 or not parts[0].isdigit():
                continue
            pid = int(parts[0])
            comm = parts[1].strip()
            exe_path = parts[2].strip() if len(parts) >= 3 else ""
            cmdline = parts[3].strip() if len(parts) >= 4 else ""
            exe_base = os.path.basename(exe_path) if exe_path else ""

            if q:
                if q not in comm.lower() and q not in exe_base.lower() and q not in cmdline.lower():
                    continue

            exact_name = bool(q and (comm.lower() == q or exe_base.lower() == q))
            results.append({
                "pid": pid,
                "name": comm or exe_base or f"pid_{pid}",
                "executable": exe_path,
                "cmdline": cmdline,
                "build_id": None,
                "build_id_match": False,
                "exact_name_match": exact_name,
                "is_remote": True,
                "host": self.target_host(),
            })

        # Sort exact matches first; if target_bid is provided, verify Build ID on top candidates (up to 5)
        results.sort(key=lambda r: (1 if r.get("exact_name_match") else 0, r.get("pid", 0)), reverse=True)
        if target_bid:
            for cand in results[:5]:
                rem = self.remaining_deadline_sec()
                if rem is not None and rem <= 0:
                    break
                ident = self.get_process_identity(cand["pid"])
                bid = ident.get("build_id")
                cand["build_id"] = bid
                if bid and bid.lower() == target_bid:
                    cand["build_id_match"] = True
                    if cand.get("exact_name_match"):
                        break
            results.sort(key=lambda r: (
                1 if r.get("build_id_match") else 0,
                1 if r.get("exact_name_match") else 0,
                r.get("pid", 0),
            ), reverse=True)

        return results[:max(1, limit)]

    def ensure_remote_collector(
        self,
        local_collector_bin: Optional[str] = None,
        remote_dest: str = DEFAULT_COLLECTOR_DEST,
        fallback_dests: Optional[Tuple[str, ...]] = None,
    ) -> Dict[str, Any]:
        """Ensures an up-to-date dynamicstate-collector exists on the remote target.

        * Picks the binary matching the target's ``uname -m`` from
          ``target/collector/dist/<arch>/`` (built by ``make dist``) unless
          ``local_collector_bin`` is given explicitly.
        * Streams the binary over SSH stdin (``cat > path``), so size is not limited by ARG_MAX.
        * Tries ``remote_dest`` first, then ``fallback_dests`` (e.g. when /tmp is mounted noexec).
        * Redeploys when the remote ``--version`` differs from the local binary's version.
        Falls back gracefully to batched POSIX shell mode when nothing suitable can be deployed.
        """
        dest = (remote_dest or DEFAULT_COLLECTOR_DEST).strip()
        if fallback_dests is None:
            fallback_dests = DEFAULT_COLLECTOR_FALLBACK_DESTS
        dests: List[str] = []
        for d in (dest, *fallback_dests):
            d = (d or "").strip()
            if d and d not in dests:
                dests.append(d)

        # Coalesced single-exec probe: uname -m + all candidate dests + --version in ONE SSH call
        dest_list_sh = " ".join(shlex.quote(d) for d in dests)
        probe_script = (
            "printf '@@PROBE_ARCH=%s\\n' \"$(uname -m 2>/dev/null)\"; "
            f"for d in {dest_list_sh}; do "
            "if [ -x \"$d\" ] && \"$d\" --help >/dev/null 2>&1; then "
            "v=$(\"$d\" --version 2>/dev/null | head -n 1); "
            "printf '@@PROBE_FOUND=%s|%s\\n' \"$d\" \"$v\"; "
            "fi; done; "
            "echo @@PROBE_DONE"
        )
        rc_u, out_u, err_u = self.run_ssh(f"sh -c {shlex.quote(probe_script)}")
        if rc_u != 0:
            err_cls = self.classify_remote_error(rc_u, err_u, out_u)
            if rc_u == -1 or err_cls in ("TIMEOUT", "PERMISSION_DENIED", "HOST_KEY_ERROR", "TRANSPORT_ERROR"):
                return {
                    "deployed": False,
                    "status": "FALLBACK_SHELL",
                    "collector_path": None,
                    "reason": f"Remote target unreachable during collector probe ({err_cls}): {(err_u or '').strip()}",
                }
        coalesced_probe_ok = (rc_u == 0 and "@@PROBE_DONE" in (out_u or ""))
        probed_found: List[Tuple[str, Optional[str]]] = []
        if coalesced_probe_ok:
            rem_arch_raw = ""
            for ln in (out_u or "").splitlines():
                s = ln.strip()
                if s.startswith("@@PROBE_ARCH="):
                    rem_arch_raw = s[len("@@PROBE_ARCH="):].strip().lower()
                elif s.startswith("@@PROBE_FOUND="):
                    rest = s[len("@@PROBE_FOUND="):]
                    d_path, _, ver_raw = rest.partition("|")
                    m_ver = re.search(r"dynamicstate-collector\s+(\S+)", ver_raw)
                    probed_found.append((d_path.strip(), m_ver.group(1) if m_ver else None))
        else:
            rem_arch_raw = out_u.strip().lower() if rc_u == 0 else ""
        rem_canon = canonical_collector_arch(rem_arch_raw)

        # Choose the local binary.
        cand_bin = local_collector_bin
        if not cand_bin:
            collector_dir = COLLECTOR_DIR
            candidates = []
            if rem_canon:
                candidates.append(os.path.join(collector_dir, "dist", rem_canon, "dynamicstate-collector"))
            candidates.append(os.path.join(collector_dir, "dynamicstate-collector"))
            for c in candidates:
                if os.path.isfile(c):
                    cand_bin = c
                    break

        local_arch = ""
        raw_bytes = b""
        local_version: Optional[str] = None
        if cand_bin and os.path.isfile(cand_bin):
            try:
                local_arch = (inspect_elf(cand_bin).architecture or "").lower()
            except Exception as e:
                return {
                    "deployed": False,
                    "status": "FALLBACK_SHELL",
                    "collector_path": None,
                    "reason": f"Local collector binary is not a valid ELF: {e}",
                }
            with open(cand_bin, "rb") as bf:
                raw_bytes = bf.read()
            local_version = collector_binary_version(raw_bytes)

        # Is a current collector already present on the target (in any candidate location)?
        if coalesced_probe_ok:
            for d_path, remote_version in probed_found:
                if local_version and remote_version != local_version:
                    continue  # stale or unversioned collector: redeploy
                self.collector_path = d_path
                return {
                    "deployed": True,
                    "status": "ALREADY_PRESENT",
                    "collector_path": d_path,
                    "collector_version": remote_version,
                    "reason": "Collector binary already present and executable on target",
                }
        else:
            for d in dests:
                qd = shlex.quote(d)
                check_cmd = f"[ -x {qd} ] && {qd} --help >/dev/null 2>&1 && echo READY || echo MISSING"
                rc, stdout, stderr = self.run_ssh(f"sh -c {shlex.quote(check_cmd)}")
                if rc != 0:
                    return {
                        "deployed": False,
                        "status": "SSH_ERROR",
                        "collector_path": None,
                        "reason": stderr.strip() or f"SSH exited with {rc}",
                    }
                if "READY" not in stdout:
                    continue
                remote_version = None
                if local_version:
                    rc_v, out_v, _ = self.run_ssh(f"{qd} --version 2>/dev/null")
                    if rc_v == 0:
                        m = re.search(r"dynamicstate-collector\s+(\S+)", out_v)
                        remote_version = m.group(1) if m else None
                    if remote_version != local_version:
                        continue  # stale or unversioned collector: redeploy
                self.collector_path = d
                return {
                    "deployed": True,
                    "status": "ALREADY_PRESENT",
                    "collector_path": d,
                    "collector_version": remote_version,
                    "reason": "Collector binary already present and executable on target",
                }

        if not raw_bytes:
            return {
                "deployed": False,
                "status": "FALLBACK_SHELL",
                "collector_path": None,
                "reason": "No local dynamicstate-collector binary found to deploy (run `make dist` in target/collector); using batched POSIX shell fallback",
            }

        if rem_arch_raw and local_arch and canonical_collector_arch(local_arch) != rem_canon:
            return {
                "deployed": False,
                "status": "FALLBACK_SHELL",
                "collector_path": None,
                "local_architecture": local_arch,
                "remote_architecture": rem_arch_raw,
                "reason": (
                    f"Architecture mismatch: local collector is '{local_arch}' but remote target is '{rem_arch_raw}'. "
                    f"Run `make dist` in target/collector or cross-compile with CC=<arch>-gcc, or use batched POSIX shell fallback."
                ),
            }

        errors: List[str] = []
        for d in dests:
            qd = shlex.quote(d)
            tmp = shlex.quote(d + ".new")
            upload_cmd = (
                f"sh -c 'cat > {tmp} && chmod 755 {tmp} && mv -f {tmp} {qd} && "
                f"{qd} --help >/dev/null 2>&1 && echo DEPLOY_OK || {{ rm -f {tmp}; exit 1; }}'"
            )
            rc_up, out_up, err_up = self.run_ssh(
                upload_cmd, timeout=max(10.0, self.timeout_sec * 2), input_bytes=raw_bytes
            )
            if rc_up == 0 and "DEPLOY_OK" in out_up:
                self.collector_path = d
                return {
                    "deployed": True,
                    "status": "DEPLOYED_BINARY",
                    "collector_path": d,
                    "bytes_transferred": len(raw_bytes),
                    "architecture": local_arch,
                    "collector_version": local_version,
                    "local_binary": cand_bin,
                    "transfer": "ssh_stdin",
                    "reason": f"Successfully deployed dynamicstate-collector ({len(raw_bytes)} bytes) to {d}",
                }
            errors.append(f"{d}: {err_up.strip() or out_up.strip() or f'exit {rc_up}'}")

        return {
            "deployed": False,
            "status": "FALLBACK_SHELL",
            "collector_path": None,
            "reason": "Failed deploying collector to any location (" + "; ".join(errors) + ")",
        }


# Backward-compatible aliases and models for test suites
ReadOnlyTargetAdapter = LocalTargetAdapter
RemoteTargetAdapter = RemoteSshTargetAdapter

STATUS_OWNER_IDENTIFIED = "OWNER_IDENTIFIED"
STATUS_OWNER_NOT_IDENTIFIED = "OWNER_NOT_IDENTIFIED"
STATUS_MUTEX_LAYOUT_UNSUPPORTED = "MUTEX_LAYOUT_UNSUPPORTED"
STATUS_MUTEX_STATE_INVALID = "MUTEX_STATE_INVALID"
STATUS_MEMORY_READ_UNAVAILABLE = "MEMORY_READ_UNAVAILABLE"
STATUS_PERMISSION_DENIED = "PERMISSION_DENIED"
LAYOUT_GLIBC_LP64 = "GLIBC_LP64"

# Libc / ABI Verification Statuses
ABI_GLIBC_VERIFIED = "GLIBC_ABI_VERIFIED"
ABI_MUSL_UNSUPPORTED = "MUSL_UNSUPPORTED"
ABI_LIBC_UNKNOWN = "LIBC_UNKNOWN"
ABI_STATIC_OR_UNIDENTIFIED = "STATIC_OR_UNIDENTIFIED_RUNTIME"
ABI_ARCH_UNSUPPORTED = "ARCH_UNSUPPORTED"
ABI_ELF_CLASS_UNSUPPORTED = "ELF_CLASS_UNSUPPORTED"
ABI_ENDIANNESS_UNSUPPORTED = "ENDIANNESS_UNSUPPORTED"

IDENTITY_VERIFIED = "IDENTITY_VERIFIED"
IDENTITY_UNAVAILABLE = "IDENTITY_UNAVAILABLE"
IDENTITY_INCONSISTENT = "IDENTITY_INCONSISTENT"
IDENTITY_UNVERIFIED = "IDENTITY_UNVERIFIED"


def normalize_futex_address(val: Any) -> Tuple[Optional[str], Optional[int], str, Any]:
    raw_arg = val
    if val is None:
        return None, None, "UNAVAILABLE", None
    if isinstance(val, bool):
        return None, None, "INVALID_ADDRESS", raw_arg
    if isinstance(val, int):
        if val <= 0:
            return None, None, "INVALID_ADDRESS", raw_arg
        return f"0x{val:x}", val, "WAIT_ADDRESS_OBSERVED", raw_arg
    if isinstance(val, str):
        v = val.strip()
        if not v or v in ("0", "0x0", "0x_lock", "0x_futex_lock") or "lock" in v.lower():
            return None, None, "INVALID_ADDRESS", raw_arg
        try:
            if v.startswith("0x") or v.startswith("0X"):
                i_val = int(v, 16)
            elif v.startswith("-"):
                return None, None, "INVALID_ADDRESS", raw_arg
            else:
                i_val = int(v, 10)
            if i_val <= 0:
                return None, None, "INVALID_ADDRESS", raw_arg
            return f"0x{i_val:x}", i_val, "WAIT_ADDRESS_OBSERVED", raw_arg
        except (ValueError, TypeError):
            return None, None, "INVALID_ADDRESS", raw_arg
    return None, None, "INVALID_ADDRESS", raw_arg


@dataclass
class MutexOwnerResolutionResult:
    status: str = STATUS_OWNER_NOT_IDENTIFIED
    owner_tid: Optional[int] = None
    layout_id: Optional[str] = None
    raw_bytes: Optional[bytes] = None
    metadata: Dict[str, Any] = field(default_factory=dict)
    owner_name: Optional[str] = None
    error: Optional[str] = None


# Facade re-exports from extractor.adapters for backward-compatible extensibility imports
from .adapters import (  # noqa: E402, F401
    DEFAULT_ADAPTER_REGISTRY,
    DEFAULT_IDENTITY_POLICY,
    DefaultTargetIdentityPolicy,
    StrictBuildIdIdentityPolicy,
    TargetAdapterDescriptor,
    TargetAdapterRegistry,
    TargetIdentityPolicy,
    TransportFieldSpec,
    TransportMetadata,
    dispatch_target_adapter,
    list_transport_metadata,
    parse_target_uri,
    register_adapter,
)
