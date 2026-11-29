"""Runtime Evidence Provider (Phase 2.1.1).

Connects deterministic diagnostic recipes to actual zero-stop Linux/POSIX runtime
evidence acquisition (process info, memory mappings, process_vm_readv memory slices,
DWARF symbol paths, thread callstacks and mutex lock graphs, heap census).

Guarantees:
- Real target collection: NEVER fabricate values or report LIVE_RUNTIME_CAPTURE without an actual read.
- Embedded friendliness: zero-stop target observation, zero Python/GDB on target.
- Honest limitations: graceful degradation on missing DWARF, unreadable memory, or permission denial.
"""

from dataclasses import dataclass, field
from .dataclass_dict import asdict
from .corpus_retention import resolve_corpus_dir
from datetime import datetime, timezone
import hashlib
import json
import os
import re
import time
from typing import Callable, Any, Dict, List, Optional, Set, Tuple, Union
import uuid

from .target_adapter import LocalTargetAdapter, TargetExecutionAdapter
from .temporal_observation_window import MemorySample, ObservationWindow, MemoryBehavior
from .watch_session import WatchSessionManager, read_process_memory_slice
from .thread_sampler import (
    LockObservationSeries,
    ThreadSampler,
    ThreadSamplingConfig,
    augment_lock_info,
    judge as judge_thread_series,
)

# Recipes whose inputs come from the per-thread time series (IMP-010)
THREAD_SAMPLING_RECIPES = frozenset({"RECIPE_THREAD_STATE_ANOMALIES", "RECIPE_LONG_RUNNING_BLOCKED_THREADS"})

# One lock inspection reads every mutex word first and each thread's futex wait afterwards.  A contended mutex being
# handed on shows, for a moment, a thread still inside its futex wait while the word already reads unlocked (or
# locked with the owner field not yet written): a waiter with no owner, i.e. an "incomplete lock graph", which makes
# the deadlock / blocked-thread checks INCONCLUSIVE.  On a loaded host the woken waiter can sit on a run queue for
# milliseconds, so the moment is not rare (measured: 2 of 200 inspections of a 4-thread hot mutex at load 5).
# Before the graph is declared incomplete it is re-read after these gaps; it is incomplete only if every re-read
# still has a waiter with no owner.  A persistent unresolved owner (undecodable layout, a real stall) is unchanged.
UNRESOLVED_WAIT_REREAD_GAPS_S = (0.02, 0.05, 0.1)


def unresolved_lock_waits(info: Any) -> List[Tuple[int, str]]:
    """(tid, lock address) of every thread waiting on a lock whose owner is not resolved in this inspection."""
    out: List[Tuple[int, str]] = []
    for t in (info or {}).get("threads", []) if isinstance(info, dict) else []:
        wol = t.get("waiting_on_lock") if isinstance(t, dict) else None
        if wol and (not wol.get("held_by_tid") or wol.get("held_by_tid") <= 0):
            out.append((int(t.get("tid") or 0), str(wol.get("lock_address"))))
    return sorted(out)


# ---------------------------------------------------------------------------------------------------------------
# Names rank candidates; they are never evidence (IMP-018 / IMP-009).
#
# A name is split into whole tokens (``_``, ``::``, ``.``, camelCase, digits); a role is a whole token, never a
# substring: "silent" is not a length, "stage" is not a tag, "freelist_len" is not a free counter.  Two variables
# are only paired (alloc/free counters, capacity/length) when the DWARF types are integers and they are
# demonstrably related: the same scope (members of one struct, or both globals) and the same name stem once the
# role token is removed ("g_buf_cap" / "g_buf_len", "alloc_count" / "free_count", "capacity" / "length").
# ---------------------------------------------------------------------------------------------------------------
_NAME_TOKEN_RE = re.compile(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|[0-9]+")

ROLE_ALLOC = frozenset({"alloc", "allocs", "allocated", "allocation", "allocations", "malloc", "mallocs",
                        "malloced", "calloc", "callocs"})
ROLE_FREE = frozenset({"free", "frees", "freed", "dealloc", "deallocs", "deallocated", "deallocation",
                       "deallocations", "release", "releases", "released", "reclaim", "reclaims", "reclaimed"})
ROLE_CAPACITY = frozenset({"capacity", "cap", "max", "maximum", "limit"})
ROLE_LENGTH = frozenset({"len", "length", "size", "count", "cnt", "used"})
ROLE_MAGIC = frozenset({"magic", "canary", "cookie", "guard"})
ROLE_STATE = frozenset({"state", "status", "phase", "mode", "heartbeat", "step"})
ROLE_CONTAINER = frozenset({"pool", "vector", "vec", "list", "queue", "cache", "registry", "retained", "leak",
                            "buffer", "buffers", "map", "table", "deque"})


def name_tokens(name: str) -> List[str]:
    """Lower-case whole-word tokens of an identifier or a member path (``a.b``, ``ns::x``, ``fooBarLen``)."""
    leaf = re.split(r"\.|->|::", str(name or ""))[-1]
    return [t.lower() for t in _NAME_TOKEN_RE.findall(leaf)]


def name_has_role(name: str, role: frozenset) -> bool:
    return any(t in role for t in name_tokens(name))


def name_stem(name: str, role: frozenset) -> Tuple[str, ...]:
    """The tokens of the leaf name with the role tokens and one-letter scope prefixes (g_, s_, m_) removed: the
    part that names WHAT is counted.  ``g_limit`` and ``g_used`` share no stem."""
    return tuple(t for t in name_tokens(name) if t not in role and len(t) > 1)


def is_integer_type(t: Any) -> bool:
    """A DWARF base type holding an integer (not char / bool / floating point); typedefs must be resolved."""
    if t is None or getattr(t, "tag", None) != "DW_TAG_base_type":
        return False
    n = (getattr(t, "name", "") or "").lower()
    if any(x in n for x in ("char", "bool", "float", "double", "complex")):
        return False
    return any(x in n for x in ("int", "long", "short", "size", "unsigned", "signed"))


def _as_int(v: Any) -> Optional[int]:
    if isinstance(v, bool):
        return None
    if isinstance(v, int):
        return v
    if isinstance(v, str):
        try:
            return int(v, 0)
        except ValueError:
            return None
    return None


def canonical_type(idx: Any, type_offset: Any) -> Any:
    """The canonical DWARF type (typedef / const / volatile / _Atomic removed), or None."""
    t = idx.resolve_canonical_type(type_offset) if type_offset else None
    seen = 0
    while t is not None and t.tag == "DW_TAG_atomic_type" and t.target_type_offset is not None and seen < 8:
        t = idx.resolve_canonical_type(t.target_type_offset)
        seen += 1
    return t


def related_pairs(names: List[str], role_a: frozenset, role_b: frozenset) -> List[Tuple[str, str]]:
    """(a, b) pairs of names in ONE scope whose roles are a and b and whose stems are equal."""
    out: List[Tuple[str, str]] = []
    a_names = [n for n in names if name_has_role(n, role_a) and not name_has_role(n, role_b)]
    b_names = [n for n in names if name_has_role(n, role_b) and not name_has_role(n, role_a)]
    for a in a_names:
        for b in b_names:
            if a != b and name_stem(a, role_a) == name_stem(b, role_b):
                out.append((a, b))
    return out


# Provenance constants
PROVENANCE_LIVE_RUNTIME_CAPTURE = "LIVE_RUNTIME_CAPTURE"
PROVENANCE_HISTORICAL_RECORD = "HISTORICAL_RECORD"
PROVENANCE_SYNTHETIC_FIXTURE = "SYNTHETIC_FIXTURE"
PROVENANCE_INFERRED = "INFERRED"

# Collection status constants
COLLECTION_STATUS_SUCCESS = "SUCCESS"
COLLECTION_STATUS_PARTIAL = "PARTIAL"
COLLECTION_STATUS_FAILED = "FAILED"
COLLECTION_STATUS_UNAVAILABLE = "UNAVAILABLE"


@dataclass
class RuntimeEvidenceRecord:
    """Explicit, auditable record of an actual target runtime observation."""
    evidence_id: str
    collection_method: str
    target_pid: Optional[int]
    tid: Optional[int] = None
    address: Optional[int] = None
    object_identity: Optional[str] = None
    source_variable: Optional[str] = None
    observed_value: Any = None
    collection_timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    collection_scope: str = "TARGET_PROCESS"
    collection_status: str = COLLECTION_STATUS_SUCCESS
    limitations: List[str] = field(default_factory=list)
    provenance_class: str = PROVENANCE_LIVE_RUNTIME_CAPTURE
    raw_details: Dict[str, Any] = field(default_factory=dict)
    raw_observation: Any = None
    normalized_observation: Any = None

    def __post_init__(self):
        # Preserve raw and normalized observation while distinguishing falsey values (0, False, "")
        if self.raw_observation is None:
            if self.raw_details:
                self.raw_observation = self.raw_details
            elif self.observed_value is not None:
                self.raw_observation = self.observed_value

        if self.normalized_observation is None:
            if self.observed_value is not None:
                self.normalized_observation = self.observed_value
            elif self.raw_observation is not None:
                self.normalized_observation = self.raw_observation

        if self.observed_value is None and self.normalized_observation is not None:
            self.observed_value = self.normalized_observation

    @property
    def admission_state(self) -> str:
        if getattr(self, "_admission_state", None) is not None:
            return self._admission_state
        if self.collection_status == COLLECTION_STATUS_SUCCESS:
            return "ACCEPTED"
        return "REJECTED"

    @admission_state.setter
    def admission_state(self, val: str):
        self._admission_state = val

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "RuntimeEvidenceRecord":
        rec = cls._from_dict_fields(data)
        # A persisted record is restored as it was: __post_init__ must not re-derive the observation from
        # raw_details added after creation (e.g. duration_sec), or a reloaded report differs from the original.
        for k in ("observed_value", "raw_observation", "normalized_observation"):
            if k in data:
                setattr(rec, k, data[k])
        return rec

    @classmethod
    def _from_dict_fields(cls, data: Dict[str, Any]) -> "RuntimeEvidenceRecord":
        return cls(
            evidence_id=data["evidence_id"],
            collection_method=data["collection_method"],
            target_pid=data.get("target_pid"),
            tid=data.get("tid"),
            address=data.get("address"),
            object_identity=data.get("object_identity"),
            source_variable=data.get("source_variable"),
            observed_value=data.get("observed_value"),
            collection_timestamp=data.get("collection_timestamp", datetime.now(timezone.utc).isoformat()),
            collection_scope=data.get("collection_scope", "TARGET_PROCESS"),
            collection_status=data.get("collection_status", COLLECTION_STATUS_SUCCESS),
            limitations=list(data.get("limitations", [])),
            provenance_class=data.get("provenance_class", PROVENANCE_LIVE_RUNTIME_CAPTURE),
            raw_details=dict(data.get("raw_details", {})),
            raw_observation=data.get("raw_observation"),
            normalized_observation=data.get("normalized_observation"),
        )


class RuntimeEvidenceProvider:
    """Acquires live runtime evidence for expert diagnostic recipes using existing zero-stop capabilities."""

    def __init__(
        self,
        adapter: Optional[TargetExecutionAdapter] = None,
        watch_manager: Optional[WatchSessionManager] = None,
        corpus_dir: Optional[str] = None,
        budget_tracker: Optional[Any] = None,
    ):
        self.adapter = adapter or LocalTargetAdapter()
        self.watch_manager = watch_manager or WatchSessionManager(corpus_dir=resolve_corpus_dir(corpus_dir))
        self.budget_tracker = budget_tracker
        self._historical_samples: Dict[str, Dict[str, Any]] = {}
        # IMP-010: overrides for ThreadSamplingConfig (thread_sample_count, thread_sample_interval_sec, ...)
        self.thread_sampling_overrides: Dict[str, Any] = {}
        # When a dict, a usable thread series is shared by all thread recipes of the run (None = never share)
        self.thread_series_cache: Optional[Dict[Any, Any]] = None
        self._dwarf_symbols_cache: Dict[Tuple[str, int, int], Dict[str, Any]] = {}
        self._process_info_cache: Dict[int, Tuple[float, Dict[str, Any]]] = {}
        self._lock_inspections_cache: Dict[Tuple[int, str], List[Tuple[float, Dict[str, Any]]]] = {}
        self._lock_switches_cache: Dict[int, List[Dict[str, Optional[int]]]] = {}
        self._threads_and_locks_cache: Dict[Tuple[int, str], Tuple[List[Dict[str, Any]], Dict[str, Any], Optional[Dict[str, Any]], Optional[str], List[List[Tuple[int, str]]]]] = {}
        # IMP-008: multi-observation memory investigation (leak_attribution.MemoryObservationConfig); None = legacy
        # single-sample behaviour of the memory branch (direct provider users / epoch-driven callers).
        self.memory_observation: Optional[Any] = None
        self.focus_selection: Optional[Dict[str, Any]] = None
        self._focus_epoch_cache: Dict[Tuple[int, Any, str], Any] = {}

    def _inspect_locks(self, pid: int, companion_elf: Optional[str]) -> Any:
        """One lock inspection (existing callstack/lock interface) widened with member / futex mutexes (IMP-010)."""
        info = self.watch_manager.inspect_thread_callstacks_and_locks(
            pid=pid,
            companion_elf_path=companion_elf or "",
            adapter=self.adapter,
        )
        return augment_lock_info(
            info, pid=pid, adapter=self.adapter, companion_elf=companion_elf or "", watch_manager=self.watch_manager,
        )

    def _collect_thread_series(
        self,
        recipe: Any,
        pid: int,
        companion_elf: Optional[str],
        observation_data: Dict[str, Any],
        all_records: List[RuntimeEvidenceRecord],
    ) -> None:
        """IMP-010: N samples per thread -> existing thread-recipe input keys (runaway_threads, zombie_threads,
        thread_state_anomaly, threads_healthy, blocked_duration_sec, persistent_block) + long_wait_threads."""
        cfg = ThreadSamplingConfig.from_thresholds({**getattr(recipe, "thresholds_and_conditions", {}), **self.thread_sampling_overrides})
        cache_key = (pid, repr(cfg))
        try:
            any_pid_key = next((k for k in (self.thread_series_cache or {}) if isinstance(k, tuple) and k[0] == pid), None)
            if self.thread_series_cache is not None and (cache_key in self.thread_series_cache or any_pid_key is not None):
                # Same sample series as an earlier recipe of this run (thread recipes share one sampling window)
                derived = self.thread_series_cache.get(cache_key) or self.thread_series_cache[any_pid_key]
            else:
                sampler = ThreadSampler(self.adapter, self.watch_manager, self.budget_tracker)
                inspect = lambda: self._inspect_locks(pid, companion_elf)  # noqa: E731
                if self.memory_observation is not None:
                    # IMP-008: one /proc memory sample per thread sample - the memory trend shares this window
                    from .leak_attribution import cosampling_inspect
                    inspect = cosampling_inspect(self, pid, inspect)
                series = sampler.collect(pid, companion_elf or "", cfg, inspect_fn=inspect)
                raw_insps = getattr(series, "raw_inspections", None) or []
                if len(raw_insps) >= 2:
                    self._lock_inspections_cache[(int(pid), str(companion_elf or ""))] = list(raw_insps)
                    sw_list: List[Dict[str, Optional[int]]] = []
                    for smp in series.samples:
                        sw_d: Dict[str, Optional[int]] = {}
                        for tid_k, rec_v in (smp.get("threads") or {}).items():
                            v_cs = rec_v.get("voluntary_ctxt_switches")
                            nv_cs = rec_v.get("nonvoluntary_ctxt_switches")
                            sw_d[str(tid_k)] = ((int(v_cs or 0) + int(nv_cs or 0))
                                                if (v_cs is not None or nv_cs is not None) else None)
                        sw_list.append(sw_d)
                    self._lock_switches_cache[int(pid)] = sw_list
                derived = judge_thread_series(series)
                if self.thread_series_cache is not None and derived.get("thread_sampling", {}).get("status") == "OK":
                    self.thread_series_cache[cache_key] = derived
        except Exception as exc:  # noqa: BLE001
            all_records.append(RuntimeEvidenceRecord(
                evidence_id=f"ev_{uuid.uuid4().hex[:12]}",
                collection_method="thread_sampler",
                target_pid=pid,
                observed_value=None,
                collection_scope="THREAD_TIME_SERIES",
                collection_status=COLLECTION_STATUS_FAILED,
                limitations=[f"Thread time-series sampling failed: {type(exc).__name__}: {exc}"],
                provenance_class=PROVENANCE_LIVE_RUNTIME_CAPTURE,
            ))
            observation_data["thread_sampling"] = {"status": "FAILED", "error": f"{type(exc).__name__}: {exc}"}
            return
        meta = derived.get("thread_sampling", {})
        ok = meta.get("status") == "OK"
        all_records.append(RuntimeEvidenceRecord(
            evidence_id=f"ev_{uuid.uuid4().hex[:12]}",
            collection_method="thread_sampler",
            target_pid=pid,
            observed_value={k: derived.get(k) for k in (
                "thread_sampling", "thread_findings", "thread_count_trend", "thread_count_series") if k in derived},
            collection_scope="THREAD_TIME_SERIES",
            collection_status=COLLECTION_STATUS_SUCCESS if ok else COLLECTION_STATUS_FAILED,
            limitations=([] if ok else [f"Thread time series not usable: {meta.get('status')} {meta.get('stop_reason') or ''}".strip()]),
            provenance_class=PROVENANCE_LIVE_RUNTIME_CAPTURE,
            raw_details=derived,
        ))
        # Only a usable series may influence rule inputs; an unusable one adds nothing (no "healthy" by default).
        keep = dict(derived)
        if not ok:
            for k in ("threads_healthy", "thread_state_anomaly", "runaway_threads", "zombie_threads",
                      "blocked_duration_sec", "persistent_block", "long_wait_threads"):
                keep.pop(k, None)
        observation_data.update(keep)

    def get_target_identity_key(self, pid: int) -> Tuple[Optional[str], Optional[Dict[str, Any]], Optional[str]]:
        """Discovers and verifies mandatory process identity fields.

        Enforces:
        - Target host, boot_id, pid, start_time, executable (and build_id).
        - If any mandatory field cannot be verified, returns (None, ident, error_message).
        - Prevents cross-process, cross-boot, and cross-session contamination.
        """
        if not pid or pid <= 0:
            return None, None, "Invalid target PID (must be positive integer)"

        try:
            ident = self.adapter.get_process_identity(pid)
        except Exception as e:
            return None, None, f"IDENTITY_UNAVAILABLE: Failed to query process identity for PID {pid}: {e}"

        if not ident or not isinstance(ident, dict):
            return None, None, f"IDENTITY_UNAVAILABLE: Empty identity record returned for PID {pid}"

        host = ident.get("host") or (self.adapter.target_host() if hasattr(self.adapter, "target_host") else "localhost")
        boot_id = ident.get("boot_id") or ""
        start_time = ident.get("start_time") or ""
        exe = ident.get("executable") or ident.get("executable_identity") or ident.get("exe_path") or ""
        build_id = ident.get("build_id") or ""

        missing_fields = []
        if not host:
            missing_fields.append("host")
        if not boot_id:
            missing_fields.append("boot_id")
        if not start_time:
            missing_fields.append("start_time")
        if not exe:
            missing_fields.append("executable")

        if missing_fields:
            return None, ident, f"IDENTITY_UNAVAILABLE: Mandatory identity fields missing for PID {pid}: {', '.join(missing_fields)}"

        exe_tag = exe
        if build_id:
            exe_tag = f"{exe}:{build_id}"
        target_key = f"{host}:{boot_id}:{pid}:{start_time}:{exe_tag}"
        return target_key, ident, None

    def collect_process_info(self, pid: int) -> Tuple[Dict[str, Any], List[RuntimeEvidenceRecord]]:
        """Collects live process status, thread count, RSS, and process identity.

        Enforces strict measurement semantics:
        - Distinguishes OBSERVED_VALUE, OBSERVED_ZERO, UNAVAILABLE, and PARTIAL.
        - Never substitutes 0 for missing VmRSS.
        """
        ev_records: List[RuntimeEvidenceRecord] = []
        info: Dict[str, Any] = {"pid": pid, "alive": False}
        if not pid or pid <= 0:
            return info, ev_records

        res_id = None
        t0 = time.monotonic_ns()
        if self.budget_tracker:
            est_b = max(1, min(1024, self.budget_tracker.limits.max_bytes_read))
            allowed, reason, res_id = self.budget_tracker.reserve(
                estimated_bytes=est_b,
                estimated_latency_ms=5.0,
                estimated_samples=1,
                profile_id="collect_process_info",
            )
            if not allowed:
                rec = RuntimeEvidenceRecord(
                    evidence_id=f"ev_{uuid.uuid4().hex[:12]}",
                    collection_method="budget_guard",
                    target_pid=pid,
                    observed_value=None,
                    collection_status="BUDGET_EXHAUSTED",
                    limitations=[f"Budget exhausted before collecting process info: {reason}"],
                    provenance_class=PROVENANCE_LIVE_RUNTIME_CAPTURE,
                )
                ev_records.append(rec)
                return info, ev_records

        can_cache_pi = (
            self.thread_series_cache is not None
            and not any(k in getattr(self.adapter, "__dict__", {}) for k in (
                "check_liveness", "get_process_identity", "get_threads", "get_process_status"
            ))
        )
        if can_cache_pi:
            cached_pi = self._process_info_cache.get(int(pid))
            if cached_pi is not None and (time.monotonic() - cached_pi[0]) <= 0.050:
                info = dict(cached_pi[1])
                rss_kb = info.get("rss_kb")
                rss_metric_status = info.get("rss_metric_status", "UNAVAILABLE")
                rss_error = info.get("rss_error")
                thread_ids = [t.get("tid", pid) for t in (info.get("threads") or []) if isinstance(t, dict)]
                if self.budget_tracker and res_id:
                    approx_bytes = max(256, len(str(info).encode("utf-8", errors="replace")))
                    self.budget_tracker.reconcile_reservation(
                        res_id, actual_bytes_read=None, conservative_estimate_bytes=approx_bytes,
                        latency_us=max(100.0, (time.monotonic_ns() - t0) / 1000.0), is_failure=False, physical_reads=0,
                    )
                    self.budget_tracker.record_sample(profile_id="collect_process_info")
                    res_id = None
                is_observed = rss_metric_status in ("OBSERVED_VALUE", "OBSERVED_ZERO")
                rec = RuntimeEvidenceRecord(
                    evidence_id=f"ev_{uuid.uuid4().hex[:12]}",
                    collection_method="adapter_status_and_liveness",
                    target_pid=pid,
                    observed_value={"rss_kb": rss_kb, "rss_metric_status": rss_metric_status, "thread_count": len(thread_ids), "alive": True},
                    collection_scope="PROCESS_METRICS",
                    collection_status=COLLECTION_STATUS_SUCCESS if is_observed else COLLECTION_STATUS_PARTIAL,
                    limitations=[rss_error] if rss_error else [],
                    provenance_class=PROVENANCE_LIVE_RUNTIME_CAPTURE,
                    raw_details=info,
                )
                ev_records.append(rec)
                return info, ev_records
        _entered_snap = False
        try:
            if can_cache_pi and callable(getattr(self.adapter, "prefetch_snapshot", None)):
                if getattr(self.adapter, "_snapshot_scope_depth", 0) == 0:
                    self.adapter.prefetch_snapshot(pid)
                self.adapter._snapshot_scope_depth = getattr(self.adapter, "_snapshot_scope_depth", 0) + 1
                _entered_snap = True
            alive, live_err = self.adapter.check_liveness(pid)
            info["alive"] = alive
            if not alive:
                rec = RuntimeEvidenceRecord(
                    evidence_id=f"ev_{uuid.uuid4().hex[:12]}",
                    collection_method="adapter.check_liveness",
                    target_pid=pid,
                    observed_value={"alive": False, "error": live_err},
                    collection_status=COLLECTION_STATUS_FAILED,
                    limitations=[f"Process {pid} is not running or not accessible: {live_err}"],
                    provenance_class=PROVENANCE_LIVE_RUNTIME_CAPTURE,
                )
                ev_records.append(rec)
                if self.budget_tracker and res_id:
                    self.budget_tracker.reconcile_reservation(
                        res_id,
                        actual_bytes_read=0,
                        latency_us=max(100.0, (time.monotonic_ns() - t0) / 1000.0),
                        is_failure=True,
                        physical_reads=0,
                    )
                    self.budget_tracker.record_sample(profile_id="collect_process_info")
                    res_id = None
                return info, ev_records

            try:
                ident = self.adapter.get_process_identity(pid)
                info.update(ident)
            except Exception as e:
                info["identity_error"] = str(e)

            # RSS & Threads
            rss_kb: Optional[int] = None
            rss_metric_status = "UNAVAILABLE"
            rss_error = None
            thread_ids: List[int] = []
            try:
                threads = self.adapter.get_threads(pid)
                thread_ids = [t.get("tid", pid) for t in threads if isinstance(t, dict)]
                info["threads"] = threads
                info["thread_count"] = len(thread_ids)
            except Exception as te:
                info["threads_error"] = str(te)

            try:
                status = self.adapter.get_process_status(pid)
                if not status:
                    rss_metric_status = "UNAVAILABLE"
                    rss_error = "Process status dictionary is empty or unreadable"
                else:
                    info["status_fields"] = status
                    if "VmRSS" in status:
                        try:
                            raw_rss = status["VmRSS"]
                            if isinstance(raw_rss, str):
                                raw_rss = raw_rss.strip().split()[0]
                            val_rss = int(raw_rss)
                            if val_rss > 0:
                                rss_kb = val_rss
                                rss_metric_status = "OBSERVED_VALUE"
                            else:
                                rss_kb = 0
                                rss_metric_status = "OBSERVED_ZERO"
                        except (ValueError, TypeError) as ve:
                            rss_kb = None
                            rss_metric_status = "UNAVAILABLE"
                            rss_error = f"Malformed VmRSS value '{status.get('VmRSS')}': {ve}"
                    else:
                        rss_kb = None
                        rss_metric_status = "UNAVAILABLE"
                        rss_error = "VmRSS field absent in process status"

                    if "VmSize" in status:
                        try:
                            info["vsize_kb"] = int(status["VmSize"])
                        except Exception:
                            pass
            except Exception as pe:
                rss_metric_status = "UNAVAILABLE"
                rss_error = str(pe)

            info["rss_kb"] = rss_kb
            info["rss_metric_status"] = rss_metric_status
            if rss_error:
                info["rss_error"] = rss_error
            if can_cache_pi and info.get("alive"):
                self._process_info_cache[int(pid)] = (time.monotonic(), dict(info))

            if self.budget_tracker and res_id:
                approx_bytes = max(256, len(str(info).encode("utf-8", errors="replace")))
                self.budget_tracker.reconcile_reservation(
                    res_id,
                    actual_bytes_read=None,
                    conservative_estimate_bytes=approx_bytes,
                    latency_us=max(100.0, (time.monotonic_ns() - t0) / 1000.0),
                    is_failure=False,
                    physical_reads=0,
                )
                self.budget_tracker.record_sample(profile_id="collect_process_info")
                res_id = None

            is_observed = rss_metric_status in ("OBSERVED_VALUE", "OBSERVED_ZERO")
            rec = RuntimeEvidenceRecord(
                evidence_id=f"ev_{uuid.uuid4().hex[:12]}",
                collection_method="adapter_status_and_liveness",
                target_pid=pid,
                observed_value={"rss_kb": rss_kb, "rss_metric_status": rss_metric_status, "thread_count": len(thread_ids), "alive": True},
                collection_scope="PROCESS_METRICS",
                collection_status=COLLECTION_STATUS_SUCCESS if is_observed else COLLECTION_STATUS_PARTIAL,
                limitations=[rss_error] if rss_error else [],
                provenance_class=PROVENANCE_LIVE_RUNTIME_CAPTURE,
                raw_details=info,
            )
            ev_records.append(rec)
            return info, ev_records
        finally:
            if _entered_snap:
                self.adapter._snapshot_scope_depth = max(0, getattr(self.adapter, "_snapshot_scope_depth", 1) - 1)
            if self.budget_tracker and res_id:
                self.budget_tracker.release_reservation(res_id)

    def collect_memory_maps(self, pid: int) -> Tuple[List[Dict[str, Any]], List[RuntimeEvidenceRecord]]:
        """Collects memory mappings directly from target /proc/<pid>/maps."""
        ev_records: List[RuntimeEvidenceRecord] = []
        res_id = None
        t0 = time.monotonic_ns()
        if self.budget_tracker:
            est_b = max(1, min(4096, self.budget_tracker.limits.max_bytes_read))
            allowed, reason, res_id = self.budget_tracker.reserve(
                estimated_bytes=est_b,
                estimated_latency_ms=10.0,
                estimated_samples=1,
                profile_id="collect_memory_maps",
            )
            if not allowed:
                rec = RuntimeEvidenceRecord(
                    evidence_id=f"ev_{uuid.uuid4().hex[:12]}",
                    collection_method="budget_guard",
                    target_pid=pid,
                    observed_value=None,
                    collection_status="BUDGET_EXHAUSTED",
                    limitations=[f"Budget exhausted before collecting memory maps: {reason}"],
                    provenance_class=PROVENANCE_LIVE_RUNTIME_CAPTURE,
                )
                ev_records.append(rec)
                return [], ev_records
        try:
            maps = self.adapter.get_proc_maps(pid)
            approx_bytes = max(512, len(maps) * 64)
            if self.budget_tracker and res_id:
                self.budget_tracker.reconcile_reservation(
                    res_id,
                    actual_bytes_read=None,
                    conservative_estimate_bytes=approx_bytes,
                    latency_us=max(100.0, (time.monotonic_ns() - t0) / 1000.0),
                    is_failure=False,
                    physical_reads=0,
                )
                self.budget_tracker.record_sample(profile_id="collect_memory_maps")
                res_id = None
            rec = RuntimeEvidenceRecord(
                evidence_id=f"ev_{uuid.uuid4().hex[:12]}",
                collection_method="adapter.get_proc_maps",
                target_pid=pid,
                observed_value={"mapping_count": len(maps)},
                collection_scope="VMA_MAPPINGS",
                collection_status=COLLECTION_STATUS_SUCCESS,
                provenance_class=PROVENANCE_LIVE_RUNTIME_CAPTURE,
                raw_details={"mapping_count": len(maps)},
            )
            ev_records.append(rec)
            return maps, ev_records
        except Exception as e:
            if self.budget_tracker and res_id:
                self.budget_tracker.release_reservation(res_id)
                res_id = None
            rec = RuntimeEvidenceRecord(
                evidence_id=f"ev_{uuid.uuid4().hex[:12]}",
                collection_method="adapter.get_proc_maps",
                target_pid=pid,
                observed_value=None,
                collection_status=COLLECTION_STATUS_FAILED,
                limitations=[f"Failed to read /proc/{pid}/maps: {e}"],
                provenance_class=PROVENANCE_LIVE_RUNTIME_CAPTURE,
            )
            ev_records.append(rec)
            return [], ev_records
        finally:
            if self.budget_tracker and res_id:
                self.budget_tracker.release_reservation(res_id)

    def read_memory_range(
        self,
        pid: int,
        address: Union[int, str],
        size: int = 16,
    ) -> Tuple[Optional[bytes], str, Optional[str], List[RuntimeEvidenceRecord]]:
        """Zero-stop read of target memory slice with provenance tracking."""
        ev_records: List[RuntimeEvidenceRecord] = []
        try:
            addr_int = int(address, 16) if isinstance(address, str) and (address.startswith("0x") or any(c in "abcdefABCDEF" for c in address)) else int(address)
        except Exception:
            try:
                addr_int = int(str(address), 16)
            except Exception:
                addr_int = 0

        res_id = None
        t0 = time.monotonic_ns()
        if self.budget_tracker:
            allowed, reason, res_id = self.budget_tracker.reserve(
                estimated_bytes=max(1, size),
                estimated_latency_ms=2.0,
                estimated_samples=1,
                profile_id="read_memory_range",
            )
            if not allowed:
                rec = RuntimeEvidenceRecord(
                    evidence_id=f"ev_{uuid.uuid4().hex[:12]}",
                    collection_method="budget_guard",
                    target_pid=pid,
                    address=addr_int,
                    observed_value=None,
                    collection_status="BUDGET_EXHAUSTED",
                    limitations=[f"Budget exhausted before reading memory: {reason}"],
                    provenance_class=PROVENANCE_LIVE_RUNTIME_CAPTURE,
                )
                ev_records.append(rec)
                return None, "BUDGET_EXHAUSTED", reason, ev_records

        try:
            data, method, err = self.adapter.read_memory(pid, addr_int, size)
            if self.budget_tracker and res_id:
                actual_bytes = len(data) if data is not None else 0
                self.budget_tracker.reconcile_reservation(
                    res_id,
                    actual_bytes_read=actual_bytes,
                    latency_us=max(50.0, (time.monotonic_ns() - t0) / 1000.0),
                    is_failure=(data is None),
                )
                self.budget_tracker.record_sample(profile_id="read_memory_range")
                res_id = None
        except Exception as e:
            if self.budget_tracker and res_id:
                self.budget_tracker.release_reservation(res_id)
                res_id = None
            data, method, err = None, "exception", str(e)
        finally:
            if self.budget_tracker and res_id:
                self.budget_tracker.release_reservation(res_id)

        status = COLLECTION_STATUS_SUCCESS if data is not None else COLLECTION_STATUS_FAILED
        limits = [f"Memory read at 0x{addr_int:x} failed: {err}"] if err else []

        rec = RuntimeEvidenceRecord(
            evidence_id=f"ev_{uuid.uuid4().hex[:12]}",
            collection_method=f"adapter.read_memory({method})",
            target_pid=pid,
            address=addr_int,
            observed_value=data.hex() if data is not None else None,
            collection_scope="MEMORY_SLICE",
            collection_status=status,
            limitations=limits,
            provenance_class=PROVENANCE_LIVE_RUNTIME_CAPTURE,
            raw_details={"address_hex": f"0x{addr_int:x}", "size": size, "method": method, "error": err},
        )
        ev_records.append(rec)
        return data, method, err, ev_records

    @staticmethod
    def _pointer_value(companion_elf: str, val_item: Dict[str, Any]) -> Optional[int]:
        """The address held by an evaluated expression, only when its DWARF type is a pointer (else None)."""
        if not isinstance(val_item, dict) or val_item.get("status") != "OBSERVED":
            return None
        try:
            from .dwarf_indexer import DwarfIndexer
            t_off = val_item.get("type_offset")
            t = DwarfIndexer.get_index(companion_elf).resolve_canonical_type(t_off) if t_off else None
        except Exception:  # noqa: BLE001 - an unresolvable type is "not known to be a pointer"
            t = None
        if not t or t.tag != "DW_TAG_pointer_type":
            return None
        v = val_item.get("value")
        try:
            return int(v, 16) if isinstance(v, str) and v.startswith("0x") else int(v)
        except Exception:  # noqa: BLE001
            return None

    @staticmethod
    def _value_type_kind(companion_elf: str, val_item: Dict[str, Any]) -> str:
        """integer / enum / pointer / other / unknown: what the DWARF type of an evaluated expression says it is."""
        try:
            from .dwarf_indexer import DwarfIndexer
            t_off = val_item.get("type_offset")
            if not t_off:
                return "unknown"
            t = canonical_type(DwarfIndexer.get_index(companion_elf), t_off)
        except Exception:  # noqa: BLE001 - an unresolvable type is "unknown", never "integer"
            return "unknown"
        if t is None:
            return "unknown"
        if t.tag == "DW_TAG_enumeration_type":
            return "enum"
        if t.tag == "DW_TAG_pointer_type":
            return "pointer"
        return "integer" if is_integer_type(t) else "other"

    def evaluate_dwarf_expression(
        self,
        pid: int,
        companion_elf: str,
        expression: str,
    ) -> Tuple[Dict[str, Any], List[RuntimeEvidenceRecord]]:
        """Evaluates a DWARF variable or struct expression non-intrusively."""
        ev_records: List[RuntimeEvidenceRecord] = []
        res_id = None
        t0 = time.monotonic_ns()
        if self.budget_tracker:
            est_b = max(1, min(1024, self.budget_tracker.limits.max_bytes_read))
            allowed, reason, res_id = self.budget_tracker.reserve(
                estimated_bytes=est_b,
                estimated_latency_ms=10.0,
                estimated_samples=1,
                profile_id="evaluate_dwarf_expression",
            )
            if not allowed:
                rec = RuntimeEvidenceRecord(
                    evidence_id=f"ev_{uuid.uuid4().hex[:12]}",
                    collection_method="budget_guard",
                    target_pid=pid,
                    source_variable=expression,
                    observed_value=None,
                    collection_status="BUDGET_EXHAUSTED",
                    limitations=[f"Budget exhausted before evaluating DWARF expression '{expression}': {reason}"],
                    provenance_class=PROVENANCE_LIVE_RUNTIME_CAPTURE,
                )
                ev_records.append(rec)
                return {"status": "BUDGET_EXHAUSTED", "error": reason}, ev_records

        _active_tx = (
            self.adapter.get_active_capture_transaction(pid)
            if hasattr(self.adapter, "get_active_capture_transaction")
            else None
        )
        _tx_b0 = int(getattr(_active_tx, "physical_bytes_read", 0) or 0) if _active_tx is not None else 0
        _tx_o0 = int(getattr(_active_tx, "physical_reads_count", 0) or 0) if _active_tx is not None else 0
        _mb0 = int(getattr(self.adapter, "physical_bytes_read", 0) or 0)
        _mo0 = int(getattr(self.adapter, "physical_reads_count", 0) or 0)
        _rc0 = int(getattr(self.adapter, "remote_command_count", 0) or 0)
        try:
            res = self.watch_manager.evaluate_symbol_paths(
                pid=pid,
                companion_elf_path=companion_elf,
                expressions=[expression],
                adapter=self.adapter,
            )
            if _active_tx is not None:
                _d_measured = max(0, int(getattr(_active_tx, "physical_bytes_read", 0) or 0) - _tx_b0)
                _d_ops = max(0, int(getattr(_active_tx, "physical_reads_count", 0) or 0) - _tx_o0)
            else:
                _d_measured = max(0, int(getattr(self.adapter, "physical_bytes_read", 0) or 0) - _mb0)
                _d_ops = max(0, int(getattr(self.adapter, "physical_reads_count", 0) or 0) - _mo0)
            _d_rcmd = max(0, int(getattr(self.adapter, "remote_command_count", 0) or 0) - _rc0)

            results = res.get("results", [])
            val_item = dict(results[0]) if results and isinstance(results[0], dict) else {}
            val_item["_measured_bytes_read"] = _d_measured
            val_item["_physical_read_operations"] = _d_ops
            val_item["_remote_command_count"] = _d_rcmd
            status_str = val_item.get("status", "NOT_FOUND")
            obs_val = val_item.get("value")
            addr_int = val_item.get("address_int")

            est_bytes = max(128, len(str(obs_val).encode("utf-8", errors="replace"))) if obs_val is not None else 64
            val_item["_estimated_bytes_read"] = est_bytes
            if self.budget_tracker and res_id:
                self.budget_tracker.reconcile_reservation(
                    res_id,
                    actual_bytes_read=(_d_measured if _d_measured > 0 else None),
                    conservative_estimate_bytes=est_bytes,
                    latency_us=max(100.0, (time.monotonic_ns() - t0) / 1000.0),
                    is_failure=(status_str != "OBSERVED"),
                    physical_reads=_d_ops,
                )
                self.budget_tracker.record_sample(profile_id="evaluate_dwarf_expression")
                res_id = None

            limits = []
            if status_str != "OBSERVED":
                limits.append(f"Expression '{expression}' could not be resolved: {status_str} ({val_item.get('error', '')})")

            rec = RuntimeEvidenceRecord(
                evidence_id=f"ev_{uuid.uuid4().hex[:12]}",
                collection_method="watch_manager.evaluate_symbol_paths",
                target_pid=pid,
                address=addr_int,
                source_variable=expression,
                observed_value=obs_val,
                collection_scope="DWARF_VARIABLE",
                collection_status=COLLECTION_STATUS_SUCCESS if status_str == "OBSERVED" else COLLECTION_STATUS_PARTIAL,
                limitations=limits,
                provenance_class=PROVENANCE_LIVE_RUNTIME_CAPTURE,
                raw_details=val_item,
            )
            ev_records.append(rec)
            return val_item, ev_records
        except Exception as e:
            if self.budget_tracker and res_id:
                self.budget_tracker.release_reservation(res_id)
                res_id = None
            rec = RuntimeEvidenceRecord(
                evidence_id=f"ev_{uuid.uuid4().hex[:12]}",
                collection_method="watch_manager.evaluate_symbol_paths",
                target_pid=pid,
                source_variable=expression,
                observed_value=None,
                collection_status=COLLECTION_STATUS_FAILED,
                limitations=[f"DWARF evaluation exception for '{expression}': {e}"],
                provenance_class=PROVENANCE_LIVE_RUNTIME_CAPTURE,
            )
            ev_records.append(rec)
            return {"status": "ERROR", "error": str(e)}, ev_records
        finally:
            if self.budget_tracker and res_id:
                self.budget_tracker.release_reservation(res_id)

    def _check_magic_siblings(self, pid: int, companion_elf: str, arrays: List[Tuple[str, int, str]],
                              all_records: List[RuntimeEvidenceRecord]) -> Optional[Dict[str, Any]]:
        """The one array element whose magic field disagrees with >= 3 agreeing non-zero siblings (else None).

        Zero is an unused slot, not a disagreement; a value that occurs more than once is a second state (an
        allocated / freed magic), not damage."""
        for arr, count, member in arrays[:4]:
            vals: List[Tuple[int, int]] = []
            for i in range(min(int(count), 32)):
                item, recs = self.evaluate_dwarf_expression(pid, companion_elf, f"{arr}[{i}].{member}")
                all_records.extend(recs)
                if item.get("status") != "OBSERVED":
                    continue
                iv = _as_int(item.get("value"))
                if iv is not None and iv != 0:
                    vals.append((i, iv))
            if len(vals) < 4:
                continue
            freq: Dict[int, int] = {}
            for _, iv in vals:
                freq[iv] = freq.get(iv, 0) + 1
            expected, n_exp = max(freq.items(), key=lambda kv: kv[1])
            outliers = [(i, iv) for i, iv in vals if iv != expected]
            if n_exp >= 3 and len(outliers) == 1:
                i, iv = outliers[0]
                return {"variable": f"{arr}[{i}].{member}", "observed": f"0x{iv:x}", "expected": f"0x{expected:x}",
                        "expected_from": f"{n_exp} sibling elements of {arr} hold 0x{expected:x}"}
        return None

    def _discover_dwarf_symbols(self, companion_elf: Optional[str]) -> Dict[str, Any]:
        """Discovers product-general variables, structs, pointers, counters, and containers from DWARF.

        The DWARF type and layout decide what a variable can be; a name only ranks candidates of the right type
        (see ``name_tokens``).  Counter and capacity/length pairs are formed only between integer variables of one
        scope with the same name stem (``related_pairs``); a poison-looking value in a "magic" variable is not
        corruption (that needs an expected value: see ``_check_magic_siblings``)."""
        discovered: Dict[str, Any] = {
            "pointers": [],
            "structs": [],
            "containers": [],
            "alloc_counters": [],
            "free_counters": [],
            # (alloc, free) counter pairs: integer, same scope, same stem
            "alloc_free_pairs": [],
            "state_vars": [],
            # integer members / globals whose name has a magic token (ranked candidates only, never evidence)
            "magic_canaries": [],
            # (array variable, element count, magic member): the same magic field in sibling array elements, the
            # only expected value available without a specification
            "magic_sibling_arrays": [],
            "capacity_length_pairs": [],
            # IMP-018: structure-based candidates (type / layout, no names): "<var>.<count member>" of a struct
            # holding a pointer and an integer count (a pointer+length container); enum-typed state variables.
            "container_counts": [],
        }
        if not companion_elf or not os.path.exists(companion_elf):
            return discovered
        try:
            abs_elf = os.path.abspath(str(companion_elf).split(",")[0].strip())
            st_elf = os.stat(abs_elf)
            dds_key = (abs_elf, st_elf.st_mtime_ns, st_elf.st_size)
            cached_dds = self._dwarf_symbols_cache.get(dds_key)
            if cached_dds is not None:
                return {k: list(v) for k, v in cached_dds.items()}
        except Exception:
            dds_key = None

        try:
            from .dwarf_indexer import DwarfIndexer
            idx = DwarfIndexer.get_index(companion_elf)
            int_globals: List[str] = []

            def _canon(off: Any) -> Any:
                return canonical_type(idx, off)

            for v in idx.global_variables:
                if not v.name or v.name.startswith("__"):
                    continue
                t = _canon(v.type_offset)
                tname = (t.name or "").lower() if t else ""

                if t and t.tag == "DW_TAG_pointer_type":
                    discovered["pointers"].append(v.name)
                elif t and t.tag in ("DW_TAG_structure_type", "DW_TAG_class_type"):
                    discovered["structs"].append((v.name, t))
                    # a decoded standard container (its type), or a name that ranks it; the collector reads only a
                    # decoded container's size (see _obs_memory_growth)
                    if any(k in tname for k in ("vector", "list", "deque", "map", "set")) \
                            or name_has_role(v.name, ROLE_CONTAINER):
                        discovered["containers"].append(v.name)

                    int_members: List[str] = []
                    for m in getattr(t, "members", []):
                        mn = m.name or ""
                        if not mn:
                            continue
                        mt = _canon(m.type_offset)
                        # Only the DWARF type says a member is a pointer.  A name is not evidence: an int32_t
                        # `total_buffers` (value 32) used to be read as a pointer to 0x20 because it contains "buf".
                        if mt and mt.tag == "DW_TAG_pointer_type":
                            discovered["pointers"].append(f"{v.name}.{mn}")
                        if is_integer_type(mt):
                            int_members.append(mn)
                            if name_has_role(mn, ROLE_MAGIC):
                                discovered["magic_canaries"].append(f"{v.name}.{mn}")
                            if name_has_role(mn, ROLE_STATE):
                                discovered["state_vars"].append(f"{v.name}.{mn}")
                        elif mt and mt.tag in ("DW_TAG_structure_type", "DW_TAG_class_type") \
                                and (any(k in (mt.name or "").lower() for k in ("vector", "list", "deque", "map"))
                                     or name_has_role(mn, ROLE_CONTAINER)):
                            discovered["containers"].append(f"{v.name}.{mn}")
                    # pairs only inside this struct: the struct is the relation, the stem says which fields
                    for a, b in related_pairs(int_members, ROLE_ALLOC, ROLE_FREE):
                        discovered["alloc_free_pairs"].append((f"{v.name}.{a}", f"{v.name}.{b}"))
                    cl_pairs = related_pairs(int_members, ROLE_CAPACITY, ROLE_LENGTH)
                    caps = [m for m in int_members if name_has_role(m, ROLE_CAPACITY) and not name_has_role(m, ROLE_LENGTH)]
                    lens = [m for m in int_members if name_has_role(m, ROLE_LENGTH) and not name_has_role(m, ROLE_CAPACITY)]
                    if not cl_pairs and len(caps) == 1 and len(lens) == 1:
                        # the struct's ONLY capacity field and its ONLY length field (max_capacity / payload_length):
                        # the struct relates them; with several of either nothing says which belong together
                        cl_pairs = [(caps[0], lens[0])]
                    for c, ln in cl_pairs:
                        discovered["capacity_length_pairs"].append((f"{v.name}.{c}", f"{v.name}.{ln}"))

                elif t and t.tag == "DW_TAG_array_type" and t.array_count and t.array_count >= 3:
                    et = _canon(t.target_type_offset)
                    if et and et.tag in ("DW_TAG_structure_type", "DW_TAG_class_type"):
                        for m in getattr(et, "members", []) or []:
                            if m.name and name_has_role(m.name, ROLE_MAGIC) and is_integer_type(_canon(m.type_offset)):
                                discovered["magic_sibling_arrays"].append((v.name, int(t.array_count), m.name))
                                break

                elif is_integer_type(t):
                    int_globals.append(v.name)
                    if name_has_role(v.name, ROLE_MAGIC):
                        discovered["magic_canaries"].append(v.name)
                    if name_has_role(v.name, ROLE_STATE):
                        discovered["state_vars"].append(v.name)

            # Globals are one scope only through a shared, non-empty stem ("g_buf_len" / "g_buf_cap").
            for a, b in related_pairs(int_globals, ROLE_ALLOC, ROLE_FREE):
                if name_stem(a, ROLE_ALLOC):
                    discovered["alloc_free_pairs"].append((a, b))
            for c, ln in related_pairs(int_globals, ROLE_CAPACITY, ROLE_LENGTH):
                if name_stem(c, ROLE_CAPACITY):
                    discovered["capacity_length_pairs"].append((c, ln))
            for a, b in discovered["alloc_free_pairs"]:
                discovered["alloc_counters"].append(a)
                discovered["free_counters"].append(b)

            # IMP-018: structure-based selection.  Name keywords above only RANK (they come first); the type /
            # layout tells what a variable is.
            for v in idx.global_variables:
                if not v.name or v.name.startswith("__") or not v.type_offset:
                    continue
                t = canonical_type(idx, v.type_offset)
                if t is None:
                    continue
                if t.tag == "DW_TAG_enumeration_type" and v.name not in discovered["state_vars"]:
                    discovered["state_vars"].append(v.name)
                if t.tag not in ("DW_TAG_structure_type", "DW_TAG_class_type"):
                    continue
                has_ptr, counts = False, []
                for m in getattr(t, "members", []) or []:
                    if not m.name or not m.type_offset:
                        continue
                    mt = canonical_type(idx, m.type_offset)
                    if mt is None:
                        continue
                    if mt.tag == "DW_TAG_pointer_type":
                        has_ptr = True
                    elif is_integer_type(mt):
                        counts.append(f"{v.name}.{m.name}")
                    elif mt.tag == "DW_TAG_enumeration_type" and f"{v.name}.{m.name}" not in discovered["state_vars"]:
                        discovered["state_vars"].append(f"{v.name}.{m.name}")
                if has_ptr and counts:
                    # rank a member whose name says it counts (len / count / size) before the first integer
                    ranked = [c for c in counts if name_has_role(c, ROLE_LENGTH)] or counts
                    discovered["container_counts"].append(ranked[0])

            if dds_key is not None:
                self._dwarf_symbols_cache[dds_key] = {k: list(v) for k, v in discovered.items()}
        except Exception:
            pass

        return discovered

    def has_precollected_data(self, recipe: Any, pid: Optional[int], companion_elf: Optional[str] = None) -> bool:
        """Returns True if all primary observations declared by `recipe` are already co-sampled/cached in memory
        and can be evaluated without new target I/O."""
        if pid is None or int(pid) <= 0:
            return False
        p = int(pid)
        elf_key = (p, str(companion_elf or ""))
        kinds = declared_observations(recipe)
        st = getattr(self, "_imp008_state", None) or {}
        for kind in kinds:
            if kind == "fd_usage":
                cos = (st.get("fd_cosamples") or {}).get(p) or []
                if len(cos) < 3:
                    return False
            elif kind == "mapping_growth":
                mcos = (st.get("mapping_cosamples") or {}).get(p) or []
                if len(mcos) < 4:
                    return False
            elif kind == "lock_wait_state":
                lws = getattr(self, "_lock_wait_state_cache", None)
                has_lws = bool(lws and lws[0] == p)
                has_insps = len(self._lock_inspections_cache.get(elf_key) or []) >= 2
                if not (has_lws or has_insps):
                    return False
            elif kind == "threads_and_locks":
                has_otl = elf_key in self._threads_and_locks_cache
                has_insps = len(self._lock_inspections_cache.get(elf_key) or []) >= 2
                rid = getattr(recipe, "recipe_id", str(recipe))
                if not (has_otl or has_insps):
                    return False
                if rid in THREAD_SAMPLING_RECIPES and not self.thread_series_cache:
                    return False
            elif kind in ("lock_contention", "thread_growth"):
                if not self.thread_series_cache:
                    return False
            elif kind == "memory_growth":
                cos_m = (st.get("cosamples") or {}).get(p) or []
                if len(cos_m) < 2:
                    return False
            else:
                return False
        return bool(kinds)

    def export_precollected_state(self) -> Dict[str, Any]:
        """Serializes in-memory co-sampled and cached observations so a session can continue diagnosing later."""
        st = getattr(self, "_imp008_state", None) or {}
        return {
            "thread_series_cache": {
                f"{k[0]}|{k[1]}": v for k, v in (self.thread_series_cache or {}).items()
                if isinstance(k, tuple) and len(k) == 2 and isinstance(v, dict)
            },
            "lock_inspections_cache": {
                f"{k[0]}|{k[1]}": [
                    [ts, {ik: iv for ik, iv in insp.items() if not ik.startswith("_")}]
                    for ts, insp in v
                ]
                for k, v in (self._lock_inspections_cache or {}).items()
                if isinstance(k, tuple) and len(k) == 2
            },
            "lock_switches_cache": {str(k): v for k, v in (self._lock_switches_cache or {}).items()},
            "cosamples": {str(k): list(v) for k, v in (st.get("cosamples") or {}).items()},
            "fd_cosamples": {
                str(k): [[ts, dict(fds), thr] for ts, fds, thr in v]
                for k, v in (st.get("fd_cosamples") or {}).items()
            },
            "mapping_cosamples": {
                str(k): [[dict(ms), {str(tk): tv for tk, tv in (tc or {}).items()}] for ms, tc in v]
                for k, v in (st.get("mapping_cosamples") or {}).items()
            },
        }

    def import_precollected_state(self, data: Optional[Dict[str, Any]]) -> None:
        """Restores serialized co-sampled and cached observations into this provider."""
        if not isinstance(data, dict):
            return
        if self.thread_series_cache is None:
            self.thread_series_cache = {}
        for k_str, v in (data.get("thread_series_cache") or {}).items():
            if "|" in str(k_str) and isinstance(v, dict):
                p_str, cfg_repr = str(k_str).split("|", 1)
                if p_str.isdigit():
                    self.thread_series_cache[(int(p_str), cfg_repr)] = v
        for k_str, v in (data.get("lock_inspections_cache") or {}).items():
            if "|" in str(k_str) and isinstance(v, list):
                p_str, elf_str = str(k_str).split("|", 1)
                if p_str.isdigit():
                    self._lock_inspections_cache[(int(p_str), elf_str)] = [(float(item[0]), dict(item[1])) for item in v if len(item) == 2]
        for k_str, v in (data.get("lock_switches_cache") or {}).items():
            if str(k_str).isdigit() and isinstance(v, list):
                self._lock_switches_cache[int(k_str)] = v
        from .leak_attribution import _state
        st = _state(self)
        for k_str, v in (data.get("cosamples") or {}).items():
            if str(k_str).isdigit() and isinstance(v, list):
                st["cosamples"][int(k_str)] = list(v)
        for k_str, v in (data.get("fd_cosamples") or {}).items():
            if str(k_str).isdigit() and isinstance(v, list):
                st.setdefault("fd_cosamples", {})[int(k_str)] = [(float(x[0]), dict(x[1]), x[2]) for x in v if len(x) == 3]
        for k_str, v in (data.get("mapping_cosamples") or {}).items():
            if str(k_str).isdigit() and isinstance(v, list):
                st.setdefault("mapping_cosamples", {})[int(k_str)] = [
                    (dict(x[0]), {int(tk): tv for tk, tv in (x[1] or {}).items() if str(tk).isdigit()})
                    for x in v if len(x) == 2
                ]


    @staticmethod
    def _focus_identity_key(pid: int, focus_selection: Dict[str, Any]) -> Tuple[Any, ...]:
        tgt = focus_selection.get("target") or {}
        pi = tgt.get("process_identity") or {}
        dbg = focus_selection.get("debug_image") or {}
        return (
            str(pi.get("host_identity") or tgt.get("host") or "localhost"),
            str(pi.get("boot_id") or ""),
            int(pid),
            pi.get("process_start_time"),
            str(dbg.get("build_id") or "").lower(),
        )

    def _put_focus_cache(self, key: Tuple[Any, ...], value: Any) -> None:
        self._focus_epoch_cache[key] = value
        # Bounded cache (max 128 entries)
        if len(self._focus_epoch_cache) > 128:
            oldest = next(iter(self._focus_epoch_cache))
            self._focus_epoch_cache.pop(oldest, None)

    def _adapter_read_snapshot(self) -> Tuple[int, int, int]:
        return (
            int(getattr(self.adapter, "physical_bytes_read", 0) or 0),
            int(getattr(self.adapter, "physical_reads_count", 0) or 0),
            int(getattr(self.adapter, "remote_command_count", 0) or 0),
        )

    def _read_selected_tid_samples(
        self,
        pid: int,
        valid_tids: List[int],
        ident_key: Tuple[Any, ...],
        epoch_id: Any,
    ) -> Tuple[Dict[int, Dict[str, Any]], str, bool, Dict[str, int], float]:
        """Acquire thread samples for selected TIDs with per-TID preference and epoch reuse.

        Strictly separates measured adapter bytes/ops from estimated bytes and cache reuse.
        """
        t0 = time.monotonic()
        samples_by_tid: Dict[int, Dict[str, Any]] = {}
        zero_metrics = {"measured_bytes_read": 0, "estimated_bytes_read": 0, "physical_read_operations": 0, "remote_command_count": 0}
        if not valid_tids:
            return samples_by_tid, "none", False, zero_metrics, 0.0

        # 1. Epoch cache hit: ZERO physical reads, ZERO budget deduction
        ep_key = (ident_key, epoch_id, "thread_samples")
        cached = self._focus_epoch_cache.get(ep_key)
        if isinstance(cached, dict):
            for tid in valid_tids:
                if tid in cached:
                    samples_by_tid[tid] = dict(cached[tid])
            if len(samples_by_tid) == len(valid_tids):
                return samples_by_tid, "epoch_cache_reused", True, zero_metrics, round((time.monotonic() - t0) * 1000.0, 3)

        # 2. Per-TID filtered sampling interface if exposed by adapter
        if hasattr(self.adapter, "read_thread_sample"):
            res_id = None
            if self.budget_tracker:
                allowed, _reason, res_id = self.budget_tracker.reserve(
                    estimated_bytes=min(4096 * len(valid_tids), self.budget_tracker.limits.max_bytes_read),
                    estimated_latency_ms=10.0 * len(valid_tids),
                    estimated_samples=len(valid_tids),
                    profile_id="focus_thread_sampling",
                )
                if not allowed:
                    return {}, "budget_exhausted", False, zero_metrics, round((time.monotonic() - t0) * 1000.0, 3)
            b0, o0, r0 = self._adapter_read_snapshot()
            try:
                for tid in valid_tids:
                    row = self.adapter.read_thread_sample(int(pid), int(tid))
                    if isinstance(row, dict):
                        samples_by_tid[int(tid)] = dict(row)
                b1, o1, r1 = self._adapter_read_snapshot()
                d_b, d_o, d_r = max(0, b1 - b0), max(0, o1 - o0), max(0, r1 - r0)
                est_b = max(256, 512 * len(samples_by_tid))
                lat_ms = round((time.monotonic() - t0) * 1000.0, 3)
                if self.budget_tracker and res_id:
                    self.budget_tracker.reconcile_reservation(
                        res_id, actual_bytes_read=(d_b if d_b > 0 else None), conservative_estimate_bytes=est_b,
                        latency_us=max(100.0, lat_ms * 1000.0), is_failure=(not samples_by_tid), physical_reads=d_o,
                    )
                    self.budget_tracker.record_sample(profile_id="focus_thread_sampling")
                if samples_by_tid:
                    merged = dict(cached) if isinstance(cached, dict) else {}
                    merged.update(samples_by_tid)
                    self._put_focus_cache(ep_key, merged)
                return samples_by_tid, "per_tid_filtered", False, {
                    "measured_bytes_read": d_b, "estimated_bytes_read": (0 if d_b > 0 else est_b),
                    "physical_read_operations": d_o, "remote_command_count": d_r,
                }, lat_ms
            except Exception:
                if self.budget_tracker and res_id:
                    self.budget_tracker.release_reservation(res_id)

        # 3. read_thread_samples (preferring tids= filter if supported, else bounded process-wide fallback)
        if hasattr(self.adapter, "read_thread_samples"):
            import inspect
            try:
                sig = inspect.signature(self.adapter.read_thread_samples)
                has_tids_kw = "tids" in sig.parameters
            except Exception:
                has_tids_kw = False

            res_id = None
            if self.budget_tracker:
                allowed, _reason, res_id = self.budget_tracker.reserve(
                    estimated_bytes=min(8192, self.budget_tracker.limits.max_bytes_read),
                    estimated_latency_ms=15.0,
                    estimated_samples=1,
                    profile_id="focus_thread_sampling",
                )
                if not allowed:
                    return {}, "budget_exhausted", False, zero_metrics, round((time.monotonic() - t0) * 1000.0, 3)
            b0, o0, r0 = self._adapter_read_snapshot()
            try:
                raw_samples = (
                    self.adapter.read_thread_samples(int(pid), tids=list(valid_tids))
                    if has_tids_kw
                    else self.adapter.read_thread_samples(int(pid))
                ) or []
                b1, o1, r1 = self._adapter_read_snapshot()
                d_b, d_o, d_r = max(0, b1 - b0), max(0, o1 - o0), max(0, r1 - r0)
                all_by_tid: Dict[int, Dict[str, Any]] = {}
                for s in raw_samples:
                    if isinstance(s, dict) and s.get("tid") is not None:
                        st_tid = int(s["tid"])
                        all_by_tid[st_tid] = dict(s)
                        if st_tid in valid_tids:
                            samples_by_tid[st_tid] = dict(s)
                est_b = max(512, 256 * len(all_by_tid))
                lat_ms = round((time.monotonic() - t0) * 1000.0, 3)
                if self.budget_tracker and res_id:
                    self.budget_tracker.reconcile_reservation(
                        res_id, actual_bytes_read=(d_b if d_b > 0 else None), conservative_estimate_bytes=est_b,
                        latency_us=max(100.0, lat_ms * 1000.0), is_failure=(not samples_by_tid), physical_reads=d_o,
                    )
                    self.budget_tracker.record_sample(profile_id="focus_thread_sampling")
                if all_by_tid:
                    self._put_focus_cache(ep_key, all_by_tid)
                mode = "per_tid_filtered" if has_tids_kw else "process_wide_filtered"
                return samples_by_tid, mode, False, {
                    "measured_bytes_read": d_b, "estimated_bytes_read": (0 if d_b > 0 else est_b),
                    "physical_read_operations": d_o, "remote_command_count": d_r,
                }, lat_ms
            except Exception:
                if self.budget_tracker and res_id:
                    self.budget_tracker.release_reservation(res_id)

        return {}, "unavailable", False, zero_metrics, round((time.monotonic() - t0) * 1000.0, 3)

    def collect_focus_observations(
        self,
        pid: int,
        companion_elf: Optional[str],
        focus_selection: Dict[str, Any],
        *,
        epoch_id: Optional[Any] = None,
        session_id: Optional[str] = None,
        ledger_session_id: Optional[str] = None,
        companion_build_id: Optional[str] = None,
        allow_receipts: bool = False,
    ) -> Tuple[Dict[str, Any], List[RuntimeEvidenceRecord]]:
        """Collect bounded, zero-stop, strictly-measured runtime evidence for selected buffers and TIDs.

        Strictly separates:
        - measured_bytes_read (actual adapter physical read delta ONLY)
        - estimated_bytes_read (conservative estimate; NEVER converted into measured bytes)
        - physical_read_operations (actual adapter physical read op delta ONLY)
        - remote_command_count (actual SSH/remote command delta ONLY)
        - cache_reuse_count (exact cache hit count; NEVER increments physical reads)
        """
        import hashlib as _hl
        from .preflight_focus import validate_live_tids

        t_start = time.monotonic()
        focus_digest = str(focus_selection.get("selection_digest") or "")
        sel_origin = str(focus_selection.get("selection_origin") or "web_ui_preflight")
        sel_buffers = list(focus_selection.get("buffers") or [])
        sel_threads = list(focus_selection.get("threads") or [])
        ident_key = self._focus_identity_key(int(pid), focus_selection)
        tgt_meta = focus_selection.get("target") or {}
        pi_meta = tgt_meta.get("process_identity") or {}
        dbg_meta = focus_selection.get("debug_image") or {}

        all_records: List[RuntimeEvidenceRecord] = []
        inspected_buffers: List[Dict[str, Any]] = []
        unresolved_buffers: List[Dict[str, Any]] = []
        inspected_threads: List[Dict[str, Any]] = []
        unresolved_threads: List[Dict[str, Any]] = []
        observed_relationships: List[Dict[str, Any]] = []
        executed_checks: List[str] = []

        measured_bytes_total = 0
        estimated_bytes_total = 0
        physical_ops_total = 0
        remote_cmds_total = 0
        cache_reuse_count = 0
        budget_exhausted = False
        thread_sampling_mode = "none"

        def _stable_ev_id(kind: str, target_label: str) -> str:
            raw_k = f"{session_id or 'sess'}:{epoch_id}:{focus_digest}:{kind}:{target_label}"
            return f"ev_focus_{_hl.sha256(raw_k.encode('utf-8')).hexdigest()[:12]}"

        from .preflight_focus import verify_focus_target_identity

        tx_measured_bytes_total = 0
        tx_measured_ops_total = 0
        issued_receipts: List[Any] = []
        rec_receipt_by_id: Dict[str, Any] = {}
        tx_rejection_reason: Optional[str] = None
        verified_tx_identity: Optional[Dict[str, Any]] = None
        can_issue_receipts = bool(allow_receipts)
        eff_tx_sid = ledger_session_id or session_id or f"focus_{pid}"
        eff_bid = companion_build_id or dbg_meta.get("build_id")

        def _invalidate_pid_cache() -> None:
            stale_keys = [
                k for k in list(self._focus_epoch_cache.keys())
                if isinstance(k, tuple) and len(k) >= 1 and isinstance(k[0], tuple) and len(k[0]) >= 2 and k[0][1] == int(pid)
            ]
            for sk in stale_keys:
                self._focus_epoch_cache.pop(sk, None)

        def _begin_obs_tx(tag: str) -> Any:
            if not hasattr(self.adapter, "begin_capture_transaction"):
                return None
            try:
                return self.adapter.begin_capture_transaction(
                    session_id=eff_tx_sid,
                    pid=int(pid),
                    operation_type="diagnostic",
                    snapshot_binding=f"snap_{eff_tx_sid}_focus_ep{epoch_id}_{tag}",
                    require_lifecycle_persistence=False,
                )
            except Exception:
                return None

        def _finish_obs_tx(tx: Any) -> Tuple[Any, int, int, Optional[str], Optional[Dict[str, Any]]]:
            nonlocal tx_measured_bytes_total, tx_measured_ops_total, tx_rejection_reason, can_issue_receipts, verified_tx_identity
            if tx is None:
                return None, 0, 0, None, verified_tx_identity
            tx_id = getattr(tx, "transaction_id", None)
            tb = int(getattr(tx, "physical_bytes_read", 0) or 0)
            to = int(getattr(tx, "physical_reads_count", 0) or 0)
            tx_measured_bytes_total += tb
            tx_measured_ops_total += to

            if not can_issue_receipts:
                try:
                    self.adapter.rollback_capture_transaction(
                        tx, tx_rejection_reason or "Receipt issuance prohibited by target identity policy"
                    )
                except Exception:
                    pass
                return None, tb, to, tx_id, verified_tx_identity

            if tb <= 0 or to <= 0:
                try:
                    self.adapter.rollback_capture_transaction(tx, "No adapter-measured physical reads executed")
                except Exception:
                    pass
                return None, tb, to, tx_id, verified_tx_identity

            # Phase 1.2-B: Revalidate live target identity at the transaction commit boundary (fail-closed)
            id_ok, id_reason, id_snap = verify_focus_target_identity(
                self.adapter,
                int(pid),
                focus_selection,
                companion_elf,
                companion_build_id=companion_build_id,
                capture_epoch=epoch_id,
                force_live=True,
            )
            if id_ok and hasattr(self.adapter, "verify_pinned_identity"):
                try:
                    pin_ok, pin_reason = self.adapter.verify_pinned_identity(int(pid))
                    if not pin_ok:
                        id_ok = False
                        id_reason = pin_reason or "pinned_identity_mismatch"
                except Exception as exc:
                    id_ok = False
                    id_reason = f"pinned_identity_check_error:{type(exc).__name__}"

            if not id_ok:
                tx_rejection_reason = id_reason or "transaction_boundary_identity_mismatch"
                can_issue_receipts = False
                _invalidate_pid_cache()
                try:
                    self.adapter.rollback_capture_transaction(tx, f"Identity revalidation failed: {tx_rejection_reason}")
                except Exception:
                    pass
                return None, tb, to, tx_id, id_snap

            verified_tx_identity = id_snap
            try:
                committed = self.adapter.commit_capture_transaction(tx)
                if hasattr(self.adapter, "issue_live_receipt_for_session"):
                    rcpt = self.adapter.issue_live_receipt_for_session(
                        session_id=eff_tx_sid,
                        pid=int(pid),
                        snapshot_binding=committed.snapshot_binding,
                        companion_build_id=id_snap.get("companion_build_id") or eff_bid,
                        transaction=committed,
                    )
                    if rcpt is not None:
                        issued_receipts.append(rcpt)
                    return rcpt, tb, to, tx_id, id_snap
            except Exception as exc:
                tx_rejection_reason = f"transaction_commit_error:{type(exc).__name__}"
                try:
                    self.adapter.rollback_capture_transaction(tx, "Focus observation transaction commit failed")
                except Exception:
                    pass
                return None, tb, to, tx_id, id_snap
            return None, tb, to, tx_id, id_snap

        # 1. Selected buffer/slot collection
        buf_ev_id_by_expr: Dict[str, str] = {}
        for b in sel_buffers:
            expr = str(b.get("expression") or b.get("symbol_path") or "").strip()
            if not expr:
                continue
            cache_k = (ident_key, epoch_id, f"buf:{expr}")
            buf_rcpt = None
            buf_tx_id = None
            buf_tx_ident = None
            cached_entry = self._focus_epoch_cache.get(cache_k)
            if cached_entry is not None:
                val_item, b_recs_orig = cached_entry
                cache_reuse_count += 1
                reused_flag = True
                rec_measured_b = 0
                rec_measured_ops = 0
                rec_est_b = 0
                b_recs = [RuntimeEvidenceRecord.from_dict(r.to_dict()) for r in b_recs_orig]
            else:
                if self.budget_tracker and not self.budget_tracker.can_continue():
                    budget_exhausted = True
                    unresolved_buffers.append({
                        "expression": expr,
                        "slot_index": b.get("slot_index"),
                        "reason": f"BUDGET_EXHAUSTED: {self.budget_tracker.exhaustion_reason}",
                        "evidence_ids": [],
                    })
                    continue
                buf_tx = _begin_obs_tx(f"buf_{len(inspected_buffers)}")
                val_item, b_recs = self.evaluate_dwarf_expression(int(pid), companion_elf or "", expr)
                buf_rcpt, _tb, _to, buf_tx_id, buf_tx_ident = _finish_obs_tx(buf_tx)
                reused_flag = False
                if buf_tx is not None:
                    rec_measured_b = _tb
                    rec_measured_ops = _to
                else:
                    rec_measured_b = int((val_item or {}).get("_measured_bytes_read") or 0)
                    rec_measured_ops = int((val_item or {}).get("_physical_read_operations") or 0)
                rec_remote_cmds = int((val_item or {}).get("_remote_command_count") or 0)
                rec_est_b = int((val_item or {}).get("_estimated_bytes_read") or 0)
                measured_bytes_total += rec_measured_b
                physical_ops_total += rec_measured_ops
                remote_cmds_total += rec_remote_cmds
                if rec_measured_b == 0 and rec_est_b > 0:
                    estimated_bytes_total += rec_est_b
                st_u = str((val_item or {}).get("status") or "").upper()
                if st_u == "OBSERVED" or ((val_item or {}).get("value") is not None and st_u not in ("ERROR", "NOT_FOUND", "BUDGET_EXHAUSTED")):
                    if tx_rejection_reason is None:
                        self._put_focus_cache(cache_k, (val_item, [RuntimeEvidenceRecord.from_dict(r.to_dict()) for r in b_recs]))

            executed_checks.append(f"FOCUS_BUFFER:{expr}")
            stable_id = _stable_ev_id("buf", expr)
            for idx_r, r in enumerate(b_recs):
                r.evidence_id = stable_id if idx_r == 0 else f"{stable_id}_{idx_r}"
                is_primary = (idx_r == 0)
                if is_primary and buf_rcpt is not None and not reused_flag and rec_measured_b > 0 and rec_measured_ops > 0:
                    rec_receipt_by_id[r.evidence_id] = buf_rcpt
                if not isinstance(r.raw_details, dict):
                    r.raw_details = {}
                r.raw_details.update({
                    "focus_digest": focus_digest,
                    "selection_origin": sel_origin,
                    "capture_epoch": epoch_id,
                    "reused_from_cache": reused_flag,
                    "transaction_id": None if reused_flag else buf_tx_id,
                    "receipt_id": getattr(buf_rcpt, "receipt_id", None) if (is_primary and buf_rcpt is not None and not reused_flag) else None,
                    "target_identity": dict(buf_tx_ident) if isinstance(buf_tx_ident, dict) else None,
                    "is_primary_tx_record": is_primary,
                    "derived_from_same_capture": (not is_primary),
                    "derived_from": stable_id if not is_primary else None,
                    "parent_evidence_ids": [stable_id] if not is_primary else [],
                    "measured_bytes_read": rec_measured_b if is_primary else 0,
                    "estimated_bytes_read": (0 if rec_measured_b > 0 else rec_est_b) if is_primary else 0,
                    "physical_read_operations": rec_measured_ops if is_primary else 0,
                    "pool_expression": b.get("pool_expression"),
                    "slot_index": b.get("slot_index"),
                    "requested_type_name": b.get("type_name"),
                    "host_identity": pi_meta.get("host_identity") or tgt_meta.get("host"),
                    "boot_id": pi_meta.get("boot_id"),
                    "process_start_time": pi_meta.get("process_start_time"),
                    "build_id": dbg_meta.get("build_id"),
                })
                all_records.append(r)

            status_str = str((val_item or {}).get("status") or "").upper()
            obs_val = (val_item or {}).get("value")
            if status_str == "OBSERVED" or (obs_val is not None and status_str not in ("ERROR", "NOT_FOUND", "BUDGET_EXHAUSTED")):
                extracted_fields: Dict[str, Any] = {}
                if isinstance(obs_val, dict):
                    for fk, fv in obs_val.items():
                        extracted_fields[str(fk)] = fv
                buf_ev_id_by_expr[expr] = stable_id
                inspected_buffers.append({
                    "expression": expr,
                    "type_name": (val_item or {}).get("type") or b.get("type_name") or "",
                    "pool_expression": b.get("pool_expression"),
                    "slot_index": b.get("slot_index"),
                    "address": (val_item or {}).get("address") or (hex((val_item or {})["address_int"]) if isinstance((val_item or {}).get("address_int"), int) else None),
                    "observed_value": obs_val,
                    "fields": extracted_fields,
                    "evidence_ids": [r.evidence_id for r in b_recs],
                    "reused_from_cache": reused_flag,
                    "measured_bytes_read": rec_measured_b,
                    "estimated_bytes_read": rec_est_b,
                    "physical_read_operations": rec_measured_ops,
                    "capture_epoch": epoch_id,
                    "status": "OBSERVED",
                })
            else:
                unresolved_buffers.append({
                    "expression": expr,
                    "slot_index": b.get("slot_index"),
                    "reason": str((val_item or {}).get("error") or status_str or "UNRESOLVED_EXPRESSION"),
                    "evidence_ids": [r.evidence_id for r in b_recs],
                })

        # 2. Selected TID collection
        thr_ev_id_by_tid: Dict[int, str] = {}
        if sel_threads:
            req_tids = [int(t["tid"]) for t in sel_threads if t.get("tid") is not None]
            valid_tids, invalid_tids, tid_err = validate_live_tids(self.adapter, int(pid), req_tids)
            for bad_tid in invalid_tids:
                reason = tid_err or f"TID {bad_tid} does not belong to live PID {pid}"
                unresolved_threads.append({"tid": bad_tid, "reason": reason})
                all_records.append(RuntimeEvidenceRecord(
                    evidence_id=_stable_ev_id("tid_err", str(bad_tid)),
                    collection_method="focus_thread_validation",
                    target_pid=int(pid),
                    source_variable=f"tid:{bad_tid}",
                    observed_value=None,
                    collection_scope="FOCUSED_THREAD",
                    collection_status=COLLECTION_STATUS_UNAVAILABLE,
                    limitations=[reason],
                    provenance_class=PROVENANCE_LIVE_RUNTIME_CAPTURE,
                    raw_details={
                        "tid": bad_tid, "focus_digest": focus_digest, "capture_epoch": epoch_id,
                        "reused_from_cache": False, "measured_bytes_read": 0, "estimated_bytes_read": 0,
                        "physical_read_operations": 0, "error": reason,
                    },
                ))

            samples_by_tid, thread_sampling_mode, samp_reused, samp_m, _samp_ms = self._read_selected_tid_samples(
                int(pid), valid_tids, ident_key, epoch_id
            )
            if samp_reused:
                cache_reuse_count += 1
            else:
                measured_bytes_total += samp_m["measured_bytes_read"]
                estimated_bytes_total += samp_m["estimated_bytes_read"]
                physical_ops_total += samp_m["physical_read_operations"]
                remote_cmds_total += samp_m["remote_command_count"]
            if thread_sampling_mode == "budget_exhausted":
                budget_exhausted = True

            for tid in valid_tids:
                cache_k = (ident_key, epoch_id, f"tid_cs:{tid}")
                cached_cs = self._focus_epoch_cache.get(cache_k)
                thr_rcpt = None
                thr_tx_id = None
                thr_tx_ident = None
                cs_measured_b = 0
                cs_measured_ops = 0
                cs_est_b = 0
                if cached_cs is not None:
                    t_info, t_err = cached_cs
                    cs_reused = True
                    cache_reuse_count += 1
                else:
                    if self.budget_tracker and not self.budget_tracker.can_continue():
                        budget_exhausted = True
                        unresolved_threads.append({
                            "tid": int(tid),
                            "reason": f"BUDGET_EXHAUSTED: {self.budget_tracker.exhaustion_reason}",
                        })
                        continue
                    t_info, t_err = None, None
                    cs_reused = False
                    res_id = None
                    t_cs0 = time.monotonic()
                    if self.budget_tracker:
                        allowed, b_reason, res_id = self.budget_tracker.reserve(
                            estimated_bytes=min(8192, self.budget_tracker.limits.max_bytes_read),
                            estimated_latency_ms=25.0,
                            estimated_samples=1,
                            profile_id="focus_thread_callstack",
                        )
                        if not allowed:
                            budget_exhausted = True
                            unresolved_threads.append({"tid": int(tid), "reason": f"BUDGET_EXHAUSTED: {b_reason}"})
                            continue
                    thr_tx = _begin_obs_tx(f"tid_{int(tid)}")
                    b0, o0, r0 = self._adapter_read_snapshot()
                    try:
                        cs_kwargs: Dict[str, Any] = {
                            "pid": int(pid),
                            "companion_elf_path": companion_elf or "",
                            "tid": int(tid),
                            "max_frames": 12,
                            "adapter": self.adapter,
                        }
                        if hasattr(self.adapter, "is_remote") and self.adapter.is_remote():
                            cs_kwargs["remote_host"] = getattr(self.adapter, "host", None)
                            cs_kwargs["ssh_user"] = getattr(self.adapter, "user", None)
                            cs_kwargs["ssh_port"] = getattr(self.adapter, "port", 22)
                            cs_kwargs["ssh_key"] = getattr(self.adapter, "ssh_key", None)
                            cs_kwargs["ssh_proxy_jump"] = getattr(self.adapter, "proxy_jump", None)
                        t_info = self.watch_manager.inspect_thread_callstacks_and_locks(**cs_kwargs)
                        b1, o1, r1 = self._adapter_read_snapshot()
                        thr_rcpt, _tb, _to, thr_tx_id, thr_tx_ident = _finish_obs_tx(thr_tx)
                        if thr_tx is not None:
                            cs_measured_b = _tb
                            cs_measured_ops = _to
                        else:
                            cs_measured_b = max(0, b1 - b0)
                            cs_measured_ops = max(0, o1 - o0)
                        cs_rcmd = max(0, r1 - r0)
                        cs_est_b = 0 if cs_measured_b > 0 else max(512, len(str(t_info).encode("utf-8", errors="replace")))
                        measured_bytes_total += cs_measured_b
                        physical_ops_total += cs_measured_ops
                        remote_cmds_total += cs_rcmd
                        if cs_measured_b == 0 and cs_est_b > 0:
                            estimated_bytes_total += cs_est_b
                        if self.budget_tracker and res_id:
                            self.budget_tracker.reconcile_reservation(
                                res_id,
                                actual_bytes_read=(cs_measured_b if cs_measured_b > 0 else None),
                                conservative_estimate_bytes=cs_est_b,
                                latency_us=max(100.0, (time.monotonic() - t_cs0) * 1e6),
                                is_failure=False,
                                physical_reads=cs_measured_ops,
                            )
                            self.budget_tracker.record_sample(profile_id="focus_thread_callstack")
                            res_id = None
                        if isinstance(t_info, dict) and (t_info.get("threads") or []):
                            self._put_focus_cache(cache_k, (t_info, None))
                    except Exception as exc:
                        t_err = f"{type(exc).__name__}: {exc}"
                        if thr_tx is not None:
                            try:
                                self.adapter.rollback_capture_transaction(thr_tx, f"Thread callstack error: {type(exc).__name__}")
                            except Exception:
                                pass
                        if self.budget_tracker and res_id:
                            self.budget_tracker.release_reservation(res_id)

                executed_checks.append(f"FOCUS_THREAD:{tid}")
                thr_rows = (t_info or {}).get("threads") if isinstance(t_info, dict) else []
                matched_row = next((r for r in (thr_rows or []) if isinstance(r, dict) and int(r.get("tid") or 0) == int(tid)), None)
                sample_row = samples_by_tid.get(int(tid)) or {}

                # Per-record measured bytes = callstack measured bytes + sample measured bytes (if fresh)
                rec_t_measured_b = cs_measured_b + (0 if samp_reused else samp_m["measured_bytes_read"])
                rec_t_measured_ops = cs_measured_ops + (0 if samp_reused else samp_m["physical_read_operations"])
                rec_t_reused = bool(cs_reused and (samp_reused or not sample_row))

                if matched_row is not None or sample_row:
                    frames = (matched_row or {}).get("frames") or (matched_row or {}).get("callstack") or []
                    top_frame = frames[0] if frames and isinstance(frames[0], dict) else None
                    t_name = (matched_row or {}).get("name") or (matched_row or {}).get("thread_name") or sample_row.get("name") or sample_row.get("comm") or ""
                    t_state = (matched_row or {}).get("state") or sample_row.get("state") or ""
                    t_ev_id = _stable_ev_id("tid", str(tid))
                    thr_ev_id_by_tid[int(tid)] = t_ev_id
                    obs_payload = {
                        "tid": int(tid),
                        "thread_name": str(t_name),
                        "state": str(t_state),
                        "top_frame": top_frame,
                        "frame_count": len(frames),
                        "frames": frames[:8],
                        "waiting_on_lock": bool((matched_row or {}).get("waiting_on_lock")),
                        "lock_addr": (matched_row or {}).get("lock_addr") or (matched_row or {}).get("mutex_addr"),
                        "syscall": sample_row.get("syscall") or (matched_row or {}).get("syscall"),
                        "sampling_mode": thread_sampling_mode,
                        "reused_from_cache": rec_t_reused,
                        "transaction_id": None if rec_t_reused else thr_tx_id,
                        "receipt_id": getattr(thr_rcpt, "receipt_id", None) if (thr_rcpt is not None and not rec_t_reused) else None,
                        "target_identity": dict(thr_tx_ident) if isinstance(thr_tx_ident, dict) else None,
                        "measured_bytes_read": rec_t_measured_b,
                        "estimated_bytes_read": (0 if rec_t_measured_b > 0 else (cs_est_b + samp_m["estimated_bytes_read"])),
                        "physical_read_operations": rec_t_measured_ops,
                        "capture_epoch": epoch_id,
                        "focus_digest": focus_digest,
                        "selection_origin": sel_origin,
                        "host_identity": pi_meta.get("host_identity") or tgt_meta.get("host"),
                        "boot_id": pi_meta.get("boot_id"),
                        "process_start_time": pi_meta.get("process_start_time"),
                        "build_id": dbg_meta.get("build_id"),
                    }
                    rec = RuntimeEvidenceRecord(
                        evidence_id=t_ev_id,
                        collection_method="focus_thread_inspection",
                        target_pid=int(pid),
                        source_variable=f"tid:{tid}",
                        observed_value=obs_payload,
                        collection_scope="FOCUSED_THREAD",
                        collection_status=COLLECTION_STATUS_SUCCESS if matched_row is not None else COLLECTION_STATUS_PARTIAL,
                        limitations=[f"Callstack inspection fallback: {t_err}"] if (t_err and matched_row is None) else [],
                        provenance_class=PROVENANCE_LIVE_RUNTIME_CAPTURE,
                        raw_details=obs_payload,
                    )
                    if thr_rcpt is not None and not rec_t_reused and rec_t_measured_b > 0 and rec_t_measured_ops > 0:
                        rec_receipt_by_id[t_ev_id] = thr_rcpt
                    all_records.append(rec)
                    inspected_threads.append({
                        **obs_payload,
                        "evidence_ids": [t_ev_id],
                        "status": "OBSERVED" if matched_row is not None else "PARTIAL",
                    })
                else:
                    reason = t_err or f"Unable to inspect live thread TID {tid}"
                    unresolved_threads.append({"tid": int(tid), "reason": reason})
                    all_records.append(RuntimeEvidenceRecord(
                        evidence_id=_stable_ev_id("tid_fail", str(tid)),
                        collection_method="focus_thread_inspection",
                        target_pid=int(pid),
                        source_variable=f"tid:{tid}",
                        observed_value=None,
                        collection_scope="FOCUSED_THREAD",
                        collection_status=COLLECTION_STATUS_FAILED,
                        limitations=[reason],
                        provenance_class=PROVENANCE_LIVE_RUNTIME_CAPTURE,
                        raw_details={
                            "tid": int(tid), "focus_digest": focus_digest, "capture_epoch": epoch_id,
                            "reused_from_cache": False, "measured_bytes_read": 0, "estimated_bytes_read": 0,
                            "physical_read_operations": 0, "error": reason,
                        },
                    ))

        # 3. Combined buffer + thread derived relationship verification
        if inspected_buffers and inspected_threads:
            inspected_tid_set = {int(t["tid"]) for t in inspected_threads}
            for ib in inspected_buffers:
                expr = ib["expression"]
                buf_src_id = buf_ev_id_by_expr.get(expr)
                flds = ib.get("fields") or {}
                owner_tid_val = flds.get("owner_tid")
                if isinstance(owner_tid_val, int) and owner_tid_val in inspected_tid_set:
                    thr_src_id = thr_ev_id_by_tid.get(owner_tid_val)
                    observed_relationships.append({
                        "relationship": "OBSERVED_OWNER_TID_MATCH",
                        "buffer": expr,
                        "tid": owner_tid_val,
                        "evidence_basis": "OWNER_TID",
                        "derived_from_same_capture": True,
                        "source_evidence_ids": [x for x in (buf_src_id, thr_src_id) if x],
                    })
                own_k = (ident_key, epoch_id, f"own:{expr}")
                if own_k in self._focus_epoch_cache:
                    own_res = self._focus_epoch_cache[own_k]
                    cache_reuse_count += 1
                else:
                    if self.budget_tracker and not self.budget_tracker.can_continue():
                        budget_exhausted = True
                        continue
                    own_res = None
                    res_id = None
                    t_o0 = time.monotonic()
                    if self.budget_tracker:
                        allowed, _br, res_id = self.budget_tracker.reserve(
                            estimated_bytes=min(16384, self.budget_tracker.limits.max_bytes_read),
                            estimated_latency_ms=30.0,
                            estimated_samples=1,
                            profile_id="focus_owner_lookup",
                        )
                        if not allowed:
                            budget_exhausted = True
                            continue
                    b0, o0, r0 = self._adapter_read_snapshot()
                    try:
                        own_kwargs: Dict[str, Any] = {
                            "pid": int(pid),
                            "companion_elf_path": companion_elf or "",
                            "target_expression": expr,
                            "adapter": self.adapter,
                        }
                        if hasattr(self.adapter, "is_remote") and self.adapter.is_remote():
                            own_kwargs["remote_host"] = getattr(self.adapter, "host", None)
                            own_kwargs["ssh_user"] = getattr(self.adapter, "user", None)
                            own_kwargs["ssh_port"] = getattr(self.adapter, "port", 22)
                            own_kwargs["ssh_key"] = getattr(self.adapter, "ssh_key", None)
                            own_kwargs["ssh_proxy_jump"] = getattr(self.adapter, "proxy_jump", None)
                        own_res = self.watch_manager.find_symbol_owners_and_threads(**own_kwargs)
                        b1, o1, r1 = self._adapter_read_snapshot()
                        o_meas_b, o_meas_ops, o_rcmd = max(0, b1 - b0), max(0, o1 - o0), max(0, r1 - r0)
                        o_est_b = 0 if o_meas_b > 0 else max(512, len(str(own_res).encode("utf-8", errors="replace")))
                        measured_bytes_total += o_meas_b
                        physical_ops_total += o_meas_ops
                        remote_cmds_total += o_rcmd
                        if o_meas_b == 0 and o_est_b > 0:
                            estimated_bytes_total += o_est_b
                        if self.budget_tracker and res_id:
                            self.budget_tracker.reconcile_reservation(
                                res_id,
                                actual_bytes_read=(o_meas_b if o_meas_b > 0 else None),
                                conservative_estimate_bytes=o_est_b,
                                latency_us=max(100.0, (time.monotonic() - t_o0) * 1e6),
                                is_failure=False,
                                physical_reads=o_meas_ops,
                            )
                            self.budget_tracker.record_sample(profile_id="focus_owner_lookup")
                            res_id = None
                        if isinstance(own_res, dict):
                            self._put_focus_cache(own_k, own_res)
                    except Exception:
                        if self.budget_tracker and res_id:
                            self.budget_tracker.release_reservation(res_id)
                if isinstance(own_res, dict):
                    for mt in (own_res.get("matched_threads") or []):
                        if isinstance(mt, dict) and mt.get("tid") is not None and int(mt["tid"]) in inspected_tid_set:
                            mt_tid = int(mt["tid"])
                            thr_src_id = thr_ev_id_by_tid.get(mt_tid)
                            ev_kinds = [e.get("evidence_kind") for e in (mt.get("evidence") or []) if isinstance(e, dict) and e.get("evidence_kind")]
                            observed_relationships.append({
                                "relationship": "OBSERVED_RUNTIME_OWNER_REF",
                                "buffer": expr,
                                "tid": mt_tid,
                                "thread_name": mt.get("thread_name") or "",
                                "evidence_kinds": ev_kinds,
                                "derived_from_same_capture": True,
                                "source_evidence_ids": [x for x in (buf_src_id, thr_src_id) if x],
                            })

        total_requested = len(sel_buffers) + len(sel_threads)
        total_inspected = len(inspected_buffers) + len(inspected_threads)
        total_unresolved = len(unresolved_buffers) + len(unresolved_threads)
        complete = bool(total_requested > 0 and total_unresolved == 0 and total_inspected == total_requested)
        elapsed_ms = round((time.monotonic() - t_start) * 1000.0, 2)

        return {
            "focus_digest": focus_digest,
            "capture_epoch": epoch_id,
            "executed_focused_checks": executed_checks,
            "inspected_buffers": inspected_buffers,
            "unresolved_buffers": unresolved_buffers,
            "inspected_threads": inspected_threads,
            "unresolved_threads": unresolved_threads,
            "observed_relationships": observed_relationships,
            "evidence_ids": [r.evidence_id for r in all_records],
            "thread_sampling_mode": thread_sampling_mode,
            "budget_exhausted": budget_exhausted,
            "cache_reuse": {
                "physical_read_operations": physical_ops_total,
                "cache_reuse_count": cache_reuse_count,
                "physical_reads": physical_ops_total,
                "reused_reads": cache_reuse_count,
            },
            "collection_cost": {
                "measured_bytes_read": measured_bytes_total,
                "estimated_bytes_read": estimated_bytes_total,
                "physical_read_operations": physical_ops_total,
                "remote_command_count": remote_cmds_total,
                "cache_reuse_count": cache_reuse_count,
                "bytes_read": measured_bytes_total,
                "latency_ms": elapsed_ms,
                "samples": len(all_records),
                "physical_reads": physical_ops_total,
                "reused_reads": cache_reuse_count,
            },
            "complete": complete,
            "_receipt_by_evidence_id": rec_receipt_by_id,
            "_tx_measured_bytes_read": tx_measured_bytes_total,
            "_tx_physical_read_operations": tx_measured_ops_total,
            "_issued_receipt_ids": [getattr(rc, "receipt_id", None) for rc in issued_receipts if getattr(rc, "receipt_id", None)],
            "_tx_rejection_reason": tx_rejection_reason,
            "_verified_tx_identity": verified_tx_identity,
        }, all_records

    def collect_for_recipe(
        self,
        recipe: Any,
        pid: Optional[int],
        companion_elf: Optional[str] = None,
        target_assessment: Optional[Any] = None,
        classification: Optional[Any] = None,
        session_id: Optional[str] = None,
        epoch_id: Optional[int] = None,
    ) -> Tuple[Dict[str, Any], List[RuntimeEvidenceRecord]]:
        """Dispatches live runtime collection tailored to the recipe specification.
        Returns (normalized_observation_dict, collected_evidence_records).
        """
        recipe_id = getattr(recipe, "recipe_id", str(recipe))
        domain = getattr(recipe, "domain", "")
        all_records: List[RuntimeEvidenceRecord] = []
        observation_data: Dict[str, Any] = {
            "recipe_id": recipe_id,
            "pid": pid,
            "companion_elf": companion_elf,
        }

        # Guard: No target PID or offline/fixture mode
        if pid is None or pid <= 0:
            rec = RuntimeEvidenceRecord(
                evidence_id=f"ev_{uuid.uuid4().hex[:12]}",
                collection_method="offline_assessment",
                target_pid=pid,
                observed_value=None,
                collection_status=COLLECTION_STATUS_UNAVAILABLE,
                limitations=["No live target PID specified (offline or fixture mode)"],
                provenance_class=PROVENANCE_HISTORICAL_RECORD if companion_elf else PROVENANCE_SYNTHETIC_FIXTURE,
            )
            all_records.append(rec)
            observation_data["prerequisites_missing"] = True
            observation_data["missing_prerequisites"] = ["LIVE_TARGET_PID"]
            return observation_data, all_records

        # Guard: Check observation budget exhaustion (bypassed when observations are already pre-collected in memory!)
        if self.budget_tracker and not self.budget_tracker.can_continue() and not self.has_precollected_data(recipe, pid, companion_elf):
            rec = RuntimeEvidenceRecord(
                evidence_id=f"ev_{uuid.uuid4().hex[:12]}",
                collection_method="budget_guard",
                target_pid=pid,
                observed_value=None,
                collection_status="BUDGET_EXHAUSTED",
                limitations=[f"Budget exhausted before collecting {recipe_id}: {self.budget_tracker.exhaustion_reason}"],
                provenance_class=PROVENANCE_HISTORICAL_RECORD if companion_elf else PROVENANCE_SYNTHETIC_FIXTURE,
            )
            all_records.append(rec)
            observation_data["budget_exhausted"] = True
            observation_data["exhaustion_reason"] = self.budget_tracker.exhaustion_reason
            return observation_data, all_records

        # Check target capability
        caps = getattr(target_assessment, "capabilities", []) if target_assessment else []
        limits = getattr(target_assessment, "limitations", []) if target_assessment else []

        dwarf_syms = self._discover_dwarf_symbols(companion_elf)
        # IMP-018: collectors are registered per observation kind; the recipe declares the kinds it needs
        # (DiagnosticRecipe.observations).  A collector that returns a result ends the collection.
        ctx = {
            "recipe": recipe, "recipe_id": recipe_id, "domain": domain, "pid": pid, "companion_elf": companion_elf,
            "target_assessment": target_assessment, "classification": classification, "session_id": session_id,
            "epoch_id": epoch_id, "caps": caps, "limits": limits, "dwarf_syms": dwarf_syms,
            "observation_data": observation_data, "all_records": all_records,
        }
        for kind in declared_observations(recipe):
            collector = OBSERVATION_COLLECTORS.get(kind)
            if collector is None:
                if kind != "process_info":
                    observation_data.setdefault("unavailable_observations", []).append(kind)
                continue
            try:
                res = collector(self, ctx)
            except Exception as col_exc:  # noqa: BLE001
                err_msg = f"Observation collector '{kind}' failed: {type(col_exc).__name__}: {col_exc}"
                all_records.append(RuntimeEvidenceRecord(
                    evidence_id=f"ev_{uuid.uuid4().hex[:12]}",
                    collection_method=f"collector:{kind}",
                    target_pid=pid,
                    observed_value=None,
                    collection_scope=kind.upper(),
                    collection_status=COLLECTION_STATUS_FAILED,
                    limitations=[err_msg],
                    provenance_class=PROVENANCE_LIVE_RUNTIME_CAPTURE,
                ))
                observation_data.setdefault("collection_errors", []).append(err_msg)
                observation_data.setdefault("unavailable_observations", []).append(kind)
                res = None
            if res is not None:
                return res

        # Generic fallback
        p_info, p_recs = self.collect_process_info(pid)
        all_records.extend(p_recs)
        observation_data.update(p_info)
        return observation_data, all_records

    def _obs_memory_integrity(self, ctx: Dict[str, Any]) -> Optional[Tuple[Dict[str, Any], List[RuntimeEvidenceRecord]]]:
        """Collector of observation kind ``memory_integrity`` (returns the final result to stop collection, else None)."""
        recipe = ctx["recipe"]
        recipe_id = ctx["recipe_id"]
        domain = ctx["domain"]
        pid = ctx["pid"]
        companion_elf = ctx["companion_elf"]
        classification = ctx["classification"]
        session_id = ctx["session_id"]
        dwarf_syms = ctx["dwarf_syms"]
        observation_data = ctx["observation_data"]
        all_records = ctx["all_records"]
        maps, m_recs = self.collect_memory_maps(pid)
        all_records.extend(m_recs)
        observation_data["memory_regions_count"] = len(maps)

        # Discover candidate pointer expressions
        extracted_vars: List[str] = []
        if classification and hasattr(classification, "extracted_entities"):
            extracted_vars.extend(classification.extracted_entities.get("variables", []))
            extracted_vars.extend(classification.extracted_entities.get("pointers", []))

        # Prioritize extracted entities from user problem description, then discovered DWARF pointers
        candidates: List[str] = []
        for ev in extracted_vars:
            if ev not in candidates:
                candidates.append(ev)
        for dp in dwarf_syms.get("pointers", []):
            if dp not in candidates:
                candidates.append(dp)

        observed_addr = None
        ptr_name = None
        if companion_elf and os.path.exists(companion_elf):
            for cand in candidates:
                val_item, v_recs = self.evaluate_dwarf_expression(pid, companion_elf, cand)
                all_records.extend(v_recs)
                if val_item.get("status") == "OBSERVED":
                    ptr_val = val_item.get("value")
                    if isinstance(ptr_val, dict):
                        # a struct: only its members whose DWARF type is a pointer hold an address
                        for k in list(ptr_val)[:16]:
                            sub_item, s_recs = self.evaluate_dwarf_expression(pid, companion_elf, f"{cand}.{k}")
                            all_records.extend(s_recs)
                            sub_addr = self._pointer_value(companion_elf, sub_item)
                            if sub_addr is not None:
                                observed_addr, ptr_name = sub_addr, f"{cand}.{k}"
                                break
                    else:
                        # the value of a non-pointer (an integer counter, a flag) is not an address
                        observed_addr = self._pointer_value(companion_elf, val_item)
                        if observed_addr is not None:
                            ptr_name = cand
                    if observed_addr is not None:
                        break

        # Check magic/corruption in struct if found
        # A magic / canary value is corruption only against an expected value.  A poison-looking constant
        # (0xDEADBEEF ...) is very often the program's VALID magic, so a value alone is a neutral note.  The
        # expected value available without a specification is the same field in sibling array elements: when
        # >= 3 siblings agree and one element alone differs, that element's field was overwritten.
        magic_corrupted = False
        if companion_elf and os.path.exists(companion_elf):
            sib = self._check_magic_siblings(pid, companion_elf, dwarf_syms.get("magic_sibling_arrays", []),
                                             all_records)
            if sib is not None:
                magic_corrupted = True
                observation_data["chunk_state"] = "CORRUPTED"
                observation_data["magic_corrupted"] = True
                observation_data["observed_magic"] = sib["observed"]
                observation_data["expected_magic"] = sib["expected"]
                observation_data["magic_expected_from"] = sib["expected_from"]
                # IMP-009: still a hint (the rules cap it at probable); damage is proven by the heap checks
                observation_data["corruption_hint_source"] = "sibling_magic_disagreement"
                observation_data["corruption_hint_variable"] = sib["variable"]
            notes: Dict[str, str] = {}
            for mc in dwarf_syms.get("magic_canaries", [])[:8]:
                v_magic, m_recs = self.evaluate_dwarf_expression(pid, companion_elf, mc)
                all_records.extend(m_recs)
                if v_magic.get("status") == "OBSERVED":
                    m_int = _as_int(v_magic.get("value"))
                    if m_int is not None:
                        notes[mc] = f"0x{m_int:x}"
            if notes:
                # neutral: without an expected value nothing is compared - evidence neither way
                observation_data["magic_values_observed"] = notes
                observation_data["magic_values_not_judged"] = (
                    "no expected value (a specification or disagreeing siblings): magic values are not compared")

        # If an address was observed, check its VMA mapping & probe memory
        if observed_addr is not None:
            # IMP-018: a NULL pointer VALUE is an observed fact; a dereference is not observable from outside
            # (no fault is caught), so a NULL value is never reported as "dereferenced" - with or without a
            # crash symptom.  Other evidence (a corrupted magic) still counts on its own.
            if observed_addr == 0 and not magic_corrupted:
                observation_data["pointer_name"] = ptr_name
                observation_data["pointer_value"] = "0x0"
                observation_data["is_mapped"] = True
                observation_data["is_null_allowed"] = True
                observation_data["vma_permissions"] = "r--p"
                observation_data["violation_type"] = "NONE"
                observation_data["is_healthy"] = True
            else:
                observation_data["faulting_address"] = f"0x{observed_addr:x}"
                observation_data["address"] = observed_addr
                observation_data["target_address"] = observed_addr
                # a pointer value read from memory, not an observed free() argument (no allocation tracing)
                observation_data["free_call_observed"] = False
                observation_data["pointer_name"] = ptr_name
                observation_data["pointer_value"] = f"0x{observed_addr:x}"

                # NULL page: record the observed pointer value only (IMP-018: not a dereference)
                if observed_addr == 0:
                    observation_data["null_pointer_value"] = True
                elif 0 < observed_addr <= 4096:
                    # A pointer VALUE inside the NULL page is observed; whether anything dereferenced it is not
                    # observable from outside (no fault is caught).  Say so explicitly: the rule must not read
                    # a missing key as "dereferenced".
                    observation_data["dereference_attempted"] = False
                    observation_data["is_mapped"] = False
                    observation_data["vma_permissions"] = "---p"
                    observation_data["violation_type"] = "NULL_PAGE_POINTER_VALUE"
                else:
                    # Check in maps
                    matching_map = None
                    for m in maps:
                        def _parse_m_addr(v):
                            if isinstance(v, int):
                                return v
                            if isinstance(v, str):
                                try:
                                    return int(v, 16) if v.startswith("0x") else int(v)
                                except Exception:
                                    return 0
                            return 0
                        m_start = m.get("start_int")
                        if m_start is None:
                            m_start = _parse_m_addr(m.get("start", 0))
                        m_end = m.get("end_int")
                        if m_end is None:
                            m_end = _parse_m_addr(m.get("end", 0))
                        if m_start <= observed_addr < m_end:
                            matching_map = m
                            break
                    if matching_map:
                        observation_data["is_mapped"] = True
                        observation_data["vma_permissions"] = matching_map.get("permissions", "r--p")
                    else:
                        observation_data["is_mapped"] = False
                        observation_data["vma_permissions"] = "---p"

                # Probe reading 16 bytes at observed address
                if observed_addr > 4096 and observation_data.get("is_mapped"):
                    raw_b, _, read_err, r_recs = self.read_memory_range(pid, observed_addr, 16)
                    all_records.extend(r_recs)
                    if read_err:
                        observation_data["read_error"] = read_err
                    if raw_b:
                        # Check poison bytes
                        if b"\xba\xad\xba\xad" in raw_b or b"\xde\xad\xbe\xef" in raw_b:
                            observation_data["poison_pattern"] = raw_b.hex()
                            observation_data["chunk_state"] = "FREED"

        # In case no candidate pointer was found, record limitation
        if observed_addr is None and not observation_data.get("faulting_address"):
            lims = ["No candidate pointer address identified from DWARF symbols or classification"]
            if recipe_id in ("RECIPE_DOUBLE_FREE", "RECIPE_INVALID_FREE", "RECIPE_USE_AFTER_FREE", "RECIPE_OBJECT_LIFETIME_ANOMALIES"):
                lims.append("Target process lacks dynamic allocation event tracer / hook; lifecycle events unavailable at runtime")
                observation_data["lifecycle_tracing_unavailable"] = True
                observation_data["missing_capability"] = "DYNAMIC_EVENT_TRACING"
            rec_lim = RuntimeEvidenceRecord(
                evidence_id=f"ev_{uuid.uuid4().hex[:12]}",
                collection_method="dwarf_pointer_search",
                target_pid=pid,
                observed_value=None,
                collection_status=COLLECTION_STATUS_PARTIAL,
                limitations=lims,
                provenance_class=PROVENANCE_LIVE_RUNTIME_CAPTURE,
            )
            all_records.append(rec_lim)

        if _recipe_attr(recipe, "integrity_investigation_rule") and self.memory_observation is not None:
            # IMP-009: heap metadata integrity (+ global adjacency, stack margins) of a diagnose run
            from .memory_integrity import attach_integrity_observation
            attach_integrity_observation(self, recipe, pid, companion_elf, classification, session_id,
                                         observation_data, all_records)

        return observation_data, all_records
        return None

    def _obs_memory_growth(self, ctx: Dict[str, Any]) -> Optional[Tuple[Dict[str, Any], List[RuntimeEvidenceRecord]]]:
        """Collector of observation kind ``memory_growth`` (returns the final result to stop collection, else None)."""
        recipe = ctx["recipe"]
        recipe_id = ctx["recipe_id"]
        domain = ctx["domain"]
        pid = ctx["pid"]
        companion_elf = ctx["companion_elf"]
        classification = ctx["classification"]
        session_id = ctx["session_id"]
        epoch_id = ctx["epoch_id"]
        dwarf_syms = ctx["dwarf_syms"]
        observation_data = ctx["observation_data"]
        all_records = ctx["all_records"]
        target_key, ident, id_err = self.get_target_identity_key(pid)
        if not target_key:
            rec_id = RuntimeEvidenceRecord(
                evidence_id=f"ev_{uuid.uuid4().hex[:12]}",
                collection_method="identity_verification",
                target_pid=pid,
                observed_value=None,
                collection_status="IDENTITY_UNAVAILABLE",
                limitations=[id_err or "Mandatory identity fields unavailable"],
                provenance_class=PROVENANCE_LIVE_RUNTIME_CAPTURE,
            )
            all_records.append(rec_id)
            observation_data.update({
                "identity_status": "IDENTITY_UNAVAILABLE",
                "identity_error": id_err,
                "epoch_count": 0,
                "samples_count": 0,
                "rss_history_kb": [],
                "heap_series_kb": [],
            })
            return observation_data, all_records

        info, p_recs = self.collect_process_info(pid)
        all_records.extend(p_recs)
        curr_rss = info.get("rss_kb")  # Can be None if UNAVAILABLE

        # Scoped history key prevents cross-process, cross-session, cross-boot contamination
        scoped_key = f"{session_id or 'default'}::{target_key}"
        if scoped_key not in self._historical_samples:
            self._historical_samples[scoped_key] = {
                "session_id": session_id or "default",
                "target_key": target_key,
                "identity": ident,
                "samples": [],
                "last_epoch_id": 0,
                "last_monotonic_ns": 0,
                "has_temporal_regression": False,
                "has_out_of_order_epochs": False,
                "insufficient_temporal_separation": False,
                "counter_reset_detected": False,
                "counter_source_changed": False,
            }
        hist_state = self._historical_samples[scoped_key]

        now_mono_ns = time.monotonic_ns()
        now_wall = time.time()
        last_mono_ns = hist_state["last_monotonic_ns"]
        MIN_EPOCH_SEPARATION_NS = 50_000_000  # 50ms minimum temporal separation

        # Clock regression check
        if last_mono_ns > 0 and now_mono_ns < last_mono_ns:
            hist_state["has_temporal_regression"] = True

        # Observation Epoch handling:
        if epoch_id is not None:
            eff_epoch_id = int(epoch_id)
            # Check for out-of-order epoch IDs
            if hist_state["samples"] and eff_epoch_id < hist_state["last_epoch_id"]:
                hist_state["has_out_of_order_epochs"] = True
            # Check for insufficient temporal separation if caller supplies advancing epoch_id
            elif hist_state["samples"] and eff_epoch_id > hist_state["last_epoch_id"]:
                elapsed_ns = now_mono_ns - hist_state["last_monotonic_ns"]
                if elapsed_ns < MIN_EPOCH_SEPARATION_NS:
                    hist_state["insufficient_temporal_separation"] = True
        else:
            if not hist_state["samples"]:
                eff_epoch_id = 1
            elif now_mono_ns - last_mono_ns >= MIN_EPOCH_SEPARATION_NS:
                eff_epoch_id = hist_state["last_epoch_id"] + 1
            else:
                eff_epoch_id = max(1, hist_state["last_epoch_id"])

        # Find or create sample for this epoch (same-epoch deduplication)
        epoch_sample = next((s for s in hist_state["samples"] if s["epoch_id"] == eff_epoch_id), None)
        if epoch_sample is None:
            epoch_sample = {
                "epoch_id": eff_epoch_id,
                "monotonic_ns": now_mono_ns,
                "wall_time": now_wall,
                "rss_kb": curr_rss,
                "heap_kb": None,
                "heap_vma_bytes": None,
                "alloc_count": None,
                "alloc_counter_symbol": None,  # tracks which symbol sourced alloc_count this epoch
                "free_count": None,
                "free_counter_symbol": None,  # tracks which symbol sourced free_count this epoch
                "container_sizes": {},
                "insufficient_temporal_separation": hist_state.get("insufficient_temporal_separation", False),
            }
            hist_state["samples"].append(epoch_sample)
            hist_state["last_epoch_id"] = max(eff_epoch_id, hist_state["last_epoch_id"])
            hist_state["last_monotonic_ns"] = now_mono_ns
        else:
            # Same-epoch deduplication: reuse observation point without advancing epoch or rewriting timestamps
            if curr_rss is not None:
                epoch_sample["rss_kb"] = curr_rss

        # Inspect heap VMA mapping size if memory maps available
        maps, m_recs = self.collect_memory_maps(pid)
        all_records.extend(m_recs)
        heap_vma = next((m for m in maps if m.get("pathname") == "[heap]" or m.get("category") == "heap"), None)
        if heap_vma:
            h_size = heap_vma.get("size", 0)
            epoch_sample["heap_vma_bytes"] = h_size
            epoch_sample["heap_kb"] = h_size // 1024
            observation_data["heap_vma_bytes"] = h_size
            observation_data["heap_kb"] = h_size // 1024

        # Check containers from DWARF symbols
        if companion_elf and os.path.exists(companion_elf):
            for c_cand in dwarf_syms.get("containers", []):
                pool_val, pool_recs = self.evaluate_dwarf_expression(pid, companion_elf, c_cand)
                all_records.extend(pool_recs)
                if pool_val.get("status") == "OBSERVED":
                    v = pool_val.get("value")
                    # Only a decoded standard container (the decoder marks it with "container") has an element
                    # count.  A plain struct's member that happens to be called "size" is not one (a pool's block
                    # size of 4096 used to be read as 4096 retained objects).
                    if not (isinstance(v, dict) and v.get("container")):
                        continue
                    leak_count = v.get("size") if v.get("size") is not None else len(v.get("elements", []))
                    if not isinstance(leak_count, int):
                        continue
                    epoch_sample["container_sizes"][c_cand] = leak_count
                    observation_data["active_chunk_count"] = leak_count
                    observation_data["retained_objects_count"] = leak_count
                    observation_data["container_size"] = leak_count
                    observation_data["container_name"] = c_cand
                    if leak_count > 0:
                        break
            # IMP-018: structure-based containers (pointer + integer count) when no named container was found
            if not observation_data.get("container_size"):
                for c_cand in dwarf_syms.get("container_counts", []):
                    cnt_val, cnt_recs = self.evaluate_dwarf_expression(pid, companion_elf, c_cand)
                    all_records.extend(cnt_recs)
                    v = cnt_val.get("value") if cnt_val.get("status") == "OBSERVED" else None
                    try:
                        v = int(v, 0) if isinstance(v, str) else v
                    except ValueError:
                        v = None
                    if isinstance(v, int) and not isinstance(v, bool) and v > 0:
                        epoch_sample["container_sizes"][c_cand] = v
                        observation_data["container_size"] = v
                        observation_data["container_name"] = c_cand
                        observation_data["container_selected_by"] = "structure"
                        break
            # The census over the window: a size alone is not accumulation, its change across epochs may be.
            c_sel = observation_data.get("container_name")
            if c_sel:
                c_series = [s["container_sizes"][c_sel] for s in hist_state["samples"]
                            if c_sel in (s.get("container_sizes") or {})]
                observation_data["container_size_series"] = c_series
                if len(c_series) >= 2:
                    observation_data["container_size_delta"] = c_series[-1] - c_series[0]

            # Allocation / free counters: only a demonstrated PAIR (integer, one scope, same stem) is read, both
            # in the same epoch, so that the two numbers describe the same thing (+ counter reset detection).
            for a_cand, f_cand in dwarf_syms.get("alloc_free_pairs", []):
                alloc_v, a_recs = self.evaluate_dwarf_expression(pid, companion_elf, a_cand)
                all_records.extend(a_recs)
                free_v, f_recs = self.evaluate_dwarf_expression(pid, companion_elf, f_cand)
                all_records.extend(f_recs)
                a_val = _as_int(alloc_v.get("value")) if alloc_v.get("status") == "OBSERVED" else None
                f_val = _as_int(free_v.get("value")) if free_v.get("status") == "OBSERVED" else None
                if a_val is None or f_val is None:
                    continue
                for key, val, sym in (("alloc", a_val, a_cand), ("free", f_val, f_cand)):
                    prev = [s[f"{key}_count"] for s in hist_state["samples"]
                            if s["epoch_id"] < eff_epoch_id and s.get(f"{key}_count") is not None]
                    if prev and val < prev[-1]:
                        hist_state["counter_reset_detected"] = True
                    prev_syms = [s.get(f"{key}_counter_symbol") for s in hist_state["samples"]
                                 if s["epoch_id"] < eff_epoch_id and s.get(f"{key}_counter_symbol") is not None]
                    if prev_syms and prev_syms[-1] != sym:
                        # Detect counter source change across epochs
                        hist_state["counter_source_changed"] = True
                        hist_state["counter_reset_detected"] = True
                    epoch_sample[f"{key}_count"] = val
                    epoch_sample[f"{key}_counter_symbol"] = sym
                    observation_data[f"{key}_count"] = val
                    observation_data[f"{key}_counter_name"] = sym
                break

        # Build MemorySample and update ObservationWindow
        obs_win = ObservationWindow(target_pid=pid, target_identity=target_key)
        if hist_state["has_temporal_regression"]:
            observation_data["has_temporal_regression"] = True
            observation_data["clock_regression_detected"] = True
        if hist_state.get("has_out_of_order_epochs"):
            observation_data["out_of_order_epoch_detected"] = True
        if hist_state.get("insufficient_temporal_separation"):
            observation_data["insufficient_temporal_separation"] = True

        for s_item in hist_state["samples"]:
            ms = MemorySample(
                epoch_id=s_item["epoch_id"],
                monotonic_timestamp=s_item["monotonic_ns"] / 1e9,
                wall_clock_timestamp=s_item["wall_time"],
                rss_kb=s_item["rss_kb"],
                heap_vma_kb=s_item["heap_kb"],
                container_sizes=dict(s_item.get("container_sizes", {})),
                alloc_counter=s_item.get("alloc_count"),
                free_counter=s_item.get("free_count"),
                rss_metric_status="OBSERVED_VALUE" if s_item["rss_kb"] is not None else "UNAVAILABLE",
                insufficient_temporal_separation=s_item.get("insufficient_temporal_separation", False),
                collection_status="SUCCESS" if s_item["rss_kb"] is not None else "PARTIAL",
            )
            obs_win.record_sample(ms)

        if hist_state["has_temporal_regression"]:
            obs_win.limitations.append("Monotonic clock regression detected in observation history")
        if hist_state.get("has_out_of_order_epochs"):
            obs_win.limitations.append("Out-of-order epoch sequence detected in observation history")
        if hist_state.get("insufficient_temporal_separation"):
            obs_win.limitations.append("Insufficient temporal separation (<50ms) between observation epochs")

        rss_valid_series = [s["rss_kb"] for s in hist_state["samples"] if s.get("rss_kb") is not None]
        heap_valid_series = [s["heap_kb"] for s in hist_state["samples"] if s.get("heap_kb") is not None]

        start_rss = rss_valid_series[0] if rss_valid_series else curr_rss
        growth_pct = 0.0
        if len(rss_valid_series) > 1 and start_rss and curr_rss is not None:
            growth_pct = ((curr_rss - start_rss) / max(start_rss, 1)) * 100.0

        # Compute alloc / free counter temporal deltas
        alloc_valid_series = [s["alloc_count"] for s in hist_state["samples"] if s.get("alloc_count") is not None]
        free_valid_series = [s["free_count"] for s in hist_state["samples"] if s.get("free_count") is not None]
        if len(alloc_valid_series) >= 2 and len(free_valid_series) >= 2:
            # Skip temporal delta when counter source changed across epochs (invalid comparison)
            if hist_state.get("counter_source_changed", False):
                observation_data["alloc_delta"] = None
                observation_data["free_delta"] = None
                observation_data["counter_source_changed"] = True
            else:
                alloc_delta = alloc_valid_series[-1] - alloc_valid_series[0]
                free_delta = free_valid_series[-1] - free_valid_series[0]
                observation_data["alloc_delta"] = alloc_delta
                observation_data["free_delta"] = free_delta
                if free_delta > 0:
                    observation_data["temporal_imbalance_ratio"] = alloc_delta / free_delta
                elif alloc_delta > 0:
                    observation_data["temporal_imbalance_ratio"] = float("inf")

        observation_data.update({
            "target_identity_key": target_key,
            "current_rss_kb": curr_rss,
            "start_rss_kb": start_rss,
            "growth_rate_pct": growth_pct,
            "samples_count": len(hist_state["samples"]),
            "epoch_count": len(hist_state["samples"]),
            "rss_history_kb": rss_valid_series,
            "heap_series_kb": heap_valid_series,
            "observation_window": obs_win,
            "counter_reset_detected": hist_state["counter_reset_detected"],
            "counter_source_changed": hist_state.get("counter_source_changed", False),
        })
        if len(heap_valid_series) >= 2:
            observation_data["heap_growth_bytes"] = (heap_valid_series[-1] - heap_valid_series[0]) * 1024

        if self.memory_observation is not None:
            # IMP-008: >= 3 spaced observations in this run; heap walks + growth attribution when the trend or
            # the run asks for them (shared by the memory recipes of the session).
            from .leak_attribution import attach_memory_observation
            attach_memory_observation(self, recipe, pid, companion_elf, classification, session_id,
                                      observation_data, all_records, target_key=target_key)

        return observation_data, all_records
        return None

    def _obs_runtime_state(self, ctx: Dict[str, Any]) -> Optional[Tuple[Dict[str, Any], List[RuntimeEvidenceRecord]]]:
        """Collector of observation kind ``runtime_state`` (returns the final result to stop collection, else None)."""
        recipe_id = ctx["recipe_id"]
        domain = ctx["domain"]
        pid = ctx["pid"]
        companion_elf = ctx["companion_elf"]
        classification = ctx["classification"]
        dwarf_syms = ctx["dwarf_syms"]
        observation_data = ctx["observation_data"]
        all_records = ctx["all_records"]
        exprs: List[str] = []
        if classification and hasattr(classification, "extracted_entities"):
            exprs.extend(classification.extracted_entities.get("variables", []))
        for sv in dwarf_syms.get("state_vars", []):
            if sv not in exprs:
                exprs.append(sv)

        observed_vals: Dict[str, Any] = {}
        value_kinds: Dict[str, str] = {}
        if companion_elf and os.path.exists(companion_elf):
            for ex in exprs:
                v_res, v_recs = self.evaluate_dwarf_expression(pid, companion_elf, ex)
                all_records.extend(v_recs)
                if v_res.get("status") == "OBSERVED":
                    observed_vals[ex] = v_res.get("value")
                    value_kinds[ex] = self._value_type_kind(companion_elf, v_res)

        observation_data["observed_values"] = observed_vals

        # Check primary variable.  The same type check applies to a name the user gave (symptom text /
        # related_objects) as to a discovered one: only an integer or enum value is a state value.
        main_var = None
        if exprs:
            for candidate_var in exprs:
                if candidate_var in observed_vals and value_kinds.get(candidate_var) in ("integer", "enum"):
                    main_var = candidate_var
                    break

        if main_var:
            val = observed_vals[main_var]
            observation_data["variable_name"] = main_var
            observation_data["variable_type_kind"] = value_kinds.get(main_var)
            observation_data["observed_value"] = val
            observation_data["value"] = val
            # IMP-018: a value is only an observation.  A transition violation needs an observed transition
            # and a state specification; "value >= 100" was neither, so it no longer counts as one.
            # The observed value is the current state; with a caller-supplied specification (allowed_states) the
            # rule compares the two - an observed value against a declared contract.
            try:
                observation_data["current_state"] = int(val, 16) if isinstance(val, str) and val.startswith("0x") else int(val)
            except (TypeError, ValueError):
                pass

        # Inspect related fields for consistency (capacity vs length).  Pairs come from discovery: integer fields
        # of one struct (or globals sharing a stem) whose roles are capacity and length - never a cross product
        # of names.  A violation must hold over two identical reads (a pair caught mid-update is not evidence),
        # and it is recorded for the capacity/length rule only: it is not generic "positive evidence" that any
        # other recipe of this collector would inherit.
        if companion_elf and os.path.exists(companion_elf):
            for cap_name, len_name in dwarf_syms.get("capacity_length_pairs", [])[:16]:
                reads: List[Tuple[int, int]] = []
                for _ in range(2):
                    cap_v, c_recs = self.evaluate_dwarf_expression(pid, companion_elf, cap_name)
                    len_v, l_recs = self.evaluate_dwarf_expression(pid, companion_elf, len_name)
                    all_records.extend(c_recs)
                    all_records.extend(l_recs)
                    cap = _as_int(cap_v.get("value")) if cap_v.get("status") == "OBSERVED" else None
                    b_len = _as_int(len_v.get("value")) if len_v.get("status") == "OBSERVED" else None
                    if cap is None or b_len is None:
                        break
                    reads.append((cap, b_len))
                    if b_len <= cap:
                        break           # the invariant holds on this read: nothing to confirm
                if not reads:
                    continue
                cap, b_len = reads[-1]
                if b_len > cap and not (len(reads) == 2 and reads[0] == reads[1]):
                    observation_data["capacity_length_unstable"] = [cap_name, len_name]
                    continue            # changed between the reads: caught mid-update, not a stable violation
                observation_data["capacity"] = cap
                observation_data["length"] = b_len
                observation_data["buffer_capacity"] = cap
                observation_data["buffer_length"] = b_len
                observation_data["capacity_length_pair"] = [cap_name, len_name]
                if b_len > cap:
                    observation_data["field_inconsistency"] = True
                    observation_data["field_inconsistency_facts"] = [
                        f"Length {b_len} ({len_name}) exceeds capacity {cap} ({cap_name}) on two consecutive reads"]
                    break

        return observation_data, all_records
        return None

    def _obs_threads_and_locks(self, ctx: Dict[str, Any]) -> Optional[Tuple[Dict[str, Any], List[RuntimeEvidenceRecord]]]:
        """Collector of observation kind ``threads_and_locks`` (returns the final result to stop collection, else None)."""
        recipe = ctx["recipe"]
        recipe_id = ctx["recipe_id"]
        domain = ctx["domain"]
        pid = ctx["pid"]
        companion_elf = ctx["companion_elf"]
        observation_data = ctx["observation_data"]
        all_records = ctx["all_records"]
        can_share_otl = (
            self.thread_series_cache is not None
            and "_inspect_locks" not in self.__dict__
            and type(self)._inspect_locks is RuntimeEvidenceProvider._inspect_locks
            and "inspect_thread_callstacks_and_locks" not in getattr(self.watch_manager, "__dict__", {})
            and "get_threads" not in getattr(self.adapter, "__dict__", {})
        )
        otl_key = (int(pid), str(companion_elf or ""))
        cached_otl = self._threads_and_locks_cache.get(otl_key) if can_share_otl else None
        pre_insps = self._lock_inspections_cache.get(otl_key) if (can_share_otl and cached_otl is None) else None

        if cached_otl is not None:
            threads = list(cached_otl[0])
            observation_data["threads"] = threads
            observation_data["thread_count"] = len(threads)
        elif pre_insps and len(pre_insps) >= 2 and int(pid) in self._process_info_cache:
            threads = list(self._process_info_cache[int(pid)][1].get("threads") or [])
            observation_data["threads"] = threads
            observation_data["thread_count"] = len(threads)
        else:
            try:
                threads = self.adapter.get_threads(pid)
                observation_data["threads"] = threads
                observation_data["thread_count"] = len(threads)
            except Exception:
                threads = []

        # Inspect thread callstacks and mutex locks using watch_manager
        try:
            transient_unresolved: List[List[Tuple[int, str]]] = []
            if cached_otl is not None:
                callstacks_info = cached_otl[1]
                transient_unresolved = list(cached_otl[4])
            elif pre_insps and len(pre_insps) >= 2 and not unresolved_lock_waits(pre_insps[0][1]):
                callstacks_info = pre_insps[0][1]
            else:
                callstacks_info = self._inspect_locks(pid, companion_elf)
                if isinstance(callstacks_info, dict) and not callstacks_info.get("deadlock_detected"):
                    for gap in UNRESOLVED_WAIT_REREAD_GAPS_S:
                        pending = unresolved_lock_waits(callstacks_info)
                        if not pending:
                            break
                        transient_unresolved.append(pending)
                        time.sleep(gap)
                        try:
                            again = self._inspect_locks(pid, companion_elf)
                        except Exception:  # noqa: BLE001 - a failed re-read settles nothing: keep the last inspection
                            break
                        if not isinstance(again, dict) or again.get("error") or again.get("success") is False:
                            break
                        callstacks_info = again
                        if again.get("deadlock_detected"):
                            break   # a cycle goes through the persistence re-observation below like any first read
                if transient_unresolved and not unresolved_lock_waits(callstacks_info):
                    observation_data["transient_unresolved_lock_waits"] = [
                        [{"tid": t, "lock_address": a} for t, a in p] for p in transient_unresolved]
            lock_series = LockObservationSeries()   # IMP-010: every successful inspection feeds a WaitForGraph
            lock_series.add_sample(1, callstacks_info)
            rec = RuntimeEvidenceRecord(
                evidence_id=f"ev_{uuid.uuid4().hex[:12]}",
                collection_method="watch_manager.inspect_thread_callstacks_and_locks",
                target_pid=pid,
                observed_value={
                    "deadlock_detected": callstacks_info.get("deadlock_detected", False),
                    "threads_analyzed": len(callstacks_info.get("threads", [])),
                },
                collection_scope="THREAD_LOCK_GRAPH",
                collection_status=COLLECTION_STATUS_SUCCESS,
                provenance_class=PROVENANCE_LIVE_RUNTIME_CAPTURE,
                raw_details=callstacks_info,
            )
            all_records.append(rec)

            observation_data["callstacks_info"] = callstacks_info
            _lo_status = callstacks_info.get("lock_owner_status")
            if _lo_status and _lo_status != "SUPPORTED":
                # Owner words could not be decoded on this target: an empty wait-for graph is "not
                # interpretable", never "no deadlock" (consumed by the lock-dependent recipes).
                observation_data["lock_owner_status"] = _lo_status
                observation_data["lock_owner_status_reason"] = callstacks_info.get("lock_owner_status_reason") or ""
                observation_data["lock_owner_unsupported"] = True
            observation_data["deadlock_detected"] = callstacks_info.get("deadlock_detected", False)
            dl_cycles = callstacks_info.get("deadlock_cycles", [])
            dl_first = callstacks_info.get("deadlock_cycle") or (dl_cycles[0] if dl_cycles else [])
            observation_data["deadlock_cycles"] = dl_cycles
            observation_data["deadlock_cycle"] = dl_first
            observation_data["blocked_threads"] = callstacks_info.get("blocked_threads", [
                t for t in callstacks_info.get("threads", []) if t.get("waiting_on_lock")
            ])

            # Check if lock graph is incomplete (Scenario L)
            incomplete_graph = False
            for t in callstacks_info.get("threads", []):
                wol = t.get("waiting_on_lock")
                if wol and (not wol.get("held_by_tid") or wol.get("held_by_tid") <= 0):
                    incomplete_graph = True
                    break
            if incomplete_graph:
                observation_data["incomplete_lock_graph"] = True
                observation_data["insufficient_lock_info"] = True

            observation_data["cycle_persistent"] = False
            observation_data["is_persistent"] = False
            observation_data["observation_count"] = 1
            observation_data["historical_observations"] = 1

            if callstacks_info.get("deadlock_detected"):
                cycle = observation_data["deadlock_cycle"]
                first_cycle_tids = [
                    c.get("tid") or c.get("waiter_tid")
                    for c in cycle if isinstance(c, dict)
                ]
                first_cycle_edges = {
                    (
                        int(c.get("waiter_tid") or c.get("tid") or 0),
                        str(c.get("lock_address") or c.get("lock_name") or ""),
                        int(c.get("owner_tid") or 0),
                    )
                    for c in cycle if isinstance(c, dict)
                }
                observation_data["cycle_tids"] = first_cycle_tids

                # IMP-003: Re-observe after a short interval to verify whether the circular wait persists
                callstacks_info_2: Any = None
                second_error: Optional[str] = None
                if cached_otl is not None:
                    callstacks_info_2, second_error = cached_otl[2], cached_otl[3]
                elif pre_insps and len(pre_insps) >= 2 and (pre_insps[-1][0] - pre_insps[0][0]) >= 0.04:
                    callstacks_info_2 = pre_insps[-1][1]
                else:
                    reobserve_delay = float(recipe.thresholds_and_conditions.get("reobserve_interval_sec", 0.05))
                    if reobserve_delay > 0:
                        time.sleep(min(reobserve_delay, 0.25))
                    try:
                        callstacks_info_2 = self._inspect_locks(pid, companion_elf)
                    except Exception as e2:
                        second_error = f"{type(e2).__name__}: {e2}"
                if second_error is None:
                    if not isinstance(callstacks_info_2, dict):
                        second_error = f"unexpected result type {type(callstacks_info_2).__name__}"
                    elif callstacks_info_2.get("error") or callstacks_info_2.get("success") is False:
                        second_error = str(callstacks_info_2.get("error") or "inspection reported success=False")
                    elif (
                        callstacks_info_2.get("status") == "INCONCLUSIVE"
                        and not callstacks_info_2.get("deadlock_detected")
                    ):
                        second_error = "; ".join(str(x) for x in (callstacks_info_2.get("limitations") or [])[:3]) or "inspection INCONCLUSIVE"

                if second_error is not None:
                    # A failed re-read is neither an observation nor evidence that the cycle resolved.
                    all_records.append(RuntimeEvidenceRecord(
                        evidence_id=f"ev_{uuid.uuid4().hex[:12]}",
                        collection_method="watch_manager.inspect_thread_callstacks_and_locks",
                        target_pid=pid,
                        observed_value={"sample_index": 2},
                        collection_scope="THREAD_LOCK_GRAPH",
                        collection_status=COLLECTION_STATUS_FAILED,
                        limitations=[f"Deadlock persistence re-observation (sample 2) failed: {second_error}"],
                        provenance_class=PROVENANCE_LIVE_RUNTIME_CAPTURE,
                        raw_details=callstacks_info_2 if isinstance(callstacks_info_2, dict) else {},
                    ))
                    observation_data["reobservation_error"] = second_error
                    lock_series.add_failure(2, second_error)
                else:
                    lock_series.add_sample(2, callstacks_info_2)
                    rec_2 = RuntimeEvidenceRecord(
                        evidence_id=f"ev_{uuid.uuid4().hex[:12]}",
                        collection_method="watch_manager.inspect_thread_callstacks_and_locks",
                        target_pid=pid,
                        observed_value={
                            "deadlock_detected": callstacks_info_2.get("deadlock_detected", False),
                            "threads_analyzed": len(callstacks_info_2.get("threads", [])),
                            "sample_index": 2,
                        },
                        collection_scope="THREAD_LOCK_GRAPH",
                        collection_status=COLLECTION_STATUS_SUCCESS,
                        provenance_class=PROVENANCE_LIVE_RUNTIME_CAPTURE,
                        raw_details=callstacks_info_2,
                    )
                    all_records.append(rec_2)
                    observation_data["observation_count"] = 2
                    observation_data["historical_observations"] = 2

                    # Persistence is judged by the wait-for graph's multi-observation semantics over the
                    # successful samples (IMP-010); a different cycle is a different signature.
                    persistence = lock_series.persistence(frozenset(first_cycle_edges)) if first_cycle_edges else {
                        "persistent": False, "epochs": [], "state": "NOT_OBSERVED"}
                    observation_data["lock_graph_persistence"] = persistence
                    same_cycle_persisted = bool(first_cycle_edges and persistence["persistent"])
                    observation_data["cycle_persistent"] = same_cycle_persisted
                    observation_data["is_persistent"] = same_cycle_persisted
                    if not same_cycle_persisted and not callstacks_info_2.get("deadlock_detected"):
                        observation_data["transient_cycle_resolved"] = True
                if can_share_otl and cached_otl is None:
                    self._threads_and_locks_cache[otl_key] = (
                        threads, callstacks_info, callstacks_info_2, second_error, transient_unresolved
                    )
            else:
                if can_share_otl and cached_otl is None:
                    self._threads_and_locks_cache[otl_key] = (
                        threads, callstacks_info, None, None, transient_unresolved
                    )
                blocked = callstacks_info.get("blocked_threads", [])
                if blocked:
                    observation_data["blocked_threads"] = blocked
                    observation_data["deadlock_cycle"] = []
                    observation_data["deadlock_detected"] = False
                    if not incomplete_graph and not observation_data.get("lock_owner_unsupported"):
                        observation_data["contradicting_facts"] = ["Threads are blocked on mutex, but complete lock graph contains zero circular wait cycles."]
                        observation_data["negative_evidence_found"] = True
        except Exception as e:
            rec = RuntimeEvidenceRecord(
                evidence_id=f"ev_{uuid.uuid4().hex[:12]}",
                collection_method="watch_manager.inspect_thread_callstacks_and_locks",
                target_pid=pid,
                observed_value=None,
                collection_status=COLLECTION_STATUS_FAILED,
                limitations=[f"Failed to inspect thread callstacks and locks: {e}"],
                provenance_class=PROVENANCE_LIVE_RUNTIME_CAPTURE,
            )
            all_records.append(rec)
            observation_data["lock_inspection_error"] = str(e)

        if recipe_id in THREAD_SAMPLING_RECIPES:
            self._collect_thread_series(recipe, pid, companion_elf, observation_data, all_records)

        return observation_data, all_records
        return None




# ---------------------------------------------------------------------------------------------------------------
# IMP-018: observation collectors, registered per observation kind
# ---------------------------------------------------------------------------------------------------------------

ObservationCollector = Callable[["RuntimeEvidenceProvider", Dict[str, Any]],
                                Optional[Tuple[Dict[str, Any], List[RuntimeEvidenceRecord]]]]
OBSERVATION_COLLECTORS: Dict[str, ObservationCollector] = {}


def register_observation_collector(kind: str, collector: ObservationCollector) -> None:
    """Register the collector of one observation kind.  ``collector(provider, ctx)`` reads the target, adds to
    ``ctx["observation_data"]`` / ``ctx["all_records"]`` and returns None (continue with the next declared kind)
    or the final ``(observation_data, records)``.  ``ctx`` holds recipe, recipe_id, pid, companion_elf,
    target_assessment, classification, session_id, epoch_id, caps, limits, dwarf_syms."""
    OBSERVATION_COLLECTORS[kind] = collector


def _recipe_attr(recipe: Any, name: str) -> Any:
    """A declared attribute of ``recipe`` (a DiagnosticRecipe, or a recipe id looked up in the registry)."""
    if hasattr(recipe, name):
        return getattr(recipe, name)
    from .diagnostic_recipes import DiagnosticRecipeRegistry
    return getattr(DiagnosticRecipeRegistry.get_recipe(getattr(recipe, "recipe_id", str(recipe))), name, None)


def declared_observations(recipe: Any) -> List[str]:
    """The observation kinds a recipe declares; a recipe that declares none gets only process info."""
    kinds = list(getattr(recipe, "observations", None) or ())
    if not kinds:
        from .diagnostic_recipes import DiagnosticRecipeRegistry
        reg = DiagnosticRecipeRegistry.get_recipe(getattr(recipe, "recipe_id", str(recipe)))
        kinds = list(getattr(reg, "observations", None) or ())
    return kinds or ["process_info"]


register_observation_collector("memory_integrity", RuntimeEvidenceProvider._obs_memory_integrity)
register_observation_collector("memory_growth", RuntimeEvidenceProvider._obs_memory_growth)
register_observation_collector("runtime_state", RuntimeEvidenceProvider._obs_runtime_state)
register_observation_collector("threads_and_locks", RuntimeEvidenceProvider._obs_threads_and_locks)
