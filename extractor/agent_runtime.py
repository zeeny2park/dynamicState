"""AgentRuntime: Reference implementation of the Agent Runtime Protocol (Phase 5).

Acts as the high-level semantic bridge between a Coding Agent and the RuntimeController.
Strictly abstracts away raw GDB commands, memory addresses, and DWARF internals,
exposing only high-level semantic models (Objects, Fields, Candidates, Transitions, Evidence).
"""

from dataclasses import asdict
import os
import time
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from .agent_models import (
    AgentAction,
    AgentActionError,
    AgentActionResult,
    AgentEvidence,
    AgentExplorationResult,
    AgentField,
    AgentInvariantCandidate,
    AgentMutationCandidate,
    AgentObject,
    AgentStateContext,
    AgentTransition,
)
from .candidate_ranker import CandidateRanker
from .invariant_detector import InvariantDetector
from .runtime_controller import RuntimeController
from .snapshot import RuntimeSnapshot, StateTransition
from .state_corpus import StateCorpus
from .state_hash import compute_state_hash
from .transition_analyzer import TransitionAnalyzer
from .capture_plan import CaptureMode, CapturePlan, CapturePlanBuilder
from .capture_backend import (
    CaptureLatencyReport,
    CaptureSafetyPolicy,
    RuntimeCaptureBackend,
    get_default_capture_backend,
)
from .raw_snapshot import RawRuntimeSnapshot
from .semantic_state import SemanticState, OfflineSemanticEngine
from .state_lab import StateLaboratory, SnapshotMutator, compute_semantic_diff
from .impact_analyzer import ThreadImpactAnalyzer
from .state_replayer import StateReplayer
from .investigation import InvestigationManager
from .static_analyzer import StaticAnalysisProvider
from .watch_session import WatchSessionManager
from .expert_diagnostic_engine import ExpertDiagnosticEngine


class AgentRuntime:
    """Reference implementation of the Agent Runtime Protocol.

    Provides a clean, validated, semantic API for autonomous Coding Agents.
    All operations are strictly bound by runtime safety boundaries.
    """

    def __init__(self, controller: Optional[RuntimeController] = None, corpus_dir: str = "corpus", observation_mode: str = "LOW_IMPACT", allow_mutation: bool = False, trust_store: Optional[Any] = None, trust_store_path: Optional[str] = None, allow_non_durable_trust: bool = False):
        self.controller = controller
        self.corpus_dir = os.path.abspath(corpus_dir)
        self.corpus = StateCorpus(self.corpus_dir)
        self.ranker = CandidateRanker()
        self.analyzer = TransitionAnalyzer()
        self.invariant_detector = InvariantDetector()

        # In-memory caches for fast agent lookups
        self._cached_candidates: Dict[str, AgentMutationCandidate] = {}
        self._cached_checkpoints: Dict[str, Any] = {}
        self._cached_transitions: Dict[str, StateTransition] = {}
        self._recent_changed_fields: Set[str] = set()

        # Phase 5.1 Low-Impact Memory Snapshot support
        self.memory_snapshots: Dict[str, Any] = {}
        self.raw_snapshots_dir: str = os.path.join(self.corpus_dir, "memory_snapshots")
        # IMP-019: live mutation/state-changing operations are gated ONLY by allow_mutation, which is
        # fixed at construction. A request can never enable it, and observe(mode=...) cannot raise a
        # LOW_IMPACT runtime into CONSISTENT (stop-the-world) mode unless the operator started it so.
        self.allow_mutation: bool = bool(allow_mutation)
        self.observation_mode: str = "CONSISTENT" if (allow_mutation and observation_mode == "LOW_IMPACT") else observation_mode
        self._consistent_mode_permitted: bool = self.allow_mutation or self.observation_mode == "CONSISTENT"
        self._memory_capturer: Any = None
        self._offline_analyzer: Any = None

        # Architecture Evolution: Fast Runtime Snapshot + Offline State Laboratory
        self.state_lab: StateLaboratory = StateLaboratory()
        self._last_capture_latency_report: Optional[Dict[str, Any]] = None
        self._capture_backend: Optional[RuntimeCaptureBackend] = None

        # Evidence-first Investigation Workflow
        self.investigation_manager: InvestigationManager = InvestigationManager(corpus_dir=self.corpus_dir)

        # Phase 21 Persistent Watch Session Manager
        self.watch_session_manager: WatchSessionManager = WatchSessionManager(corpus_dir=self.corpus_dir)

        # P0-3 & Phase 1.2-B: Mandatory Durable TrustStore initialization with fail-closed permission enforcement
        from .capture_backend import DurableTrustStore, get_default_trust_store, set_default_trust_store
        from .trust_store import verify_trust_store_dir_permissions
        self.allow_non_durable_trust: bool = bool(allow_non_durable_trust)
        strict_perms = not self.allow_non_durable_trust
        if trust_store is not None:
            self.trust_store = trust_store
        elif trust_store_path:
            verify_trust_store_dir_permissions(os.path.dirname(os.path.abspath(trust_store_path)), strict=strict_perms)
            self.trust_store = DurableTrustStore(trust_store_path)
        else:
            env_ts_path = os.environ.get("DYNAMICSTATE_TRUST_STORE_PATH")
            if env_ts_path:
                verify_trust_store_dir_permissions(os.path.dirname(os.path.abspath(env_ts_path)), strict=strict_perms)
                self.trust_store = DurableTrustStore(env_ts_path)
            else:
                verify_trust_store_dir_permissions(self.corpus_dir, strict=strict_perms)
                self.trust_store = DurableTrustStore(os.path.join(self.corpus_dir, "trust_store.json"))
        if strict_perms and getattr(self.trust_store, "store_path", None):
            ts_path = os.path.abspath(str(self.trust_store.store_path))
            verify_trust_store_dir_permissions(os.path.dirname(ts_path), strict=True)
            if hasattr(self.trust_store, "_verify_path_security"):
                self.trust_store._verify_path_security(ts_path, operation="access")
        if not self.allow_non_durable_trust and not getattr(self.trust_store, "is_durable", bool(getattr(self.trust_store, "store_path", None))):
            raise RuntimeError(
                "AgentRuntime requires a file-backed durable TrustStore in production mode "
                "(pass allow_non_durable_trust=True only for explicit non-production testing)"
            )
        if getattr(self.trust_store, "is_durable", False) and get_default_trust_store() is None:
            set_default_trust_store(self.trust_store)

        # Phase 2.1 Adaptive Investigation & Expert Diagnostic Engine
        self.expert_diagnostic_engine: ExpertDiagnosticEngine = ExpertDiagnosticEngine(corpus_dir=self.corpus_dir)
        self.expert_diagnostic_engine.trust_store = self.trust_store

    # -------------------------------------------------------------------------
    # Protocol Action Dispatcher
    # -------------------------------------------------------------------------

    def dispatch_action(self, action_request: Union[Dict[str, Any], AgentAction]) -> AgentActionResult:
        """Central protocol entrypoint: dispatches an action request to the semantic API."""
        t0 = time.monotonic()
        if isinstance(action_request, dict):
            action_name = action_request.get("action", "")
            try:
                action = AgentAction.from_dict(action_request)
            except Exception as exc:
                return AgentActionResult(
                    success=False,
                    action=action_name or "UNKNOWN",
                    error=AgentActionError(
                        code="RUNTIME_ERROR",
                        message=f"Invalid action payload: {exc}"
                    ),
                    performance={"total_ms": round((time.monotonic() - t0) * 1000, 3)}
                )
        else:
            action = action_request

        act = action.action.upper()

        try:
            if act == "OBSERVE":
                return self.observe(
                    mode=action.mode or self.observation_mode or "LOW_IMPACT",
                    pid=action.pid,
                    policy=action.policy or "ALL_READABLE",
                    max_bytes=action.max_bytes,
                    debug_image=action.debug_image
                )
            elif act == "SNAPSHOT":
                return self.snapshot(snapshot_id=action.snapshot_id)
            elif act == "LIST_OBJECTS":
                return self.list_objects(snapshot_id=action.snapshot_id)
            elif act == "INSPECT_OBJECT":
                if not action.object_id:
                    return self._error("INVALID_OBJECT", "object_id is required for INSPECT_OBJECT", act, t0)
                return self.inspect_object(action.object_id, snapshot_id=action.snapshot_id)
            elif act == "INSPECT_FIELD":
                if not action.object_id or not action.field_path:
                    return self._error("INVALID_FIELD", "object_id and field_path are required", act, t0)
                return self.inspect_field(action.object_id, action.field_path, snapshot_id=action.snapshot_id)
            elif act == "LIST_MUTATION_CANDIDATES":
                return self.list_mutation_candidates(snapshot_id=action.snapshot_id)
            elif act == "CHECKPOINT":
                return self.checkpoint(checkpoint_id=action.checkpoint_id)
            elif act == "RESTORE":
                if not action.checkpoint_id:
                    return self._error("CHECKPOINT_NOT_FOUND", "checkpoint_id is required for RESTORE", act, t0)
                return self.restore(action.checkpoint_id)
            elif act == "EXECUTE_TRANSITION":
                target = action.candidate_id or action.candidate
                if not target:
                    return self._error("INVALID_CANDIDATE", "candidate_id or candidate is required", act, t0)
                return self.execute_transition(target, timeout_ms=action.timeout_ms)
            elif act == "INSPECT_TRANSITION":
                if not action.transition_id:
                    return self._error("TRANSITION_NOT_FOUND", "transition_id is required", act, t0)
                return self.inspect_transition(action.transition_id)
            elif act == "INSPECT_STATE":
                if not action.state_id:
                    return self._error("STATE_NOT_FOUND", "state_id is required", act, t0)
                return self.inspect_state(action.state_id)
            elif act == "LIST_STATES":
                return self.list_states()
            elif act == "GET_CAPABILITIES":
                return self.capabilities()
            elif act == "EXPLORE":
                return self.explore(max_steps=action.max_steps, timeout_ms=action.timeout_ms,
                                    max_states=action.max_states)
            elif act == "STATE_HASH":
                return self.state_hash(snapshot_id=action.snapshot_id)
            elif act == "VERIFY_RESTART_DETERMINISM":
                return self.verify_restart_determinism(checkpoint_id=action.checkpoint_id)
            elif act == "DETECT_INVARIANTS":
                return self.detect_invariant_candidates(snapshot_id=action.snapshot_id)
            elif act == "MEMORY_SNAPSHOT":
                pid = action.pid
                if pid is None and self.controller:
                    try:
                        pinfo = self.controller.process_info() if hasattr(self.controller, "process_info") else {}
                        pid = pinfo.get("pid")
                    except Exception:
                        pass
                if not pid:
                    return self._error("INVALID_FIELD", "pid is required for MEMORY_SNAPSHOT", act, t0)
                return self.capture_memory_snapshot(
                    pid=pid,
                    policy=action.policy or "ALL_READABLE",
                    max_bytes=action.max_bytes,
                    timeout_ms=action.timeout_ms,
                    snapshot_id=action.memory_snapshot_id or action.snapshot_id
                )
            elif act == "ANALYZE_MEMORY_SNAPSHOT":
                target = action.memory_snapshot_id or action.snapshot_id
                if not target:
                    return self._error("SNAPSHOT_NOT_FOUND", "memory_snapshot_id or snapshot_id is required", act, t0)
                return self.analyze_memory_snapshot(target, debug_image=action.debug_image)
            elif act == "GET_MEMORY_SNAPSHOT":
                target = action.memory_snapshot_id or action.snapshot_id
                if not target:
                    return self._error("SNAPSHOT_NOT_FOUND", "memory_snapshot_id or snapshot_id is required", act, t0)
                return self.get_memory_snapshot(target)
            elif act in ("GET_MODULES", "LIST_MODULES"):
                target = action.memory_snapshot_id or action.snapshot_id
                return self.get_modules(target)
            elif act == "GET_SNAPSHOT_PROVENANCE":
                target = action.snapshot_id or action.memory_snapshot_id
                return self.get_snapshot_provenance(target)
            elif act == "START_INVESTIGATION":
                return self.start_investigation(
                    goal=action.goal or "General state investigation",
                    snapshot_id=action.snapshot_id,
                    memory_snapshot_path=action.memory_snapshot_path,
                    pid=action.pid,
                    debug_image=action.debug_image,
                    constraints=action.constraints,
                    budgets=action.budgets,
                    authorize_target=action.authorize_target,
                    watch_session_id=action.watch_session_id,
                    observation_window=action.observation_window,
                )
            elif act == "GET_INVESTIGATION_STATUS":
                if not action.investigation_id:
                    return self._error("INVALID_FIELD", "investigation_id is required", act, t0)
                return self.get_investigation_status(action.investigation_id)
            elif act == "GET_EVIDENCE":
                if not action.investigation_id:
                    return self._error("INVALID_FIELD", "investigation_id is required", act, t0)
                return self.get_evidence(action.investigation_id, evidence_id=action.evidence_id, finding_id=action.finding_id)
            elif act == "COMPARE_OBSERVATIONS":
                if not action.investigation_id or not action.snapshot_a or not action.snapshot_b:
                    return self._error("INVALID_FIELD", "investigation_id, snapshot_a, and snapshot_b are required", act, t0)
                return self.compare_observations(action.investigation_id, action.snapshot_a, action.snapshot_b)
            elif act == "FOLLOW_EVIDENCE":
                if not action.investigation_id or not action.evidence_id:
                    return self._error("INVALID_FIELD", "investigation_id and evidence_id are required", act, t0)
                return self.follow_evidence(action.investigation_id, action.evidence_id, direction=action.direction or "related_objects")
            elif act == "GET_NEXT_STEPS":
                if not action.investigation_id:
                    return self._error("INVALID_FIELD", "investigation_id is required", act, t0)
                return self.get_next_steps(action.investigation_id)
            elif act == "GET_INVESTIGATION_REPORT":
                if not action.investigation_id:
                    return self._error("INVALID_FIELD", "investigation_id is required", act, t0)
                return self.get_investigation_report(action.investigation_id)
            elif act == "GET_HYPOTHESES":
                if not action.investigation_id:
                    return self._error("INVALID_FIELD", "investigation_id is required", act, t0)
                return self.get_hypotheses(action.investigation_id, status_filter=action.status_filter)
            elif act == "EVALUATE_HYPOTHESIS":
                if not action.investigation_id or not action.hypothesis_id:
                    return self._error("INVALID_FIELD", "investigation_id and hypothesis_id are required", act, t0)
                return self.evaluate_hypothesis(
                    action.investigation_id,
                    action.hypothesis_id,
                    new_evidence=action.new_evidence,
                    deterministic_transition_verified=getattr(action, "deterministic_transition_verified", False),
                    proof_evidence_id=getattr(action, "proof_evidence_id", None),
                )
            elif act == "EXECUTE_OBSERVATION":
                if not action.investigation_id or not action.observation_id:
                    return self._error("INVALID_FIELD", "investigation_id and observation_id are required", act, t0)
                return self.execute_observation(action.investigation_id, action.observation_id, result_data=action.result_data)
            elif act == "CANCEL_OBSERVATION":
                if not action.investigation_id or not action.observation_id:
                    return self._error("INVALID_FIELD", "investigation_id and observation_id are required", act, t0)
                return self.cancel_observation(action.investigation_id, action.observation_id, reason=action.reason)
            elif act == "GET_INVESTIGATION_TIMELINE":
                if not action.investigation_id:
                    return self._error("INVALID_FIELD", "investigation_id is required", act, t0)
                return self.get_investigation_timeline(action.investigation_id)
            elif act == "GET_FINDING_DRILLDOWN":
                if not action.investigation_id or not action.finding_id:
                    return self._error("INVALID_FIELD", "investigation_id and finding_id are required", act, t0)
                return self.get_finding_drilldown(action.investigation_id, action.finding_id)
            elif act == "RUN_INVESTIGATION_CYCLE":
                if not action.investigation_id:
                    return self._error("INVALID_FIELD", "investigation_id is required", act, t0)
                return self.run_investigation_cycle(
                    action.investigation_id,
                    max_iterations=action.max_iterations,
                    max_observations=action.max_observations,
                    stop_on_contradiction=action.stop_on_contradiction,
                )
            elif act == "STEP_INVESTIGATION_CYCLE":
                if not action.investigation_id:
                    return self._error("INVALID_FIELD", "investigation_id is required", act, t0)
                return self.step_investigation_cycle(action.investigation_id)
            elif act == "PROPOSE_HYPOTHESIS":
                if not action.investigation_id:
                    return self._error("INVALID_FIELD", "investigation_id is required", act, t0)
                hypo_data = action.hypothesis_data or action.candidate or {}
                return self.propose_hypothesis(action.investigation_id, hypo_data)
            elif act == "SAVE_INVESTIGATION_SESSION":
                if not action.investigation_id:
                    return self._error("INVALID_FIELD", "investigation_id is required", act, t0)
                return self.save_investigation_session(action.investigation_id, action.file_path)
            elif act == "LOAD_INVESTIGATION_SESSION":
                data_or_path = action.session_data or action.file_path
                if not data_or_path:
                    return self._error("INVALID_FIELD", "file_path or session_data is required", act, t0)
                return self.load_investigation_session(data_or_path)
            elif act in ("ANALYZE_INVESTIGATION_CHAT", "INVESTIGATION_CHAT", "CHAT_INVESTIGATION"):
                if not action.investigation_id:
                    return self._error("INVALID_FIELD", "investigation_id is required", act, t0)
                msg = action.message or "Analyze the observed state changes and propose evidence-grounded hypotheses."
                return self.analyze_investigation_chat(
                    action.investigation_id,
                    msg,
                    request_id=action.request_id,
                    provider_override=action.provider_override,
                    allow_fallback=getattr(action, "allow_fallback", False),
                    locale=getattr(action, "locale", "en") or "en",
                )
            elif act in ("CANCEL_INVESTIGATION_CHAT", "CANCEL_CHAT"):
                return self.cancel_investigation_chat(action.request_id)
            elif act == "GET_LLM_STATUS":
                return self.get_llm_status()
            else:
                return self._error("CAPABILITY_UNSUPPORTED", f"Action '{act}' is not supported by ARP", act, t0)
        except Exception as exc:
            return self._error("RUNTIME_ERROR", str(exc), act, t0)

    execute = dispatch_action
    dispatch = dispatch_action

    # -------------------------------------------------------------------------
    # Observation & Snapshot Operations
    # -------------------------------------------------------------------------

    def observe(self, mode: Optional[str] = None, pid: Optional[int] = None,
                policy: str = "ALL_READABLE", max_bytes: Optional[int] = None,
                debug_image: Optional[str] = None) -> AgentActionResult:
        """Return a compact semantic summary of the current runtime state.

        Supports CONSISTENT (GDB-based stop-the-world) and LOW_IMPACT (process_vm_readv without stopping).
        """
        t0 = time.monotonic()
        mode = (mode or self.observation_mode or "LOW_IMPACT").upper()
        if mode == "LOW_IMPACT":
            self.observation_mode = "LOW_IMPACT"
            target_pid = pid
            if target_pid is None and self.controller and hasattr(self.controller, "process_info"):
                pinfo = self.controller.process_info() if callable(self.controller.process_info) else self.controller.process_info
                if isinstance(pinfo, dict):
                    target_pid = pinfo.get("pid")
            if target_pid is None and hasattr(self, "watch_session_manager"):
                active_ctx = self.watch_session_manager.get_active_target_context()
                target_pid = active_ctx.get("pid")
                if not debug_image:
                    debug_image = active_ctx.get("companion_elf_path")
            if not target_pid:
                return self._error("INVALID_FIELD", "pid is required for LOW_IMPACT observation (specify pid or bind target first via runtime_target_connect)", "OBSERVE", t0)

            cap_res = self.capture_memory_snapshot(target_pid, policy=policy, max_bytes=max_bytes)
            if not cap_res.success:
                return cap_res

            ms_id = cap_res.data["snapshot_id"]
            ana_res = self.analyze_memory_snapshot(ms_id, debug_image=debug_image)
            return ana_res

        if not getattr(self, "_consistent_mode_permitted", False):
            return self._error(
                "CAPABILITY_UNSUPPORTED",
                f"Observation mode '{mode}' is not permitted: this runtime was started in read-only LOW_IMPACT mode "
                "and a request cannot raise it (restart with --mode CONSISTENT or --allow-mutation).",
                "OBSERVE",
                t0,
            )
        self.observation_mode = "CONSISTENT"
        if not self.controller:
            return self._error("RUNTIME_ERROR", "No active runtime controller attached", "OBSERVE", t0)

        try:
            snap = self.controller.observe()
            if snap is None:
                snap = self.controller.snapshot()
        except RuntimeError as exc:
            if "PROCESS_NOT_STOPPED" in str(exc):
                return self._error("RUNTIME_NOT_STOPPED", "Inferior process is not stopped", "OBSERVE", t0)
            return self._error("RUNTIME_ERROR", str(exc), "OBSERVE", t0)

        context = self._build_context(snap)
        elapsed = round((time.monotonic() - t0) * 1000, 3)
        return AgentActionResult(
            success=True,
            action="OBSERVE",
            data=context,
            performance={"total_ms": elapsed, "agent_context_generation_ms": elapsed}
        )

    def snapshot(self, snapshot_id: Optional[str] = None) -> AgentActionResult:
        """Capture a new runtime snapshot and return its compact semantic context."""
        t0 = time.monotonic()
        if not self.controller:
            return self._error("RUNTIME_ERROR", "No active runtime controller attached", "SNAPSHOT", t0)

        try:
            snap = self.controller.snapshot(snapshot_id=snapshot_id)
        except RuntimeError as exc:
            if "PROCESS_NOT_STOPPED" in str(exc):
                return self._error("RUNTIME_NOT_STOPPED", "Inferior process is not stopped", "SNAPSHOT", t0)
            return self._error("RUNTIME_ERROR", str(exc), "SNAPSHOT", t0)

        context = self._build_context(snap)
        elapsed = round((time.monotonic() - t0) * 1000, 3)
        return AgentActionResult(
            success=True,
            action="SNAPSHOT",
            data=context,
            performance={"total_ms": elapsed, "agent_context_generation_ms": elapsed}
        )

    # -------------------------------------------------------------------------
    # Object & Field Semantic Inspection
    # -------------------------------------------------------------------------

    def list_objects(self, snapshot_id: Optional[str] = None) -> AgentActionResult:
        """List reachable semantic objects (object_id, type, storage)."""
        t0 = time.monotonic()
        snap, err = self._resolve_snapshot(snapshot_id)
        if err:
            return self._error(err[0], err[1], "LIST_OBJECTS", t0)

        objects_data = self._get_objects_from_snapshot(snap)
        result: List[AgentObject] = []
        for obj in objects_data:
            fields_summary = []
            for f in obj.get("fields", []):
                fields_summary.append({
                    "name": f.get("name"),
                    "type": f.get("type"),
                    "value": self._sanitize_field_value(f),
                    "object_ref": f.get("object_ref")
                })
            result.append(AgentObject(
                object_id=obj.get("object_id", ""),
                type=obj.get("type", "Unknown"),
                storage=obj.get("storage"),
                fields=fields_summary,
                identity_hint=f"{obj.get('type')}:{obj.get('object_id')}"
            ))

        return AgentActionResult(
            success=True,
            action="LIST_OBJECTS",
            data=result,
            performance={"total_ms": round((time.monotonic() - t0) * 1000, 3)}
        )

    def inspect_object(self, object_id: str, snapshot_id: Optional[str] = None) -> AgentActionResult:
        """Inspect a single semantic object and its fields in detail."""
        t0 = time.monotonic()
        snap, err = self._resolve_snapshot(snapshot_id)
        if err:
            return self._error(err[0], err[1], "INSPECT_OBJECT", t0)

        objects_data = self._get_objects_from_snapshot(snap)
        obj = next((o for o in objects_data if o.get("object_id") == object_id), None)
        if obj is None:
            return self._error("INVALID_OBJECT", f"Object '{object_id}' not found in snapshot", "INSPECT_OBJECT", t0)

        fields = []
        for f in obj.get("fields", []):
            field_dict = {
                "name": f.get("name"),
                "type": f.get("type"),
                "value": self._sanitize_field_value(f),
            }
            if f.get("object_ref"):
                field_dict["object_ref"] = f.get("object_ref")
            if f.get("decl_file"):
                field_dict["decl_file"] = f.get("decl_file")
            if f.get("decl_line"):
                field_dict["decl_line"] = f.get("decl_line")
            if f.get("type_decl_file"):
                field_dict["type_decl_file"] = f.get("type_decl_file")
            if f.get("type_decl_line"):
                field_dict["type_decl_line"] = f.get("type_decl_line")
            if f.get("status"):
                field_dict["status"] = f.get("status")
            if f.get("provenance"):
                field_dict["provenance"] = f.get("provenance")
            fields.append(field_dict)

        disp_name = obj.get("display_name") or obj.get("name")
        agent_obj = AgentObject(
            object_id=obj.get("object_id", ""),
            type=obj.get("type", "Unknown"),
            storage=obj.get("storage"),
            fields=fields,
            identity_hint=f"{obj.get('type')}:{obj.get('object_id')}",
            display_name=disp_name,
            decl_file=obj.get("decl_file"),
            decl_line=obj.get("decl_line"),
        )

        return AgentActionResult(
            success=True,
            action="INSPECT_OBJECT",
            data=agent_obj,
            performance={"total_ms": round((time.monotonic() - t0) * 1000, 3)}
        )

    def inspect_field(self, object_id: str, field_path: str,
                      snapshot_id: Optional[str] = None) -> AgentActionResult:
        """Inspect a single field inside an object, returning type, value, and mutability."""
        t0 = time.monotonic()
        snap, err = self._resolve_snapshot(snapshot_id)
        if err:
            return self._error(err[0], err[1], "INSPECT_FIELD", t0)

        objects_data = self._get_objects_from_snapshot(snap)
        obj = next((o for o in objects_data if o.get("object_id") == object_id), None)
        if obj is None:
            return self._error("INVALID_OBJECT", f"Object '{object_id}' not found in snapshot", "INSPECT_FIELD", t0)

        field_item = next((f for f in obj.get("fields", []) if f.get("name") == field_path), None)
        if field_item is None:
            return self._error("INVALID_FIELD", f"Field '{field_path}' not present in object '{object_id}'", "INSPECT_FIELD", t0)

        # Mutability classification
        ftype = field_item.get("type", "")
        if "const" in ftype.lower():
            mutability = "read_only"
        elif any(t in ftype.lower() for t in ("int", "bool", "enum", "float", "double", "*")):
            mutability = "mutable"
        else:
            mutability = "unsupported"

        agent_field = AgentField(
            object_id=object_id,
            field=field_path,
            type=ftype,
            value=self._sanitize_field_value(field_item),
            mutability=mutability,
            object_ref=field_item.get("object_ref")
        )

        return AgentActionResult(
            success=True,
            action="INSPECT_FIELD",
            data=agent_field,
            performance={"total_ms": round((time.monotonic() - t0) * 1000, 3)}
        )

    # -------------------------------------------------------------------------
    # Mutation Candidates & Ranking
    # -------------------------------------------------------------------------

    def list_mutation_candidates(self, snapshot_id: Optional[str] = None) -> AgentActionResult:
        """Discover and rank type-safe mutation candidates for a snapshot."""
        t0 = time.monotonic()
        refused = self._mutation_refused("LIST_MUTATION_CANDIDATES", t0)
        if refused:
            return refused
        snap, err = self._resolve_snapshot(snapshot_id)
        if err:
            return self._error(err[0], err[1], "LIST_MUTATION_CANDIDATES", t0)

        t_gen_start = time.monotonic()
        raw_candidates = []
        if hasattr(self.controller, "propose_mutations"):
            raw_candidates = self.controller.propose_mutations(snap)
        t_gen_ms = round((time.monotonic() - t_gen_start) * 1000, 3)

        context = self._build_context(snap)
        t_rank_start = time.monotonic()
        ranked = self.ranker.rank(raw_candidates, context=context,
                                  recent_changed_fields=self._recent_changed_fields)
        t_rank_ms = round((time.monotonic() - t_rank_start) * 1000, 3)

        # Cache candidates for validation upon execute_transition
        for cand in ranked:
            self._cached_candidates[cand.candidate_id] = cand

        total_ms = round((time.monotonic() - t0) * 1000, 3)
        return AgentActionResult(
            success=True,
            action="LIST_MUTATION_CANDIDATES",
            data=ranked,
            performance={
                "total_ms": total_ms,
                "candidate_generation_ms": t_gen_ms,
                "candidate_ranking_ms": t_rank_ms
            }
        )

    # -------------------------------------------------------------------------
    # Process Checkpoint & Restore
    # -------------------------------------------------------------------------

    def checkpoint(self, checkpoint_id: Optional[str] = None) -> AgentActionResult:
        """Capture a branch-safe process checkpoint (GDB fork backend)."""
        t0 = time.monotonic()
        refused = self._mutation_refused("CHECKPOINT", t0)
        if refused:
            return refused
        if not self.controller or not hasattr(self.controller, "checkpoint"):
            return self._error("CAPABILITY_UNSUPPORTED", "Checkpoint is not supported by runtime backend", "CHECKPOINT", t0)

        try:
            cp = self.controller.checkpoint(checkpoint_id=checkpoint_id)
            cp_id = cp.checkpoint_id if hasattr(cp, "checkpoint_id") else str(cp)
            self._cached_checkpoints[cp_id] = cp
            return AgentActionResult(
                success=True,
                action="CHECKPOINT",
                data={"checkpoint_id": cp_id},
                performance={"total_ms": round((time.monotonic() - t0) * 1000, 3)}
            )
        except Exception as exc:
            return self._error("RUNTIME_ERROR", f"Checkpoint creation failed: {exc}", "CHECKPOINT", t0)

    def restore(self, checkpoint_id: str) -> AgentActionResult:
        """Restore process state to an exact parent checkpoint."""
        t0 = time.monotonic()
        refused = self._mutation_refused("RESTORE", t0)
        if refused:
            return refused
        if not self.controller or not hasattr(self.controller, "restore"):
            return self._error("CAPABILITY_UNSUPPORTED", "Restore is not supported by runtime backend", "RESTORE", t0)

        cp = self._cached_checkpoints.get(checkpoint_id)
        if not cp and hasattr(self.controller, "restorer"):
            # Try to query controller's restorer directly
            cp = next((c for c in getattr(self.controller.restorer, "_checkpoints", {}).values()
                       if getattr(c, "checkpoint_id", None) == checkpoint_id), None)

        if not cp:
            return self._error("CHECKPOINT_NOT_FOUND", f"Checkpoint '{checkpoint_id}' not found", "RESTORE", t0)

        try:
            self.controller.restore(cp)
            return AgentActionResult(
                success=True,
                action="RESTORE",
                data={"restored": True, "checkpoint_id": checkpoint_id},
                performance={"total_ms": round((time.monotonic() - t0) * 1000, 3)}
            )
        except Exception as exc:
            return self._error("RUNTIME_ERROR", f"Restore failed: {exc}", "RESTORE", t0)

    def verify_restart_determinism(self, checkpoint_id: Optional[str] = None) -> AgentActionResult:
        """Verify deterministic reproducibility of state across inferior restarts."""
        t0 = time.monotonic()
        refused = self._mutation_refused("VERIFY_RESTART_DETERMINISM", t0, low_impact_gate=False)
        if refused:
            return refused
        if not self.controller:
            return self._error("RUNTIME_ERROR", "No active runtime controller attached", "VERIFY_RESTART_DETERMINISM", t0)
        cp = None
        if checkpoint_id:
            cp = self._cached_checkpoints.get(checkpoint_id)
        try:
            res = self.controller.verify_restart_determinism(checkpoint=cp)
            success = res.get("deterministic", False)
            return AgentActionResult(
                success=success,
                action="VERIFY_RESTART_DETERMINISM",
                data=res,
                performance={"total_ms": round((time.monotonic() - t0) * 1000, 3)}
            )
        except Exception as exc:
            return self._error("RUNTIME_ERROR", f"Determinism verification failed: {exc}", "VERIFY_RESTART_DETERMINISM", t0)

    # -------------------------------------------------------------------------
    # State Transition Execution & Inspection
    # -------------------------------------------------------------------------

    def execute_transition(self, candidate: Union[str, Dict[str, Any], AgentMutationCandidate],
                           timeout_ms: int = 1000) -> AgentActionResult:
        """Execute a state transition driven by a pre-validated MutationCandidate.

        Strict Safety Guarantee: Agent cannot pass arbitrary memory writes or raw addresses;
        mutations must map to a valid MutationCandidate targeting a verified semantic field.
        """
        t0 = time.monotonic()
        refused = self._mutation_refused("EXECUTE_TRANSITION", t0)
        if refused:
            return refused

        if not self.controller:
            return self._error("RUNTIME_ERROR", "No active runtime controller attached", "EXECUTE_TRANSITION", t0)

        # 1. Resolve candidate
        cand_obj: Optional[AgentMutationCandidate] = None
        if isinstance(candidate, str):
            cand_obj = self._cached_candidates.get(candidate)
            if not cand_obj:
                return self._error("INVALID_CANDIDATE", f"Candidate '{candidate}' not found in proposed candidates", "EXECUTE_TRANSITION", t0)
        elif isinstance(candidate, dict):
            cand_id = candidate.get("candidate_id")
            if cand_id and cand_id in self._cached_candidates:
                cand_obj = self._cached_candidates[cand_id]
                if "proposed_value" in candidate or "value" in candidate:
                    new_val = candidate.get("proposed_value") if "proposed_value" in candidate else candidate.get("value")
                    if new_val != cand_obj.proposed_value:
                        cand_obj = AgentMutationCandidate(
                            candidate_id=cand_obj.candidate_id,
                            snapshot_id=cand_obj.snapshot_id,
                            object_id=cand_obj.object_id,
                            field=cand_obj.field,
                            type=cand_obj.type,
                            current_value=cand_obj.current_value,
                            proposed_value=new_val,
                            reason=candidate.get("reason", cand_obj.reason)
                        )
            else:
                # Check if matching candidate exists in cache by (object_id, field, proposed_value)
                obj_id = candidate.get("object_id")
                f_name = candidate.get("field") or candidate.get("field_path")
                p_val = candidate.get("proposed_value") if "proposed_value" in candidate else candidate.get("value")
                matched = next((c for c in self._cached_candidates.values()
                                if c.object_id == obj_id and c.field == f_name and c.proposed_value == p_val), None)
                if matched:
                    cand_obj = matched
                else:
                    try:
                        cand_obj = AgentMutationCandidate.from_dict(candidate)
                    except Exception as exc:
                        return self._error("INVALID_CANDIDATE", f"Malformed candidate dict: {exc}", "EXECUTE_TRANSITION", t0)
        elif isinstance(candidate, AgentMutationCandidate):
            cand_obj = candidate
        else:
            return self._error("INVALID_CANDIDATE", "Candidate must be candidate_id or candidate object", "EXECUTE_TRANSITION", t0)

        # 2. Execute transition through controller
        try:
            trans = self.controller.execute_transition(
                object_id=cand_obj.object_id,
                field_path=cand_obj.field,
                value=cand_obj.proposed_value,
                timeout_ms=timeout_ms
            )
        except Exception as exc:
            return self._error("RUNTIME_ERROR", f"Transition execution error: {exc}", "EXECUTE_TRANSITION", t0)

        # 3. Check for mutation rejection
        mut_res = trans.mutation if hasattr(trans, "mutation") else (trans.to_dict().get("mutation") or {})
        mut_success = mut_res.success if hasattr(mut_res, "success") else mut_res.get("success", False)
        if not mut_success:
            err_code = mut_res.error.get("code") if hasattr(mut_res, "error") and mut_res.error else "MUTATION_REJECTED"
            err_msg = mut_res.error.get("message") if hasattr(mut_res, "error") and mut_res.error else "Mutation rejected by runtime"
            return AgentActionResult(
                success=False,
                action="EXECUTE_TRANSITION",
                error=AgentActionError(code=err_code or "MUTATION_REJECTED", message=err_msg),
                performance={"total_ms": round((time.monotonic() - t0) * 1000, 3)}
            )

        # 4. Analyze transition into facts and evidence
        parent_state = None
        child_state = None
        if hasattr(trans, "parent_snapshot") and trans.parent_snapshot in self.controller.snapshots:
            p_snap = self.controller.snapshots[trans.parent_snapshot]
            parent_state, _ = self.corpus.add(p_snap)

        if hasattr(trans, "child_snapshot") and trans.child_snapshot and trans.child_snapshot in self.controller.snapshots:
            c_snap = self.controller.snapshots[trans.child_snapshot]
            child_state, _ = self.corpus.add(c_snap)

        agent_trans = self.analyzer.analyze(trans, parent_state=parent_state, child_state=child_state)

        # Track recently changed fields for future candidate ranking
        for f in agent_trans.facts.get("field_changed", []):
            self._recent_changed_fields.add(f)

        # Cache transition and register in corpus
        self._cached_transitions[agent_trans.transition_id] = trans
        self.corpus.add_transition(trans)

        elapsed = round((time.monotonic() - t0) * 1000, 3)
        return AgentActionResult(
            success=True,
            action="EXECUTE_TRANSITION",
            data=agent_trans,
            performance={"total_ms": elapsed}
        )

    def inspect_transition(self, transition_id: str) -> AgentActionResult:
        """Inspect semantic facts, diff, and evidence of a recorded transition."""
        t0 = time.monotonic()
        trans = self._cached_transitions.get(transition_id)
        if not trans:
            trans_dict = self.corpus.get_transition(transition_id)
            if not trans_dict:
                return self._error("TRANSITION_NOT_FOUND", f"Transition '{transition_id}' not found", "INSPECT_TRANSITION", t0)
            trans = trans_dict

        agent_trans = self.analyzer.analyze(trans)
        return AgentActionResult(
            success=True,
            action="INSPECT_TRANSITION",
            data=agent_trans,
            performance={"total_ms": round((time.monotonic() - t0) * 1000, 3)}
        )

    # -------------------------------------------------------------------------
    # State Corpus & Invariant Detection
    # -------------------------------------------------------------------------

    def list_states(self) -> AgentActionResult:
        """List all indexed states in the State Corpus."""
        t0 = time.monotonic()
        raw_list = self.corpus.list()
        states_summary = []
        if isinstance(raw_list, list):
            for meta in raw_list:
                states_summary.append({
                    "state_id": meta.get("state_id"),
                    "state_hash": meta.get("state_hash"),
                    "timestamp": meta.get("created_at") or meta.get("timestamp"),
                    "metadata": meta.get("metadata", {})
                })
        elif isinstance(raw_list, dict):
            for sid, meta in raw_list.get("states", {}).items():
                states_summary.append({
                    "state_id": sid,
                    "state_hash": meta.get("state_hash"),
                    "timestamp": meta.get("timestamp") or meta.get("created_at"),
                    "metadata": meta.get("metadata", {})
                })
        return AgentActionResult(
            success=True,
            action="LIST_STATES",
            data=states_summary,
            performance={"total_ms": round((time.monotonic() - t0) * 1000, 3)}
        )

    def inspect_state(self, state_id: str) -> AgentActionResult:
        """Inspect a specific state from the corpus."""
        t0 = time.monotonic()
        state_data = self.corpus.get(state_id)
        if state_data is None:
            return self._error("STATE_NOT_FOUND", f"State '{state_id}' not found in corpus", "INSPECT_STATE", t0)

        context = self._build_context(state_data, state_id=state_id)
        return AgentActionResult(
            success=True,
            action="INSPECT_STATE",
            data=context,
            performance={"total_ms": round((time.monotonic() - t0) * 1000, 3)}
        )

    def state_hash(self, snapshot_id: Optional[str] = None) -> AgentActionResult:
        """Compute or retrieve the SHA-256 semantic state hash."""
        t0 = time.monotonic()
        snap, err = self._resolve_snapshot(snapshot_id)
        if err:
            return self._error(err[0], err[1], "STATE_HASH", t0)

        h = compute_state_hash(snap)
        return AgentActionResult(
            success=True,
            action="STATE_HASH",
            data={"state_hash": h, "snapshot_id": snap.snapshot_id if hasattr(snap, "snapshot_id") else snap.get("snapshot_id")},
            performance={"total_ms": round((time.monotonic() - t0) * 1000, 3)}
        )

    def detect_invariant_candidates(self, snapshot_id: Optional[str] = None) -> AgentActionResult:
        """Propose structural and numeric invariant candidates from observed state."""
        t0 = time.monotonic()
        snap, err = self._resolve_snapshot(snapshot_id)
        if err:
            return self._error(err[0], err[1], "DETECT_INVARIANTS", t0)

        candidates = self.invariant_detector.detect(snap)
        return AgentActionResult(
            success=True,
            action="DETECT_INVARIANTS",
            data=candidates,
            performance={"total_ms": round((time.monotonic() - t0) * 1000, 3)}
        )

    # -------------------------------------------------------------------------
    # State Exploration Loop
    # -------------------------------------------------------------------------

    def explore(self, max_steps: int = 10, timeout_ms: int = 1000,
                max_states: int = 20) -> AgentActionResult:
        """Run the autonomous branch-safe state exploration loop."""
        t0 = time.monotonic()
        refused = self._mutation_refused("EXPLORE", t0)
        if refused:
            return refused
        if not self.controller:
            return self._error("RUNTIME_ERROR", "No active runtime controller attached", "EXPLORE", t0)

        # Enforce safety limits
        max_steps = min(max_steps, 50)
        timeout_ms = min(timeout_ms, 5000)

        try:
            result = self.controller.explore(
                max_steps=max_steps,
                timeout_ms=timeout_ms,
                corpus_dir=self.corpus_dir
            )
            if isinstance(result, dict) and result.get("status") == "UNAVAILABLE":
                reason_code = result.get("reason_code", "BRANCH_ISOLATION_UNSUPPORTED")
                msg = result.get("message", "Branch isolation is unavailable for this target")
                return AgentActionResult(
                    success=False,
                    action="EXPLORE",
                    error=AgentActionError(code=reason_code, message=msg),
                    data=result,
                    performance={"total_ms": round((time.monotonic() - t0) * 1000, 3)}
                )
            summary = result.get("summary", {})
            agent_result = AgentExplorationResult(
                exploration_id=result.get("exploration_id", "E001"),
                seed_state=result.get("seed_state_id", "state_000001"),
                steps=result.get("steps", result.get("executed_count", summary.get("executed", 0))),
                new_states=summary.get("new_states", result.get("new_state_count", 0)),
                new_transitions=summary.get("executed", result.get("executed_count", 0)),
                crashes=summary.get("crashes", result.get("crash_count", 0)),
                timeouts=summary.get("timeouts", result.get("timeout_count", 0)),
                corpus_summary=result.get("corpus_status", {})
            )
            return AgentActionResult(
                success=True,
                action="EXPLORE",
                data=agent_result,
                performance={"total_ms": round((time.monotonic() - t0) * 1000, 3)}
            )
        except Exception as exc:
            return self._error("RUNTIME_ERROR", f"Exploration failed: {exc}", "EXPLORE", t0)

    # -------------------------------------------------------------------------
    # Capabilities & System Info
    # -------------------------------------------------------------------------

    def capabilities(self) -> AgentActionResult:
        """Return runtime capabilities and technical exploration limits."""
        t0 = time.monotonic()
        caps = {}
        if self.controller and hasattr(self.controller, "get_capabilities"):
            caps = self.controller.get_capabilities()

        res = {
            "runtime": {
                "snapshot": caps.get("semantic_snapshot", True),
                "mutation": caps.get("typed_mutation", True),
                "transition": True,
                "checkpoint": caps.get("checkpoint", True),
                "restore": caps.get("restore", True),
                "exploration": caps.get("branch_exploration", True),
                "state_hash": caps.get("state_hash", True),
                "crash_recovery": caps.get("crash_recovery", True),
                "timeout_recovery": caps.get("timeout_recovery", True),
            },
            "threads": caps.get("threads", 1),
            "checkpoint_restore": caps.get("checkpoint_restore", {}),
            "branch_isolation": caps.get("branch_isolation", {}),
            "observation_modes": ["CONSISTENT", "LOW_IMPACT"],
            "observation": caps.get("observation", {
                "gdb_consistent": True,
                "low_impact_memory_snapshot": True,
                "offline_semantic_analysis": True,
            }),
            "low_impact": {
                "memory_capture": True,
                "offline_analysis": True,
                "module_discovery": True,
                "build_id_verification": True,
                "debuglink": True,
                "mutation": False,
                "execution_context": False,
                "consistency": "NON_ATOMIC",
                "backend": "process_vm_readv",
                "process_stop": False,
                "ptrace": False,
                "sigstop": False,
            },
            "memory_snapshot": caps.get("memory_snapshot", {
                "process_vm_readv": True,
                "partial_read": True,
                "stack": True,
                "heap": True,
                "global": True,
                "all_readable": True,
            }),
            "debug": {
                "external_debug_image": caps.get("external_debug_image", True),
                "build_id_verification": True,
            },
            "mutation": {
                "integer": True,
                "boolean": True,
                "enum": True,
                "float": True,
                "pointer_null": True,
                "default_timeout_ms": 1000,
            },
            "limits": {
                "max_steps": 50,
                "max_timeout_ms": 5000,
                "default_timeout_ms": 1000,
                "max_candidates": 50,
                "max_corpus_states": 100,
            },
            "default_timeout_ms": 1000,
            # Architecture Evolution: Section 20 Independent Capabilities
            "capture": {
                "capability": "SUPPORTED",
                "backend": "process_vm_readv",
                "target_stop_time_ms": 10.0,
                "default_timeout_ms": 1000,
            },
            "snapshot_branch": {
                "capability": "SUPPORTED",
                "verified": True,
                "verification_source": "LOGICAL_STATE_COPY_ON_WRITE",
            },
            "live_branch": {
                "capability": caps.get("branch_isolation", {}).get("status", "UNAVAILABLE"),
                "verified": bool(caps.get("branch_isolation", {}).get("verified", False)),
                "verification_source": caps.get("branch_isolation", {}).get("verification_source"),
            },
            "determinism": {
                "capability": "SUPPORTED" if (caps.get("checkpoint") or caps.get("checkpoint_restore", {}).get("supported")) else "UNAVAILABLE",
                "verified": bool(caps.get("checkpoint_restore", {}).get("verified", False)),
                "status": caps.get("checkpoint_restore", {}).get("determinism_status", "NOT_VERIFIED"),
            },
            "replay": {
                "capability": "SUPPORTED" if (self.controller and getattr(self.controller, "is_attached", False)) else "UNAVAILABLE",
                "attempted": False,
                "completed": False,
                "verified": False,
                "default_timeout_ms": 2000,
            },
            # Section 19: Separated Timeout Source of Truth
            "timeouts": {
                "capture_timeout_ms": 1000,
                "mutation_timeout_ms": 1000,
                "replay_timeout_ms": 2000,
                "max_stop_time_ms": 50.0,
            },
            # Evidence-First Investigation Workflow Capabilities
            "investigation": {
                "capability": "SUPPORTED",
                "evidence_ledger": True,
                "offline_investigation": True,
                "observation_comparison": True,
                "follow_evidence": True,
                "static_code_link": True,
                "schema_version": "1.0.0",
                "read_only_default": True,
            },
        }
        return AgentActionResult(
            success=True,
            action="GET_CAPABILITIES",
            data=res,
            performance={"total_ms": round((time.monotonic() - t0) * 1000, 3)}
        )

    # -------------------------------------------------------------------------
    # Low-Impact Memory Snapshot Operations (Phase 5.1)
    # -------------------------------------------------------------------------

    def capture_memory_snapshot(
        self,
        pid: int,
        policy: str = "ALL_READABLE",
        max_bytes: Optional[int] = None,
        timeout_ms: int = 2000,
        output_dir: Optional[str] = None,
        snapshot_id: Optional[str] = None
    ) -> AgentActionResult:
        """Capture memory regions from target process without halting it via process_vm_readv."""
        t0 = time.monotonic()
        from .memory_capture import MemoryCapture
        if self._memory_capturer is None:
            self._memory_capturer = MemoryCapture()

        if not self._memory_capturer.is_supported:
            return self._error("CAPABILITY_UNSUPPORTED", "process_vm_readv is not supported on this platform", "MEMORY_SNAPSHOT", t0)

        sid = snapshot_id or "M{:04d}".format(int(time.time() * 1000) % 10000)
        target_dir = output_dir or os.path.join(self.raw_snapshots_dir, sid)

        try:
            kwargs: Dict[str, Any] = {
                "pid": pid,
                "policy": policy,
                "output_dir": target_dir,
                "timeout_ms": timeout_ms,
                "snapshot_id": sid,
            }
            if max_bytes is not None:
                kwargs["max_bytes"] = max_bytes

            raw_snap = self._memory_capturer.capture(**kwargs)
            self.memory_snapshots[sid] = raw_snap
            elapsed = round((time.monotonic() - t0) * 1000, 3)

            if raw_snap.status in ("FAILED", "PROCESS_EXITED", "TIMEOUT"):
                return self._error(
                    raw_snap.status,
                    f"Memory capture {raw_snap.status.lower()}: status is {raw_snap.status}",
                    "MEMORY_SNAPSHOT",
                    t0,
                )

            data = raw_snap.to_metadata()
            if raw_snap.status == "PARTIAL":
                data["quality_warning"] = "PARTIAL_CAPTURE: Some memory regions could not be captured or capture timed out"

            return AgentActionResult(
                success=True,
                action="MEMORY_SNAPSHOT",
                data=data,
                performance={"total_ms": elapsed, "capture_duration_us": raw_snap.duration_us}
            )
        except ProcessLookupError as exc:
            return self._error("PROCESS_EXITED", f"Target process not found: {exc}", "MEMORY_SNAPSHOT", t0)
        except PermissionError as exc:
            return self._error("MEMORY_CAPTURE_FAILED", f"Permission denied capturing process: {exc}", "MEMORY_SNAPSHOT", t0)
        except Exception as exc:
            return self._error("MEMORY_CAPTURE_FAILED", str(exc), "MEMORY_SNAPSHOT", t0)

    def analyze_memory_snapshot(
        self,
        memory_snapshot_id: str,
        debug_image: Optional[str] = None,
        output: Optional[str] = None
    ) -> AgentActionResult:
        """Perform offline semantic reconstruction on captured memory without inferior connection."""
        t0 = time.monotonic()
        from .offline_analyzer import OfflineMemoryAnalyzer
        if self._offline_analyzer is None:
            self._offline_analyzer = OfflineMemoryAnalyzer()

        # 1. Resolve raw memory snapshot
        raw_snap = self._resolve_raw_memory_snapshot(memory_snapshot_id)
        if raw_snap is None:
            return self._error("SNAPSHOT_NOT_FOUND", f"Memory snapshot '{memory_snapshot_id}' not found", "ANALYZE_MEMORY_SNAPSHOT", t0)

        # 2. Resolve external debug image
        dimg_path = debug_image
        if not dimg_path and self.controller and hasattr(self.controller, "debug_image_path"):
            dimg_path = self.controller.debug_image_path
        if not dimg_path:
            return self._error("INVALID_FIELD", "debug_image path is required for offline analysis", "ANALYZE_MEMORY_SNAPSHOT", t0)

        try:
            semantic_snap = self._offline_analyzer.analyze(raw_snap, dimg_path)
            if output:
                os.makedirs(os.path.dirname(os.path.abspath(output)), exist_ok=True)
                semantic_snap.write_json(output)

            if self.controller and hasattr(self.controller, "snapshots"):
                self.controller.snapshots[semantic_snap.snapshot_id] = semantic_snap

            context = self._build_context(semantic_snap)
            elapsed = round((time.monotonic() - t0) * 1000, 3)

            return AgentActionResult(
                success=True,
                action="ANALYZE_MEMORY_SNAPSHOT",
                data=context,
                performance={"total_ms": elapsed, "agent_context_generation_ms": elapsed}
            )
        except Exception as exc:
            err_msg = str(exc)
            err_code = "RUNTIME_ERROR"
            if "DEBUG_IMAGE_MISMATCH" in err_msg or "BUILD_ID_MISMATCH" in err_msg:
                err_code = "DEBUG_IMAGE_MISMATCH"
            elif "INVALID_DEBUG_IMAGE" in err_msg:
                err_code = "INVALID_DEBUG_IMAGE"
            return self._error(err_code, f"Offline analysis failed: {err_msg}", "ANALYZE_MEMORY_SNAPSHOT", t0)

    def get_memory_snapshot(self, memory_snapshot_id: str) -> AgentActionResult:
        """Inspect a raw memory snapshot manifest and metadata."""
        t0 = time.monotonic()
        raw_snap = self._resolve_raw_memory_snapshot(memory_snapshot_id)
        if raw_snap is None:
            return self._error("SNAPSHOT_NOT_FOUND", f"Memory snapshot '{memory_snapshot_id}' not found", "GET_MEMORY_SNAPSHOT", t0)

        return AgentActionResult(
            success=True,
            action="GET_MEMORY_SNAPSHOT",
            data=raw_snap.to_dict(),
            performance={"total_ms": round((time.monotonic() - t0) * 1000, 3)}
        )

    def get_modules(self, snapshot_id: Optional[str] = None) -> AgentActionResult:
        """Query discovered runtime modules for a snapshot or active inferior."""
        t0 = time.monotonic()
        # 1. If snapshot_id is given, check memory_snapshots or resolved snapshot
        if snapshot_id:
            raw_snap = self._resolve_raw_memory_snapshot(snapshot_id)
            if raw_snap and raw_snap.modules:
                return AgentActionResult(
                    success=True,
                    action="GET_MODULES",
                    data={"modules": raw_snap.modules},
                    performance={"total_ms": round((time.monotonic() - t0) * 1000, 3)}
                )
            snap, err = self._resolve_snapshot(snapshot_id)
            if snap:
                s_dict = snap.to_dict() if hasattr(snap, "to_dict") else dict(snap)
                prov = s_dict.get("provenance") or {}
                if "modules" in prov:
                    return AgentActionResult(
                        success=True,
                        action="GET_MODULES",
                        data={"modules": prov["modules"]},
                        performance={"total_ms": round((time.monotonic() - t0) * 1000, 3)}
                    )

        # 2. If controller is active, discover from controller maps
        if self.controller and hasattr(self.controller, "maps"):
            from .modules import discover_modules
            pid = 0
            if hasattr(self.controller, "process_info"):
                pinfo = self.controller.process_info() if callable(self.controller.process_info) else self.controller.process_info
                pid = pinfo.get("pid", 0) if isinstance(pinfo, dict) else 0
            maps = self.controller.maps.get_regions() if hasattr(self.controller.maps, "get_regions") else []
            mods = discover_modules(pid, maps, getattr(self.controller, "binary", None))
            return AgentActionResult(
                success=True,
                action="GET_MODULES",
                data={"modules": [m.to_dict() for m in mods]},
                performance={"total_ms": round((time.monotonic() - t0) * 1000, 3)}
            )

        # 3. Default to inspecting cached memory snapshots
        if self.memory_snapshots:
            latest = list(self.memory_snapshots.values())[-1]
            if latest.modules:
                return AgentActionResult(
                    success=True,
                    action="GET_MODULES",
                    data={"modules": latest.modules},
                    performance={"total_ms": round((time.monotonic() - t0) * 1000, 3)}
                )

        return self._error("SNAPSHOT_NOT_FOUND", f"No modules found for '{snapshot_id}'", "GET_MODULES", t0)

    def get_snapshot_provenance(self, snapshot_id: Optional[str] = None) -> AgentActionResult:
        """Retrieve provenance information for a snapshot (raw or semantic)."""
        t0 = time.monotonic()
        # 1. Check raw memory snapshot first if snapshot_id provided
        if snapshot_id:
            raw_snap = self._resolve_raw_memory_snapshot(snapshot_id)
            if raw_snap:
                prov = getattr(raw_snap, "provenance", None)
                if prov is not None:
                    return AgentActionResult(
                        success=True,
                        action="GET_SNAPSHOT_PROVENANCE",
                        data={"provenance": prov},
                        performance={"total_ms": round((time.monotonic() - t0) * 1000, 3)}
                    )
            # Check semantic snapshot
            snap, err = self._resolve_snapshot(snapshot_id)
            if snap:
                s_dict = snap.to_dict() if hasattr(snap, "to_dict") else dict(snap)
                s_inner = s_dict.get("state", {})
                prov = s_dict.get("provenance") or s_inner.get("provenance")
                return AgentActionResult(
                    success=True,
                    action="GET_SNAPSHOT_PROVENANCE",
                    data={"provenance": prov or {}},
                    performance={"total_ms": round((time.monotonic() - t0) * 1000, 3)}
                )
            return self._error("SNAPSHOT_NOT_FOUND", f"Snapshot '{snapshot_id}' not found", "GET_SNAPSHOT_PROVENANCE", t0)

        # 2. If no snapshot_id, check latest snapshot or controller
        snap, err = self._resolve_snapshot(None)
        if snap:
            s_dict = snap.to_dict() if hasattr(snap, "to_dict") else dict(snap)
            s_inner = s_dict.get("state", {})
            prov = s_dict.get("provenance") or s_inner.get("provenance")
            return AgentActionResult(
                success=True,
                action="GET_SNAPSHOT_PROVENANCE",
                data={"provenance": prov or {}},
                performance={"total_ms": round((time.monotonic() - t0) * 1000, 3)}
            )

        if self.memory_snapshots:
            latest = list(self.memory_snapshots.values())[-1]
            prov = getattr(latest, "provenance", None)
            if prov is not None:
                return AgentActionResult(
                    success=True,
                    action="GET_SNAPSHOT_PROVENANCE",
                    data={"provenance": prov},
                    performance={"total_ms": round((time.monotonic() - t0) * 1000, 3)}
                )

        return self._error("SNAPSHOT_NOT_FOUND", "No snapshot available to retrieve provenance", "GET_SNAPSHOT_PROVENANCE", t0)

    def get_memory_summary(self, snapshot_id: Optional[str] = None) -> AgentActionResult:
        """Return UI-friendly MemorySnapshotSummary for a snapshot."""
        t0 = time.monotonic()
        from .memory_snapshot_summary import build_memory_snapshot_summary

        raw_snap = None
        snap = None

        if snapshot_id:
            raw_snap = self._resolve_raw_memory_snapshot(snapshot_id)
            if raw_snap is None:
                snap, err = self._resolve_snapshot(snapshot_id)
        else:
            snap, err = self._resolve_snapshot(None)
            if snap is None and self.memory_snapshots:
                raw_snap = list(self.memory_snapshots.values())[-1]

        if snap is None and raw_snap is None:
            return self._error("SNAPSHOT_NOT_FOUND", f"Snapshot '{snapshot_id}' not found", "GET_MEMORY_SUMMARY", t0)

        modules_res = self.get_modules(snapshot_id)
        modules_list = modules_res.data.get("modules", []) if modules_res.success and isinstance(modules_res.data, dict) else []

        debug_img_info = {
            "status": getattr(self.controller, "debug_image_status", None) if self.controller else None,
            "path": getattr(self.controller, "debug_image_path", None) if self.controller else None,
        }

        snap_dict = snap.to_dict() if hasattr(snap, "to_dict") else (dict(snap) if snap is not None else {})
        if not snap_dict and raw_snap is not None:
            snap_dict = raw_snap.to_dict()

        summary = build_memory_snapshot_summary(
            snap_dict,
            raw_memory_snapshot=raw_snap,
            runtime_modules=modules_list,
            debug_image_info=debug_img_info,
        )

        elapsed = round((time.monotonic() - t0) * 1000, 3)
        return AgentActionResult(
            success=True,
            action="GET_MEMORY_SUMMARY",
            data=summary.to_dict(),
            performance={"total_ms": elapsed}
        )

    def _resolve_raw_memory_snapshot(self, target: str) -> Optional[Any]:
        """Resolve a RawMemorySnapshot by ID or path."""
        from .memory_snapshot import RawMemorySnapshot
        if target in self.memory_snapshots:
            return self.memory_snapshots[target]
        if os.path.exists(target):
            try:
                snap = RawMemorySnapshot.load(target)
                self.memory_snapshots[snap.snapshot_id] = snap
                return snap
            except Exception:
                pass
        potential_dir = os.path.join(self.raw_snapshots_dir, target)
        if os.path.exists(potential_dir):
            try:
                snap = RawMemorySnapshot.load(potential_dir)
                self.memory_snapshots[target] = snap
                return snap
            except Exception:
                pass
        for root_dir in [self.raw_snapshots_dir, self.corpus_dir]:
            if root_dir and os.path.exists(root_dir):
                try:
                    for entry in os.listdir(root_dir):
                        sub = os.path.join(root_dir, entry)
                        if os.path.isdir(sub) and os.path.exists(os.path.join(sub, "metadata.json")):
                            try:
                                s = RawMemorySnapshot.load(sub)
                                self.memory_snapshots[s.snapshot_id] = s
                                if s.snapshot_id == target:
                                    return s
                            except Exception:
                                continue
                except Exception:
                    pass
        return None

    # -------------------------------------------------------------------------
    # Helper & Context Building Methods
    # -------------------------------------------------------------------------

    def _build_context(self, snap: Any, state_id: Optional[str] = None) -> AgentStateContext:
        """Construct a compact AgentStateContext from a raw snapshot."""
        s_data = snap.to_dict() if hasattr(snap, "to_dict") else dict(snap)
        s_inner = s_data.get("snapshot", s_data)

        snap_id = s_data.get("snapshot_id") or s_inner.get("snapshot_id", "S_UNKNOWN")

        # 1. Execution summary
        exec_data = s_data.get("execution") or s_inner.get("execution") or {}
        if exec_data.get("availability") == "UNAVAILABLE":
            exec_summary = {
                "thread_id": None,
                "function": "<unavailable>",
                "frame_level": None,
                "location": None,
                "pc": None,
                "availability": "UNAVAILABLE",
                "reason": exec_data.get("reason", "LOW_IMPACT_MEMORY_SNAPSHOT"),
            }
        else:
            threads = exec_data.get("threads") or []
            top_frame: Dict[str, Any] = {}
            top_thread_id = 1
            if threads:
                top_thread = threads[0]
                top_thread_id = top_thread.get("thread_id", 1)
                frames = top_thread.get("frames") or []
                if frames:
                    top_frame = frames[0]

            exec_summary = {
                "thread_id": top_thread_id,
                "function": top_frame.get("function", "<unknown>"),
                "frame_level": top_frame.get("level", 0),
                "location": top_frame.get("location"),
                "pc": None,  # Sanitized: do not leak raw instruction memory address; location/function are semantic
            }

        # 2. Objects summary
        objects_data = self._get_objects_from_snapshot(s_data)
        object_summaries: List[Dict[str, Any]] = []
        for obj in objects_data[:10]:  # Top 10 objects for compact context
            field_dict = {}
            for f in obj.get("fields", []):
                field_dict[f.get("name")] = self._sanitize_field_value(f)
            object_summaries.append({
                "object_id": obj.get("object_id"),
                "type": obj.get("type"),
                "storage": obj.get("storage"),
                "fields": field_dict
            })

        # 3. Statistics
        persistent = s_data.get("persistent") or s_inner.get("persistent") or {}
        stats = persistent.get("statistics") or {}
        stats_summary = {
            "object_count": stats.get("object_count", len(objects_data)),
            "root_count": stats.get("root_count", len(persistent.get("roots", []))),
            "edge_count": stats.get("edge_count", 0),
        }

        # 4. State Hash & Provenance
        h = compute_state_hash(snap)
        prov = s_data.get("provenance") or s_inner.get("provenance")

        return AgentStateContext(
            snapshot_id=snap_id,
            state_id=state_id or self.corpus.hash_to_state.get(h),
            state_hash=h,
            execution=exec_summary,
            objects=object_summaries,
            statistics=stats_summary,
            provenance=prov
        )

    def _resolve_snapshot(self, snapshot_id: Optional[str]) -> Tuple[Optional[Any], Optional[Tuple[str, str]]]:
        """Resolve a snapshot from controller or corpus."""
        if snapshot_id:
            if self.controller and snapshot_id in self.controller.snapshots:
                return self.controller.snapshots[snapshot_id], None
            if hasattr(self, "memory_snapshots") and snapshot_id in self.memory_snapshots:
                return self.memory_snapshots[snapshot_id], None
            c_snap = self.corpus.get(snapshot_id)
            if c_snap:
                return c_snap, None
            if hasattr(self, "corpus") and hasattr(self.corpus, "states"):
                for s_id, s_meta in self.corpus.states.items():
                    if s_meta.get("snapshot_id") == snapshot_id:
                        c_snap = self.corpus.get(s_id)
                        if c_snap:
                            return c_snap, None
            return None, ("SNAPSHOT_NOT_FOUND", f"Snapshot '{snapshot_id}' not found")

        # Default to latest controller snapshot
        if self.controller:
            if self.controller._latest:
                return self.controller._latest, None
            try:
                snap = self.controller.observe()
                if snap:
                    return snap, None
            except Exception:
                pass
        return None, ("SNAPSHOT_NOT_FOUND", "No active snapshot available. Generate a snapshot first using runtime_observe() or runtime_capture_memory(), or evaluate variables directly via runtime_eval_memory_path().")

    @staticmethod
    def _get_objects_from_snapshot(snap: Any) -> List[Dict[str, Any]]:
        s_data = snap.to_dict() if hasattr(snap, "to_dict") else dict(snap)
        s_inner = s_data.get("snapshot", s_data)
        persistent = s_data.get("persistent") or s_inner.get("persistent") or {}
        return persistent.get("objects") or s_data.get("objects") or []

    @staticmethod
    def _sanitize_field_value(field_dict: Dict[str, Any]) -> Any:
        """Return a clean semantic representation for a field value, eliminating raw memory addresses."""
        obj_ref = field_dict.get("object_ref")
        if obj_ref:
            return obj_ref
        ftype = str(field_dict.get("type", ""))
        val = field_dict.get("value")
        if ftype.endswith("*") or "pointer" in ftype.lower():
            if val in ("0x0", "0x00000000", "0x0000000000000000", "null", "nullptr", None, 0):
                return "<null>"
            return "<pointer>"
        if isinstance(val, str) and (val.startswith("0x") or val.startswith("0X")):
            if val.lower() in ("0x0", "0x00000000", "0x0000000000000000"):
                return "<null>"
            return "<pointer>"
        return val

    def _mutation_refused(self, action: str, t_start: float, low_impact_gate: bool = True) -> Optional[AgentActionResult]:
        """IMP-019: refuse every live state-changing operation unless the runtime was started with allow_mutation=True.

        allow_mutation is fixed at construction and is the only switch; the observation mode cannot enable
        mutation. A mutation-enabled runtime that is currently observing in LOW_IMPACT mode still refuses
        the GDB-backed operations (pre-existing LOW_IMPACT capability gate).
        """
        if not getattr(self, "allow_mutation", False):
            return self._error(
                "CAPABILITY_UNSUPPORTED",
                f"{action} is not supported in LOW_IMPACT / read-only operation: it changes live target state and "
                "the runtime was started without allow_mutation (construct the runtime with allow_mutation=True; the web server never does).",
                action,
                t_start,
            )
        if low_impact_gate and getattr(self, "observation_mode", "LOW_IMPACT") == "LOW_IMPACT":
            return self._error(
                "CAPABILITY_UNSUPPORTED",
                f"{action} is not supported in LOW_IMPACT observation mode",
                action,
                t_start,
            )
        return None

    @staticmethod
    def _error(code: str, message: str, action: str, t_start: float) -> AgentActionResult:
        return AgentActionResult(
            success=False,
            action=action,
            data=None,
            error=AgentActionError(code=code, message=message),
            performance={"total_ms": round((time.monotonic() - t_start) * 1000, 3)}
        )

    # -------------------------------------------------------------------------
    # Fast Runtime Snapshot + Offline State Laboratory Operations
    # -------------------------------------------------------------------------

    def fast_capture(
        self,
        pid: Optional[int] = None,
        plan: Optional[Union[CapturePlan, Dict[str, Any]]] = None,
        policy: Optional[Union[CaptureSafetyPolicy, Dict[str, Any]]] = None,
        snapshot_id: Optional[str] = None,
        debug_image: Optional[str] = None,
        symbol_context: Optional[Dict[str, Any]] = None,
    ) -> AgentActionResult:
        """Perform ultra-fast process capture (<10 ms target stop time) followed by offline reconstruction."""
        t0 = time.monotonic()
        target_pid = pid
        if target_pid is None:
            ctrl = self.controller
            if ctrl and hasattr(ctrl, "attached_pid") and ctrl.attached_pid:
                target_pid = ctrl.attached_pid
            elif ctrl and hasattr(ctrl, "backend") and hasattr(ctrl.backend, "process_info"):
                pinfo = ctrl.backend.process_info()
                target_pid = pinfo.get("pid")

        if not target_pid or target_pid <= 0:
            return self._error("PROCESS_NOT_FOUND", "Valid running PID required for fast state capture", "FAST_CAPTURE", t0)

        plan_obj = plan if isinstance(plan, CapturePlan) else (
            CapturePlan.from_dict(plan) if isinstance(plan, dict) else CapturePlanBuilder.build_zero_stop_plan()
        )
        policy_obj = policy if isinstance(policy, CaptureSafetyPolicy) else (
            CaptureSafetyPolicy(**policy) if isinstance(policy, dict) else CaptureSafetyPolicy()
        )

        backend = self._capture_backend or get_default_capture_backend()
        try:
            raw_snap = backend.capture(
                pid=target_pid,
                plan=plan_obj,
                policy=policy_obj,
                snapshot_id=snapshot_id
            )
        except Exception as exc:
            return self._error("CAPTURE_FAILED", f"Fast capture failed: {exc}", "FAST_CAPTURE", t0)

        lat_report = raw_snap.observation_metadata.get("latency_report")
        self._last_capture_latency_report = lat_report

        # Offline semantic reconstruction purely from captured raw memory
        engine = OfflineSemanticEngine()
        semantic_state = engine.reconstruct(
            raw_snapshot=raw_snap,
            symbol_context=symbol_context,
            debug_image=debug_image
        )

        # Store in State Laboratory and StateCorpus
        self.state_lab.add_snapshot(semantic_state)
        legacy_snap = semantic_state.to_snapshot()
        self.corpus.add(legacy_snap, metadata={
            "interesting_reasons": ["FAST_CAPTURE"],
            "state_hash": semantic_state.state_hash,
            "latency_report": lat_report,
        })

        res_data = {
            "snapshot_id": semantic_state.snapshot_id,
            "state_hash": semantic_state.state_hash,
            "pid": target_pid,
            "capture_backend": raw_snap.capture_backend,
            "capture_mode": plan_obj.mode,
            "latency_report": lat_report,
            "objects_count": len(semantic_state.objects),
            "roots_count": len(semantic_state.roots),
            "threads_count": len(semantic_state.threads),
            "captured_bytes": raw_snap.provenance.get("captured_bytes", 0),
            "provenance": semantic_state.provenance,
        }

        return AgentActionResult(
            success=True,
            action="FAST_CAPTURE",
            data=res_data,
            performance={"total_ms": round((time.monotonic() - t0) * 1000, 3)}
        )

    def mutate_snapshot(
        self,
        snapshot_id: str,
        target: str,
        value: Any,
        branch_name: Optional[str] = None
    ) -> AgentActionResult:
        """Create a new child state branch with the mutated field, leaving parent immutable."""
        t0 = time.monotonic()
        try:
            child_state, diff = self.state_lab.mutate(
                parent_id=snapshot_id,
                target=target,
                new_value=value,
                branch_name=branch_name
            )
            child_snap = child_state.to_snapshot()
            self.corpus.add(child_snap, metadata={
                "interesting_reasons": ["SNAPSHOT_MUTATION"],
                "state_hash": child_state.state_hash,
                "parent_snapshot": snapshot_id,
            })

            return AgentActionResult(
                success=True,
                action="SNAPSHOT_MUTATE",
                data={
                    "snapshot_id": child_state.snapshot_id,
                    "parent_snapshot": snapshot_id,
                    "state_hash": child_state.state_hash,
                    "diff": diff,
                    "provenance": child_state.provenance,
                },
                performance={"total_ms": round((time.monotonic() - t0) * 1000, 3)}
            )
        except Exception as exc:
            return self._error("MUTATION_FAILED", str(exc), "SNAPSHOT_MUTATE", t0)

    def branch_snapshot(
        self,
        snapshot_id: str,
        branch_name: Optional[str] = None
    ) -> AgentActionResult:
        """Create an explicit logical branch from an existing snapshot."""
        t0 = time.monotonic()
        try:
            child_state = self.state_lab.branch(snapshot_id, branch_name=branch_name)
            return AgentActionResult(
                success=True,
                action="SNAPSHOT_BRANCH",
                data={
                    "snapshot_id": child_state.snapshot_id,
                    "parent_snapshot": snapshot_id,
                    "state_hash": child_state.state_hash,
                    "branch_info": child_state.branch_info,
                },
                performance={"total_ms": round((time.monotonic() - t0) * 1000, 3)}
            )
        except Exception as exc:
            return self._error("BRANCH_FAILED", str(exc), "SNAPSHOT_BRANCH", t0)

    def diff_snapshots(self, parent_id: str, child_id: str) -> AgentActionResult:
        """Compute semantic diff between two snapshot branches."""
        t0 = time.monotonic()
        try:
            diff = self.state_lab.diff(parent_id, child_id)
            return AgentActionResult(
                success=True,
                action="SNAPSHOT_DIFF",
                data=diff,
                performance={"total_ms": round((time.monotonic() - t0) * 1000, 3)}
            )
        except Exception as exc:
            return self._error("DIFF_FAILED", str(exc), "SNAPSHOT_DIFF", t0)

    def analyze_impact(
        self,
        snapshot_id: str,
        target: str,
        new_value: Any = None,
        candidate_id: Optional[str] = None
    ) -> AgentActionResult:
        """Analyze thread and object impact for a proposed or executed mutation."""
        t0 = time.monotonic()
        state = self.state_lab.get_snapshot(snapshot_id)
        if not state:
            snap, _ = self._resolve_snapshot(snapshot_id)
            if snap:
                state = SemanticState.from_snapshot(snap)
            else:
                return self._error("SNAPSHOT_NOT_FOUND", f"Snapshot {snapshot_id} not found", "ANALYZE_IMPACT", t0)

        cand_dict = None
        if candidate_id and candidate_id in self._cached_candidates:
            c = self._cached_candidates[candidate_id]
            cand_dict = c.to_dict() if hasattr(c, "to_dict") else dict(c)

        impact = ThreadImpactAnalyzer.analyze(state, target=target, new_value=new_value, candidate=cand_dict)
        return AgentActionResult(
            success=True,
            action="ANALYZE_IMPACT",
            data=impact,
            performance={"total_ms": round((time.monotonic() - t0) * 1000, 3)}
        )

    def replay_mutation(
        self,
        snapshot_id: str,
        target_object_id: str,
        field_name: str,
        value: Any
    ) -> AgentActionResult:
        """Attempt replay of a snapshot mutation onto a live process."""
        t0 = time.monotonic()
        refused = self._mutation_refused("REPLAY_MUTATION", t0, low_impact_gate=False)
        if refused:
            return refused
        res = StateReplayer.replay(
            controller=self.controller,
            target_object_id=target_object_id,
            field_name=field_name,
            value=value
        )
        return AgentActionResult(
            success=res.get("completed", False) or res.get("capability") == "SUPPORTED",
            action="REPLAY_MUTATION",
            data=res,
            error=AgentActionError(code="REPLAY_ERROR", message=res["error"]) if res.get("error") and not res.get("completed") else None,
            performance={"total_ms": round((time.monotonic() - t0) * 1000, 3)}
        )

    # -------------------------------------------------------------------------
    # Investigation Workflow API (Evidence-First Investigation)
    # -------------------------------------------------------------------------

    def start_investigation(
        self,
        goal: str,
        snapshot_id: Optional[str] = None,
        memory_snapshot_path: Optional[str] = None,
        pid: Optional[int] = None,
        debug_image: Optional[str] = None,
        constraints: Optional[Dict[str, Any]] = None,
        budgets: Optional[Dict[str, Any]] = None,
        authorize_target: bool = False,
        watch_session_id: Optional[str] = None,
        observation_window: Optional[Dict[str, Any]] = None,
    ) -> AgentActionResult:
        """Start an evidence-first investigation wrapping existing capabilities."""
        t0 = time.monotonic()
        try:
            res = self.investigation_manager.start_investigation(
                goal=goal,
                snapshot_id=snapshot_id,
                memory_snapshot_path=memory_snapshot_path,
                pid=pid,
                debug_image=debug_image,
                constraints=constraints,
                budgets=budgets,
                authorize_target=authorize_target,
                watch_session_id=watch_session_id,
                observation_window=observation_window,
                watch_manager=self.watch_session_manager,
            )
            status = res.get("status")
            err_msg = res.get("summary", {}).get("error", "Investigation failed")
            err_code = "INVESTIGATION_ERROR"
            if "Invalid PID" in err_msg or "out of valid range" in err_msg or "Conflicting target" in err_msg:
                err_code = "INVALID_PARAM"
            elif "exited during capture" in err_msg or ("ESRCH" in err_msg and "exited" in err_msg):
                err_code = "TARGET_EXITED"
            elif "not found (ESRCH)" in err_msg:
                err_code = "TARGET_NOT_FOUND"
            elif "Permission denied" in err_msg:
                err_code = "PERMISSION_DENIED"
            elif "Build ID mismatch" in err_msg or "BUILD_ID_MISMATCH" in err_msg:
                err_code = "BUILD_ID_MISMATCH"

            return AgentActionResult(
                success=status in ("COMPLETED", "PARTIAL", "RUNNING", "BLOCKED"),
                action="START_INVESTIGATION",
                data=res,
                error=AgentActionError(code=err_code, message=err_msg) if status == "FAILED" else None,
                performance={"total_ms": round((time.monotonic() - t0) * 1000, 3)},
            )
        except Exception as exc:
            return self._error("INVESTIGATION_ERROR", str(exc), "START_INVESTIGATION", t0)

    def get_investigation_status(self, investigation_id: str) -> AgentActionResult:
        """Retrieve progress and stage status for an investigation session."""
        t0 = time.monotonic()
        res = self.investigation_manager.get_investigation_status(investigation_id)
        if "error" in res and res.get("status") == "NOT_FOUND":
            return self._error("NOT_FOUND", res["error"], "GET_INVESTIGATION_STATUS", t0)
        return AgentActionResult(
            success=True,
            action="GET_INVESTIGATION_STATUS",
            data=res,
            performance={"total_ms": round((time.monotonic() - t0) * 1000, 3)},
        )

    def get_evidence(
        self,
        investigation_id: str,
        evidence_id: Optional[str] = None,
        finding_id: Optional[str] = None,
    ) -> AgentActionResult:
        """Retrieve machine-readable evidence and provenance chain."""
        t0 = time.monotonic()
        res = self.investigation_manager.get_evidence(investigation_id, evidence_id=evidence_id, finding_id=finding_id)
        if "error" in res:
            return self._error("NOT_FOUND", res["error"], "GET_EVIDENCE", t0)
        return AgentActionResult(
            success=True,
            action="GET_EVIDENCE",
            data=res,
            performance={"total_ms": round((time.monotonic() - t0) * 1000, 3)},
        )

    def compare_observations(
        self,
        investigation_id: str,
        snapshot_a: str,
        snapshot_b: str,
    ) -> AgentActionResult:
        """Compare two runtime observations semantically, logging uncertainty and differences."""
        t0 = time.monotonic()
        res = self.investigation_manager.compare_observations(investigation_id, snapshot_a, snapshot_b)
        if "error" in res:
            return self._error("COMPARE_ERROR", res["error"], "COMPARE_OBSERVATIONS", t0)
        return AgentActionResult(
            success=True,
            action="COMPARE_OBSERVATIONS",
            data=res,
            performance={"total_ms": round((time.monotonic() - t0) * 1000, 3)},
        )

    def follow_evidence(
        self,
        investigation_id: str,
        evidence_id: str,
        direction: str = "related_objects",
    ) -> AgentActionResult:
        """Discover connected objects, fields, functions, or static references."""
        t0 = time.monotonic()
        res = self.investigation_manager.follow_evidence(investigation_id, evidence_id, direction=direction)
        if "error" in res:
            return self._error("NOT_FOUND", res["error"], "FOLLOW_EVIDENCE", t0)
        return AgentActionResult(
            success=True,
            action="FOLLOW_EVIDENCE",
            data=res,
            performance={"total_ms": round((time.monotonic() - t0) * 1000, 3)},
        )

    def get_next_steps(self, investigation_id: str) -> AgentActionResult:
        """Propose evidence-driven follow-up recommendations."""
        t0 = time.monotonic()
        steps = self.investigation_manager.get_next_steps(investigation_id)
        return AgentActionResult(
            success=True,
            action="GET_NEXT_STEPS",
            data={"investigation_id": investigation_id, "next_steps": steps},
            performance={"total_ms": round((time.monotonic() - t0) * 1000, 3)},
        )

    def get_investigation_report(self, investigation_id: str) -> AgentActionResult:
        """Synthesize a complete evidence-first investigation report."""
        t0 = time.monotonic()
        rep = self.investigation_manager.generate_report(investigation_id)
        if "error" in rep:
            return self._error("NOT_FOUND", rep["error"], "GET_INVESTIGATION_REPORT", t0)
        return AgentActionResult(
            success=True,
            action="GET_INVESTIGATION_REPORT",
            data=rep,
            performance={"total_ms": round((time.monotonic() - t0) * 1000, 3)},
        )

    def get_hypotheses(
        self,
        investigation_id: str,
        status_filter: Optional[str] = None,
    ) -> AgentActionResult:
        """Retrieve structured hypotheses for an investigation session."""
        t0 = time.monotonic()
        hypos = self.investigation_manager.get_hypotheses(investigation_id, status_filter=status_filter)
        return AgentActionResult(
            success=True,
            action="GET_HYPOTHESES",
            data={"investigation_id": investigation_id, "hypotheses": hypos},
            performance={"total_ms": round((time.monotonic() - t0) * 1000, 3)},
        )

    def evaluate_hypothesis(
        self,
        investigation_id: str,
        hypothesis_id: str,
        new_evidence: Optional[Dict[str, Any]] = None,
        deterministic_transition_verified: bool = False,
        proof_evidence_id: Optional[str] = None,
    ) -> AgentActionResult:
        """Evaluate a hypothesis against the evidence ledger."""
        t0 = time.monotonic()
        res = self.investigation_manager.evaluate_hypothesis(
            investigation_id,
            hypothesis_id,
            new_evidence_data=new_evidence,
            deterministic_transition_verified=deterministic_transition_verified,
            proof_evidence_id=proof_evidence_id,
        )
        if not res.get("success", False):
            return self._error("HYPOTHESIS_EVAL_ERROR", res.get("error", "Failed to evaluate hypothesis"), "EVALUATE_HYPOTHESIS", t0)
        return AgentActionResult(
            success=True,
            action="EVALUATE_HYPOTHESIS",
            data=res,
            performance={"total_ms": round((time.monotonic() - t0) * 1000, 3)},
        )

    def execute_observation(
        self,
        investigation_id: str,
        observation_id: str,
        result_data: Optional[Dict[str, Any]] = None,
    ) -> AgentActionResult:
        """Execute or record an observation step, update ledger, and re-evaluate hypotheses."""
        t0 = time.monotonic()
        res = self.investigation_manager.execute_observation(
            investigation_id,
            observation_id,
            result_data=result_data,
        )
        if not res.get("success", False):
            code = "AUTHORIZATION_REQUIRED" if res.get("blocked") else "OBSERVATION_ERROR"
            return self._error(code, res.get("error", "Failed to execute observation"), "EXECUTE_OBSERVATION", t0)
        return AgentActionResult(
            success=True,
            action="EXECUTE_OBSERVATION",
            data=res,
            performance={"total_ms": round((time.monotonic() - t0) * 1000, 3)},
        )

    def get_investigation_timeline(self, investigation_id: str) -> AgentActionResult:
        """Retrieve the chronological audit timeline for an investigation session."""
        t0 = time.monotonic()
        res = self.investigation_manager.get_investigation_timeline(investigation_id)
        if not res.get("success", False):
            return self._error("INVESTIGATION_NOT_FOUND", res.get("error", "Failed to retrieve timeline"), "GET_INVESTIGATION_TIMELINE", t0)
        return AgentActionResult(
            success=True,
            action="GET_INVESTIGATION_TIMELINE",
            data=res,
            performance={"total_ms": round((time.monotonic() - t0) * 1000, 3)},
        )

    def get_finding_drilldown(self, investigation_id: str, finding_id: str) -> AgentActionResult:
        """Resolve full semantic drill-down path from finding to causal attribution."""
        t0 = time.monotonic()
        res = self.investigation_manager.get_finding_drilldown(investigation_id, finding_id)
        if not res.get("success", False):
            return self._error("FINDING_NOT_FOUND", res.get("error", "Failed to resolve finding drilldown"), "GET_FINDING_DRILLDOWN", t0)
        return AgentActionResult(
            success=True,
            action="GET_FINDING_DRILLDOWN",
            data=res,
            performance={"total_ms": round((time.monotonic() - t0) * 1000, 3)},
        )

    def run_investigation_cycle(
        self,
        investigation_id: str,
        max_iterations: int = 5,
        max_observations: int = 10,
        stop_on_contradiction: bool = False,
    ) -> AgentActionResult:
        """Run an autonomous or bounded iterative investigation cycle."""
        t0 = time.monotonic()
        res = self.investigation_manager.run_investigation_cycle(
            investigation_id,
            max_iterations=max_iterations,
            max_observations=max_observations,
            stop_on_contradiction=stop_on_contradiction,
        )
        if not res.get("success", False):
            return self._error("CYCLE_ERROR", res.get("error", "Investigation cycle failed"), "RUN_INVESTIGATION_CYCLE", t0)
        return AgentActionResult(
            success=True,
            action="RUN_INVESTIGATION_CYCLE",
            data=res,
            performance={"total_ms": round((time.monotonic() - t0) * 1000, 3)},
        )

    def step_investigation_cycle(self, investigation_id: str) -> AgentActionResult:
        """Execute a single step/observation in the investigation cycle."""
        t0 = time.monotonic()
        res = self.investigation_manager.step_investigation_cycle(investigation_id)
        if not res.get("success", False):
            return self._error("CYCLE_STEP_ERROR", res.get("error", "Failed to step cycle"), "STEP_INVESTIGATION_CYCLE", t0)
        return AgentActionResult(
            success=True,
            action="STEP_INVESTIGATION_CYCLE",
            data=res,
            performance={"total_ms": round((time.monotonic() - t0) * 1000, 3)},
        )

    def propose_hypothesis(self, investigation_id: str, hypothesis_data: Dict[str, Any]) -> AgentActionResult:
        """Propose and validate a new hypothesis (deterministic or LLM-generated)."""
        t0 = time.monotonic()
        res = self.investigation_manager.propose_hypothesis(investigation_id, hypothesis_data)
        if not res.get("success", False):
            return self._error("PROPOSAL_ERROR", res.get("error", "Failed to propose hypothesis"), "PROPOSE_HYPOTHESIS", t0)
        return AgentActionResult(
            success=True,
            action="PROPOSE_HYPOTHESIS",
            data=res,
            performance={"total_ms": round((time.monotonic() - t0) * 1000, 3)},
        )

    def save_investigation_session(self, investigation_id: str, file_path: Optional[str] = None) -> AgentActionResult:
        """Save investigation session to disk."""
        t0 = time.monotonic()
        res = self.investigation_manager.save_session(investigation_id, file_path=file_path)
        if not res.get("success", False):
            return self._error("SAVE_ERROR", res.get("error", "Failed to save session"), "SAVE_INVESTIGATION_SESSION", t0)
        return AgentActionResult(
            success=True,
            action="SAVE_INVESTIGATION_SESSION",
            data=res,
            performance={"total_ms": round((time.monotonic() - t0) * 1000, 3)},
        )

    def load_investigation_session(self, file_path_or_data: Union[str, Dict[str, Any]]) -> AgentActionResult:
        """Load and verify an investigation session from disk or dictionary."""
        t0 = time.monotonic()
        res = self.investigation_manager.load_session(file_path_or_data)
        if not res.get("success", False):
            return self._error("LOAD_ERROR", res.get("error", "Failed to load session"), "LOAD_INVESTIGATION_SESSION", t0)
        return AgentActionResult(
            success=True,
            action="LOAD_INVESTIGATION_SESSION",
            data=res,
            performance={"total_ms": round((time.monotonic() - t0) * 1000, 3)},
        )

    def cancel_observation(self, investigation_id: str, observation_id: str, reason: Optional[str] = None) -> AgentActionResult:
        """Cancel a proposed or pending follow-up observation."""
        t0 = time.monotonic()
        res = self.investigation_manager.cancel_observation(investigation_id, observation_id, reason=reason)
        if not res.get("success", False):
            return self._error("CANCEL_ERROR", res.get("error", "Failed to cancel observation"), "CANCEL_OBSERVATION", t0)
        return AgentActionResult(
            success=True,
            action="CANCEL_OBSERVATION",
            data=res,
            performance={"total_ms": round((time.monotonic() - t0) * 1000, 3)},
        )

    def analyze_investigation_chat(
        self,
        investigation_id: str,
        message: str,
        request_id: Optional[str] = None,
        provider_override: Optional[str] = None,
        allow_fallback: bool = False,
        locale: str = "en",
    ) -> AgentActionResult:
        """Execute conversational analysis grounded strictly in investigation session evidence."""
        t0 = time.monotonic()
        res = self.investigation_manager.analyze_chat(
            investigation_id=investigation_id,
            message=message,
            request_id=request_id,
            provider_override=provider_override,
            allow_fallback=allow_fallback,
            locale=locale,
        )
        if not res.get("success", False):
            err_code = res.get("error_code") or "CONVERSATIONAL_ANALYSIS_ERROR"
            return self._error(err_code, res.get("error", "Failed to analyze chat"), "ANALYZE_INVESTIGATION_CHAT", t0)
        return AgentActionResult(
            success=True,
            action="ANALYZE_INVESTIGATION_CHAT",
            data=res.get("result"),
            performance={"total_ms": round((time.monotonic() - t0) * 1000, 3)},
        )

    def chat_investigation(
        self,
        investigation_id: str,
        message: str,
        request_id: Optional[str] = None,
        provider_override: Optional[str] = None,
        allow_fallback: bool = True,
        locale: Optional[str] = None,
    ) -> AgentActionResult:
        """Convenience alias for conversational investigation chat supporting automatic locale and fallback."""
        eff_locale = locale or ("ko" if any("\uac00" <= ch <= "\ud7a3" for ch in message) else "en")
        return self.analyze_investigation_chat(
            investigation_id=investigation_id,
            message=message,
            request_id=request_id,
            provider_override=provider_override,
            allow_fallback=allow_fallback,
            locale=eff_locale,
        )

    def cancel_investigation_chat(self, request_id: Optional[str] = None) -> AgentActionResult:
        """Cancel an in-flight conversational analysis request and terminate child processes."""
        t0 = time.monotonic()
        if not request_id:
            return self._error("INVALID_FIELD", "request_id is required to cancel chat", "CANCEL_INVESTIGATION_CHAT", t0)
        res = self.investigation_manager.cancel_chat(request_id)
        return AgentActionResult(
            success=res.get("success", True),
            action="CANCEL_INVESTIGATION_CHAT",
            data=res,
            performance={"total_ms": round((time.monotonic() - t0) * 1000, 3)},
        )

    def get_llm_status(self) -> AgentActionResult:
        """Return safe status of LLM provider without secrets."""
        t0 = time.monotonic()
        status = self.investigation_manager.get_llm_status()
        return AgentActionResult(
            success=True,
            action="GET_LLM_STATUS",
            data=status,
            performance={"total_ms": round((time.monotonic() - t0) * 1000, 3)},
        )



