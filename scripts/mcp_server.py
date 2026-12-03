#!/usr/bin/env python3
"""dynamicState MCP Server

Model Context Protocol (MCP) server for dynamicState runtime state exploration,
live memory capture, and C++ semantic investigation.
"""

from dataclasses import asdict
import asyncio
import json
import os
import sys
from typing import Any, Dict, List, Optional, Tuple, Union

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

try:
    from mcp.server.mcpserver import MCPServer
except ImportError as _mcp_import_error:
    # Fail loudly: a server that silently does nothing looks like a hung agent connection.
    # The standalone entry point exits non-zero; importing this module without `mcp` (tests, tooling)
    # keeps a minimal stand-in that registers tools but cannot serve.
    MCP_INSTALL_HINT = (
        "dynamicState MCP server: the 'mcp' package (>=2.0) is not installed or is too old "
        f"({_mcp_import_error}).\n"
        "Install it with:  python3 -m pip install 'mcp>=2.0.0,<3'   (or install this project: python3 -m pip install .)"
    )
    if __name__ == "__main__":
        print(MCP_INSTALL_HINT, file=sys.stderr)
        sys.exit(2)

    class MCPServer:  # type: ignore[no-redef]
        def __init__(self, name: str, version: str = "1.0.0", description: str = "", instructions: str = ""):
            self.name = name
            self.version = version
            self.description = description
            self.instructions = instructions
            self.tools = {}

        def tool(self, name: Optional[str] = None):
            def decorator(fn):
                t_name = name or fn.__name__
                self.tools[t_name] = fn
                return fn
            return decorator

        async def call_tool(self, name: str, arguments: Optional[Dict[str, Any]] = None):
            if name not in self.tools:
                raise ValueError(f"Unknown MCP tool: {name}")
            fn = self.tools[name]
            result = fn(**(arguments or {}))
            if asyncio.iscoroutine(result):
                result = await result
            text = result if isinstance(result, str) else json.dumps(result, default=str)

            class _FallbackTextContent:
                def __init__(self, text_val: str):
                    self.type = "text"
                    self.text = text_val

            class _FallbackCallToolResult:
                def __init__(self, text_val: str):
                    self.content = [_FallbackTextContent(text_val)]
                    self.isError = False
                    self.is_error = False

            return _FallbackCallToolResult(text)

        def run(self, transport: str = "stdio"):
            print(MCP_INSTALL_HINT, file=sys.stderr)
            sys.exit(2)
from extractor.agent_runtime import AgentRuntime
from extractor.diagnostic_recipes import DiagnosticRecipeRegistry
from extractor.observation_budget import ObservationBudgetLimits, ObservationBudgetTracker

from extractor.agent_skill import skill_body, workflow_steps

# The workflow text is the agent skill (skills/diagnose-process/SKILL.md); instructions and
# runtime_get_playbook are generated from it so they cannot drift.
server = MCPServer(
    name="dynamicstate",
    version="1.0.0",
    description="dynamicState runtime state exploration and live memory capture engine",
    instructions=skill_body(),
)


def _default_corpus_dir() -> str:
    """Source checkout: <repo>/corpus. Installed package: never write into site-packages."""
    env = os.environ.get("DYNAMICSTATE_CORPUS_DIR")
    if env:
        return env
    if os.path.isdir(os.path.join(PROJECT_ROOT, "scripts")) and os.path.isdir(os.path.join(PROJECT_ROOT, "extractor")):
        return os.path.join(PROJECT_ROOT, "corpus")
    return os.path.join(os.path.expanduser("~"), ".dynamicstate", "corpus")


runtime = AgentRuntime(corpus_dir=_default_corpus_dir())


import functools


def _validate_mcp_pid(pid: Any, allow_none: bool = True) -> Optional[int]:
    """Validates and normalizes a PID parameter for MCP tools.
    
    Compatibility Policy:
    - Rejects booleans (`True`/`False` are not valid PIDs).
    - Accepts positive integers > 1.
    - Accepts integral floats (e.g. `123.0`) and decimal strings (`"123.0"`) for JSON number interoperability.
    - Strictly rejects fractional numeric values (e.g. `123.45`, `"123.45"`).
    - Rejects negative numbers, PID 0 (when required), and PID 1 (init/systemd).
    - Strictly rejects unsupported types (list, dict, tuple, etc.).
    """
    if isinstance(pid, bool):
        raise ValueError("Invalid target PID: boolean values are not valid PIDs")
    if pid is None:
        if not allow_none:
            raise ValueError("No target PID provided and no target session bound")
        return None
    if not isinstance(pid, (int, float, str)):
        raise ValueError(f"Unsupported PID type: {type(pid).__name__}")
    if isinstance(pid, float):
        if not pid.is_integer():
            raise ValueError(f"Invalid fractional PID {pid}: PID must be an integer > 1")
        pid = int(pid)
    if isinstance(pid, str):
        s = pid.strip()
        if not s:
            if not allow_none:
                raise ValueError("No target PID provided and no target session bound")
            return None
        if "." in s:
            try:
                f_val = float(s)
                if not f_val.is_integer():
                    raise ValueError(f"Invalid fractional PID '{s}': PID must be an integer > 1")
                pid = int(f_val)
                s = str(pid)
            except ValueError as ve:
                if "fractional" in str(ve):
                    raise
                raise ValueError(f"Invalid non-numeric PID '{s}'")
        if s.startswith("-") or s == "1":
            raise ValueError(f"Invalid or reserved system PID '{s}': PID must be an integer > 1")
        if s.isdigit():
            p_int = int(s)
            if p_int <= 1:
                if p_int == 0 and allow_none:
                    return None
                raise ValueError(f"Invalid or reserved system PID {p_int}: PID must be an integer > 1")
            return p_int
        raise ValueError(f"Invalid non-numeric PID '{s}'")
    if isinstance(pid, int):
        p_int = pid
        if p_int == 1 or p_int < 0:
            raise ValueError(f"Invalid or reserved system PID {p_int}: PID must be an integer > 1 (PID 1 is reserved)")
        if p_int == 0:
            if not allow_none:
                raise ValueError("Invalid target PID 0: PID must be an integer > 1")
            return None
        return p_int
    raise ValueError(f"Unsupported PID type: {type(pid).__name__}")


def _normalize_mcp_error(err_msg: Any, explicit_code: Optional[str] = None) -> Tuple[str, Optional[str]]:
    """Normalize raw error messages and exception codes into machine-readable MCP error codes and recovery hints.
    
    Precedence & Guarantees:
    1. Preserves explicit domain error codes (`explicit_code in domain_codes`) without heuristic mutation.
    2. Fallback heuristic pattern matching only applies when code is generic (`ValueError`, `RuntimeError`, etc.) or None.
    3. Handles collisions cleanly (NO_TARGET_SPECIFIED vs INVALID_PID, BUILD_ID_MISMATCH vs DEBUG_IMAGE_NOT_FOUND, etc.).
    4. Guards against incidental substring false-positives (e.g. 'timeout_counter' does not trigger TIMEOUT).
    5. Unknown exception types remain distinguishable instead of being collapsed to misleading domain codes.
    
    Returns:
        (error_code, recovery_hint)
    """
    domain_codes = {
        "NO_TARGET_SPECIFIED",
        "INVALID_PID",
        "BUILD_ID_MISMATCH",
        "DEBUG_IMAGE_NOT_FOUND",
        "MISSING_DWARF",
        "SESSION_NOT_FOUND",
        "SNAPSHOT_NOT_FOUND",
        "OBJECT_NOT_FOUND",
        "PROCESS_EXITED",
        "PERMISSION_DENIED",
        "PARTIAL_BATCH_FAILURE",
        "ALL_STEPS_FAILED",
        "UNSUPPORTED_CAPABILITY",
        "TIMEOUT",
    }

    hints_by_code = {
        "NO_TARGET_SPECIFIED": "Bind a target first via `runtime_target_connect(pid=...)` or provide `pid` explicitly.",
        "INVALID_PID": "Specify a valid positive integer PID greater than 1.",
        "BUILD_ID_MISMATCH": "Provide the companion ELF binary matching the target's exact Build ID.",
        "DEBUG_IMAGE_NOT_FOUND": "Verify that companion_elf path exists and contains unstripped DWARF (.debug_info) debug symbols.",
        "MISSING_DWARF": "Verify that companion_elf path exists and contains unstripped DWARF (.debug_info) debug symbols.",
        "SESSION_NOT_FOUND": "Query active sessions via `runtime_watch_session_list` or create one via `runtime_watch_session_create`.",
        "SNAPSHOT_NOT_FOUND": "Capture a fresh memory snapshot via `runtime_capture_memory` before querying snapshot objects.",
        "OBJECT_NOT_FOUND": "List available object identifiers via `runtime_list_objects`.",
        "PROCESS_EXITED": "The target process has terminated. Verify if it restarted or bind a new PID via `runtime_target_connect`.",
        "PERMISSION_DENIED": "Check process ownership or ensure Yama ptrace_scope (/proc/sys/kernel/yama/ptrace_scope) allows memory inspection.",
        "PARTIAL_BATCH_FAILURE": "Review failed steps in 'step_results' to diagnose individual action failures.",
        "ALL_STEPS_FAILED": "Check target process liveness and parameters for all batch steps.",
        "UNSUPPORTED_CAPABILITY": "Check supported capabilities via `runtime_get_capabilities`.",
        "TIMEOUT": "Retry with a larger timeout or check if the target process is responsive.",
    }

    # Rule 1: Always preserve explicit domain error codes
    if explicit_code and explicit_code in domain_codes:
        return explicit_code, hints_by_code.get(explicit_code)

    msg = str(err_msg or "").strip()
    msg_lower = msg.lower()
    code: Optional[str] = None

    # Rule 2: Message-based heuristic classification
    if any(k in msg_lower for k in (
        "no target pid",
        "target pid is required",
        "target pid could not be resolved",
        "no target session bound",
        "bind a target first",
        "target process pid is required",
        "no investigation target provided",
        "no target specified",
    )):
        code = "NO_TARGET_SPECIFIED"
    elif any(k in msg_lower for k in (
        "invalid target pid",
        "boolean values are not valid",
        "boolean value is not a valid",
        "fractional pid",
        "reserved system pid",
        "pid must be an integer",
        "non-numeric target pid",
        "unsupported pid type",
        "unsupported target pid type",
        "invalid non-numeric pid",
    )):
        code = "INVALID_PID"
    elif ("build-id" in msg_lower or "build_id" in msg_lower or "build id" in msg_lower) and (
        "mismatch" in msg_lower or "differ" in msg_lower or "rejected" in msg_lower
    ):
        code = "BUILD_ID_MISMATCH"
    elif any(k in msg_lower for k in (
        "companion elf with dwarf debug info could not be resolved",
        "debug image not found",
        "cannot find elf",
        "missing dwarf",
        "no such file or directory",
    )) or ("companion elf" in msg_lower and "not found" in msg_lower):
        code = "DEBUG_IMAGE_NOT_FOUND"
    elif (
        ("session" in msg_lower and ("not found" in msg_lower or "does not exist" in msg_lower or "unknown" in msg_lower))
        or "no watch session" in msg_lower
    ):
        code = "SESSION_NOT_FOUND"
    elif (
        ("snapshot" in msg_lower and ("not found" in msg_lower or "does not exist" in msg_lower or "unknown" in msg_lower))
        or "no active snapshot" in msg_lower
    ):
        code = "SNAPSHOT_NOT_FOUND"
    elif ("object" in msg_lower and ("not found" in msg_lower or "does not exist" in msg_lower or "unknown" in msg_lower)):
        code = "OBJECT_NOT_FOUND"
    elif any(k in msg_lower for k in ("target process dead", "no such process", "esrch", "process terminated")) or (
        "process" in msg_lower and ("exited" in msg_lower or "terminated" in msg_lower)
    ):
        code = "PROCESS_EXITED"
    elif any(k in msg_lower for k in ("permission denied", "operation not permitted", "eperm", "ptrace_scope")):
        code = "PERMISSION_DENIED"
    elif any(k in msg_lower for k in ("unsupported batch action", "unsupported capability", "capability not supported")):
        code = "UNSUPPORTED_CAPABILITY"
    elif any(k in msg_lower for k in ("timed out", "timeout expired", "operation timed out", "connection timed out")) or msg_lower == "timeout":
        code = "TIMEOUT"
    elif "all batch step(s) failed" in msg_lower or "all batch steps failed" in msg_lower:
        code = "ALL_STEPS_FAILED"
    elif "batch step(s) failed" in msg_lower:
        code = "PARTIAL_BATCH_FAILURE"
    else:
        code = explicit_code or "ERROR"

    hint = hints_by_code.get(code)
    return code, hint


def _format_mcp_payload(res: Any) -> str:
    """Format MCP tool or watch session result into clean JSON string with safe copy and standardized error contracts.
    
    Guarantees:
    - Never mutates caller-owned dictionaries (operates on shallow copy).
    - Conforms to standard error envelope: success, error, error_code, error_message, recovery_hint.
    - Never reclassifies success responses as errors.
    - Does not fabricate error messages when none exist.
    """
    if hasattr(res, "to_dict"):
        data = res.to_dict()
    elif isinstance(res, dict):
        data = dict(res)  # Shallow copy to avoid mutating caller-owned dictionaries
    else:
        data = {"result": str(res)}

    # Determine failure state without reclassifying successful responses
    is_failure = False
    if "success" in data:
        is_failure = (data["success"] is False)
    elif "error" in data or "error_code" in data:
        is_failure = True
        data["success"] = False

    if is_failure:
        err = data.get("error")
        err_msg = ""
        if isinstance(err, dict):
            if "error_code" not in data and "code" in err:
                data["error_code"] = err["code"]
            if "error_message" not in data and "message" in err:
                data["error_message"] = err["message"]
            err_msg = str(data.get("error_message") or err.get("message") or "")
        elif isinstance(err, str):
            err_msg = err
            if "error_message" not in data:
                data["error_message"] = err
        elif "error_message" in data and isinstance(data["error_message"], str):
            err_msg = data["error_message"]
            if "error" not in data:
                data["error"] = err_msg

        code, hint = _normalize_mcp_error(err_msg, data.get("error_code"))
        data["error_code"] = code
        if hint and "recovery_hint" not in data:
            data["recovery_hint"] = hint

    if isinstance(data, dict) and ("report" in data or "conclusion" in data):
        return json.dumps(data, ensure_ascii=False, default=str, separators=(",", ":"))
    return json.dumps(data, indent=2, ensure_ascii=False, default=str)


def _format_result(res: Any) -> str:
    """Format AgentActionResult into a clean JSON string with standardized error contracts."""
    return _format_mcp_payload(res)


def _format_watch_result(data: Any) -> str:
    """Format Watch Session result into clean JSON string with standardized error contracts."""
    return _format_mcp_payload(data)


@server.tool()
def runtime_capture_memory(
    pid: Optional[int] = None,
    policy: str = "ALL_READABLE",
    max_bytes: int = 33554432,
    timeout_ms: int = 2000
) -> str:
    """Capture raw memory of a live running Linux process non-intrusively via process_vm_readv.
    
    If `pid` is omitted, inherits from the active target bound via `runtime_target_connect`.
    
    Args:
        pid: Optional target process PID (if omitted, uses bound target session).
        policy: Region filter policy (ALL_READABLE, STACK, HEAP, GLOBAL, etc.).
        max_bytes: Maximum total bytes to capture (default: 32MB).
        timeout_ms: Timeout in milliseconds.
    """
    try:
        if pid is None:
            try:
                _c = _resolve_mcp_target(pid=pid)
                pid = _c.get("pid")
            except Exception:
                pass
        valid_pid = _validate_mcp_pid(pid, allow_none=False)
        res = runtime.dispatch_action({
            "action": "MEMORY_SNAPSHOT",
            "pid": valid_pid,
            "policy": policy,
            "max_bytes": max(4096, min(int(max_bytes or 33554432), 134217728)),
            "timeout_ms": max(50, min(int(timeout_ms or 2000), 30000)),
        })
        return _format_result(res)
    except Exception as e:
        return _format_watch_result({"success": False, "error": str(e), "error_code": type(e).__name__})


@server.tool()
def runtime_observe(
    pid: Optional[int] = None,
    debug_image: Optional[str] = None,
    mode: str = "LOW_IMPACT"
) -> str:
    """Observe active execution state, threads, and root objects from a running process or stopped inferior.
    
    If `pid` or `debug_image` is omitted, inherits from the active target bound via `runtime_target_connect`.
    
    Args:
        pid: Optional live process PID (if omitted, uses bound target session).
        debug_image: Optional path to external debug ELF binary with DWARF symbols (if omitted, uses bound target session).
        mode: Observation mode ('LOW_IMPACT' for non-stop live capture, 'CONSISTENT' for stopped execution).
    """
    try:
        if pid is None or debug_image is None:
            try:
                _c = _resolve_mcp_target(pid=pid, companion_elf=debug_image)
                pid = pid if pid is not None else _c.get("pid")
                debug_image = debug_image or _c.get("companion_elf_path")
            except Exception:
                pass
        valid_pid = _validate_mcp_pid(pid, allow_none=True)
        res = runtime.dispatch_action({
            "action": "OBSERVE",
            "pid": valid_pid,
            "debug_image": debug_image,
            "mode": mode
        })
        return _format_result(res)
    except Exception as e:
        return _format_watch_result({"success": False, "error": str(e), "error_code": type(e).__name__})


@server.tool()
def runtime_list_objects(snapshot_id: Optional[str] = None) -> str:
    """List all reachable semantic objects discovered in the active or specified snapshot.
    
    Args:
        snapshot_id: Optional snapshot identifier.
    """
    try:
        res = runtime.dispatch_action({
            "action": "LIST_OBJECTS",
            "snapshot_id": snapshot_id
        })
        return _format_result(res)
    except Exception as e:
        return _format_watch_result({"success": False, "error": str(e), "error_code": type(e).__name__})


@server.tool()
def runtime_inspect_object(object_id: str, snapshot_id: Optional[str] = None) -> str:
    """Inspect field values, types, and pointer references of a specific semantic object.
    
    Args:
        object_id: Object identifier (e.g. 'obj_0001').
        snapshot_id: Optional snapshot identifier.
    """
    try:
        res = runtime.dispatch_action({
            "action": "INSPECT_OBJECT",
            "object_id": object_id,
            "snapshot_id": snapshot_id
        })
        return _format_result(res)
    except Exception as e:
        return _format_watch_result({"success": False, "error": str(e), "error_code": type(e).__name__})


@server.tool()
def runtime_inspect_field(
    object_id: str,
    field_path: str,
    snapshot_id: Optional[str] = None
) -> str:
    """Inspect a single field's type, current decoded value, and mutability.
    
    Args:
        object_id: Object identifier.
        field_path: Dot-separated field path (e.g. 'worker.state.counter').
        snapshot_id: Optional snapshot identifier.
    """
    try:
        res = runtime.dispatch_action({
            "action": "INSPECT_FIELD",
            "object_id": object_id,
            "field_path": field_path,
            "snapshot_id": snapshot_id
        })
        return _format_result(res)
    except Exception as e:
        return _format_watch_result({"success": False, "error": str(e), "error_code": type(e).__name__})


@server.tool()
def runtime_start_investigation(
    goal: Optional[str] = None,
    problem_statement: Optional[str] = None,
    pid: Optional[int] = None,
    debug_image: Optional[str] = None,
    companion_elf: Optional[str] = None,
    memory_snapshot_path: Optional[str] = None,
    watch_session_id: Optional[str] = None,
    observation_window: Optional[Dict[str, Any]] = None,
    expert_overrides: Optional[List[Dict[str, Any]]] = None,
    manual_invariants: Optional[List[Dict[str, Any]]] = None,
    observation_interval: Optional[float] = None,
    observation_duration: Optional[float] = None,
    authorize_target: bool = False,
) -> str:
    """Launch an evidence-first adaptive investigation session against a live PID, offline snapshot, or persistent watch session.
    
    If target parameters are omitted, inherits from the active target bound via `runtime_target_connect`.
    
    Args:
        goal: Natural language investigation goal (e.g. 'Investigate worker counter mismatch' or Korean equivalent).
        problem_statement: Alias for goal (natural language problem description in English or Korean).
        pid: Target process PID for live capture (if omitted, uses bound target session).
        debug_image: Path to external debug ELF binary with DWARF symbols (if omitted, uses bound session).
        companion_elf: Alias for debug_image.
        memory_snapshot_path: Path to offline raw memory snapshot directory.
        watch_session_id: Optional persistent watch session ID (e.g. from runtime_watch_session_create).
        observation_window: Optional dict with start_seq, end_seq, duration_sec, guard_address, etc.
    """
    try:
        effective_goal = problem_statement or goal or "General runtime diagnostic"
        effective_elf = companion_elf or debug_image
        if pid is None and effective_elf is None and not memory_snapshot_path and not watch_session_id:
            try:
                _c = _resolve_mcp_target(pid=pid, companion_elf=effective_elf)
                pid = _c.get("pid")
                effective_elf = _c.get("companion_elf_path")
            except Exception:
                pass
        valid_pid = _validate_mcp_pid(pid, allow_none=True)
        if valid_pid is None and not memory_snapshot_path and not watch_session_id:
            return _format_watch_result({
                "success": False,
                "error": "No investigation target provided. Specify 'pid', 'memory_snapshot_path', 'watch_session_id', or bind a target first via 'runtime_target_connect'.",
                "error_code": "NO_TARGET_SPECIFIED",
                "recovery_hint": "Call runtime_target_connect(pid=..., companion_elf=...) or provide 'pid' to runtime_start_investigation."
            })

        # Resolve target adapter if target session has remote host or custom adapter
        target_adapter = None
        try:
            _c = runtime.watch_session_manager.get_active_target_context()
            if _c and _c.get("remote_host"):
                target_adapter = runtime.watch_session_manager._resolve_adapter(
                    pid=valid_pid,
                    remote_host=_c.get("remote_host"),
                    ssh_user=_c.get("ssh_user"),
                    ssh_port=_c.get("ssh_port", 22),
                    ssh_key=_c.get("ssh_key"),
                    ssh_proxy_jump=_c.get("ssh_proxy_jump"),
                )
        except Exception:
            pass

        # Start expert adaptive investigation session
        expert_sess = runtime.expert_diagnostic_engine.start_investigation(
            problem_statement=effective_goal,
            pid=valid_pid,
            companion_elf=effective_elf,
            adapter=target_adapter,
            expert_overrides=expert_overrides,
            manual_invariants=manual_invariants,
            observation_interval=observation_interval,
            observation_duration=observation_duration,
        )
        expert_sess.step()  # CLASSIFY
        expert_sess.step()  # ASSESS
        expert_sess.step()  # PLAN

        res = runtime.dispatch_action({
            "action": "START_INVESTIGATION",
            "goal": effective_goal,
            "pid": valid_pid,
            "debug_image": effective_elf,
            "memory_snapshot_path": memory_snapshot_path,
            "watch_session_id": watch_session_id,
            "observation_window": observation_window,
            "authorize_target": bool(authorize_target)
        })
        if hasattr(res, "data") and isinstance(res.data, dict):
            legacy_id = res.data.get("investigation_id")
            if legacy_id:
                old_id = expert_sess.investigation_id
                if old_id != legacy_id and old_id in runtime.expert_diagnostic_engine.sessions:
                    del runtime.expert_diagnostic_engine.sessions[old_id]
                expert_sess.investigation_id = legacy_id
                runtime.expert_diagnostic_engine.sessions[legacy_id] = expert_sess
                expert_sess._save_to_disk()
            res.data["plan"] = expert_sess.get_plan()
            res.data["expert_status"] = expert_sess.get_status()
            if expert_sess.classification_result:
                res.data["classification"] = {
                    "primary_category": expert_sess.classification_result.primary_category,
                    "confidence": expert_sess.classification_result.confidence,
                    "is_vague": expert_sess.classification_result.is_vague,
                    "extracted_entities": expert_sess.classification_result.extracted_entities,
                    "screening_strategy": expert_sess.classification_result.screening_strategy,
                }
        return _format_result(res)
    except Exception as e:
        return _format_watch_result({"success": False, "error": str(e), "error_code": type(e).__name__})


@server.tool()
def runtime_inspect_investigation(investigation_id: str) -> str:
    """Inspect current status, progress, active hypotheses, and next recommended action of an investigation session.
    
    Args:
        investigation_id: Investigation session ID (e.g. 'inv_...').
    """
    try:
        session = runtime.expert_diagnostic_engine.get_session(investigation_id)
        if not session:
            res = runtime.dispatch_action({
                "action": "GET_INVESTIGATION_STATUS",
                "investigation_id": investigation_id
            })
            return _format_result(res)
        status_info = session.get_status()
        return _format_watch_result({
            "success": True,
            **status_info,
            "methodology": session.get_methodology(),
            "checks": session.get_checks(),
        })
    except Exception as e:
        return _format_watch_result({"success": False, "error": str(e), "error_code": type(e).__name__})


@server.tool()
def runtime_get_investigation_plan(investigation_id: str) -> str:
    """Retrieve ordered investigation steps with rationale, cost, safety score, and priority.
    
    Args:
        investigation_id: Investigation session ID (e.g. 'inv_...').
    """
    try:
        session = runtime.expert_diagnostic_engine.get_session(investigation_id)
        if not session:
            return _format_watch_result({
                "success": False,
                "error": f"Investigation session '{investigation_id}' not found",
                "error_code": "NOT_FOUND"
            })
        return _format_watch_result({"success": True, "investigation_id": investigation_id, "plan": session.get_plan()})
    except Exception as e:
        return _format_watch_result({"success": False, "error": str(e), "error_code": type(e).__name__})


@server.tool()
def runtime_execute_investigation_step(
    investigation_id: str,
    step_id: Optional[str] = None
) -> str:
    """Execute the next planned diagnostic step or a specific step manually.
    
    Args:
        investigation_id: Investigation session ID (e.g. 'inv_...').
        step_id: Optional specific step ID (e.g. 'STEP_01'). If omitted, runs next pending step.
    """
    try:
        session = runtime.expert_diagnostic_engine.get_session(investigation_id)
        if not session:
            return _format_watch_result({
                "success": False,
                "error": f"Investigation session '{investigation_id}' not found",
                "error_code": "NOT_FOUND"
            })
        res = session.execute_step(step_id=step_id)
        return _format_watch_result({
            "success": True,
            "investigation_id": investigation_id,
            "step_execution": res,
            "status": session.get_status()
        })
    except Exception as e:
        return _format_watch_result({"success": False, "error": str(e), "error_code": type(e).__name__})


@server.tool()
def runtime_get_hypothesis_evidence(
    investigation_id: str,
    hypothesis_id: str
) -> str:
    """Get detailed supporting and contradicting evidence chain for a specific hypothesis.
    
    Args:
        investigation_id: Investigation session ID (e.g. 'inv_...').
        hypothesis_id: Hypothesis ID (e.g. 'HYP_01').
    """
    try:
        session = runtime.expert_diagnostic_engine.get_session(investigation_id)
        if not session:
            return _format_watch_result({
                "success": False,
                "error": f"Investigation session '{investigation_id}' not found",
                "error_code": "NOT_FOUND"
            })
        res = session.get_hypothesis_evidence(hypothesis_id)
        return _format_watch_result({"success": "error" not in res, "investigation_id": investigation_id, **res})
    except Exception as e:
        return _format_watch_result({"success": False, "error": str(e), "error_code": type(e).__name__})


@server.tool()
def runtime_compare_hypotheses(
    investigation_id: str,
    hypothesis_ids: List[str]
) -> str:
    """Compare two or more competing hypotheses side-by-side with discriminating evidence.
    
    Args:
        investigation_id: Investigation session ID (e.g. 'inv_...').
        hypothesis_ids: List of hypothesis IDs to compare (e.g. ['HYP_01', 'HYP_02']).
    """
    try:
        session = runtime.expert_diagnostic_engine.get_session(investigation_id)
        if not session:
            return _format_watch_result({
                "success": False,
                "error": f"Investigation session '{investigation_id}' not found",
                "error_code": "NOT_FOUND"
            })
        res = session.compare_hypotheses(hypothesis_ids)
        return _format_watch_result({"success": True, **res})
    except Exception as e:
        return _format_watch_result({"success": False, "error": str(e), "error_code": type(e).__name__})


@server.tool()
def runtime_get_investigation_conclusion(investigation_id: str) -> str:
    """Get the final diagnostic report with root cause analysis, evidence chain, and recommendations.
    
    Args:
        investigation_id: Investigation session ID (e.g. 'inv_...').
    """
    try:
        session = runtime.expert_diagnostic_engine.get_session(investigation_id)
        if not session:
            return _format_watch_result({
                "success": False,
                "error": f"Investigation session '{investigation_id}' not found",
                "error_code": "NOT_FOUND"
            })
        if not session.conclusion:
            session.run_to_completion()
        if getattr(session, "ledger", None) and hasattr(session.ledger, "validate_evidence_references"):
            session.ledger.validate_evidence_references()
        conclusion_dict = asdict(session.conclusion) if session.conclusion else None
        if conclusion_dict is not None and hasattr(session, "_resolve_compact_for_consumer"):
            conclusion_dict = session._resolve_compact_for_consumer(conclusion_dict, compact_large_refs=True)
        return _format_watch_result({
            "success": True,
            "investigation_id": investigation_id,
            "conclusion": conclusion_dict
        })
    except Exception as e:
        return _format_watch_result({"success": False, "error": str(e), "error_code": type(e).__name__})


@server.tool()
def runtime_get_investigation_report(investigation_id: str, format: str = "json") -> str:
    """Retrieve full synthesis report, verified evidence, and causal findings for an investigation.
    
    Args:
        investigation_id: Investigation session ID (e.g. 'inv_...').
        format: Desired report format ('json', 'markdown', or 'html').
    """
    try:
        if not isinstance(investigation_id, str) or not investigation_id.strip():
            return _format_watch_result({"success": False, "error": "investigation_id must be a non-empty string", "error_code": "INVALID_PARAM"})
        fmt = str(format or "json").strip().lower()
        if fmt not in ("json", "markdown", "html"):
            return _format_watch_result({"success": False, "error": f"Unsupported report format '{format}': expected json, markdown, or html", "error_code": "INVALID_PARAM"})
        format = fmt
        session = runtime.expert_diagnostic_engine.get_session(investigation_id)
        if session:
            return _format_watch_result({
                "success": True,
                "investigation_id": investigation_id,
                "format": format,
                "report": session.export_report(format=format)
            })
        res = runtime.dispatch_action({
            "action": "GET_INVESTIGATION_REPORT",
            "investigation_id": investigation_id
        })
        return _format_result(res)
    except Exception as e:
        return _format_watch_result({"success": False, "error": str(e), "error_code": type(e).__name__})


@server.tool()
def runtime_diagnose_process(
    pid: int,
    debug_image: Optional[str] = None,
    symptom: Optional[str] = None,
    time_limit_s: Optional[float] = None,
    language: str = "en",
    remote_host: Optional[str] = None,
    ssh_user: Optional[str] = None,
    ssh_port: int = 22,
    ssh_key: Optional[str] = None,
    ssh_proxy_jump: Optional[str] = None,
    auto_deploy_collector: bool = True,
    collector_path: Optional[str] = None,
    use_snapshot_bundle: bool = True,
    symptom_kind: Optional[str] = None,
    symptom_frequency: Optional[str] = None,
    symptom_duration: Optional[str] = None,
    affected_area: Optional[str] = None,
    related_objects: Optional[List[str]] = None,
    default_check_budget_s: Optional[float] = None,
    default_check_max_s: Optional[float] = None,
    enable_tracing: Optional[bool] = None,
    resume_investigation_id: Optional[str] = None,
    continue_collected_only: bool = False,
    force_fresh: bool = False,
    compare_baseline: Optional[str] = None,
    focus_selection: Optional[Dict[str, Any]] = None,
    focus_file: Optional[str] = None,
    focus_buffers: Optional[List[str]] = None,
    focus_tids: Optional[List[int]] = None,
) -> str:
    """Diagnose a live Linux process end to end in ONE call and return the final verdict.

    Use this when the user says "diagnose PID N" / "what is wrong with this process" and you want a
    conclusion, not a multi-step workflow. It classifies the symptom, plans, executes the checks against
    the live process (zero-stop: the process is never paused), concludes and writes a report.

    Returns JSON with: verdict (CONFIRMED_FAULT, PROBABLE_FAULT, FAULT, DEGRADED, HEALTHY, INCONCLUSIVE,
    ABORTED), confidence, summary, findings (category, severity, subjects = concrete lock/thread/function/
    variable names), checks_run, not_covered (what could not be examined and why), collection_impact,
    report_path, investigation_id and target, plus verdict_qualifier, coverage_summary, coverage_detail,
    notable_observations, liveness, baseline_diff (when compare_baseline is set), suggested_actions,
    agent_summary (disclaimer-free LLM summary), and human_summary: a plain-language Markdown report (conclusion,
    names and source locations, reasoning, certainty and what was not examined, next steps, measured impact) in
    the requested language. Relay human_summary to the user. An unreadable PID or missing debug image gives INCONCLUSIVE
    with the cause in not_covered; it is never reported as healthy. HEALTHY means every baseline check ran to
    completion and found nothing, within a stated scope: healthy_scope lists what was checked and what was not
    (not_checked); always relay the not-checked items with a HEALTHY verdict.

    Args:
        pid: PID of the target process (required).
        debug_image: Path to the ELF with DWARF symbols. Defaults to the target's own executable.
        symptom: Optional natural-language symptom (e.g. 'process hangs', 'memory keeps growing').
            Defaults to a general health check.
        time_limit_s: Optional wall-clock observation budget in seconds.
        default_check_budget_s / default_check_max_s: Optional time budget (total / per check, seconds) for the
            default checks the symptom did not ask for (default 0 / disabled — opt-in via > 0 or DYNAMICSTATE_DEFAULT_CHECK_* env;
            <= 0: no limit). A default check left out is reported as not run and the verdict is then never HEALTHY.
        language: Language of human_summary: 'en' (default) or 'ko'. Pass the user's language.
        remote_host: Set this (SSH host name or IP) when the process runs on a REMOTE embedded Linux target
            (ARM64 / x86-64, glibc) instead of on this machine; then 'pid' is the PID on that target and the
            analysis still runs here (nothing is stopped on the target). ASK THE USER for host, user and key if
            they are not known; never invent them. Leave empty for a process on this machine.
        ssh_user: SSH user name on the target (remote only).
        ssh_port: SSH port (default 22).
        ssh_key: Path on THIS machine to the SSH private key (a path only; never pass key contents or a password).
        ssh_proxy_jump: Optional SSH jump host ('user@bastion').
        auto_deploy_collector: True to copy the small native collector (matching the target CPU) to the
            target's /tmp (or a fallback directory) first; enables single-exec --snapshot-bundle capture. Default True.
        collector_path: Path of an already installed collector on the target (remote only).
        use_snapshot_bundle: True (default) to use collector ``--snapshot-bundle <path>`` + single download on remote targets.
        symptom_kind: Optional structured symptom. When given it decides the investigation plan instead of the
            free-text 'symptom'. One of: memory_growth, hang_deadlock, cpu_spin, crash_corruption, use_after_free,
            double_free, stack_corruption, data_race, thread_growth, fd_leak, slow_contended, process_instability,
            variable_anomaly, state_transition, state_inconsistency, resource_exhaustion, health_check.
            You can fill this from the user's words; leave it empty when unsure (the text is then interpreted).
        symptom_frequency: Optional: constant, intermittent or once.
        symptom_duration: Optional free text, how long it has been going on (e.g. '3 hours').
        affected_area: Optional: memory, threads, cpu, locks, files, network, state or other.
        related_objects: Optional list of function / variable / lock names the user associates with the problem.
        focus_selection: Optional focus selection dict targeting specific runtime buffers/pools/threads.
        focus_file: Optional path on THIS machine to a routine YAML (.yaml/.yml) or JSON focus configuration file.
        focus_buffers: Optional list of C/C++ buffer or symbol expressions to inspect (e.g. ['gpMem->buffers[9]']).
        focus_tids: Optional list of live thread IDs (TIDs) to inspect.
        For a remote target 'debug_image' is REQUIRED: the matching UNSTRIPPED ELF (with DWARF) of the target
        program, on this machine. Without it the result is INCONCLUSIVE with 'missing_debug_image' in
        not_covered; ask the user for it. An unreachable host gives INCONCLUSIVE with 'target_unreachable'.
        Remote runs read every byte over SSH, so memory-heap checks are capped and slower; what could not be
        examined remotely (thread-local storage, running-thread stacks, library symbols) is listed in not_covered.
    """
    try:
        import math
        pid = _validate_mcp_pid(pid, allow_none=False)
        if isinstance(ssh_port, bool) or not isinstance(ssh_port, int) or not (1 <= ssh_port <= 65535):
            return _format_watch_result({"success": False, "error": f"Invalid ssh_port '{ssh_port}': must be integer in 1..65535", "error_code": "INVALID_PARAM"})
        if time_limit_s is not None:
            from extractor.preflight_focus import FocusSelectionError as _FSE, validate_focus_time_limit as _vtl
            try:
                time_limit_s = _vtl(time_limit_s)
            except _FSE as _exc:
                return _format_watch_result({"success": False, "error": f"{_exc.code}: {_exc}", "error_code": "INVALID_PARAM", "focus_error_code": _exc.code})
        from extractor.human_report import diagnose_with_summary
        lang = "ko" if str(language or "en").strip().lower().startswith("ko") else "en"
        remote_target = None
        if remote_host and str(remote_host).strip():
            remote_target = {"remote_host": remote_host, "ssh_user": ssh_user, "ssh_port": ssh_port,
                             "ssh_key": ssh_key, "ssh_proxy_jump": ssh_proxy_jump,
                             "auto_deploy_collector": bool(auto_deploy_collector), "collector_path": collector_path,
                             "use_snapshot_bundle": bool(use_snapshot_bundle)}
        from extractor.symptom_interpretation import SymptomFieldError, fields_from_mapping
        try:
            symptom_fields = fields_from_mapping({
                "symptom_kind": symptom_kind, "symptom_frequency": symptom_frequency,
                "symptom_duration": symptom_duration, "affected_area": affected_area,
                "related_objects": related_objects})
        except SymptomFieldError as exc:
            return _format_watch_result({"success": False, "error": str(exc), "error_code": "INVALID_PARAM"})
        eff_focus_selection = None
        eff_debug_image = debug_image
        eff_symptom = symptom
        eff_time_limit_s = time_limit_s
        if focus_selection is not None or focus_file is not None or focus_buffers is not None or focus_tids is not None:
            from extractor.preflight_focus import FocusSelectionError, build_focus_selection_from_inputs
            try:
                eff_focus_selection, file_defaults = build_focus_selection_from_inputs(
                    pid,
                    debug_image=eff_debug_image,
                    symptom=eff_symptom,
                    time_limit_s=eff_time_limit_s,
                    target=remote_target,
                    focus_file=focus_file,
                    focus_selection=focus_selection,
                    focus_buffers=focus_buffers,
                    focus_tids=focus_tids,
                    selection_origin="mcp",
                )
            except FocusSelectionError as exc:
                return _format_watch_result({
                    "success": False,
                    "error": f"{exc.code}: {exc}",
                    "error_code": "INVALID_PARAM",
                    "focus_error_code": exc.code,
                })
            if file_defaults.get("debug_image"):
                eff_debug_image = str(file_defaults["debug_image"])
            if file_defaults.get("symptom"):
                eff_symptom = str(file_defaults["symptom"])
            if file_defaults.get("time_limit_s") is not None:
                eff_time_limit_s = float(file_defaults["time_limit_s"])
        out, summary = diagnose_with_summary(
            pid, debug_image=eff_debug_image, symptom=eff_symptom, time_limit_s=eff_time_limit_s,
            engine=runtime.expert_diagnostic_engine, lang=lang, target=remote_target,
            symptom_fields=symptom_fields, default_check_budget_s=default_check_budget_s,
            default_check_max_s=default_check_max_s, enable_tracing=enable_tracing,
            resume_investigation_id=resume_investigation_id,
            continue_collected_only=bool(continue_collected_only),
            force_fresh=bool(force_fresh),
            compare_baseline=compare_baseline,
            focus_selection=eff_focus_selection,
        )
        out["human_summary"] = summary
        return _format_watch_result(out)
    except Exception as e:
        return _format_watch_result({"success": False, "error": str(e), "error_code": type(e).__name__})


@server.tool()
def runtime_checkpoint(checkpoint_id: Optional[str] = None) -> str:
    """Create a branch-safe execution savepoint.
    
    Args:
        checkpoint_id: Optional identifier for checkpoint (e.g. 'C_SEED').
    """
    try:
        res = runtime.dispatch_action({
            "action": "CHECKPOINT",
            "checkpoint_id": checkpoint_id
        })
        return _format_result(res)
    except Exception as e:
        return _format_watch_result({"success": False, "error": str(e), "error_code": type(e).__name__})


@server.tool()
def runtime_restore(checkpoint_id: str) -> str:
    """Rollback execution state to a previously saved checkpoint.
    
    Args:
        checkpoint_id: Checkpoint identifier to restore.
    """
    try:
        res = runtime.dispatch_action({
            "action": "RESTORE",
            "checkpoint_id": checkpoint_id
        })
        return _format_result(res)
    except Exception as e:
        return _format_watch_result({"success": False, "error": str(e), "error_code": type(e).__name__})


@server.tool()
def runtime_list_candidates(snapshot_id: Optional[str] = None) -> str:
    """Discover and rank type-safe mutation hypotheses for the current state.
    
    Args:
        snapshot_id: Optional snapshot identifier.
    """
    try:
        res = runtime.dispatch_action({
            "action": "LIST_MUTATION_CANDIDATES",
            "snapshot_id": snapshot_id
        })
        return _format_result(res)
    except Exception as e:
        return _format_watch_result({"success": False, "error": str(e), "error_code": type(e).__name__})


@server.tool()
def runtime_execute_transition(candidate_id: str, timeout_ms: int = 1000) -> str:
    """Apply a mutation candidate, resume execution, and return semantic transition facts and diff.
    
    Args:
        candidate_id: Identifier of the mutation candidate (e.g. 'M0001').
        timeout_ms: Execution timeout in milliseconds.
    """
    try:
        res = runtime.dispatch_action({
            "action": "EXECUTE_TRANSITION",
            "candidate_id": candidate_id,
            "timeout_ms": max(50, min(int(timeout_ms or 1000), 30000)),
        })
        return _format_result(res)
    except Exception as e:
        return _format_watch_result({"success": False, "error": str(e), "error_code": type(e).__name__})


@server.tool()
def runtime_get_capabilities() -> str:
    """Query runtime platform capabilities, supported observation backends, and safety limits."""
    try:
        res = runtime.dispatch_action({
            "action": "GET_CAPABILITIES"
        })
        return _format_result(res)
    except Exception as e:
        return _format_watch_result({"success": False, "error": str(e), "error_code": type(e).__name__})


# -----------------------------------------------------------------------------
# Phase 23: Watch Session and Temporal Explorer MCP Tools
# -----------------------------------------------------------------------------


@server.tool()
def runtime_watch_session_create(
    pid: Optional[int] = None,
    companion_elf: Optional[str] = None,
    interval_ms: int = 500,
    max_samples: int = 1000,
    remote_host: Optional[str] = None,
    ssh_user: Optional[str] = None,
    ssh_port: int = 22,
    ssh_key: Optional[str] = None,
    ssh_proxy_jump: Optional[str] = None,
    watch_items: Optional[List[Dict[str, Any]]] = None,
    capture_mode: str = "ZERO_STOP",
) -> str:
    """Create and start a persistent observation session for a local or remote target.
    
    If `pid` or `companion_elf` is omitted, inherits from the active target bound via `runtime_target_connect`.
    
    Args:
        pid: Optional target process PID (if omitted, uses bound target session).
        companion_elf: Local path to non-stripped companion ELF with DWARF symbols (if omitted, uses bound session).
        interval_ms: Sampling interval in milliseconds (default: 500ms, clamped 50..60000).
        max_samples: Maximum observations to capture before stopping (default: 1000).
        remote_host: Optional SSH remote host/IP for embedded target observation.
        ssh_user: Optional SSH username.
        ssh_port: SSH port (default: 22).
        ssh_key: Optional path to SSH private key.
        ssh_proxy_jump: Optional SSH jump host / proxy chain (e.g. 'jump.example.com').
        watch_items: Optional initial list of watch items [{'name', 'address', 'size', 'type_name'}].
        capture_mode: Capture mode ('ZERO_STOP' default).
    """
    try:
        if pid is None or companion_elf is None:
            try:
                _c = _resolve_mcp_target(pid=pid, companion_elf=companion_elf, remote_host=remote_host, ssh_user=ssh_user, ssh_port=ssh_port, ssh_key=ssh_key, ssh_proxy_jump=ssh_proxy_jump)
                pid = pid if pid is not None else _c.get("pid")
                companion_elf = companion_elf or _c.get("companion_elf_path")
            except Exception:
                pass
        pid = _validate_mcp_pid(pid, allow_none=False)
        session = runtime.watch_session_manager.create_session(
            pid=pid,
            companion_elf_path=companion_elf,
            interval_ms=interval_ms,
            max_samples=max_samples,
            initial_watch_items=watch_items,
            capture_mode=capture_mode,
            remote_host=remote_host,
            ssh_user=ssh_user,
            ssh_port=ssh_port,
            ssh_key=ssh_key,
            ssh_proxy_jump=ssh_proxy_jump,
        )
        return _format_watch_result({
            "success": True,
            "session_id": session.session_id,
            "status": session.status,
            "pid": session.pid,
            "target_host": session.provenance.get("host", "localhost"),
            "is_remote": session.provenance.get("is_remote", False),
            "watch_items_count": len(session.watch_items),
            "binary_build_id": session.binary_build_id,
            "configuration": session.configuration,
            "capabilities": session.capabilities,
        })
    except Exception as e:
        return _format_watch_result({
            "success": False,
            "error": str(e),
            "error_code": type(e).__name__,
        })


@server.tool()
def runtime_watch_session_status(session_id: str) -> str:
    """Get fast compact status of a watch session without loading full observation history.
    
    Args:
        session_id: Target session identifier.
    """
    try:
        st = runtime.watch_session_manager.get_session_status(session_id)
        if not st.get("found"):
            return _format_watch_result({"success": False, "error": f"Session '{session_id}' not found", "error_code": "SESSION_NOT_FOUND"})
        return _format_watch_result({"success": True, **st})
    except Exception as e:
        return _format_watch_result({"success": False, "error": str(e), "error_code": type(e).__name__})


@server.tool()
def runtime_watch_session_get(session_id: str) -> str:
    """Retrieve full configuration, provenance, capabilities, and watch items for a session.
    
    Args:
        session_id: Target session identifier.
    """
    try:
        session = runtime.watch_session_manager.get_session(session_id)
        if not session:
            return _format_watch_result({"success": False, "error": f"Session '{session_id}' not found", "error_code": "SESSION_NOT_FOUND"})
        return _format_watch_result({
            "success": True,
            **session.to_dict(include_observations=False),
        })
    except Exception as e:
        return _format_watch_result({"success": False, "error": str(e), "error_code": type(e).__name__})


@server.tool()
def runtime_watch_session_list(include_stopped: bool = True) -> str:
    """List metadata summaries of active and persisted watch sessions.
    
    Args:
        include_stopped: If True, include completed/stopped sessions (default: True).
    """
    try:
        sessions = runtime.watch_session_manager.list_sessions(include_stopped=include_stopped)
        return _format_watch_result({
            "success": True,
            "total_sessions": len(sessions),
            "sessions": sessions,
        })
    except Exception as e:
        return _format_watch_result({"success": False, "error": str(e), "error_code": type(e).__name__})


@server.tool()
def runtime_watch_inspect_target(
    pid: Optional[int] = None,
    companion_elf: Optional[str] = None,
    remote_host: Optional[str] = None,
    ssh_user: Optional[str] = None,
    ssh_port: int = 22,
    ssh_key: Optional[str] = None,
    ssh_proxy_jump: Optional[str] = None,
) -> str:
    """Inspect memory mappings, threads, and discoverable variables for a local or remote target.
    
    If `pid` or `companion_elf` is omitted, inherits from the active target bound via `runtime_target_connect`.
    
    Args:
        pid: Optional target process PID (if omitted, uses bound target session).
        companion_elf: Local path to non-stripped companion ELF with DWARF symbols (if omitted, uses bound session).
        remote_host: Optional SSH remote host/IP.
        ssh_user: Optional SSH username.
        ssh_port: SSH port (default: 22).
        ssh_key: Optional path to SSH private key.
        ssh_proxy_jump: Optional SSH jump host.
    """
    try:
        if pid is None or companion_elf is None:
            try:
                _c = _resolve_mcp_target(pid=pid, companion_elf=companion_elf, remote_host=remote_host, ssh_user=ssh_user, ssh_port=ssh_port, ssh_key=ssh_key, ssh_proxy_jump=ssh_proxy_jump)
                pid = pid if pid is not None else _c.get("pid")
                companion_elf = companion_elf or _c.get("companion_elf_path")
            except Exception:
                pass
        pid = _validate_mcp_pid(pid, allow_none=False)
        data = runtime.watch_session_manager.get_memory_map_and_threads(
            pid=pid,
            companion_elf_path=companion_elf,
            remote_host=remote_host,
            ssh_user=ssh_user,
            ssh_port=ssh_port,
            ssh_key=ssh_key,
            ssh_proxy_jump=ssh_proxy_jump,
        )
        return _format_watch_result({
            "success": True,
            "pid": data["pid"],
            "target_host": data.get("target_host", "localhost"),
            "is_remote": data.get("is_remote", False),
            "base_address": data.get("base_address", "0x0"),
            "load_bias": data.get("load_bias", "0x0"),
            "load_bias_ambiguous": data.get("load_bias_ambiguous", False),
            "mappings_count": len(data.get("mappings", [])),
            "threads_count": len(data.get("threads", [])),
            "discoverable_variables_count": len(data.get("discoverable_variables", [])),
            "mappings": data.get("mappings", []),
            "threads": data.get("threads", []),
            "discoverable_variables": data.get("discoverable_variables", []),
        })
    except Exception as e:
        return _format_watch_result({"success": False, "error": str(e), "error_code": type(e).__name__})


@server.tool()
def runtime_watch_item_add(
    session_id: str,
    name: str,
    address: Union[int, str],
    size: int = 4,
    type_name: str = "raw_bytes",
    scope: str = "global",
    source_location: Optional[str] = None,
    expression: Optional[str] = None,
) -> str:
    """Add a variable or memory address range to a watch session's observation list.
    
    Args:
        session_id: Active session identifier.
        name: Identifier or variable name.
        address: Runtime virtual memory address (int or hex string e.g. '0x5555...').
        size: Bytes to sample (1..65536, default: 4).
        type_name: Data type for decoding (int, uint, float, double, pointer, string, raw_bytes).
        scope: Scope category (global, heap, thread, object).
        source_location: Optional file:line source reference.
        expression: Optional high-level expression.
    """
    try:
        item = runtime.watch_session_manager.add_watch_item(session_id, {
            "name": name,
            "address": address,
            "size": size,
            "type_name": type_name,
            "scope": scope,
            "source_location": source_location,
            "expression": expression,
        })
        return _format_watch_result({
            "success": True,
            "session_id": session_id,
            "watch_item": item.to_dict(),
        })
    except Exception as e:
        return _format_watch_result({"success": False, "error": str(e), "error_code": type(e).__name__})


@server.tool()
def runtime_watch_item_remove(session_id: str, item_id: str) -> str:
    """Remove an item from the watch list while preserving recorded observation history.
    
    Args:
        session_id: Session identifier.
        item_id: Watch item ID to remove.
    """
    try:
        removed = runtime.watch_session_manager.remove_watch_item(session_id, item_id)
        if not removed:
            return _format_watch_result({"success": False, "error": f"Item '{item_id}' not found in session '{session_id}'", "error_code": "ITEM_NOT_FOUND"})
        return _format_watch_result({
            "success": True,
            "session_id": session_id,
            "removed_item_id": item_id,
        })
    except Exception as e:
        return _format_watch_result({"success": False, "error": str(e), "error_code": type(e).__name__})


@server.tool()
def runtime_watch_session_observations(
    session_id: str,
    start_seq: Optional[int] = None,
    end_seq: Optional[int] = None,
    limit: int = 50,
    offset: int = 0,
) -> str:
    """Retrieve paginated recorded observations and sampling gaps for a session.
    
    Args:
        session_id: Session identifier.
        start_seq: Optional lower bound sequence number (inclusive).
        end_seq: Optional upper bound sequence number (inclusive).
        limit: Maximum observations to return per page (default: 50, max: 500).
        offset: Pagination offset (default: 0).
    """
    try:
        clamped_limit = max(1, min(limit, 500))
        data = runtime.watch_session_manager.get_observations(
            session_id=session_id,
            start_seq=start_seq,
            end_seq=end_seq,
            limit=clamped_limit,
            offset=max(0, offset),
        )
        return _format_watch_result({
            "success": True,
            **data,
        })
    except Exception as e:
        return _format_watch_result({"success": False, "error": str(e), "error_code": type(e).__name__})


@server.tool()
def runtime_watch_session_stop(session_id: str) -> str:
    """Stop active sampling for a watch session and persist final state.
    
    Args:
        session_id: Session identifier to stop.
    """
    try:
        stopped = runtime.watch_session_manager.stop_session(session_id)
        if not stopped:
            return _format_watch_result({"success": False, "error": f"Session '{session_id}' not found", "error_code": "SESSION_NOT_FOUND"})
        return _format_watch_result({
            "success": True,
            "session_id": stopped.session_id,
            "status": stopped.status,
            "end_time": stopped.end_time,
            "total_observations": stopped.total_observations or len(stopped.observations),
        })
    except Exception as e:
        return _format_watch_result({"success": False, "error": str(e), "error_code": type(e).__name__})


# -----------------------------------------------------------------------------
# Phase 32 & Phase 48 (Phase 18): High-Level Intent-Driven MCP Tools with
# Stateful Target Context, Auto-Heal PID, and Zero-Path ELF Discovery
# -----------------------------------------------------------------------------

def _resolve_mcp_target(
    pid: Optional[int] = None,
    companion_elf: Optional[str] = None,
    process_name: Optional[str] = None,
    remote_host: Optional[str] = None,
    ssh_user: Optional[str] = None,
    ssh_port: int = 22,
    ssh_key: Optional[str] = None,
    ssh_proxy_jump: Optional[str] = None,
) -> Dict[str, Any]:
    return runtime.watch_session_manager.resolve_target_context(
        pid=pid,
        companion_elf_path=companion_elf,
        process_name=process_name,
        remote_host=remote_host,
        ssh_user=ssh_user,
        ssh_port=ssh_port,
        ssh_key=ssh_key,
        ssh_proxy_jump=ssh_proxy_jump,
    )


@server.tool()
def runtime_target_connect(
    companion_elf: Optional[str] = None,
    pid: Optional[int] = None,
    process_name: Optional[str] = None,
    remote_host: Optional[str] = None,
    ssh_user: Optional[str] = None,
    ssh_port: int = 22,
    ssh_key: Optional[str] = None,
    ssh_proxy_jump: Optional[str] = None,
    auto_deploy_collector: bool = True,
) -> str:
    """Connect to a local or remote embedded target process by PID or process name,
    verify GNU Build ID against the host's non-stripped companion ELF, calculate ASLR load bias,
    and return top recommended state variables to inspect.

    Args:
        companion_elf: Local path on host to non-stripped ELF binary with DWARF symbols.
        pid: Optional numeric PID on target host (if omitted, resolved via process_name).
        process_name: Optional process/daemon name on target host (e.g. 'sensor_daemon').
        remote_host: Optional SSH hostname/IP of embedded device.
        ssh_user: Optional SSH username.
        ssh_port: SSH port (default: 22).
        ssh_key: Optional SSH private key path.
        ssh_proxy_jump: Optional SSH jump host.
    """
    try:
        from extractor.debug_image import inspect_elf
        from extractor.dwarf_indexer import DwarfIndexer

        if isinstance(ssh_port, bool) or not isinstance(ssh_port, int) or not (1 <= ssh_port <= 65535):
            return _format_watch_result({"success": False, "error": f"Invalid ssh_port '{ssh_port}': must be integer in 1..65535", "error_code": "INVALID_PARAM"})
        if pid is not None:
            pid = _validate_mcp_pid(pid, allow_none=False)
            pid = _validate_mcp_pid(pid, allow_none=True)

        elf_auto_discovered = False
        elf_discovery_source = None
        if not companion_elf and (pid or process_name):
            try:
                ctx_auto = runtime.watch_session_manager.resolve_target_context(
                    pid=pid,
                    companion_elf_path=None,
                    process_name=process_name,
                    remote_host=remote_host,
                    ssh_user=ssh_user,
                    ssh_port=ssh_port,
                    ssh_key=ssh_key,
                    ssh_proxy_jump=ssh_proxy_jump,
                )
                pid = ctx_auto["pid"]
                companion_elf = ctx_auto["companion_elf_path"]
                elf_auto_discovered = ctx_auto.get("elf_auto_discovered", False)
                elf_discovery_source = ctx_auto.get("elf_discovery_source")
            except Exception:
                pass

        if not companion_elf or not os.path.isfile(companion_elf):
            return _format_watch_result({
                "success": False,
                "error": f"Companion ELF not found: '{companion_elf}'",
                "error_code": "DEBUG_IMAGE_NOT_FOUND",
            })

        dbg_ident = inspect_elf(companion_elf)
        if not dbg_ident.has_debug_info:
            return _format_watch_result({
                "success": False,
                "error": f"Companion ELF '{companion_elf}' has no DWARF debug info (.debug_info missing)",
                "error_code": "MISSING_DWARF",
            })

        adapter = runtime.watch_session_manager._resolve_adapter(
            pid=pid or 1,
            remote_host=remote_host,
            ssh_user=ssh_user,
            ssh_port=ssh_port,
            ssh_key=ssh_key,
            ssh_proxy_jump=ssh_proxy_jump,
        )

        resolved_pid = pid
        matched_procs = []
        if (resolved_pid is None or resolved_pid <= 0) and process_name:
            matched_procs = adapter.find_processes(
                process_name=process_name,
                companion_build_id=dbg_ident.build_id,
                limit=10,
            )
            if not matched_procs:
                return _format_watch_result({
                    "success": False,
                    "error": f"No running process matching '{process_name}' found on {adapter.target_host()}",
                    "error_code": "PROCESS_NOT_FOUND",
                })
            resolved_pid = int(matched_procs[0]["pid"])

        if not resolved_pid or resolved_pid <= 0:
            return _format_watch_result({
                "success": False,
                "error": "Provide either 'pid' or 'process_name' to identify the target process",
                "error_code": "INVALID_TARGET",
            })

        map_data = runtime.watch_session_manager.get_memory_map_and_threads(
            pid=resolved_pid,
            companion_elf_path=companion_elf,
            adapter=adapter,
        )
        load_bias_int = map_data.get("base_address_int", 0)
        idx = DwarfIndexer.get_index(companion_elf)
        recommended = idx.search_symbols(
            query="",
            category="variables",
            limit=15,
            smart_rank=True,
            load_bias=load_bias_int,
            is_dyn=(idx.elf_type == "ET_DYN"),
        )

        collector_info = None
        if auto_deploy_collector and hasattr(adapter, "ensure_remote_collector"):
            collector_info = adapter.ensure_remote_collector()

        bound_ctx = runtime.watch_session_manager.bind_target_context(
            pid=resolved_pid,
            companion_elf_path=companion_elf,
            process_name=process_name or os.path.basename(companion_elf),
            remote_host=remote_host,
            ssh_user=ssh_user,
            ssh_port=ssh_port,
            ssh_key=ssh_key,
            ssh_proxy_jump=ssh_proxy_jump,
            adapter=adapter,
        )
        return _format_watch_result({
            "success": True,
            "pid": resolved_pid,
            "elf_auto_discovered": elf_auto_discovered,
            "elf_discovery_source": elf_discovery_source,
            "active_context_bound": True,
            "active_context": bound_ctx,
            "collector_deployment": collector_info,
            "target_host": adapter.target_host(),
            "is_remote": adapter.is_remote(),
            "companion_elf": os.path.abspath(companion_elf),
            "build_id": dbg_ident.build_id,
            "architecture": dbg_ident.architecture,
            "load_bias": map_data.get("load_bias", "0x0"),
            "threads_count": len(map_data.get("threads", [])),
            "threads": map_data.get("threads", []),
            "matched_processes": matched_procs[:5] if matched_procs else None,
            "recommended_symbols": recommended,
        })
    except Exception as e:
        return _format_watch_result({
            "success": False,
            "error": str(e),
            "error_code": type(e).__name__,
        })



# ---------------------------------------------------------------------------
# P0/P1/P2: Cross-Call Tracking Ledger, Tool-Surface Tiering & Enrichment
# ---------------------------------------------------------------------------
MCP_TOOL_TIERS: Dict[str, List[str]] = {
    "TIER0_ENTRY": [
        "runtime_diagnose_process",
        "runtime_explain_process_behavior",
        "runtime_get_playbook",
    ],
    "TIER1_NARROWING": [
        "runtime_inspect_thread_callstack_and_locks",
        "runtime_heap_leak_candidates",
        "runtime_trace_ipc_pipeline",
        "runtime_build_dependency_graph",
        "runtime_scan_heap_objects",
    ],
    "TIER2_DEEP_INSPECT": [
        "runtime_heap_owner_lookup",
        "runtime_symbol_search",
        "runtime_eval_memory_path",
        "runtime_correlate_source_and_state",
        "runtime_coerce_expression",
    ],
    "TIER3_TEMPORAL_WATCH": [
        "runtime_capture_and_diff",
        "runtime_watch_until_condition",
        "runtime_flight_recorder_time_machine",
        "runtime_detect_behavioral_drift",
    ],
}

CORE_MCP_TOOLS: List[str] = [
    tool for tier_tools in MCP_TOOL_TIERS.values() for tool in tier_tools
]


def get_mcp_tool_tiers(profile: Optional[str] = None) -> Dict[str, Any]:
    """Return the tiered MCP tool map for coding agents (supports 'core' and 'full' profiles)."""
    active = (profile or os.environ.get("DYNAMICSTATE_MCP_TOOL_PROFILE") or "full").strip().lower()
    if active not in ("core", "full"):
        active = "full"
    return {
        "active_profile": active,
        "core_tool_count": len(CORE_MCP_TOOLS),
        "tiers": MCP_TOOL_TIERS,
        "recommended_progression": [
            "TIER0_ENTRY -> TIER1_NARROWING -> TIER2_DEEP_INSPECT -> TIER3_TEMPORAL_WATCH"
        ],
    }


def _enrich_tracking(
    tool_name: str,
    payload: Dict[str, Any],
    *,
    pid: Optional[int] = None,
    companion_elf: Optional[str] = None,
    args: Optional[Dict[str, Any]] = None,
    remote_host: Optional[str] = None,
    ssh_user: Optional[str] = None,
    ssh_port: int = 22,
    ssh_key: Optional[str] = None,
    ssh_proxy_jump: Optional[str] = None,
) -> Dict[str, Any]:
    """Safely enrich a tool payload with cross-call ledger, repeat-call delta,
    code_anchors, anti-looping next_drilldown, and self-recovery actions.
    """
    try:
        from extractor.tracking_ledger import enrich_tool_response
        rm = (
            {
                "remote_host": remote_host,
                "ssh_user": ssh_user,
                "ssh_port": ssh_port,
                "ssh_key": ssh_key,
                "ssh_proxy_jump": ssh_proxy_jump,
            }
            if remote_host
            else None
        )
        return enrich_tool_response(
            tool_name,
            payload,
            pid=pid,
            companion_elf=companion_elf,
            args=args,
            remote_target=rm,
        )
    except Exception:
        return payload


@server.tool()
def runtime_symbol_search(
    companion_elf: Optional[str] = None,
    query: str = "",
    category: str = "all",
    limit: int = 30,
    pid: Optional[int] = None,
    remote_host: Optional[str] = None,
    ssh_user: Optional[str] = None,
    ssh_port: int = 22,
    ssh_key: Optional[str] = None,
    ssh_proxy_jump: Optional[str] = None,
    fast_only: bool = False,
) -> str:
    """Search DWARF global/static variables, struct definitions, and enums by keyword with smart state ranking.

    Args:
        companion_elf: Path to non-stripped companion ELF binary.
        query: Optional keyword filter (e.g. 'state', 'queue', 'session', 'counter'). Empty returns top-ranked state symbols.
        category: Filter category ('all', 'variables', 'types', 'structs', 'enums').
        limit: Max results to return (default: 30).
        pid: Optional target PID to compute relocated runtime addresses.
        remote_host: Optional SSH remote host.
    """
    try:
        from extractor.dwarf_indexer import DwarfIndexer
        if not companion_elf or not pid:
            try:
                c_info = _resolve_mcp_target(pid=pid, companion_elf=companion_elf, remote_host=remote_host, ssh_user=ssh_user, ssh_port=ssh_port, ssh_key=ssh_key, ssh_proxy_jump=ssh_proxy_jump)
                pid = pid or c_info["pid"]
                companion_elf = companion_elf or c_info["companion_elf_path"]
            except Exception:
                pass
        if not companion_elf or not os.path.isfile(companion_elf):
            return _format_watch_result({"success": False, "error": f"Companion ELF not found: '{companion_elf}'", "error_code": "DEBUG_IMAGE_NOT_FOUND"})

        load_bias_int = 0
        if pid and pid > 0:
            try:
                map_data = runtime.watch_session_manager.get_memory_map_and_threads(
                    pid=pid,
                    companion_elf_path=companion_elf,
                    remote_host=remote_host,
                    ssh_user=ssh_user,
                    ssh_port=ssh_port,
                    ssh_key=ssh_key,
                    ssh_proxy_jump=ssh_proxy_jump,
                )
                load_bias_int = map_data.get("base_address_int", 0)
            except Exception:
                load_bias_int = 0

        if fast_only:
            fast_syms = DwarfIndexer.get_fast_symbol_table(companion_elf, load_bias=load_bias_int)
            q_low = (query or "").strip().lower()
            if q_low:
                fast_syms = [s for s in fast_syms if q_low in s["name"].lower()]
            fast_syms = fast_syms[:max(1, min(int(limit), 200))]
            out_fast = {
                "success": True,
                "companion_elf": os.path.abspath(companion_elf),
                "query": query,
                "mode": "fast_symtab",
                "returned_count": len(fast_syms),
                "symbols": fast_syms,
            }
            return _format_watch_result(_enrich_tracking(
                "runtime_symbol_search", out_fast, pid=pid, companion_elf=os.path.abspath(companion_elf),
                args={"query": query, "fast_only": True}, remote_host=remote_host, ssh_user=ssh_user,
                ssh_port=ssh_port, ssh_key=ssh_key, ssh_proxy_jump=ssh_proxy_jump,
            ))

        idx = DwarfIndexer.get_index(companion_elf)

        results = idx.search_symbols(
            query=query,
            category=category,
            limit=max(1, min(int(limit), 200)),
            smart_rank=True,
            load_bias=load_bias_int,
            is_dyn=(idx.elf_type == "ET_DYN"),
        )
        out = {
            "success": True,
            "companion_elf": os.path.abspath(companion_elf),
            "query": query,
            "category": category,
            "returned_count": len(results),
            "symbols": results,
        }
        if pid is not None and results:
            from extractor.state_intelligence import build_narrow_tool_next_steps
            _rm = {"remote_host": remote_host, "ssh_user": ssh_user, "ssh_port": ssh_port, "ssh_key": ssh_key, "ssh_proxy_jump": ssh_proxy_jump} if remote_host else None
            _next = build_narrow_tool_next_steps("runtime_symbol_search", out, pid=pid, companion_elf=os.path.abspath(companion_elf), remote_target=_rm)
            if _next:
                out["next_drilldown"] = _next
        return _format_watch_result(_enrich_tracking(
            "runtime_symbol_search", out, pid=pid, companion_elf=os.path.abspath(companion_elf),
            args={"query": query, "category": category, "fast_only": fast_only},
            remote_host=remote_host, ssh_user=ssh_user, ssh_port=ssh_port, ssh_key=ssh_key, ssh_proxy_jump=ssh_proxy_jump,
        ))
    except Exception as e:
        return _format_watch_result({"success": False, "error": str(e), "error_code": type(e).__name__})


@server.tool()
def runtime_eval_memory_path(
    pid: Optional[int] = None,
    companion_elf: Optional[str] = None,
    expressions: Optional[List[str]] = None,
    remote_host: Optional[str] = None,
    ssh_user: Optional[str] = None,
    ssh_port: int = 22,
    ssh_key: Optional[str] = None,
    ssh_proxy_jump: Optional[str] = None,
) -> str:
    """Evaluate C/C++ symbol path expressions (including structs, pointer dereferences `->`, and array indices `[i]`)
    directly from live local or remote embedded target memory without stopping the process (zero-stop read).

    Examples of expressions:
      - "g_session" (decodes entire struct hierarchy)
      - "g_session.worker.state.counter"
      - "g_heap_state->value"
      - "g_node_a.next->id"

    Args:
        pid: Target process PID.
        companion_elf: Path to non-stripped companion ELF with DWARF symbols.
        expressions: List of C/C++ symbol path expressions to evaluate.
        remote_host: Optional SSH remote host for embedded device.
        ssh_user: Optional SSH username.
        ssh_port: SSH port (default: 22).
        ssh_key: Optional SSH private key path.
        ssh_proxy_jump: Optional SSH jump host.
    """
    try:
        data = runtime.watch_session_manager.evaluate_symbol_paths(
            pid=pid,
            companion_elf_path=companion_elf,
            expressions=expressions,
            remote_host=remote_host,
            ssh_user=ssh_user,
            ssh_port=ssh_port,
            ssh_key=ssh_key,
            ssh_proxy_jump=ssh_proxy_jump,
        )
        return _format_watch_result(_enrich_tracking(
            "runtime_eval_memory_path", {"success": True, **data}, pid=pid, companion_elf=companion_elf,
            args={"expressions": expressions}, remote_host=remote_host, ssh_user=ssh_user,
            ssh_port=ssh_port, ssh_key=ssh_key, ssh_proxy_jump=ssh_proxy_jump,
        ))
    except Exception as e:
        return _format_watch_result(_enrich_tracking(
            "runtime_eval_memory_path", {"success": False, "error": str(e), "error_code": type(e).__name__},
            pid=pid, companion_elf=companion_elf, args={"expressions": expressions},
            remote_host=remote_host, ssh_user=ssh_user, ssh_port=ssh_port, ssh_key=ssh_key, ssh_proxy_jump=ssh_proxy_jump,
        ))


@server.tool()
def runtime_capture_and_diff(
    pid: Optional[int] = None,
    companion_elf: Optional[str] = None,
    expressions: Optional[List[str]] = None,
    wait_ms: int = 500,
    remote_host: Optional[str] = None,
    ssh_user: Optional[str] = None,
    ssh_port: int = 22,
    ssh_key: Optional[str] = None,
    ssh_proxy_jump: Optional[str] = None,
) -> str:
    """Sample C/C++ symbol expressions twice separated by `wait_ms` (without stopping the process)
    and return a diff of fields that changed vs. fields that remained stuck/unchanged.

    Args:
        pid: Target process PID.
        companion_elf: Path to non-stripped companion ELF with DWARF symbols.
        expressions: Optional list of symbol expressions (if omitted, auto-selects top state globals).
        wait_ms: Interval in milliseconds between snapshot A and snapshot B (default: 500ms).
        remote_host: Optional SSH remote host for embedded device.
        ssh_user: Optional SSH username.
        ssh_port: SSH port (default: 22).
        ssh_key: Optional SSH private key path.
        ssh_proxy_jump: Optional SSH jump host.
    """
    try:
        data = runtime.watch_session_manager.capture_and_diff_expressions(
            pid=pid,
            companion_elf_path=companion_elf,
            expressions=expressions,
            wait_ms=wait_ms,
            remote_host=remote_host,
            ssh_user=ssh_user,
            ssh_port=ssh_port,
            ssh_key=ssh_key,
            ssh_proxy_jump=ssh_proxy_jump,
        )
        return _format_watch_result(_enrich_tracking(
            "runtime_capture_and_diff", {"success": True, **data}, pid=pid, companion_elf=companion_elf,
            args={"expressions": expressions, "wait_ms": wait_ms}, remote_host=remote_host, ssh_user=ssh_user,
            ssh_port=ssh_port, ssh_key=ssh_key, ssh_proxy_jump=ssh_proxy_jump,
        ))
    except Exception as e:
        return _format_watch_result({"success": False, "error": str(e), "error_code": type(e).__name__})


@server.tool()
def runtime_run_diagnostic_recipe(
    pid: Optional[int] = None,
    companion_elf: Optional[str] = None,
    recipe: str = "instant_xray",
    expressions: Optional[List[str]] = None,
    duration_ms: int = 1000,
    interval_ms: int = 200,
    thresholds: Optional[Dict[str, Any]] = None,
    max_bytes_read: Optional[int] = None,
    max_samples: Optional[int] = None,
    max_target_stop_ms: Optional[float] = None,
    budget_limits: Optional[Dict[str, Any]] = None,
    remote_host: Optional[str] = None,
    ssh_user: Optional[str] = None,
    ssh_port: int = 22,
    ssh_key: Optional[str] = None,
    ssh_proxy_jump: Optional[str] = None,
) -> str:
    """Run a diagnostic recipe in a single call.

    Supports:
    1. Legacy watch modes:
       - 'instant_xray': Decode top state globals and heap pointer targets immediately (Silent Hang triage).
       - 'before_after_diff': Sample twice across `duration_ms` and report mutated vs unchanged fields.
       - 'timeseries_watch': Sample periodically over `duration_ms` and classify active vs stuck variables.
    2. Deterministic diagnostic recipes (DiagnosticRecipeRegistry), runnable without stopping the target, e.g.:
       - Memory Integrity: RECIPE_INVALID_MEMORY_ACCESS, RECIPE_DOUBLE_FREE, RECIPE_INVALID_FREE,
         RECIPE_HEAP_METADATA_CORRUPTION, RECIPE_FREED_MEMORY_USE.
       - Memory Growth: RECIPE_PROCESS_MEMORY_GROWTH, RECIPE_HEAP_GROWTH, RECIPE_ALLOCATION_FREE_IMBALANCE,
         RECIPE_REPEATED_ALLOCATION_PATTERNS, RECIPE_LONG_LIVED_OBJECT_ACCUMULATION.
       - Abnormal Runtime State: RECIPE_INCONSISTENT_RELATED_VARIABLES, RECIPE_UNEXPECTED_NULL_OR_INVALID_POINTERS,
         RECIPE_SUSPICIOUS_BOUNDARY_VALUES.
       - Thread & Synchronization: RECIPE_THREAD_STATE_ANOMALIES, RECIPE_SUSPICIOUS_LOCK_OWNERSHIP,
         RECIPE_POTENTIAL_DEADLOCK_PATTERNS, RECIPE_LONG_RUNNING_BLOCKED_THREADS.
       Not available in zero-stop mode (they need a capability this mode does not have; a diagnosis lists them as
       not examined): RECIPE_USE_AFTER_FREE, RECIPE_SUSPICIOUS_ALLOCATION_PATTERNS, RECIPE_OBJECT_LIFETIME_ANOMALIES
       (allocation tracing), RECIPE_UNEXPECTED_VARIABLE_CHANGES, RECIPE_STATE_TRANSITION_VIOLATIONS (a value range or
       state machine from the caller), RECIPE_SHARED_STATE_INCONSISTENCIES (a stopped snapshot).
    """
    try:
        if pid is None or companion_elf is None or runtime.watch_session_manager.get_active_target_context().get('pid') == pid:
            _ctx = _resolve_mcp_target(pid=pid, companion_elf=companion_elf, remote_host=remote_host, ssh_user=ssh_user, ssh_port=ssh_port, ssh_key=ssh_key, ssh_proxy_jump=ssh_proxy_jump)
            pid = _ctx['pid']
            companion_elf = _ctx['companion_elf_path']

        recipe_raw = (recipe or "").strip()
        recipe_lower = recipe_raw.lower()
        legacy_modes = {"instant_xray", "before_after_diff", "timeseries_watch", "xray", "snapshot"}

        if recipe_lower in legacy_modes:
            res = runtime.watch_session_manager.run_diagnostic_recipe(
                recipe=recipe_lower,
                pid=pid,
                companion_elf_path=companion_elf,
                expressions=expressions,
                duration_ms=duration_ms,
                interval_ms=interval_ms,
                remote_host=remote_host,
                ssh_user=ssh_user,
                ssh_port=ssh_port,
                ssh_key=ssh_key,
                ssh_proxy_jump=ssh_proxy_jump,
            )
            return _format_watch_result({"success": True, **res})

        # Check DiagnosticRecipeRegistry
        matched_id = None
        for r_id in DiagnosticRecipeRegistry.list_recipe_ids():
            if r_id.lower() == recipe_lower or r_id.replace("RECIPE_", "").lower() == recipe_lower:
                matched_id = r_id
                break

        if matched_id:
            # Build budget tracker if requested
            b_tracker = None
            b_kwargs: Dict[str, Any] = {}
            if budget_limits and isinstance(budget_limits, dict):
                b_kwargs.update(budget_limits)
            if max_bytes_read is not None:
                b_kwargs["max_bytes_read"] = max_bytes_read
            if max_samples is not None:
                b_kwargs["max_samples"] = max_samples
            if max_target_stop_ms is not None:
                b_kwargs["max_target_stop_ms"] = max_target_stop_ms
            if duration_ms and "max_wall_clock_ms" not in b_kwargs:
                b_kwargs["max_wall_clock_ms"] = float(duration_ms)

            if b_kwargs:
                b_tracker = ObservationBudgetTracker(limits=ObservationBudgetLimits(**b_kwargs))

            target_adapter = None
            try:
                if remote_host:
                    target_adapter = runtime.watch_session_manager._resolve_adapter(
                        pid=pid,
                        remote_host=remote_host,
                        ssh_user=ssh_user,
                        ssh_port=ssh_port,
                        ssh_key=ssh_key,
                        ssh_proxy_jump=ssh_proxy_jump,
                    )
                else:
                    _c = runtime.watch_session_manager.get_active_target_context()
                    if _c and _c.get("remote_host"):
                        target_adapter = runtime.watch_session_manager._resolve_adapter(
                            pid=pid,
                            remote_host=_c.get("remote_host"),
                            ssh_user=_c.get("ssh_user"),
                            ssh_port=_c.get("ssh_port", 22),
                            ssh_key=_c.get("ssh_key"),
                            ssh_proxy_jump=_c.get("ssh_proxy_jump"),
                        )
            except Exception:
                pass
            res = runtime.expert_diagnostic_engine.run_recipe(
                recipe_id=matched_id,
                pid=pid,
                companion_elf=companion_elf,
                expressions=expressions,
                thresholds=thresholds,
                adapter=target_adapter,
                budget=b_tracker,
            )
            return _format_watch_result({"success": True, **res})

        raise ValueError(
            f"Unknown diagnostic recipe '{recipe}'. Expected one of legacy watch modes {sorted(list(legacy_modes))} "
            f"or one of 22 DiagnosticRecipeRegistry recipes: {DiagnosticRecipeRegistry.list_recipe_ids()}"
        )
    except Exception as e:
        return _format_watch_result({"success": False, "error": str(e), "error_code": type(e).__name__})


@server.tool()
def runtime_golden_baseline_save(
    pid: Optional[int] = None,
    companion_elf: Optional[str] = None,
    label: str = "Golden Baseline",
    expressions: Optional[List[str]] = None,
    remote_host: Optional[str] = None,
    ssh_user: Optional[str] = None,
    ssh_port: int = 22,
    ssh_key: Optional[str] = None,
    ssh_proxy_jump: Optional[str] = None,
) -> str:
    """Save the current healthy runtime state of a process as a persistent Golden Baseline for future comparison."""
    try:
        _ctx = _resolve_mcp_target(
            pid=pid,
            companion_elf=companion_elf,
            remote_host=remote_host,
            ssh_user=ssh_user,
            ssh_port=ssh_port,
            ssh_key=ssh_key,
            ssh_proxy_jump=ssh_proxy_jump,
        )
        pid = _ctx['pid']
        companion_elf = _ctx['companion_elf_path']
        rec = runtime.watch_session_manager.save_golden_baseline(
            pid=pid,
            companion_elf_path=companion_elf,
            label=label,
            expressions=expressions,
            remote_host=remote_host,
            ssh_user=ssh_user,
            ssh_port=ssh_port,
            ssh_key=ssh_key,
            ssh_proxy_jump=ssh_proxy_jump,
        )
        return _format_watch_result({"success": True, **rec})
    except Exception as e:
        return _format_watch_result({"success": False, "error": str(e), "error_code": type(e).__name__})


@server.tool()
def runtime_golden_baseline_compare(
    baseline_id: str = "",
    pid: Optional[int] = None,
    companion_elf: Optional[str] = None,
    remote_host: Optional[str] = None,
    ssh_user: Optional[str] = None,
    ssh_port: int = 22,
    ssh_key: Optional[str] = None,
    ssh_proxy_jump: Optional[str] = None,
) -> str:
    """Compare a currently running local or remote embedded process against a saved Golden Baseline."""
    try:
        _ctx = _resolve_mcp_target(
            pid=pid,
            companion_elf=companion_elf,
            remote_host=remote_host,
            ssh_user=ssh_user,
            ssh_port=ssh_port,
            ssh_key=ssh_key,
            ssh_proxy_jump=ssh_proxy_jump,
        )
        pid = _ctx['pid']
        companion_elf = _ctx['companion_elf_path']
        res = runtime.watch_session_manager.compare_with_golden_baseline(
            baseline_id=baseline_id,
            pid=pid,
            companion_elf_path=companion_elf,
            remote_host=remote_host,
            ssh_user=ssh_user,
            ssh_port=ssh_port,
            ssh_key=ssh_key,
            ssh_proxy_jump=ssh_proxy_jump,
        )
        return _format_watch_result({"success": True, **res})
    except Exception as e:
        return _format_watch_result({"success": False, "error": str(e), "error_code": type(e).__name__})


@server.tool()
def runtime_get_xray_blueprint(
    pid: Optional[int] = None,
    companion_elf: Optional[str] = None,
    remote_host: Optional[str] = None,
    ssh_user: Optional[str] = None,
    ssh_port: int = 22,
    ssh_key: Optional[str] = None,
    ssh_proxy_jump: Optional[str] = None,
) -> str:
    """Generate a 1-call Process X-Ray Blueprint categorizing DWARF globals into Memory Pools/Buffers,
    Thread/Worker Contexts, State Machines, Counters, and C++ STL Containers, with ready-to-run MCP call hints.
    """
    try:
        if pid is None or companion_elf is None or runtime.watch_session_manager.get_active_target_context().get('pid') == pid:
            _ctx = _resolve_mcp_target(pid=pid, companion_elf=companion_elf, remote_host=remote_host, ssh_user=ssh_user, ssh_port=ssh_port, ssh_key=ssh_key, ssh_proxy_jump=ssh_proxy_jump)
            pid = _ctx['pid']
            companion_elf = _ctx['companion_elf_path']
        res = runtime.watch_session_manager.get_process_xray_blueprint(
            pid=pid,
            companion_elf_path=companion_elf,
            remote_host=remote_host,
            ssh_user=ssh_user,
            ssh_port=ssh_port,
            ssh_key=ssh_key,
            ssh_proxy_jump=ssh_proxy_jump,
        )
        return _format_watch_result({"success": True, **res})
    except Exception as e:
        return _format_watch_result({"success": False, "error": str(e), "error_code": type(e).__name__})


@server.tool()
def runtime_scan_memory_pool(
    pid: Optional[int] = None,
    companion_elf: Optional[str] = None,
    base_expression: str = "",
    count: Optional[int] = None,
    status_field: Optional[str] = None,
    include_fields: Optional[List[str]] = None,
    remote_host: Optional[str] = None,
    ssh_user: Optional[str] = None,
    ssh_port: int = 22,
    ssh_key: Optional[str] = None,
    ssh_proxy_jump: Optional[str] = None,
) -> str:
    """Scan an entire memory pool or buffer array (e.g. '*gpMem', 'gpMem->buffers', 'g_buffers')
    in a single zero-stop batch read and return slot-by-slot allocation status ('IN_USE' vs 'FREE'),
    utilization summary, allocation_bitmap, and a visual ascii_map_chart.
    """
    if not str(base_expression or "").strip():
        return _format_watch_result({"success": False, "error": "base_expression is required: name the pool/array to scan (take it from the symbols of the target, not from an example)", "error_code": "MissingArgument"})
    try:
        if pid is None or companion_elf is None or runtime.watch_session_manager.get_active_target_context().get('pid') == pid:
            _ctx = _resolve_mcp_target(pid=pid, companion_elf=companion_elf, remote_host=remote_host, ssh_user=ssh_user, ssh_port=ssh_port, ssh_key=ssh_key, ssh_proxy_jump=ssh_proxy_jump)
            pid = _ctx['pid']
            companion_elf = _ctx['companion_elf_path']
        res = runtime.watch_session_manager.scan_memory_pool_or_array(
            pid=pid,
            companion_elf_path=companion_elf,
            base_expression=base_expression,
            count=count,
            status_field=status_field,
            include_fields=include_fields,
            remote_host=remote_host,
            ssh_user=ssh_user,
            ssh_port=ssh_port,
            ssh_key=ssh_key,
            ssh_proxy_jump=ssh_proxy_jump,
        )
        return _format_watch_result({"success": True, **res})
    except Exception as e:
        return _format_watch_result({"success": False, "error": str(e), "error_code": type(e).__name__})


@server.tool()
def runtime_find_symbol_owners(
    pid: Optional[int] = None,
    companion_elf: Optional[str] = None,
    target_expression: str = "",
    stack_scan_bytes: int = 65536,
    remote_host: Optional[str] = None,
    ssh_user: Optional[str] = None,
    ssh_port: int = 22,
    ssh_key: Optional[str] = None,
    ssh_proxy_jump: Optional[str] = None,
) -> str:
    """Find which thread(s) or global worker contexts are currently using or holding a pointer to
    a specific buffer slot or C/C++ symbol (e.g. 'gpMem->buffers[9]' or 'gpMem[9]') without stopping the target (zero-stop read).
    Checks: (1) struct owner/TID fields, (2) global worker/context tables, and (3) active thread stack memory.
    """
    try:
        if pid is None or companion_elf is None or runtime.watch_session_manager.get_active_target_context().get('pid') == pid:
            _ctx = _resolve_mcp_target(pid=pid, companion_elf=companion_elf, remote_host=remote_host, ssh_user=ssh_user, ssh_port=ssh_port, ssh_key=ssh_key, ssh_proxy_jump=ssh_proxy_jump)
            pid = _ctx['pid']
            companion_elf = _ctx['companion_elf_path']
        res = runtime.watch_session_manager.find_symbol_owners_and_threads(
            pid=pid,
            companion_elf_path=companion_elf,
            target_expression=target_expression,
            stack_scan_bytes=stack_scan_bytes,
            remote_host=remote_host,
            ssh_user=ssh_user,
            ssh_port=ssh_port,
            ssh_key=ssh_key,
            ssh_proxy_jump=ssh_proxy_jump,
        )
        return _format_watch_result({"success": True, **res})
    except Exception as e:
        return _format_watch_result({"success": False, "error": str(e), "error_code": type(e).__name__})


@server.tool()
def runtime_watch_until_condition(
    pid: Optional[int] = None,
    companion_elf: Optional[str] = None,
    condition_expression: str = "ANY_CHANGE",
    watch_expressions: Optional[List[str]] = None,
    poll_interval_ms: int = 40,
    timeout_ms: int = 2500,
    hold_duration_ms: int = 0,
    find_owner_on_hit: Optional[str] = None,
    remote_host: Optional[str] = None,
    ssh_user: Optional[str] = None,
    ssh_port: int = 22,
    ssh_key: Optional[str] = None,
    ssh_proxy_jump: Optional[str] = None,
) -> str:
    """Zero-stop conditional watchpoint & anomaly snapshot catcher (zero-stop read; the target is not suspended).
    Polls target expressions until `condition_expression` becomes true (or stays true for `hold_duration_ms`,
    or `ANY_CHANGE` occurs), and immediately captures before/after diffs plus optional thread owner lookup.
    """
    try:
        if pid is None or companion_elf is None or runtime.watch_session_manager.get_active_target_context().get('pid') == pid:
            _ctx = _resolve_mcp_target(pid=pid, companion_elf=companion_elf, remote_host=remote_host, ssh_user=ssh_user, ssh_port=ssh_port, ssh_key=ssh_key, ssh_proxy_jump=ssh_proxy_jump)
            pid = _ctx['pid']
            companion_elf = _ctx['companion_elf_path']
        res = runtime.watch_session_manager.watch_until_condition(
            pid=pid,
            companion_elf_path=companion_elf,
            condition_expression=condition_expression,
            watch_expressions=watch_expressions,
            poll_interval_ms=poll_interval_ms,
            timeout_ms=timeout_ms,
            hold_duration_ms=hold_duration_ms,
            find_owner_on_hit=find_owner_on_hit,
            remote_host=remote_host,
            ssh_user=ssh_user,
            ssh_port=ssh_port,
            ssh_key=ssh_key,
            ssh_proxy_jump=ssh_proxy_jump,
        )
        return _format_watch_result(_enrich_tracking(
            "runtime_watch_until_condition", {"success": True, **res}, pid=pid, companion_elf=companion_elf,
            args={"timeout_ms": timeout_ms}, remote_host=remote_host, ssh_user=ssh_user,
            ssh_port=ssh_port, ssh_key=ssh_key, ssh_proxy_jump=ssh_proxy_jump,
        ))
    except Exception as e:
        return _format_watch_result({"success": False, "error": str(e), "error_code": type(e).__name__})


@server.tool()
def runtime_traverse_linked_structure(
    pid: Optional[int] = None,
    companion_elf: Optional[str] = None,
    head_expression: str = "",
    next_field: str = "",
    max_depth: int = 64,
    include_fields: Optional[List[str]] = None,
    remote_host: Optional[str] = None,
    ssh_user: Optional[str] = None,
    ssh_port: int = 22,
    ssh_key: Optional[str] = None,
    ssh_proxy_jump: Optional[str] = None,
) -> str:
    """Traverse a non-contiguous linked list, queue, or tree pointer chain (`node->next`) in a single
    zero-stop MCP call. Automatically detects pointer cycles (infinite loops) and corrupted/unmapped links.
    """
    if not str(head_expression or "").strip() or not str(next_field or "").strip():
        return _format_watch_result({"success": False, "error": "head_expression and next_field are required: name the list head and the link field of the target's node type", "error_code": "MissingArgument"})
    try:
        if pid is None or companion_elf is None or runtime.watch_session_manager.get_active_target_context().get('pid') == pid:
            _ctx = _resolve_mcp_target(pid=pid, companion_elf=companion_elf, remote_host=remote_host, ssh_user=ssh_user, ssh_port=ssh_port, ssh_key=ssh_key, ssh_proxy_jump=ssh_proxy_jump)
            pid = _ctx['pid']
            companion_elf = _ctx['companion_elf_path']
        res = runtime.watch_session_manager.traverse_linked_structure(
            pid=pid,
            companion_elf_path=companion_elf,
            head_expression=head_expression,
            next_field=next_field,
            max_depth=max_depth,
            include_fields=include_fields,
            remote_host=remote_host,
            ssh_user=ssh_user,
            ssh_port=ssh_port,
            ssh_key=ssh_key,
            ssh_proxy_jump=ssh_proxy_jump,
        )
        return _format_watch_result({"success": True, **res})
    except Exception as e:
        return _format_watch_result({"success": False, "error": str(e), "error_code": type(e).__name__})


@server.tool()
def runtime_inspect_thread_callstack_and_locks(
    pid: Optional[int] = None,
    companion_elf: Optional[str] = None,
    tid: Optional[int] = None,
    lock_expressions: Optional[List[str]] = None,
    max_frames: int = 12,
    remote_host: Optional[str] = None,
    ssh_user: Optional[str] = None,
    ssh_port: int = 22,
    ssh_key: Optional[str] = None,
    ssh_proxy_jump: Optional[str] = None,
) -> str:
    """Zero-stop replacement for `gdb thread apply all bt` + mutex deadlock detector (zero-stop read; the target is not suspended).
    Unwinds active thread callstacks via stack return addresses & DWARF subprograms, decodes `pthread_mutex_t`
    (`__owner` TID), matches `futex` wait addresses to mutexes, and detects circular deadlock cycles.
    SCOPE-NARROWING: Call after `runtime_diagnose_process` reports deadlock, long-wait threads, or INCONCLUSIVE
    thread/lock checks. NEXT TOOL: `runtime_eval_memory_path` (inspect guarded state) or `runtime_trace_ipc_pipeline`.
    """
    try:
        if pid is None or companion_elf is None or runtime.watch_session_manager.get_active_target_context().get('pid') == pid:
            _ctx = _resolve_mcp_target(pid=pid, companion_elf=companion_elf, remote_host=remote_host, ssh_user=ssh_user, ssh_port=ssh_port, ssh_key=ssh_key, ssh_proxy_jump=ssh_proxy_jump)
            pid = _ctx['pid']
            companion_elf = _ctx['companion_elf_path']
        res = runtime.watch_session_manager.inspect_thread_callstacks_and_locks(
            pid=pid,
            companion_elf_path=companion_elf,
            tid=tid,
            lock_expressions=lock_expressions,
            max_frames=max_frames,
            remote_host=remote_host,
            ssh_user=ssh_user,
            ssh_port=ssh_port,
            ssh_key=ssh_key,
            ssh_proxy_jump=ssh_proxy_jump,
        )
        from extractor.state_intelligence import build_narrow_tool_next_steps
        _rm = {"remote_host": remote_host, "ssh_user": ssh_user, "ssh_port": ssh_port, "ssh_key": ssh_key, "ssh_proxy_jump": ssh_proxy_jump} if remote_host else None
        _next = build_narrow_tool_next_steps("runtime_inspect_thread_callstack_and_locks", res, pid=pid, companion_elf=companion_elf, remote_target=_rm)
        out = {"success": True, **res}
        if _next:
            out["next_drilldown"] = _next
        return _format_watch_result(_enrich_tracking(
            "runtime_inspect_thread_callstack_and_locks", out, pid=pid, companion_elf=companion_elf,
            remote_host=remote_host, ssh_user=ssh_user, ssh_port=ssh_port, ssh_key=ssh_key, ssh_proxy_jump=ssh_proxy_jump,
        ))
    except Exception as e:
        return _format_watch_result({"success": False, "error": str(e), "error_code": type(e).__name__})


@server.tool()
def runtime_audit_memory_integrity(
    pid: Optional[int] = None,
    companion_elf: Optional[str] = None,
    target_expressions: Optional[List[str]] = None,
    remote_host: Optional[str] = None,
    ssh_user: Optional[str] = None,
    ssh_port: int = 22,
    ssh_key: Optional[str] = None,
    ssh_proxy_jump: Optional[str] = None,
) -> str:
    """Automated DWARF-guided memory corruption & pointer health auditor (zero-stop read; the target is not suspended).
    Detects dangling/unmapped pointers, corrupted bool bytes (buffer overflow), out-of-range enums,
    memory pool header counter drift, and orphaned thread owner TIDs.
    """
    try:
        if pid is None or companion_elf is None or runtime.watch_session_manager.get_active_target_context().get('pid') == pid:
            _ctx = _resolve_mcp_target(pid=pid, companion_elf=companion_elf, remote_host=remote_host, ssh_user=ssh_user, ssh_port=ssh_port, ssh_key=ssh_key, ssh_proxy_jump=ssh_proxy_jump)
            pid = _ctx['pid']
            companion_elf = _ctx['companion_elf_path']
        res = runtime.watch_session_manager.audit_memory_integrity(
            pid=pid,
            companion_elf_path=companion_elf,
            target_expressions=target_expressions,
            remote_host=remote_host,
            ssh_user=ssh_user,
            ssh_port=ssh_port,
            ssh_key=ssh_key,
            ssh_proxy_jump=ssh_proxy_jump,
        )
        return _format_watch_result({"success": True, **res})
    except Exception as e:
        return _format_watch_result({"success": False, "error": str(e), "error_code": type(e).__name__})


@server.tool()
def runtime_resolve_code_pointers(
    pid: Optional[int] = None,
    companion_elf: Optional[str] = None,
    expressions: Optional[List[str]] = None,
    vtable_slots: int = 6,
    remote_host: Optional[str] = None,
    ssh_user: Optional[str] = None,
    ssh_port: int = 22,
    ssh_key: Optional[str] = None,
    ssh_proxy_jump: Optional[str] = None,
) -> str:
    """Resolve function pointers, callback struct fields, or C++ polymorphic object `_vptr` / `vtable`
    slots to exact C/C++ function names and DWARF source `file:line` locations (zero-stop read; the target is not suspended).
    """
    try:
        if pid is None or companion_elf is None or runtime.watch_session_manager.get_active_target_context().get('pid') == pid:
            _ctx = _resolve_mcp_target(pid=pid, companion_elf=companion_elf, remote_host=remote_host, ssh_user=ssh_user, ssh_port=ssh_port, ssh_key=ssh_key, ssh_proxy_jump=ssh_proxy_jump)
            pid = _ctx['pid']
            companion_elf = _ctx['companion_elf_path']
        res = runtime.watch_session_manager.resolve_code_pointers(
            pid=pid,
            companion_elf_path=companion_elf,
            expressions=expressions,
            vtable_slots=vtable_slots,
            remote_host=remote_host,
            ssh_user=ssh_user,
            ssh_port=ssh_port,
            ssh_key=ssh_key,
            ssh_proxy_jump=ssh_proxy_jump,
        )
        return _format_watch_result({"success": True, **res})
    except Exception as e:
        return _format_watch_result({"success": False, "error": str(e), "error_code": type(e).__name__})


@server.tool()
def runtime_inspect_shared_memory_ipc(
    pid: Optional[int] = None,
    companion_elf: Optional[str] = None,
    cast_type: Optional[str] = None,
    address: Optional[str] = None,
    shm_name: Optional[str] = None,
    discover_peer_processes: bool = True,
    remote_host: Optional[str] = None,
    ssh_user: Optional[str] = None,
    ssh_port: int = 22,
    ssh_key: Optional[str] = None,
    ssh_proxy_jump: Optional[str] = None,
) -> str:
    """Inspect POSIX shared memory (`/dev/shm/*`, shared `mmap`) or overlay a DWARF struct type (`cast_type`)
    onto any arbitrary runtime address, and discover peer processes sharing the same IPC mapping (zero-stop read; the target is not suspended).
    """
    try:
        if pid is None or companion_elf is None or runtime.watch_session_manager.get_active_target_context().get('pid') == pid:
            _ctx = _resolve_mcp_target(pid=pid, companion_elf=companion_elf, remote_host=remote_host, ssh_user=ssh_user, ssh_port=ssh_port, ssh_key=ssh_key, ssh_proxy_jump=ssh_proxy_jump)
            pid = _ctx['pid']
            companion_elf = _ctx['companion_elf_path']
        res = runtime.watch_session_manager.inspect_shared_memory_ipc(
            pid=pid,
            companion_elf_path=companion_elf,
            cast_type=cast_type,
            address=address,
            shm_name=shm_name,
            discover_peer_processes=discover_peer_processes,
            remote_host=remote_host,
            ssh_user=ssh_user,
            ssh_port=ssh_port,
            ssh_key=ssh_key,
            ssh_proxy_jump=ssh_proxy_jump,
        )
        return _format_watch_result({"success": True, **res})
    except Exception as e:
        return _format_watch_result({"success": False, "error": str(e), "error_code": type(e).__name__})


@server.tool()
def runtime_inspect_thread_locals_and_frame_vars(
    pid: Optional[int] = None,
    companion_elf: Optional[str] = None,
    tid: Optional[int] = None,
    max_frames: int = 8,
    remote_host: Optional[str] = None,
    ssh_user: Optional[str] = None,
    ssh_port: int = 22,
    ssh_key: Optional[str] = None,
    ssh_proxy_jump: Optional[str] = None,
) -> str:
    """Decode formal parameters and local variables (`DW_TAG_formal_parameter`, `DW_TAG_variable`)
    on active thread callstack frames using DWARF `DW_OP_fbreg` / frame-pointer unwinding in zero-stop mode.
    """
    try:
        if pid is None or companion_elf is None or runtime.watch_session_manager.get_active_target_context().get('pid') == pid:
            _ctx = _resolve_mcp_target(pid=pid, companion_elf=companion_elf, remote_host=remote_host, ssh_user=ssh_user, ssh_port=ssh_port, ssh_key=ssh_key, ssh_proxy_jump=ssh_proxy_jump)
            pid = _ctx['pid']
            companion_elf = _ctx['companion_elf_path']
        res = runtime.watch_session_manager.inspect_thread_locals_and_frame_vars(
            pid=pid,
            companion_elf_path=companion_elf,
            tid=tid,
            max_frames=max_frames,
            remote_host=remote_host,
            ssh_user=ssh_user,
            ssh_port=ssh_port,
            ssh_key=ssh_key,
            ssh_proxy_jump=ssh_proxy_jump,
        )
        return _format_watch_result({"success": True, **res})
    except Exception as e:
        return _format_watch_result({"success": False, "error": str(e), "error_code": type(e).__name__})


@server.tool()
def runtime_auto_triage_incident(
    pid: Optional[int] = None,
    companion_elf: Optional[str] = None,
    remote_host: Optional[str] = None,
    ssh_user: Optional[str] = None,
    ssh_port: int = 22,
    ssh_key: Optional[str] = None,
    ssh_proxy_jump: Optional[str] = None,
) -> str:
    """1-Call Composite Zero-Stop Incident Auto-Triage & Root-Cause Correlator (zero-stop read; the target is not suspended).
    Combines Memory Integrity Audit, Thread Callstacks & Mutex Deadlock Check, Memory Pool Pressure Sweep,
    and Linked-List Cycle Detection into a ranked root-cause scorecard (`findings`, `health_score`).
    """
    try:
        if pid is None or companion_elf is None or runtime.watch_session_manager.get_active_target_context().get('pid') == pid:
            _ctx = _resolve_mcp_target(pid=pid, companion_elf=companion_elf, remote_host=remote_host, ssh_user=ssh_user, ssh_port=ssh_port, ssh_key=ssh_key, ssh_proxy_jump=ssh_proxy_jump)
            pid = _ctx['pid']
            companion_elf = _ctx['companion_elf_path']
        res = runtime.watch_session_manager.auto_triage_incident(
            pid=pid,
            companion_elf_path=companion_elf,
            remote_host=remote_host,
            ssh_user=ssh_user,
            ssh_port=ssh_port,
            ssh_key=ssh_key,
            ssh_proxy_jump=ssh_proxy_jump,
        )
        return _format_watch_result({"success": True, **res})
    except Exception as e:
        return _format_watch_result({"success": False, "error": str(e), "error_code": type(e).__name__})


@server.tool()
def runtime_trace_ipc_pipeline(
    pid: Optional[int] = None,
    companion_elf: Optional[str] = None,
    cast_type: Optional[str] = None,
    address: Optional[str] = None,
    shm_name: Optional[str] = None,
    remote_host: Optional[str] = None,
    ssh_user: Optional[str] = None,
    ssh_port: int = 22,
    ssh_key: Optional[str] = None,
    ssh_proxy_jump: Optional[str] = None,
) -> str:
    """Cross-process shared memory (`shm` / `MAP_SHARED`) & IPC FD pipeline bottleneck analyzer (zero-stop read).
    Auto-detects or overlays DWARF struct types onto shared memory, calculates producer/consumer sequence lag
    (`pending_backlog`, `backlog_utilization_pct`), and maps connected peer processes and their states.
    """
    try:
        if pid is None or companion_elf is None or runtime.watch_session_manager.get_active_target_context().get('pid') == pid:
            _ctx = _resolve_mcp_target(pid=pid, companion_elf=companion_elf, remote_host=remote_host, ssh_user=ssh_user, ssh_port=ssh_port, ssh_key=ssh_key, ssh_proxy_jump=ssh_proxy_jump)
            pid = _ctx['pid']
            companion_elf = _ctx['companion_elf_path']
        res = runtime.watch_session_manager.trace_ipc_pipeline(
            pid=pid,
            companion_elf_path=companion_elf,
            cast_type=cast_type,
            address=address,
            shm_name=shm_name,
            remote_host=remote_host,
            ssh_user=ssh_user,
            ssh_port=ssh_port,
            ssh_key=ssh_key,
            ssh_proxy_jump=ssh_proxy_jump,
        )
        out = {"success": True, **res}
        from extractor.state_intelligence import build_narrow_tool_next_steps
        _rm = {"remote_host": remote_host, "ssh_user": ssh_user, "ssh_port": ssh_port, "ssh_key": ssh_key, "ssh_proxy_jump": ssh_proxy_jump} if remote_host else None
        _next = build_narrow_tool_next_steps("runtime_trace_ipc_pipeline", out, pid=pid, companion_elf=companion_elf, remote_target=_rm)
        if _next:
            out["next_drilldown"] = _next
        return _format_watch_result(_enrich_tracking(
            "runtime_trace_ipc_pipeline", out, pid=pid, companion_elf=companion_elf,
            remote_host=remote_host, ssh_user=ssh_user, ssh_port=ssh_port, ssh_key=ssh_key, ssh_proxy_jump=ssh_proxy_jump,
        ))
    except Exception as e:
        return _format_watch_result({"success": False, "error": str(e), "error_code": type(e).__name__})


@server.tool()
def runtime_scan_heap_objects(
    pid: Optional[int] = None,
    companion_elf: Optional[str] = None,
    class_filter: Optional[str] = None,
    max_scan_bytes: int = 524288,
    max_objects: int = 64,
    remote_host: Optional[str] = None,
    ssh_user: Optional[str] = None,
    ssh_port: int = 22,
    ssh_key: Optional[str] = None,
    ssh_proxy_jump: Optional[str] = None,
) -> str:
    """Zero-stop C++ polymorphic `vtable` (`_ZTV*`) heap & data segment object census + leak detector (zero-stop read).
    Scans `[heap]` and `.data` for live C++ class instances via relocated `_vptr` signatures, decodes their DWARF fields,
    and flags unreferenced heap objects (`is_leaked_candidate = True`).
    """
    try:
        if pid is None or companion_elf is None or runtime.watch_session_manager.get_active_target_context().get('pid') == pid:
            _ctx = _resolve_mcp_target(pid=pid, companion_elf=companion_elf, remote_host=remote_host, ssh_user=ssh_user, ssh_port=ssh_port, ssh_key=ssh_key, ssh_proxy_jump=ssh_proxy_jump)
            pid = _ctx['pid']
            companion_elf = _ctx['companion_elf_path']
        res = runtime.watch_session_manager.scan_heap_objects(
            pid=pid,
            companion_elf_path=companion_elf,
            class_filter=class_filter,
            max_scan_bytes=max_scan_bytes,
            max_objects=max_objects,
            remote_host=remote_host,
            ssh_user=ssh_user,
            ssh_port=ssh_port,
            ssh_key=ssh_key,
            ssh_proxy_jump=ssh_proxy_jump,
        )
        return _format_watch_result(_enrich_tracking(
            "runtime_scan_heap_objects", {"success": True, **res}, pid=pid, companion_elf=companion_elf,
            args={"class_filter": class_filter}, remote_host=remote_host, ssh_user=ssh_user,
            ssh_port=ssh_port, ssh_key=ssh_key, ssh_proxy_jump=ssh_proxy_jump,
        ))
    except Exception as e:
        return _format_watch_result({"success": False, "error": str(e), "error_code": type(e).__name__})


def _heap_ownership_analysis(
    pid: Optional[int],
    companion_elf: Optional[str],
    analysis_id: Optional[str],
    include_typed_locals: bool,
    max_bytes_read: int,
    max_wall_clock_ms: float,
    remote_host: Optional[str],
    ssh_user: Optional[str],
    ssh_port: int,
    ssh_key: Optional[str],
    ssh_proxy_jump: Optional[str],
):
    """IMP-007: reuse a cached heap ownership analysis or run a new zero-stop one."""
    from extractor.reachability import analyze_heap_ownership, get_cached_analysis

    cached = get_cached_analysis(analysis_id) if analysis_id else None
    if cached is not None:
        return cached
    if analysis_id:
        raise ValueError(f"unknown or expired analysis_id '{analysis_id}' (only the last 4 analyses are kept)")
    if pid is None or companion_elf is None or runtime.watch_session_manager.get_active_target_context().get('pid') == pid:
        _ctx = _resolve_mcp_target(pid=pid, companion_elf=companion_elf, remote_host=remote_host, ssh_user=ssh_user,
                                   ssh_port=ssh_port, ssh_key=ssh_key, ssh_proxy_jump=ssh_proxy_jump)
        pid = _ctx['pid']
        companion_elf = _ctx['companion_elf_path']
    mgr = runtime.watch_session_manager
    adapter = mgr._resolve_adapter(pid=pid, remote_host=remote_host, ssh_user=ssh_user, ssh_port=ssh_port,
                                   ssh_key=ssh_key, ssh_proxy_jump=ssh_proxy_jump)
    return analyze_heap_ownership(
        pid=int(pid),
        companion_elf_path=companion_elf,
        adapter=adapter,
        manager=mgr,
        include_typed_locals=bool(include_typed_locals),
        budget_limits={"max_bytes_read": int(max_bytes_read), "max_wall_clock_ms": float(max_wall_clock_ms)},
    )


@server.tool()
def runtime_heap_owner_lookup(
    addresses: Union[str, List[Any]],
    pid: Optional[int] = None,
    companion_elf: Optional[str] = None,
    analysis_id: Optional[str] = None,
    include_typed_locals: bool = True,
    max_bytes_read: int = 1073741824,
    max_wall_clock_ms: float = 300000.0,
    remote_host: Optional[str] = None,
    ssh_user: Optional[str] = None,
    ssh_port: int = 22,
    ssh_key: Optional[str] = None,
    ssh_proxy_jump: Optional[str] = None,
) -> str:
    """Reverse lookup address -> owning variable (glibc ptmalloc, zero-stop, budgeted).
    Walks the heap (arenas, thread arenas, tcache/fastbins, mmapped chunks) and a DWARF type-driven
    reachability graph, then for each address returns: containing chunk (size, usable size, in-use/free),
    the variable path(s) pointing to it (e.g. `g_cache.entries[3].data`), each referrer's root kind
    (global/static/local typed, or conservative stack/data/heap reference), and whether it is a leak
    candidate. Non-glibc or unsupported targets are refused with an explicit status.
    `addresses` may be a list or a comma-separated string of hex/decimal addresses.
    Pass the returned `analysis_id` to query more addresses without re-walking the heap.
    """
    try:
        if isinstance(addresses, str):
            raw = [a for a in addresses.replace(";", ",").split(",") if a.strip()]
        else:
            raw = list(addresses or [])
        addrs = [int(str(a).strip(), 0) if not isinstance(a, int) else int(a) for a in raw]
        an = _heap_ownership_analysis(pid, companion_elf, analysis_id, include_typed_locals, max_bytes_read,
                                      max_wall_clock_ms, remote_host, ssh_user, ssh_port, ssh_key, ssh_proxy_jump)
        summary = an.summary()
        out = {
            "success": an.ok,
            "analysis_id": an.analysis_id,
            "status": an.status,
            "message": an.message,
            "heap_counts": (summary.get("heap_walk") or {}).get("counts"),
            "arena_location": (summary.get("heap_walk") or {}).get("arena_location"),
            "reachability": summary.get("reachability"),
            "root_sources": summary.get("root_sources"),
            "cost": summary.get("cost"),
            "results": [an.lookup(a) for a in addrs],
        }
        from extractor.state_intelligence import build_narrow_tool_next_steps
        _rm = {"remote_host": remote_host, "ssh_user": ssh_user, "ssh_port": ssh_port, "ssh_key": ssh_key, "ssh_proxy_jump": ssh_proxy_jump} if remote_host else None
        _next = build_narrow_tool_next_steps("runtime_heap_owner_lookup", out, pid=pid, companion_elf=companion_elf, remote_target=_rm)
        if _next:
            out["next_drilldown"] = _next
        return _format_watch_result(_enrich_tracking(
            "runtime_heap_owner_lookup", out, pid=pid, companion_elf=companion_elf,
            args={"addresses": raw[:8]}, remote_host=remote_host, ssh_user=ssh_user,
            ssh_port=ssh_port, ssh_key=ssh_key, ssh_proxy_jump=ssh_proxy_jump,
        ))
    except Exception as e:
        return _format_watch_result({"success": False, "error": str(e), "error_code": type(e).__name__})


@server.tool()
def runtime_heap_leak_candidates(
    pid: Optional[int] = None,
    companion_elf: Optional[str] = None,
    analysis_id: Optional[str] = None,
    max_examples_per_class: int = 8,
    include_typed_locals: bool = True,
    max_bytes_read: int = 1073741824,
    max_wall_clock_ms: float = 300000.0,
    remote_host: Optional[str] = None,
    ssh_user: Optional[str] = None,
    ssh_port: int = 22,
    ssh_key: Optional[str] = None,
    ssh_proxy_jump: Optional[str] = None,
) -> str:
    """List heap leak candidates: in-use glibc chunks reached by NO root (typed globals/statics/locals,
    conservative stacks / module data / anonymous mappings / contents of reachable chunks), grouped by
    chunk size class with example addresses. Freed blocks (tcache, fastbin, bins) are never candidates.
    Zero-stop and budgeted; refused with an explicit status on non-glibc / unsupported targets.
    SCOPE-NARROWING: Call after `runtime_diagnose_process` reports memory growth, large-heap Tier-2 sampling,
    or INCONCLUSIVE memory checks. NEXT TOOL: pass returned example addresses to `runtime_heap_owner_lookup`.
    """
    try:
        an = _heap_ownership_analysis(pid, companion_elf, analysis_id, include_typed_locals, max_bytes_read,
                                      max_wall_clock_ms, remote_host, ssh_user, ssh_port, ssh_key, ssh_proxy_jump)
        summary = an.summary()
        lrep = an.leak_report(max_examples_per_class=max(1, int(max_examples_per_class)))
        from extractor.state_intelligence import build_narrow_tool_next_steps
        _rm = {"remote_host": remote_host, "ssh_user": ssh_user, "ssh_port": ssh_port, "ssh_key": ssh_key, "ssh_proxy_jump": ssh_proxy_jump} if remote_host else None
        _next = build_narrow_tool_next_steps("runtime_heap_leak_candidates", lrep, pid=pid, companion_elf=companion_elf, remote_target=_rm)
        out = {
            "success": an.ok,
            "analysis_id": an.analysis_id,
            "heap_counts": (summary.get("heap_walk") or {}).get("counts"),
            "reachability": summary.get("reachability"),
            "cost": summary.get("cost"),
            **lrep,
        }
        if _next:
            out["next_drilldown"] = _next
        return _format_watch_result(_enrich_tracking(
            "runtime_heap_leak_candidates", out, pid=pid, companion_elf=companion_elf,
            remote_host=remote_host, ssh_user=ssh_user, ssh_port=ssh_port, ssh_key=ssh_key, ssh_proxy_jump=ssh_proxy_jump,
        ))
    except Exception as e:
        return _format_watch_result({"success": False, "error": str(e), "error_code": type(e).__name__})


@server.tool()
def runtime_build_dependency_graph(
    pid: Optional[int] = None,
    companion_elf: Optional[str] = None,
    remote_host: Optional[str] = None,
    ssh_user: Optional[str] = None,
    ssh_port: int = 22,
    ssh_key: Optional[str] = None,
    ssh_proxy_jump: Optional[str] = None,
) -> str:
    """Synthesize a directed cross-entity dependency & causal graph across:
    `[Process] ➔ [Thread] ➔ [Mutex Lock / Stack Frame] ➔ [Memory Pool Slot / Heap Object] ➔ [Shared Memory Peer]`
    in zero-stop mode, and identify `root_blocker_nodes` and `causal_chains`.
    """
    try:
        if pid is None or companion_elf is None or runtime.watch_session_manager.get_active_target_context().get('pid') == pid:
            _ctx = _resolve_mcp_target(pid=pid, companion_elf=companion_elf, remote_host=remote_host, ssh_user=ssh_user, ssh_port=ssh_port, ssh_key=ssh_key, ssh_proxy_jump=ssh_proxy_jump)
            pid = _ctx['pid']
            companion_elf = _ctx['companion_elf_path']
        res = runtime.watch_session_manager.build_dependency_graph(
            pid=pid,
            companion_elf_path=companion_elf,
            remote_host=remote_host,
            ssh_user=ssh_user,
            ssh_port=ssh_port,
            ssh_key=ssh_key,
            ssh_proxy_jump=ssh_proxy_jump,
        )
        return _format_watch_result(_enrich_tracking(
            "runtime_build_dependency_graph", {"success": True, **res}, pid=pid, companion_elf=companion_elf,
            remote_host=remote_host, ssh_user=ssh_user, ssh_port=ssh_port, ssh_key=ssh_key, ssh_proxy_jump=ssh_proxy_jump,
        ))
    except Exception as e:
        return _format_watch_result({"success": False, "error": str(e), "error_code": type(e).__name__})


@server.tool()
def runtime_correlate_source_and_state(
    pid: Optional[int] = None,
    companion_elf: Optional[str] = None,
    source_location: Optional[str] = None,
    tid: Optional[int] = None,
    context_lines: int = 8,
    source_search_dirs: Optional[List[str]] = None,
    remote_host: Optional[str] = None,
    ssh_user: Optional[str] = None,
    ssh_port: int = 22,
    ssh_key: Optional[str] = None,
    ssh_proxy_jump: Optional[str] = None,
) -> str:
    """Correlate DWARF `file:line` source locations and active stack frames with real C/C++
    source code files on disk, overlaying live runtime values of parameters, local variables,
    and referenced global symbols inline (`annotated_lines`) in zero-stop mode.
    """
    try:
        if pid is None or companion_elf is None or runtime.watch_session_manager.get_active_target_context().get('pid') == pid:
            _ctx = _resolve_mcp_target(pid=pid, companion_elf=companion_elf, remote_host=remote_host, ssh_user=ssh_user, ssh_port=ssh_port, ssh_key=ssh_key, ssh_proxy_jump=ssh_proxy_jump)
            pid = _ctx['pid']
            companion_elf = _ctx['companion_elf_path']
        res = runtime.watch_session_manager.correlate_source_and_state(
            pid=pid,
            companion_elf_path=companion_elf,
            source_location=source_location,
            tid=tid,
            context_lines=context_lines,
            source_search_dirs=source_search_dirs,
            remote_host=remote_host,
            ssh_user=ssh_user,
            ssh_port=ssh_port,
            ssh_key=ssh_key,
            ssh_proxy_jump=ssh_proxy_jump,
        )
        return _format_watch_result(_enrich_tracking(
            "runtime_correlate_source_and_state", {"success": True, **res}, pid=pid, companion_elf=companion_elf,
            remote_host=remote_host, ssh_user=ssh_user, ssh_port=ssh_port, ssh_key=ssh_key, ssh_proxy_jump=ssh_proxy_jump,
        ))
    except Exception as e:
        return _format_watch_result({"success": False, "error": str(e), "error_code": type(e).__name__})


@server.tool()
def runtime_investigate_symptom(
    pid: Optional[int] = None,
    companion_elf: Optional[str] = None,
    symptom_query: str = "왜 멈췄지? 전체적인 문제를 종합 분석해줘",
    remote_host: Optional[str] = None,
    ssh_user: Optional[str] = None,
    ssh_port: int = 22,
    ssh_key: Optional[str] = None,
    ssh_proxy_jump: Optional[str] = None,
) -> str:
    """Autonomous Symptom-Driven Multi-Stage Root-Cause Investigator (zero-stop read; the target is not suspended).
    Accepts any simple, high-level user symptom question (e.g. '왜 멈췄지?', '버벅거려', '메모리가 새는 것 같아',
    '왜 응답이 없지?') and automatically orchestrates Triage + Causal Dependency Graph + Heap Leak Scan +
    Source-to-Runtime Inline Code Correlation in a single call.
    """
    try:
        if pid is None or companion_elf is None or runtime.watch_session_manager.get_active_target_context().get('pid') == pid:
            _ctx = _resolve_mcp_target(pid=pid, companion_elf=companion_elf, remote_host=remote_host, ssh_user=ssh_user, ssh_port=ssh_port, ssh_key=ssh_key, ssh_proxy_jump=ssh_proxy_jump)
            pid = _ctx['pid']
            companion_elf = _ctx['companion_elf_path']
        res = runtime.watch_session_manager.investigate_symptom(
            pid=pid,
            companion_elf_path=companion_elf,
            symptom_query=symptom_query,
            remote_host=remote_host,
            ssh_user=ssh_user,
            ssh_port=ssh_port,
            ssh_key=ssh_key,
            ssh_proxy_jump=ssh_proxy_jump,
        )
        return _format_watch_result({"success": True, **res})
    except Exception as e:
        return _format_watch_result({"success": False, "error": str(e), "error_code": type(e).__name__})




@server.tool()
def runtime_sample_statistical_hotspots(
    pid: Optional[int] = None,
    companion_elf: Optional[str] = None,
    samples_count: int = 6,
    interval_ms: int = 35,
    remote_host: Optional[str] = None,
    ssh_user: Optional[str] = None,
    ssh_port: int = 22,
    ssh_key: Optional[str] = None,
    ssh_proxy_jump: Optional[str] = None,
) -> str:
    """Zero-stop statistical CPU & callstack hotspot profiler (zero-stop read; the target is not suspended).
    Replacement for `perf top` / `gdb` sampling on stripped or embedded targets: samples thread CPU tick
    deltas (`utime + stime`), callstack residency (`hotspot_functions`, `flame_stacks`), and counter mutation
    velocity (`counter_rates`) across `samples_count * interval_ms`.
    """
    try:
        if pid is None or companion_elf is None or runtime.watch_session_manager.get_active_target_context().get('pid') == pid:
            _ctx = _resolve_mcp_target(pid=pid, companion_elf=companion_elf, remote_host=remote_host, ssh_user=ssh_user, ssh_port=ssh_port, ssh_key=ssh_key, ssh_proxy_jump=ssh_proxy_jump)
            pid = _ctx['pid']
            companion_elf = _ctx['companion_elf_path']
        res = runtime.watch_session_manager.sample_statistical_hotspots(
            pid=pid,
            companion_elf_path=companion_elf,
            samples_count=samples_count,
            interval_ms=interval_ms,
            remote_host=remote_host,
            ssh_user=ssh_user,
            ssh_port=ssh_port,
            ssh_key=ssh_key,
            ssh_proxy_jump=ssh_proxy_jump,
        )
        return _format_watch_result({"success": True, **res})
    except Exception as e:
        return _format_watch_result({"success": False, "error": str(e), "error_code": type(e).__name__})


@server.tool()
def runtime_resolve_fuzzy_intent(
    pid: Optional[int] = None,
    companion_elf: Optional[str] = None,
    natural_query: str = "",
    limit: int = 5,
    remote_host: Optional[str] = None,
    ssh_user: Optional[str] = None,
    ssh_port: int = 22,
    ssh_key: Optional[str] = None,
    ssh_proxy_jump: Optional[str] = None,
) -> str:
    """Semantic / Fuzzy Intent-to-Symbol Resolver (zero-stop read; the target is not suspended).
    Translates vague natural-language concepts (e.g. '버퍼 풀', '워커 스레드', '세션 객체', '작업 리스트',
    '카운터') into concrete DWARF symbols & member paths, and evaluates their live runtime values immediately.
    """
    try:
        if pid is None or companion_elf is None or runtime.watch_session_manager.get_active_target_context().get('pid') == pid:
            _ctx = _resolve_mcp_target(pid=pid, companion_elf=companion_elf, remote_host=remote_host, ssh_user=ssh_user, ssh_port=ssh_port, ssh_key=ssh_key, ssh_proxy_jump=ssh_proxy_jump)
            pid = _ctx['pid']
            companion_elf = _ctx['companion_elf_path']
        res = runtime.watch_session_manager.resolve_fuzzy_symbol_intent(
            pid=pid,
            companion_elf_path=companion_elf,
            natural_query=natural_query,
            limit=limit,
            remote_host=remote_host,
            ssh_user=ssh_user,
            ssh_port=ssh_port,
            ssh_key=ssh_key,
            ssh_proxy_jump=ssh_proxy_jump,
        )
        return _format_watch_result({"success": True, **res})
    except Exception as e:
        return _format_watch_result({"success": False, "error": str(e), "error_code": type(e).__name__})




@server.tool()
def runtime_flight_recorder_time_machine(
    pid: Optional[int] = None,
    companion_elf: Optional[str] = None,
    frames_count: int = 8,
    interval_ms: int = 25,
    watch_expressions: Optional[List[str]] = None,
    remote_host: Optional[str] = None,
    ssh_user: Optional[str] = None,
    ssh_port: int = 22,
    ssh_key: Optional[str] = None,
    ssh_proxy_jump: Optional[str] = None,
) -> str:
    """Zero-stop Anomaly Time-Machine Flight Recorder (zero-stop read; the target is not suspended).
    Maintains a per-PID circular blackbox ring buffer of micro-snapshots (`frames_count` samples across `interval_ms`),
    detects transient spikes/glitches (A -> B -> A value reversals), and reconstructs `pre_anomaly_frame`,
    `peak_anomaly_frame`, and `post_anomaly_frame`.
    """
    try:
        if pid is None or companion_elf is None or runtime.watch_session_manager.get_active_target_context().get('pid') == pid:
            _ctx = _resolve_mcp_target(pid=pid, companion_elf=companion_elf, remote_host=remote_host, ssh_user=ssh_user, ssh_port=ssh_port, ssh_key=ssh_key, ssh_proxy_jump=ssh_proxy_jump)
            pid = _ctx['pid']
            companion_elf = _ctx['companion_elf_path']
        res = runtime.watch_session_manager.flight_recorder_time_machine(
            pid=pid,
            companion_elf_path=companion_elf,
            frames_count=frames_count,
            interval_ms=interval_ms,
            watch_expressions=watch_expressions,
            remote_host=remote_host,
            ssh_user=ssh_user,
            ssh_port=ssh_port,
            ssh_key=ssh_key,
            ssh_proxy_jump=ssh_proxy_jump,
        )
        return _format_watch_result({"success": True, **res})
    except Exception as e:
        return _format_watch_result({"success": False, "error": str(e), "error_code": type(e).__name__})


@server.tool()
def runtime_detect_behavioral_drift(
    pid: Optional[int] = None,
    companion_elf: Optional[str] = None,
    baseline_id: Optional[str] = None,
    save_as_new_baseline: bool = False,
    remote_host: Optional[str] = None,
    ssh_user: Optional[str] = None,
    ssh_port: int = 22,
    ssh_key: Optional[str] = None,
    ssh_proxy_jump: Optional[str] = None,
) -> str:
    """Zero-Stop Behavioral Drift Detector (zero-stop read; the target is not suspended).
    Compares a multi-dimensional behavioral fingerprint (scalar symbols, memory pool utilization %,
    active thread count, mutex locks, and C++ heap object/leak counts) against a saved or learned baseline
    and reports `drift_score` (0..100), `drift_status`, and `drifted_dimensions`.
    """
    try:
        if pid is None or companion_elf is None or runtime.watch_session_manager.get_active_target_context().get('pid') == pid:
            _ctx = _resolve_mcp_target(pid=pid, companion_elf=companion_elf, remote_host=remote_host, ssh_user=ssh_user, ssh_port=ssh_port, ssh_key=ssh_key, ssh_proxy_jump=ssh_proxy_jump)
            pid = _ctx['pid']
            companion_elf = _ctx['companion_elf_path']
        res = runtime.watch_session_manager.detect_behavioral_drift(
            pid=pid,
            companion_elf_path=companion_elf,
            baseline_id=baseline_id,
            save_as_new_baseline=save_as_new_baseline,
            remote_host=remote_host,
            ssh_user=ssh_user,
            ssh_port=ssh_port,
            ssh_key=ssh_key,
            ssh_proxy_jump=ssh_proxy_jump,
        )
        return _format_watch_result({"success": True, **res})
    except Exception as e:
        return _format_watch_result({"success": False, "error": str(e), "error_code": type(e).__name__})


@server.tool()
def runtime_inspect_thread_local_storage(
    pid: Optional[int] = None,
    companion_elf: Optional[str] = None,
    tid: Optional[int] = None,
    variable_names: Optional[List[str]] = None,
    remote_host: Optional[str] = None,
    ssh_user: Optional[str] = None,
    ssh_port: int = 22,
    ssh_key: Optional[str] = None,
    ssh_proxy_jump: Optional[str] = None,
) -> str:
    """Zero-Stop Per-Thread TLS (`__thread` / `thread_local`) Variable Decoder (zero-stop read; the target is not suspended).
    Resolves ELF `PT_TLS` segment geometry (`memsz`, `align`) and DWARF `DW_OP_form_tls_address` /
    `DW_OP_gnu_push_tls_address` offsets, locates each thread's glibc TCB (`struct pthread *`) via
    its `tcbhead_t` self-pointer + TID signature, and decodes per-thread TLS variable values across
    all active threads without stopping the target process.
    """
    try:
        if pid is None or companion_elf is None or runtime.watch_session_manager.get_active_target_context().get('pid') == pid:
            _ctx = _resolve_mcp_target(pid=pid, companion_elf=companion_elf, remote_host=remote_host, ssh_user=ssh_user, ssh_port=ssh_port, ssh_key=ssh_key, ssh_proxy_jump=ssh_proxy_jump)
            pid = _ctx['pid']
            companion_elf = _ctx['companion_elf_path']
        res = runtime.watch_session_manager.inspect_thread_local_storage(
            pid=pid,
            companion_elf_path=companion_elf,
            tid=tid,
            variable_names=variable_names,
            remote_host=remote_host,
            ssh_user=ssh_user,
            ssh_port=ssh_port,
            ssh_key=ssh_key,
            ssh_proxy_jump=ssh_proxy_jump,
        )
        return _format_watch_result({"success": True, **res})
    except Exception as e:
        return _format_watch_result({"success": False, "error": str(e), "error_code": type(e).__name__})


@server.tool()
def runtime_verify_concurrent_read_consistency(
    pid: Optional[int] = None,
    companion_elf: Optional[str] = None,
    expressions: Optional[List[str]] = None,
    retries: int = 3,
    inter_read_delay_ms: int = 4,
    remote_host: Optional[str] = None,
    ssh_user: Optional[str] = None,
    ssh_port: int = 22,
    ssh_key: Optional[str] = None,
    ssh_proxy_jump: Optional[str] = None,
) -> str:
    """Optimistic Seqlock Double-Read Concurrency Verifier (zero-stop read; the target is not suspended).
    Reads target structs, pointers, and state variables twice (`Read 1 -> delay -> Read 2`, with up to `retries` attempts)
    to verify zero-stop snapshot atomicity, detect torn reads or concurrent mutations in flight, and classify each symbol as:
    `ATOMIC_CONSISTENT`, `TORN_READ_RECOVERED`, or `CONCURRENTLY_MUTATING`.
    """
    try:
        if pid is None or companion_elf is None or runtime.watch_session_manager.get_active_target_context().get('pid') == pid:
            _ctx = _resolve_mcp_target(pid=pid, companion_elf=companion_elf, remote_host=remote_host, ssh_user=ssh_user, ssh_port=ssh_port, ssh_key=ssh_key, ssh_proxy_jump=ssh_proxy_jump)
            pid = _ctx['pid']
            companion_elf = _ctx['companion_elf_path']
        res = runtime.watch_session_manager.verify_concurrent_read_consistency(
            pid=pid,
            companion_elf_path=companion_elf,
            expressions=expressions,
            retries=retries,
            inter_read_delay_ms=inter_read_delay_ms,
            remote_host=remote_host,
            ssh_user=ssh_user,
            ssh_port=ssh_port,
            ssh_key=ssh_key,
            ssh_proxy_jump=ssh_proxy_jump,
        )
        return _format_watch_result({"success": True, **res})
    except Exception as e:
        return _format_watch_result({"success": False, "error": str(e), "error_code": type(e).__name__})


@server.tool()
def runtime_inspect_dpdk_lcores_and_rings(
    pid: Optional[int] = None,
    companion_elf: Optional[str] = None,
    sample_window_ms: int = 40,
    ring_expressions: Optional[List[str]] = None,
    spinlock_expressions: Optional[List[str]] = None,
    remote_host: Optional[str] = None,
    ssh_user: Optional[str] = None,
    ssh_port: int = 22,
    ssh_key: Optional[str] = None,
    ssh_proxy_jump: Optional[str] = None,
) -> str:
    """Zero-Stop DPDK Isolated-Core (`isolcpus`) Dedicated Lcore, PMD Poll-Loop, Lockless Ring (`rte_ring`)
    & User-Space Spinlock (`rte_spinlock_t`) Inspector (zero-stop read; the target is not suspended).
    Engineered for DPDK / poll-mode dedicated threads running 100% in user space (`state == 'R'`,
    `syscall == 'running'`, `kstkesp == 0`): decodes CPU core pinning, kernel isolation jitter,
    `per_lcore_*` TLS variables, pure leaf poll-loop callstacks/locals via `CALL rel32` target recovery,
    and `rte_ring` producer/consumer head/tail progression vs stalls.
    """
    try:
        if pid is None or companion_elf is None or runtime.watch_session_manager.get_active_target_context().get('pid') == pid:
            _ctx = _resolve_mcp_target(pid=pid, companion_elf=companion_elf, remote_host=remote_host, ssh_user=ssh_user, ssh_port=ssh_port, ssh_key=ssh_key, ssh_proxy_jump=ssh_proxy_jump)
            pid = _ctx['pid']
            companion_elf = _ctx['companion_elf_path']
        res = runtime.watch_session_manager.inspect_dpdk_lcores_and_rings(
            pid=pid,
            companion_elf_path=companion_elf,
            sample_window_ms=sample_window_ms,
            ring_expressions=ring_expressions,
            spinlock_expressions=spinlock_expressions,
            remote_host=remote_host,
            ssh_user=ssh_user,
            ssh_port=ssh_port,
            ssh_key=ssh_key,
            ssh_proxy_jump=ssh_proxy_jump,
        )
        return _format_watch_result({"success": True, **res})
    except Exception as e:
        return _format_watch_result({"success": False, "error": str(e), "error_code": type(e).__name__})


@server.tool()
def runtime_get_active_context() -> str:
    """Return the currently bound Stateful Target Session Context `(pid, process_name, companion_elf_path, build_id, auto_healed_count)`.
    Once bound via `runtime_target_connect` (or any `runtime_*` tool call), subsequent MCP tool calls can omit `pid` and `companion_elf`.
    """
    try:
        ctx = runtime.watch_session_manager.get_active_target_context()
        return _format_watch_result({"success": True, **ctx})
    except Exception as e:
        return _format_watch_result({"success": False, "error": str(e), "error_code": type(e).__name__})


@server.tool()
def runtime_coerce_expression(
    expression: str,
    pid: Optional[int] = None,
    companion_elf: Optional[str] = None,
) -> str:
    """Forgiving C/C++ Expression Auto-Coercer (zero-stop read; the target is not suspended).
    Resolves `.` <-> `->` operator mismatches (e.g., `gpMem.buffers[2].seq` -> `gpMem->buffers[2].seq`),
    bare struct member names without root globals (e.g., `buffers[2].seq` -> `gpMem->buffers[2].seq`),
    and root/member symbol typos against the target's DWARF index.
    """
    try:
        from extractor.dwarf_indexer import DwarfIndexer
        ctx = _resolve_mcp_target(pid=pid, companion_elf=companion_elf)
        primary_elf, _ = runtime.watch_session_manager._split_companion_elf_paths(ctx["companion_elf_path"])
        idx = DwarfIndexer.get_index(primary_elf)
        res = runtime.watch_session_manager.coerce_and_resolve_expression(idx=idx, raw_expr=expression)
        res_clean = {k: v for k, v in res.items() if k != "ops"}
        return _format_watch_result({"success": True, "pid": ctx["pid"], "companion_elf": ctx["companion_elf_path"], **res_clean})
    except Exception as e:
        return _format_watch_result({"success": False, "error": str(e), "error_code": type(e).__name__})


@server.tool()
def runtime_ask(
    question: str,
    pid: Optional[int] = None,
    companion_elf: Optional[str] = None,
    process_name: Optional[str] = None,
    remote_host: Optional[str] = None,
    ssh_user: Optional[str] = None,
    ssh_port: int = 22,
    ssh_key: Optional[str] = None,
    ssh_proxy_jump: Optional[str] = None,
) -> str:
    """Universal 1-Call Zero-Stop Intent Gateway (zero-stop read; the target is not suspended).
    Accepts any C/C++ expression (automatically coercing `.` <-> `->`, bare member names, and typos)
    OR any natural-language diagnostic question (e.g., 'gpMem.buffers[2].seq', 'buffers[2] 누가 잡고 있어?',
    'dpdk lcore 상태는?', 'tls 변수 보여줘', '왜 멈췄지?'). Automatically inherits or heals `(pid, companion_elf)`
    from the active target context so the LLM never needs to repeat parameters or guess tool names.
    """
    try:
        res = runtime.watch_session_manager.ask_runtime_question(
            question=question,
            pid=pid,
            companion_elf_path=companion_elf,
            process_name=process_name,
            remote_host=remote_host,
            ssh_user=ssh_user,
            ssh_port=ssh_port,
            ssh_key=ssh_key,
            ssh_proxy_jump=ssh_proxy_jump,
        )
        return _format_watch_result({"success": True, **res})
    except Exception as e:
        return _format_watch_result({"success": False, "error": str(e), "error_code": type(e).__name__})


@server.tool()
def runtime_smart_compact_query(
    query_or_expression: str = "",
    mode: str = "auto",
    max_tokens: int = 800,
    drop_zero_or_free: bool = True,
    cursor_offset: int = 0,
    page_size: int = 16,
    pid: Optional[int] = None,
    companion_elf: Optional[str] = None,
    remote_host: Optional[str] = None,
    ssh_user: Optional[str] = None,
    ssh_port: int = 22,
    ssh_key: Optional[str] = None,
    ssh_proxy_jump: Optional[str] = None,
) -> str:
    """LLM Context-Window Budgeter & Anomaly-First Smart Compactor (zero-stop read; the target is not suspended).
    Strips repetitive `FREE` slots and zero/NULL struct fields (`drop_zero_or_free=True`), preserves 100%
    of `IN_USE` / anomalous / non-zero items first, and supports cursor pagination (`cursor_offset`, `page_size`)
    with `token_reduction_pct` telemetry so massive pools or structs never overflow the LLM context window.
    """
    if not str(query_or_expression or "").strip():
        return _format_watch_result({"success": False, "error": "query_or_expression is required: name the expression or pool to compact (take it from the symbols of the target)", "error_code": "MissingArgument"})
    try:
        res = runtime.watch_session_manager.smart_compact_query(
            query_or_expression=query_or_expression,
            mode=mode,
            pid=pid,
            companion_elf_path=companion_elf,
            max_tokens=max_tokens,
            drop_zero_or_free=drop_zero_or_free,
            cursor_offset=cursor_offset,
            page_size=page_size,
            remote_host=remote_host,
            ssh_user=ssh_user,
            ssh_port=ssh_port,
            ssh_key=ssh_key,
            ssh_proxy_jump=ssh_proxy_jump,
        )
        return _format_watch_result({"success": True, **res})
    except Exception as e:
        return _format_watch_result({"success": False, "error": str(e), "error_code": type(e).__name__})


@server.tool()
def runtime_batch_execute(
    steps: List[Dict[str, Any]],
    compact: bool = True,
    max_tokens_per_step: int = 800,
    pid: Optional[int] = None,
    companion_elf: Optional[str] = None,
    process_name: Optional[str] = None,
    remote_host: Optional[str] = None,
    ssh_user: Optional[str] = None,
    ssh_port: int = 22,
    ssh_key: Optional[str] = None,
    ssh_proxy_jump: Optional[str] = None,
) -> str:
    """1-Call Multi-Tool Composite Batch Macro Executor (zero-stop read; the target is not suspended).
    Executes multiple heterogeneous zero-stop steps (`eval`, `scan_pool`, `find_owners`, `tls`,
    `dpdk_lcores`, `triage`, `ask`) in a single MCP round-trip while sharing target context,
    ASLR load-bias cache, and DWARF index.
    """
    try:
        res = runtime.watch_session_manager.execute_batch_macro(
            steps=steps,
            pid=pid,
            companion_elf_path=companion_elf,
            process_name=process_name,
            compact=compact,
            max_tokens_per_step=max_tokens_per_step,
            remote_host=remote_host,
            ssh_user=ssh_user,
            ssh_port=ssh_port,
            ssh_key=ssh_key,
            ssh_proxy_jump=ssh_proxy_jump,
        )
        return _format_watch_result(res)
    except Exception as e:
        return _format_watch_result({"success": False, "error": str(e), "error_code": type(e).__name__})


@server.tool()
def runtime_verify_hypothesis(
    hypothesis: Optional[str] = None,
    assertions: Optional[List[str]] = None,
    investigation_id: Optional[str] = None,
    hypothesis_id: Optional[str] = None,
    correlate_owners: bool = True,
    pid: Optional[int] = None,
    companion_elf: Optional[str] = None,
    process_name: Optional[str] = None,
    remote_host: Optional[str] = None,
    ssh_user: Optional[str] = None,
    ssh_port: int = 22,
    ssh_key: Optional[str] = None,
    ssh_proxy_jump: Optional[str] = None,
) -> str:
    """Declarative Multi-Assertion Hypothesis Verifier (zero-stop read; the target is not suspended).
    Can verify hypotheses within an active expert investigation (`investigation_id`, `hypothesis_id`),
    or evaluate a root-cause hypothesis and a list of forgiving C/C++ assertions (`==`, `!=`, `>=`, `<=`,
    `>`, `<`, `IS_NULL`, `NOT_NULL`), returning `verdict` (`CONFIRMED`, `PARTIALLY_CONFIRMED`, `REFUTED`),
    `confidence_score`, per-assertion evidence, and automatic thread-owner lookup on referenced buffer slots.
    """
    try:
        if investigation_id:
            sess = runtime.expert_diagnostic_engine.get_session(investigation_id)
            if sess:
                target_hid = hypothesis_id or (
                    sess.active_hypotheses[0].hypothesis_id
                    if sess.active_hypotheses
                    else (sess.competing_hypotheses[0].hypothesis_id if sess.competing_hypotheses else "HYP_01")
                )
                res = sess.verify_hypothesis(target_hid)
                rep = sess.build_diagnostic_report()
                overall_v = rep.section_a_executive_summary.overall_result if rep.section_a_executive_summary else "INCONCLUSIVE"
                return _format_watch_result({
                    "success": "error" not in res,
                    "investigation_id": investigation_id,
                    "overall_verdict": overall_v,
                    "verdict": res.get("verdict") or res.get("status", "INCONCLUSIVE"),
                    "confidence_score": res.get("confidence", 0.0),
                    **res,
                })

        res = runtime.watch_session_manager.verify_runtime_hypothesis(
            hypothesis=hypothesis or "",
            assertions=assertions or [],
            correlate_owners=correlate_owners,
            pid=pid,
            companion_elf_path=companion_elf,
            process_name=process_name,
            remote_host=remote_host,
            ssh_user=ssh_user,
            ssh_port=ssh_port,
            ssh_key=ssh_key,
            ssh_proxy_jump=ssh_proxy_jump,
        )
        return _format_watch_result({"success": True, **res})
    except Exception as e:
        return _format_watch_result({"success": False, "error": str(e), "error_code": type(e).__name__})


@server.tool()
def runtime_export_incident_report(
    title: str = "dynamicState Zero-Stop Runtime Incident Report",
    hypothesis: Optional[str] = None,
    assertions: Optional[List[str]] = None,
    investigation_id: Optional[str] = None,
    format: str = "markdown",
    output_path: Optional[str] = None,
    pid: Optional[int] = None,
    companion_elf: Optional[str] = None,
    process_name: Optional[str] = None,
    remote_host: Optional[str] = None,
    ssh_user: Optional[str] = None,
    ssh_port: int = 22,
    ssh_key: Optional[str] = None,
    ssh_proxy_jump: Optional[str] = None,
    language: str = "en",
) -> str:
    """1-Call Incident Report & Remediation Exporter (zero-stop read; the target is not suspended).
    One report path: the diagnosis is a stored investigation (`investigation_id`) or a fresh diagnosis of `pid`,
    and either way the result is a DiagnosticReport rendered as the visual incident report (per-finding pictures,
    check list, reproducibility section) in Markdown (`report_markdown`), HTML (`report_html`) and JSON.
    `format` ("markdown", "html" or "json") picks what `report` and the file at `output_path` contain.
    `language` ("en" or "ko") sets the language of the plain-language summary and labels.
    """
    try:
        fmt = (format or "markdown").lower()
        fmt = {"md": "markdown", "json_str": "json"}.get(fmt, fmt)
        if fmt not in ("markdown", "html", "json"):
            raise ValueError(f"format must be 'markdown', 'html' or 'json', got {format!r}")
        # One generation path: an investigation_id only chooses where the diagnosis comes from (a stored session
        # instead of a fresh diagnose of `pid`); both go through the same DiagnosticReport -> incident report code.
        sess = runtime.expert_diagnostic_engine.get_session(investigation_id) if investigation_id else None
        res = runtime.watch_session_manager.export_incident_report(
            title=title,
            hypothesis=hypothesis,
            assertions=assertions,
            output_path=output_path if fmt == "markdown" else None,
            report_html_path=output_path if fmt == "html" else None,
            report_json_path=output_path if fmt == "json" else None,
            pid=pid,
            companion_elf_path=companion_elf,
            process_name=process_name,
            remote_host=remote_host,
            ssh_user=ssh_user,
            ssh_port=ssh_port,
            ssh_key=ssh_key,
            ssh_proxy_jump=ssh_proxy_jump,
            language=language,
            session=sess,
            markdown_detail=True,
        )
        saved = res.get("saved_path") or res.get("saved_html_path") or res.get("saved_json_path")
        err = res.get("save_error") or res.get("save_html_error") or res.get("save_json_error")
        if sess is not None and output_path and err:
            raise ValueError(err)
        report_dict = (json.loads(res["report_json"]).get("report") or {}) if res.get("report_json") else {}
        extras = res.pop("session_report_extras", None)
        if extras and report_dict:
            report_dict = {**report_dict, **{k: v for k, v in extras.items() if k not in report_dict}}
        sec_a = report_dict.get("section_a_executive_summary") or {}
        sec_d = report_dict.get("section_d_detailed_inspection_results") or {}
        extra = {
            "format": fmt,
            "output_path": saved or output_path,
            "overall_verdict": res.get("verdict"),
            "confirmed_problems": sec_a.get("confirmed_problems", []),
            "probable_problems": sec_a.get("probable_problems", []),
            "checks_summary": {k: sec_d.get(k, 0) for k in (
                "checks_total", "checks_passed", "checks_failed", "checks_inconclusive", "checks_not_executed",
                "checks_skipped")},
            "report": {"markdown": res.get("report_markdown"), "html": res.get("report_html"),
                       "json": report_dict}[fmt],
        }
        if investigation_id:
            extra["investigation_found"] = sess is not None
        return _format_watch_result({"success": True, **res, **extra})
    except Exception as e:
        return _format_watch_result({"success": False, "error": str(e), "error_code": type(e).__name__})


@server.tool()
def runtime_explain_process_behavior(
    report_path: Optional[str] = None,
    report_data: Optional[Dict[str, Any]] = None,
    pid: Optional[int] = None,
    debug_image: Optional[str] = None,
    language: str = "ko",
    remote_host: Optional[str] = None,
    ssh_user: Optional[str] = None,
    ssh_port: int = 22,
    ssh_key: Optional[str] = None,
    ssh_proxy_jump: Optional[str] = None,
) -> str:
    """Explains what software a process is, its overarching goals, and what each thread is doing
    based on a collected diagnosis report or live process profile.

    Especially useful for healthy, normally operating processes where users want to understand
    thread-level roles, wait points, and proof of normal operation, as well as faulty processes.

    Args:
        report_path: Path to a collected diagnostic report JSON or .json.gz file.
        report_data: In-memory report dictionary.
        pid: Target process PID if profiling live.
        debug_image: Path to matching unstripped ELF with DWARF symbols (if pid is provided).
        language: Language of the explanation: 'ko' (default) or 'en'.
        remote_host: Remote SSH host (if target process is remote).
        ssh_user: Remote SSH username.
        ssh_port: Remote SSH port (default 22).
        ssh_key: Path to SSH private key.
        ssh_proxy_jump: Optional SSH bastion/jump host.
    """
    try:
        from extractor.process_explainer import explain_process_behavior
        remote_target = None
        if remote_host and str(remote_host).strip():
            remote_target = {
                "remote_host": remote_host, "ssh_user": ssh_user, "ssh_port": ssh_port,
                "ssh_key": ssh_key, "ssh_proxy_jump": ssh_proxy_jump,
                "auto_deploy_collector": True, "use_snapshot_bundle": True,
            }
        res = explain_process_behavior(
            report_dict=report_data,
            report_path=report_path,
            pid=pid,
            debug_image=debug_image,
            language=language,
            target=remote_target,
            engine=runtime.expert_diagnostic_engine,
        )
        return _format_watch_result(_enrich_tracking(
            "runtime_explain_process_behavior", res, pid=pid, companion_elf=debug_image,
            remote_host=(remote_target or {}).get("remote_host") if isinstance(remote_target, dict) else None,
        ))
    except Exception as e:
        return _format_watch_result({"success": False, "error": str(e), "error_code": type(e).__name__})


@server.tool()
def runtime_get_playbook(
    symptom: Optional[str] = None,
    pid: Optional[int] = None,
    max_iterations: Optional[int] = None,
    language: str = "en",
    remote_host: Optional[str] = None,
    resume: bool = False,
) -> str:
    """Front-door playbook router & investigation loop starter (pstack-inspired).
    - With no arguments: returns the general diagnosis playbook, tool tiers, and all 6 problem-specific playbooks.
    - With `symptom`: routes to the best-matching problem playbook with a strict Exit Predicate, ordered steps,
      and Plateau -> Pivot rules.
    - With `symptom` + `pid`: also activates the playbook loop state machine in the target's TrackingLedger so
      subsequent tool calls track iteration count, decision_log, and automatic pivot triggers.
    """
    from extractor.diagnostic_playbooks import list_playbooks, select_playbook
    lang = "ko" if str(language or "").lower().startswith("ko") else "en"
    out: Dict[str, Any] = {
        "success": True,
        "skill": "diagnose-process",
        "recommended_workflow": workflow_steps(),
        "tool_tiers": get_mcp_tool_tiers(),
        "available_playbooks": [
            {"playbook_id": pb["playbook_id"], "title": pb["title"], "exit_predicate": pb["exit_predicate"]}
            for pb in list_playbooks(lang=lang)
        ],
        "playbook": skill_body(),
    }
    if symptom:
        selected = select_playbook(symptom=symptom, lang=lang)
        out["selected_playbook"] = selected
        if pid is not None:
            from extractor.tracking_ledger import GLOBAL_TRACKING_LEDGER, make_target_key
            rm = {"remote_host": remote_host} if remote_host else None
            ledger = GLOBAL_TRACKING_LEDGER.get_or_create(make_target_key(int(pid), rm))
            out["loop_state"] = ledger.activate_playbook(selected, max_iterations=max_iterations, resume=bool(resume))
    return _format_watch_result(out)


@server.tool()
def runtime_run_playbook_loop(
    pid: int,
    symptom: str,
    companion_elf: Optional[str] = None,
    max_iterations: Optional[int] = None,
    time_budget_s: Optional[float] = None,
    language: str = "en",
    compact: bool = True,
    remote_host: Optional[str] = None,
    ssh_user: Optional[str] = None,
    ssh_port: int = 22,
    ssh_key: Optional[str] = None,
    ssh_proxy_jump: Optional[str] = None,
    resume: bool = False,
) -> str:
    """Single-call server-side autonomous playbook loop (pstack-inspired).
    Routes `symptom` to the matching diagnostic playbook, executes read-only narrowing steps
    internally within `max_iterations` / `time_budget_s`, pivots automatically on plateaus,
    and returns a compact verdict + decision_log + code_anchors + handoff_markdown.
    """
    from extractor.playbook_loop_runner import compact_payload, run_playbook_loop

    rm = (
        {
            "remote_host": remote_host,
            "ssh_user": ssh_user,
            "ssh_port": ssh_port,
            "ssh_key": ssh_key,
            "ssh_proxy_jump": ssh_proxy_jump,
        }
        if remote_host
        else None
    )
    lang = "ko" if str(language or "").lower().startswith("ko") else "en"

    _tool_dispatch = {
        "runtime_diagnose_process": runtime_diagnose_process,
        "runtime_heap_leak_candidates": runtime_heap_leak_candidates,
        "runtime_inspect_thread_callstack_and_locks": runtime_inspect_thread_callstack_and_locks,
        "runtime_trace_ipc_pipeline": runtime_trace_ipc_pipeline,
        "runtime_scan_heap_objects": runtime_scan_heap_objects,
        "runtime_build_dependency_graph": runtime_build_dependency_graph,
        "runtime_correlate_source_and_state": runtime_correlate_source_and_state,
        "runtime_explain_process_behavior": runtime_explain_process_behavior,
        "runtime_symbol_search": runtime_symbol_search,
        "runtime_capture_and_diff": runtime_capture_and_diff,
        "runtime_audit_memory_integrity": runtime_audit_memory_integrity,
    }

    def _exec(tool_name: str, call_args: Dict[str, Any]) -> Dict[str, Any]:
        fn = _tool_dispatch.get(tool_name)
        if fn is None:
            return {"success": False, "error": f"unsupported loop tool: {tool_name}"}
        import inspect
        sig = inspect.signature(fn)
        valid_kwargs = {k: v for k, v in call_args.items() if k in sig.parameters}
        raw = fn(**valid_kwargs)
        try:
            parsed = json.loads(raw) if isinstance(raw, str) else raw
            return parsed if isinstance(parsed, dict) else {"success": True, "data": parsed}
        except Exception:
            return {"success": True, "raw": str(raw)[:400]}

    res = run_playbook_loop(
        pid=int(pid),
        symptom=str(symptom),
        executor=_exec,
        companion_elf=companion_elf,
        max_iterations=max_iterations,
        time_budget_s=time_budget_s,
        lang=lang,
        remote_target=rm,
        resume=bool(resume),
    )
    if compact:
        res = compact_payload(res, max_items=10)
    return _format_watch_result(res)


# ---------------------------------------------------------------------------
# MCP Prompts (native slash-command entrypoints) & Resources (live ledger)
# ---------------------------------------------------------------------------
def _build_playbook_prompt_text(playbook_id: str, pid: str, symptom: str) -> str:
    from extractor.diagnostic_playbooks import get_playbook, select_playbook
    pb_obj = get_playbook(playbook_id) if playbook_id else None
    pb = pb_obj.to_dict("en") if pb_obj else select_playbook(symptom=symptom or "general", lang="en")
    nl = "\n"
    steps_txt = nl.join(f"{st['step']}. [{st['tier']}] `{st['tool']}` — {st['purpose']}" for st in pb["steps"])
    return (
        f"You are investigating PID {pid} for: {symptom or pb['title']}." + nl
        + f"Selected Playbook: `{pb['playbook_id']}` — {pb['title']}" + nl
        + f"Exit Predicate (NEVER relax): {pb['exit_predicate']}" + nl
        + f"Max Iterations: {pb['default_max_iterations']}" + nl + nl
        + "Steps:" + nl + steps_txt + nl + nl
        + f"Start by calling `runtime_run_playbook_loop(pid={pid}, symptom={symptom!r})` or "
        + f"`runtime_get_playbook(symptom={symptom!r}, pid={pid})` and follow the loop until MET, BLOCKED, or EXHAUSTED."
    )


def diagnose_loop(pid: str, symptom: str = "general process issue") -> str:
    """Start a pstack-style autonomous diagnostic playbook loop for any symptom."""
    return _build_playbook_prompt_text("", pid, symptom)


def triage_leak(pid: str, symptom: str = "memory leak / RSS growth") -> str:
    """Start the Memory Leak & Large-Heap Attribution playbook loop."""
    return _build_playbook_prompt_text("memory-leak-and-growth", pid, symptom)


def triage_hang(pid: str, symptom: str = "process hang / deadlock / lock contention") -> str:
    """Start the Hang, Deadlock & Lock Contention playbook loop."""
    return _build_playbook_prompt_text("hang-deadlock-and-contention", pid, symptom)


def triage_corruption(pid: str, symptom: str = "heap corruption / UAF / double free") -> str:
    """Start the Heap Corruption, Double-Free & UAF playbook loop."""
    return _build_playbook_prompt_text("heap-corruption-and-uaf", pid, symptom)


def resource_playbook(playbook_id: str) -> str:
    """Read-only JSON representation of a problem-specific diagnostic playbook."""
    from extractor.diagnostic_playbooks import get_playbook, list_playbooks
    if playbook_id in ("all", "list"):
        return json.dumps({"playbooks": list_playbooks("en")}, indent=2, ensure_ascii=False)
    pb = get_playbook(playbook_id)
    if pb is None:
        return json.dumps({"error": f"unknown playbook_id: {playbook_id}"})
    return json.dumps(pb.to_dict("en"), indent=2, ensure_ascii=False)


def resource_ledger_decision_log(host: str, pid: str) -> str:
    """Read-only live decision log and loop state for a target host:pid."""
    from extractor.tracking_ledger import GLOBAL_TRACKING_LEDGER
    ledger = GLOBAL_TRACKING_LEDGER.get(f"{host}:{pid}")
    if ledger is None:
        return json.dumps({"active": False, "target_key": f"{host}:{pid}", "decision_log": []})
    return json.dumps({"active": True, **ledger.loop_state()}, indent=2, ensure_ascii=False)


def resource_ledger_code_anchors(host: str, pid: str) -> str:
    """Read-only accumulated source code anchors (file:line) for a target host:pid."""
    from extractor.tracking_ledger import GLOBAL_TRACKING_LEDGER
    ledger = GLOBAL_TRACKING_LEDGER.get(f"{host}:{pid}")
    if ledger is None:
        return json.dumps({"active": False, "target_key": f"{host}:{pid}", "code_anchors": []})
    return json.dumps({"active": True, "target_key": f"{host}:{pid}", "code_anchors": ledger.code_anchors}, indent=2, ensure_ascii=False)


if hasattr(server, "prompt"):
    for _pfn in (diagnose_loop, triage_leak, triage_hang, triage_corruption):
        server.prompt()(_pfn)

if hasattr(server, "resource"):
    server.resource("dynamicstate://playbooks/{playbook_id}")(resource_playbook)
    server.resource("dynamicstate://ledger/{host}/{pid}/decision-log")(resource_ledger_decision_log)
    server.resource("dynamicstate://ledger/{host}/{pid}/code-anchors")(resource_ledger_code_anchors)


def main() -> None:
    server.run(transport="stdio")


if __name__ == "__main__":
    main()
