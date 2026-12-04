"""Adaptive Investigation Engine & Expert Diagnostic Workflow (Phase 2.1).

Expert-oriented runtime investigation tool for embedded Linux and C/C++ systems.
Orchestrates:
1. Problem Classification (EN & KO, 12 problem categories, entity extraction, vague query handling)
2. Target Assessment (zero-stop collection, DWARF validation, capability auditing, limitations)
3. Investigation Planning (multi-factor recipe ranking: relevance, value, info gain, availability, cost, risk)
4. Evidence Collection & EvidenceLedger Recording (zero-stop reads, provenance chains)
5. Falsifiable Hypothesis Generation & Deterministic Verification
6. Adaptive Narrowing & Discriminating Follow-Ups
7. Evidence-to-Source Correlation Pipeline (Observation -> Memory -> Type/Field -> DWARF -> Source -> Function -> Hypothesis)
8. Structured Diagnostic Conclusion & Incident Reporting
"""

from dataclasses import dataclass, field, fields
from .dataclass_dict import asdict  # same result as dataclasses.asdict, much faster on large observations
from datetime import datetime, timezone
from enum import Enum
import hashlib
import contextlib
import json
import os
import re
import subprocess
import time
from typing import Any, Callable, Dict, List, Optional, Set, Tuple, Union
import uuid

from .diagnostic_performance import DiagnosticPerformanceTracker
from .diagnostic_recipes import (
    recipe_requires_lock_owner,
    BASELINE_RECIPE_IDS,
    CAPABILITY_DESCRIPTIONS,
    CATEGORY_ABNORMAL_VARIABLE_CHANGES,
    CATEGORY_DATA_RACE_INDICATORS,
    CATEGORY_DEADLOCK_INDICATORS,
    CATEGORY_FUNCTIONAL_STATE_INCONSISTENCY,
    CATEGORY_INVALID_DOUBLE_FREE,
    CATEGORY_MEMORY_CORRUPTION,
    CATEGORY_MEMORY_LEAK,
    CATEGORY_PROCESS_INSTABILITY,
    CATEGORY_RESOURCE_EXHAUSTION,
    CATEGORY_STACK_CORRUPTION,
    CATEGORY_UNEXPECTED_STATE_TRANSITIONS,
    CATEGORY_USE_AFTER_FREE,
    DOMAIN_ABNORMAL_RUNTIME_STATE,
    DOMAIN_MEMORY_GROWTH_AND_LEAKS,
    DOMAIN_MEMORY_INTEGRITY,
    DOMAIN_THREAD_AND_SYNCHRONIZATION,
    EVAL_STATUS_AMBIGUOUS,
    EVAL_STATUS_CONTRADICTED,
    EVAL_STATUS_INSUFFICIENT_EVIDENCE,
    EVAL_STATUS_SUPPORTED,
    RECIPE_STATUS_AMBIGUOUS,
    RECIPE_STATUS_CONTRADICTED,
    RECIPE_STATUS_INSUFFICIENT_EVIDENCE,
    RECIPE_STATUS_SUPPORTED,
    RECIPE_STATUS_NOT_APPLICABLE,
    EVAL_STATUS_NOT_APPLICABLE,
    DiagnosticRecipe,
    DiagnosticRecipeRegistry,
    RecipeEvaluationResult,
)
from .diagnostic_rule_model import (
    VERDICT_CONFIRMED,
    VERDICT_LIKELY,
    VERDICT_SUPPORTED,
    VERDICT_REFUTED,
    VERDICT_INCONCLUSIVE,
    VERDICT_NOT_APPLICABLE,
    DiagnosticRule,
    RuleApplicabilityResult,
)
from .temporal_observation_window import (
    ObservationWindow,
    MemorySample,
    MemoryBehavior,
    MemoryAnalysisResult,
)
from .cause_predictions import evaluate_causes
from .competing_hypotheses import (
    candidate_verdict_source,
    CompetingHypothesis,
    CompetingHypothesisManager,
    HypothesisComparisonResult,
)
from .cpp_structural_discovery import (
    CppStructuralDiscovery,
    CppRelationshipCandidate,
    ExpertOverrideConstraint,
)
from .invariant_framework import (
    InvariantDefinition,
    InvariantType,
    InvariantSource,
    InvariantEvaluator,
    InvariantEvaluationResult,
)
from .concurrency_graph import (
    WaitForGraph,
    ConcurrencyState,
)
from .allocator_inspector import (
    AllocatorType,
    AllocatorInspector,
    detect_allocator,
    FreeValidationOutcome,
    GlibcPtMallocInspector,
    JemallocInspector,
    TcmallocInspector,
    CustomAllocatorInspector,
    UnknownAllocatorInspector,
)
from .evidence_adapter import (
    EvidenceAdapter,
    PROVENANCE_CLASS_IMPORTED_UNVERIFIED,
    PROVENANCE_CLASS_LIVE_RUNTIME_CAPTURE,
    PROVENANCE_CLASS_SYNTHETIC_FIXTURE,
)
from .observation_budget import (
    ObservationBudgetLimits,
    ObservationBudgetTracker,
)
from .evidence_ledger import (
    ATTRIBUTION_BASIS_CALL_STACK,
    EVIDENCE_TYPE_CAPTURE_QUALITY,
    EVIDENCE_TYPE_DIAGNOSTIC,
    EVIDENCE_TYPE_FIELD_OBSERVATION,
    EVIDENCE_TYPE_OBJECT_STATE,
    EVIDENCE_TYPE_RUNTIME_IDENTITY,
    EvidenceAdmissionState,
    EvidenceLedger,
    EvidenceRecord,
    NATURE_HYPOTHESIS,
    NATURE_INFERENCE,
    NATURE_OBSERVATION,
    PROVENANCE_CLASS_LIVE_RUNTIME_CAPTURE,
    PROVENANCE_CLASS_SYNTHETIC_FIXTURE,
)
from .runtime_evidence_provider import (
    COLLECTION_STATUS_FAILED,
    COLLECTION_STATUS_PARTIAL,
    COLLECTION_STATUS_SUCCESS,
    COLLECTION_STATUS_UNAVAILABLE,
    PROVENANCE_HISTORICAL_RECORD,
    PROVENANCE_INFERRED,
    PROVENANCE_LIVE_RUNTIME_CAPTURE as RUNTIME_PROV_LIVE,
    RuntimeEvidenceProvider,
    RuntimeEvidenceRecord,
)
from .target_adapter import LocalTargetAdapter, RemoteSshTargetAdapter, TargetExecutionAdapter
from .watch_session import read_process_memory_slice
from .diagnostic_methodology import (
    CheckStatus,
    DiagnosticCheck,
    DiagnosticMethodology,
    MethodologySelector,
)
from .diagnostic_report import (
    CLASSIFICATION_ANOMALY,
    CLASSIFICATION_CONFIRMED_ROOT_CAUSE,
    CLASSIFICATION_OBSERVED_SYMPTOM,
    CLASSIFICATION_PROBABLE_CAUSE,
    CompetingHypothesesSection,
    DetailedInspectionResultsSection,
    DiagnosticReport,
    DiagnosticStrategySection,
    EvidenceAndProvenanceSection,
    EvidenceIndexEntry,
    ExecutiveSummarySection,
    FinalConclusionsSection,
    FindingRecord,
    FindingsSection,
    LimitationsSection,
    TargetContextSection,
)
from .diagnostic_verdict_aggregator import (
    DiagnosticVerdictAggregator,
    AggregatedVerdict,
    VERDICT_CONFIRMED_FAULT,
    VERDICT_PROBABLE_FAULT,
    VERDICT_HEALTHY,
    VERDICT_INCONCLUSIVE,
    VERDICT_ABORTED,
)
from .check_budget import DefaultCheckBudget
from .healthy_verdict import (
    HEALTHY_RULE_ID,
    evaluate as evaluate_healthy,
    long_wait_scope_items,
    not_healthy_scope,
    summary_sentence as healthy_summary_sentence,
)
from .modules import ModuleAddressResolver
from .debug_image import inspect_elf
from .typed_evidence import (
    CRITERION_INVARIANT,
    FAMILY_CORRUPTION,
    FAMILY_DEADLOCK,
    FAMILY_GROWTH,
    FAMILY_STATE,
    POLARITY_SUPPORTS,
    attach_typed_evidence,
    criteria_family,
    typed_evidence_of,
)


class DurableCommitOutcome(str, Enum):
    NOT_COMMITTED = "NOT_COMMITTED"
    COMMITTED = "COMMITTED"
    COMMIT_UNKNOWN = "COMMIT_UNKNOWN"


class InvestigationPersistenceError(RuntimeError):
    """Raised when investigation state persistence fails."""
    def __init__(
        self,
        message: str,
        outcome: DurableCommitOutcome = DurableCommitOutcome.NOT_COMMITTED,
        cause: Optional[Exception] = None,
    ):
        super().__init__(message)
        self.outcome = outcome
        self.cause = cause

# -----------------------------------------------------------------------------
# 1. State Machine States
# -----------------------------------------------------------------------------

STATE_CREATED = "CREATED"
STATE_CLASSIFYING = "CLASSIFYING"
STATE_ASSESSING = "ASSESSING"
STATE_PLANNING = "PLANNING"
STATE_COLLECTING = "COLLECTING"
STATE_ANALYZING = "ANALYZING"
STATE_VERIFYING = "VERIFYING"
STATE_NARROWING = "NARROWING"
STATE_COMPLETED = "COMPLETED"
STATE_INCONCLUSIVE = "INCONCLUSIVE"
STATE_BLOCKED = "BLOCKED"
STATE_FAILED = "FAILED"
STATE_BUDGET_EXHAUSTED = "BUDGET_EXHAUSTED"

TERMINAL_STATES = {STATE_COMPLETED, STATE_INCONCLUSIVE, STATE_BLOCKED, STATE_FAILED, STATE_BUDGET_EXHAUSTED}


# -----------------------------------------------------------------------------
# 2. C++ Demangling Helper
# -----------------------------------------------------------------------------

def demangle_symbol(mangled_name: str) -> str:
    """Demangles a C++ symbol name using c++filt with fallback."""
    if not mangled_name:
        return ""
    if not mangled_name.startswith("_Z"):
        return mangled_name
    try:
        proc = subprocess.run(
            ["c++filt", mangled_name],
            capture_output=True,
            text=True,
            timeout=2.0,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return proc.stdout.strip()
    except Exception:
        pass
    return mangled_name


# -----------------------------------------------------------------------------
# 3. Stage A: Problem Classifier (EN & KO, 12 Categories, Vague Queries)
# -----------------------------------------------------------------------------

@dataclass
class ProblemClassificationResult:
    """Outcome of Stage A problem classification."""
    raw_query: str
    normalized_query: str
    primary_category: str
    candidate_categories: List[Tuple[str, float]]
    confidence: float
    extracted_entities: Dict[str, List[str]]
    is_vague: bool
    screening_strategy: Optional[str] = None
    # Stage 2 (symptom_interpretation): the symptom class behind primary_category, whether the symptom was
    # understood specifically (False: LOW confidence, the broad plan was used) and the full interpretation.
    symptom_class: str = ""
    understood: bool = True
    confidence_level: str = "HIGH"
    interpretation: Optional[Dict[str, Any]] = None


class ProblemClassifier:
    """Bilingual (English and Korean) natural language problem classifier.
    
    Understands 12 core problem categories and handles vague queries by
    initiating broad multi-domain screening.
    """

    # Keyword mappings for English and Korean
    CATEGORY_KEYWORDS: Dict[str, Dict[str, List[str]]] = {
        CATEGORY_MEMORY_CORRUPTION: {
            "en": ["corruption", "corrupted", "memory corruption", "sigsegv", "segfault", "invalid memory access", "wild pointer", "bad pointer", "trampled", "clobbered", "buffer overflow"],
            "ko": ["메모리 오염", "메모리 손상", "메모리 깨짐", "세그폴트", "크래시", "유효하지 않은 메모리", "잘못된 포인터", "오버플로우", "침범", "깨졌"],
        },
        CATEGORY_MEMORY_LEAK: {
            "en": ["memory leak", "leak", "leaking", "rss growth", "heap growth", "unbounded growth", "oom", "out of memory", "allocations accumulating", "unfreed", "allocation and free imbalance", "allocation imbalance", "alloc imbalance", "free imbalance", "memory usage is growing", "memory usage growing", "growing memory", "memory growth"],
            "ko": ["메모리 누수", "누수", "메모리 증가", "새는", "힙 증가", "rss 증가", "메모리 고갈", "해제되지 않", "메모리가 계속 늘어", "할당 해제 불균형", "할당 불균형", "해제 불균형"],
        },
        CATEGORY_INVALID_DOUBLE_FREE: {
            "en": ["double free", "free twice", "double deallocation", "free corrupted", "double-free"],
            "ko": ["이중 해제", "더블 프리", "두 번 해제", "이미 해제된 메모리 해제", "중복 해제"],
        },
        CATEGORY_USE_AFTER_FREE: {
            "en": ["use after free", "uaf", "dangling pointer", "freed memory access", "dereference freed", "use-after-free"],
            "ko": ["유즈 애프터 프리", "해제 후 사용", "댄글링 포인터", "해제된 포인터 접근", "해제된 객체 참조"],
        },
        CATEGORY_STACK_CORRUPTION: {
            "en": ["stack corruption", "stack overflow", "stack smashed", "stack smashing", "return address corrupted", "return address clobbered", "stack canary", "stack trampling"],
            "ko": ["스택 손상", "스택 오버플로우", "스택 깨짐", "리턴 주소 오염", "스택 카나리", "스택 침범", "스택 스매싱"],
        },
        CATEGORY_DATA_RACE_INDICATORS: {
            "en": ["data race", "race condition", "unsynchronized access", "torn read", "concurrent write", "missing lock", "race"],
            "ko": ["데이터 레이스", "경쟁 상태", "동시 접근", "동기화 누락", "락 없이 접근", "레이스 컨디션", "동시 쓰기"],
        },
        CATEGORY_DEADLOCK_INDICATORS: {
            "en": ["deadlock", "lock inversion", "hang", "blocked thread", "circular wait", "mutex stuck", "waiting for lock", "deadlocked", "freeze", "freezes", "freezing", "occasionally freezes", "stalls", "stalled", "unresponsive"],
            "ko": ["데드락", "교착 상태", "락 역전", "스레드 블록", "락 대기", "응답 없음", "멈춤", "멈췄", "뮤텍스 대기", "간헐적 멈춤", "프리징"],
        },
        CATEGORY_ABNORMAL_VARIABLE_CHANGES: {
            "en": ["abnormal variable", "variable jump", "jumped", "counter unexpected", "unexpected value", "unexpected boundary", "boundary value", "out of range", "boundary violation", "variable sudden change", "wrong value", "counter corruption"],
            "ko": ["변수 비정상 변경", "값 이상", "카운터 이상", "예상치 못한 값", "경계값 이상", "범위 초과", "변수 급변", "엉뚱한 값", "값이 튐"],
        },
        CATEGORY_UNEXPECTED_STATE_TRANSITIONS: {
            "en": ["state transition", "invalid state", "illegal transition", "state machine bug", "unexpected state", "state violation"],
            "ko": ["상태 전이 오류", "유효하지 않은 상태", "불법 전이", "상태 머신 이상", "예상치 못한 상태", "상태 위반"],
        },
        CATEGORY_RESOURCE_EXHAUSTION: {
            "en": ["resource exhaustion", "fd exhaustion", "too many files", "out of sockets", "thread limit", "quota exceeded", "file descriptors leak"],
            "ko": ["리소스 고갈", "fd 고갈", "소켓 부족", "스레드 한도", "파일 디스크립터 누수", "자원 부족"],
        },
        CATEGORY_PROCESS_INSTABILITY: {
            "en": ["process instability", "frequent crash", "intermittent restart", "unstable process", "flapping", "flaky process", "crashing repeatedly", "crashes after running", "crashes after", "running for several hours", "application crashes"],
            "ko": ["프로세스 불안정", "잦은 크래시", "간헐적 종료", "재부팅 반복", "재부팅", "불안정한 프로세스", "불안정", "자주 죽", "장시간 실행 후 크래시"],
        },
        CATEGORY_FUNCTIONAL_STATE_INCONSISTENCY: {
            "en": ["state inconsistency", "invariant violated", "corrupted internal state", "mismatched state", "buffer mismatch", "inconsistent state"],
            "ko": ["기능적 상태 불일치", "불변식 위반", "내부 상태 불일치", "버퍼 상태 모순", "정합성 깨짐", "일관성 훼손"],
        },
    }

    def classify(self, query: str, fields: Any = None) -> ProblemClassificationResult:
        """Classify a symptom (free text and/or structured fields) into a symptom class and plan categories.

        Delegates the interpretation to :func:`extractor.symptom_interpretation.interpret_symptom` (normalisation,
        bilingual vocabulary per class, precedence, explicit confidence).  CATEGORY_KEYWORDS above is the legacy
        keyword table; it is no longer used for classification.
        """
        from .symptom_interpretation import interpret_symptom, parse_symptom_fields, related_identifiers
        raw_query = query or ""
        parsed = parse_symptom_fields(fields)
        interp = interpret_symptom(raw_query, parsed)
        extracted_entities = self._extract_entities(raw_query)
        if parsed and parsed.related_objects:
            variables, functions = related_identifiers(parsed.related_objects)
            for key, vals in (("variables", variables), ("functions", functions)):
                for v in vals:
                    if v not in extracted_entities[key]:
                        extracted_entities[key].append(v)
            extracted_entities["related_objects"] = list(parsed.related_objects)

        if interp.broad_plan:
            # Broad multi-domain screening: asked for (health check / no text) or the fallback of LOW confidence.
            normalized_scores = [
                (CATEGORY_PROCESS_INSTABILITY, 0.50),
                (CATEGORY_DEADLOCK_INDICATORS, 0.45),
                (CATEGORY_MEMORY_LEAK, 0.40),
                (CATEGORY_MEMORY_CORRUPTION, 0.35),
            ]
            confidence = 0.45 if interp.understood else 0.0
            screening_strategy = (
                "BROAD_MULTI_DOMAIN_SCREENING: Multi-domain assessment across "
                "Memory Integrity (null/guard probes), Memory Growth (RSS/heap delta), "
                "Abnormal State (variable boundaries), and Concurrency (thread blocking & deadlock check)."
            )
        else:
            normalized_scores = list(interp.candidate_categories)
            confidence = interp.confidence
            screening_strategy = None

        return ProblemClassificationResult(
            raw_query=raw_query,
            normalized_query=raw_query.strip().lower(),
            primary_category=interp.primary_category,
            candidate_categories=normalized_scores,
            confidence=confidence,
            extracted_entities=extracted_entities,
            is_vague=interp.broad_plan,
            screening_strategy=screening_strategy,
            symptom_class=interp.symptom_class,
            understood=interp.understood,
            confidence_level=interp.confidence_level,
            interpretation=interp.to_dict(),
        )

    def _extract_entities(self, text: str) -> Dict[str, List[str]]:
        """Extracts C/C++ identifiers, thread IDs, memory addresses, error codes, and symptoms."""
        entities: Dict[str, List[str]] = {
            "functions": [],
            "variables": [],
            "threads": [],
            "addresses": [],
            "error_codes": [],
            "symptoms": [],
        }

        # Addresses: 0x...
        addrs = re.findall(r"\b0x[0-9a-fA-F]{4,16}\b", text)
        if addrs:
            entities["addresses"] = list(dict.fromkeys(addrs))

        # Error codes
        errs = re.findall(r"\b(?:SIGSEGV|SIGBUS|SIGABRT|SIGILL|SIGFPE|ENOMEM|EFAULT|EBUSY|EDEADLK|EWOULDBLOCK|EINVAL|ETIMEDOUT)\b", text, re.IGNORECASE)
        if errs:
            entities["error_codes"] = [e.upper() for e in dict.fromkeys(errs)]

        # Thread IDs or thread references
        tids = re.findall(r"(?:tid|thread|스레드)\s*[:#=]?\s*(\d+)", text, re.IGNORECASE)
        named_threads = re.findall(r"\b(?:worker_thread_\w+|main_thread|io_thread|worker_\d+)\b", text, re.IGNORECASE)
        all_threads = tids + named_threads
        if all_threads:
            entities["threads"] = list(dict.fromkeys(all_threads))

        # Function calls: foo(), Bar::baz(), Worker::run
        funcs = re.findall(r"\b([a-zA-Z_][a-zA-Z0-9_]*(?:::|->|\.)?[a-zA-Z_][a-zA-Z0-9_]*)\s*\(\)", text)
        if funcs:
            entities["functions"] = list(dict.fromkeys(funcs))

        # Variable names: g_*, *ptr, obj.field, obj->field
        vars_found = re.findall(r"\b(?:g_[a-zA-Z0-9_]+|[a-zA-Z_][a-zA-Z0-9_]*(?:->|\.)[a-zA-Z0-9_]+)\b", text)
        deref_vars = re.findall(r"\*([a-zA-Z_][a-zA-Z0-9_]+)", text)
        all_vars = vars_found + deref_vars
        if all_vars:
            entities["variables"] = list(dict.fromkeys(all_vars))

        # Symptoms
        symptom_kws = ["hang", "crash", "leak", "deadlock", "corrupt", "freeze", "stuck", "race", "slow", "멈춤", "누수", "깨짐", "지연", "불안정"]
        found_syms = [s for s in symptom_kws if s in text.lower()]
        if found_syms:
            entities["symptoms"] = list(dict.fromkeys(found_syms))

        return entities


# -----------------------------------------------------------------------------
# 4. Stage B: Target Assessor (Zero-Stop Probing & Capability Auditing)
# -----------------------------------------------------------------------------

@dataclass
class TargetAssessmentResult:
    """Outcome of Stage B target assessment."""
    pid: Optional[int]
    accessible: bool
    thread_count: int
    memory_regions_count: int
    rss_kb: int
    companion_elf_path: Optional[str]
    companion_elf_valid: bool
    dwarf_available: bool
    capabilities: List[str]
    limitations: List[str]
    prerequisites_met: bool
    target_host: str = "localhost"
    memory_readable: bool = False
    mode: str = "LIVE"
    allocator_type: str = "UNKNOWN"
    allocator_confidence: str = "UNKNOWN"
    allocator_basis: str = ""
    allocator_inspector: Optional[Any] = None
    build_id: Optional[str] = None
    process_identity: Optional[str] = None
    executable_identity: Optional[str] = None
    build_id_check: Optional[Dict[str, Any]] = None  # {status MATCHED|MISMATCHED|UNKNOWN, process_build_id, debug_build_id}
    target_abi: Optional[Dict[str, Any]] = None  # TargetABI.to_dict() read through the adapter at diagnosis time

    def to_dict(self) -> Dict[str, Any]:
        return {
            "pid": self.pid,
            "accessible": self.accessible,
            "thread_count": self.thread_count,
            "memory_regions_count": self.memory_regions_count,
            "rss_kb": self.rss_kb,
            "companion_elf_path": self.companion_elf_path,
            "companion_elf_valid": self.companion_elf_valid,
            "dwarf_available": self.dwarf_available,
            "capabilities": self.capabilities,
            "limitations": self.limitations,
            "prerequisites_met": self.prerequisites_met,
            "target_host": self.target_host,
            "memory_readable": self.memory_readable,
            "mode": self.mode,
            "allocator_type": self.allocator_type,
            "allocator_confidence": self.allocator_confidence,
            "allocator_basis": self.allocator_basis,
            "build_id": self.build_id,
            "process_identity": self.process_identity,
            "executable_identity": self.executable_identity,
            "build_id_check": self.build_id_check,
            "target_abi": self.target_abi,
        }


class TargetAssessor:
    """Validates target process accessibility, ELF/DWARF symbols, and records limitations."""

    def assess(
        self,
        pid: Optional[int],
        companion_elf: Optional[str] = None,
        adapter: Optional[TargetExecutionAdapter] = None,
    ) -> TargetAssessmentResult:
        capabilities: List[str] = []
        limitations: List[str] = []
        accessible = False
        memory_readable = False
        thread_count = 0
        memory_regions_count = 0
        rss_kb = 0
        elf_valid = False
        dwarf_available = False
        mode = "LIVE" if (pid is not None and pid > 0) else "OFFLINE_SNAPSHOT"
        maps: List[Dict[str, Any]] = []

        target_adapter = adapter or LocalTargetAdapter()
        target_host = target_adapter.target_host()

        # 1. Target PID accessibility check
        if pid is not None and pid > 1:
            alive, live_err = target_adapter.check_liveness(pid)
            if alive:
                accessible = True
                capabilities.append("PROC_FS_AVAILABLE")
                # Count threads
                try:
                    threads = target_adapter.get_threads(pid)
                    thread_count = len(threads)
                    capabilities.append("THREAD_INSPECTION")
                except Exception:
                    thread_count = 1

                # Read memory maps (retry briefly if freshly spawned process is still in ld.so startup)
                maps: List[Dict[str, Any]] = []
                try:
                    maps = target_adapter.get_proc_maps(pid)
                    if not target_adapter.is_remote() and not any("libc" in (m.get("pathname") or m.get("name", "")) for m in maps):
                        for _ in range(5):
                            time.sleep(0.01)
                            maps = target_adapter.get_proc_maps(pid)
                            if any("libc" in (m.get("pathname") or m.get("name", "")) for m in maps):
                                break
                    memory_regions_count = len(maps)
                    if maps:
                        capabilities.append("MAPS_READ")
                    else:
                        limitations.append(f"Target process maps unavailable for PID {pid}")
                except Exception as e:
                    limitations.append(f"Failed to read target maps: {e}")

                # Read status for RSS
                try:
                    p_st = target_adapter.get_process_status(pid)
                    if "VmRSS" in p_st:
                        try:
                            rss_kb = int(p_st["VmRSS"])
                            capabilities.append("RSS_METRICS")
                        except Exception:
                            pass
                except Exception:
                    pass

                # Probe zero-stop memory readability capability by attempting to read first readable segment
                if maps:
                    first_readable_addr = None
                    for m in maps:
                        if m.get("is_readable") or ("r" in m.get("permissions", "")):
                            first_readable_addr = m.get("start_int") or (int(m["start"], 16) if isinstance(m.get("start"), str) else None)
                            if first_readable_addr:
                                break
                    if first_readable_addr is not None:
                        slice_b, _, read_err = target_adapter.read_memory(pid, first_readable_addr, 16)
                        if slice_b is not None:
                            memory_readable = True
                            capabilities.append("PROCESS_MEMORY_READABLE")
                            capabilities.append("PROCESS_VM_READV_ZERO_STOP")
                        else:
                            limitations.append(f"Target process memory unreadable (EPERM / ptrace_scope restricted): {read_err}")
                    else:
                        limitations.append("No readable memory mappings found in target process")
                else:
                    limitations.append(f"Target process maps unavailable for PID {pid}")
            else:
                limitations.append(f"Target process {pid} is not running or not found in /proc: {live_err}")

            accessible = bool(alive and memory_readable)
        else:
            limitations.append("No live target PID specified (offline or fixture mode)")

        # 2. Companion ELF and DWARF availability check
        if companion_elf:
            if os.path.exists(companion_elf):
                elf_valid = True
                capabilities.append("COMPANION_ELF_ACCESSIBLE")
                # Inspect for DWARF sections
                try:
                    proc = subprocess.run(
                        ["readelf", "-S", companion_elf],
                        capture_output=True,
                        text=True,
                        timeout=2.0,
                        check=False,
                    )
                    if proc.returncode == 0 and (".debug_info" in proc.stdout or ".zdebug_info" in proc.stdout):
                        dwarf_available = True
                        capabilities.append("DWARF_DEBUG_INFO")
                    else:
                        limitations.append("DWARF_DEBUG_INFO_MISSING")
                        limitations.append("Companion ELF lacks .debug_info (stripped or release binary without -g)")
                except Exception:
                    # Fallback check file size
                    dwarf_available = True
                    capabilities.append("DWARF_ASSUMED")
            else:
                limitations.append(f"Companion ELF binary '{companion_elf}' not found on disk")
        else:
            limitations.append("No companion ELF provided: variable names and struct field offsets unavailable, relying on raw memory patterns and /proc info")

        # 3. Allocator detection
        allocator_abi = None
        if pid is not None and pid > 1 and accessible:
            from .target_abi import detect_target_abi
            allocator_abi = detect_target_abi(target_adapter, pid, probe_version=False)
        allocator_det = detect_allocator(maps=maps, symbols=None, target_abi=allocator_abi)
        if allocator_det and allocator_det.allocator_type != AllocatorType.UNKNOWN:
            capabilities.append(f"ALLOCATOR_{allocator_det.allocator_type.value.upper()}")
            capabilities.append(f"ALLOCATOR_CONFIDENCE_{allocator_det.confidence.upper()}")
        else:
            basis_str = allocator_det.basis if allocator_det else "not detected"
            limitations.append(f"Allocator is UNKNOWN ({basis_str}); heap chunk inspection will be restricted")

        # Live PID must be accessible to satisfy prerequisites for live mode; offline mode only requires valid ELF/snapshot
        if pid is not None and pid > 0:
            prerequisites_met = accessible
        else:
            prerequisites_met = bool(companion_elf is not None and elf_valid)

        # Extract verified target identity attributes without fabrication
        proc_identity = None
        executable_identity = None
        build_id = None
        if pid is not None and pid > 1 and accessible:
            try:
                proc_info = target_adapter.get_process_identity(pid)
                proc_identity = proc_info.get("process_identity")
                executable_identity = proc_info.get("executable_identity") or proc_info.get("executable")
                build_id = proc_info.get("build_id")
            except Exception:
                pass

        process_build_id = build_id
        build_id_check: Optional[Dict[str, Any]] = None
        if companion_elf and os.path.exists(companion_elf):
            try:
                from .target_adapter import inspect_elf
                companion_info = inspect_elf(companion_elf)
                build_id_check = {"status": "UNKNOWN", "process_build_id": process_build_id,
                                  "debug_build_id": companion_info.build_id or None}
                if companion_info.build_id and process_build_id:
                    same = str(process_build_id).strip().lower() == str(companion_info.build_id).strip().lower()
                    build_id_check["status"] = "MATCHED" if same else "MISMATCHED"
                if companion_info.build_id:
                    if build_id and str(build_id).strip().lower() != str(companion_info.build_id).strip().lower():
                        limitations.append(
                            f"Build ID mismatch: process ({build_id}) != companion ELF ({companion_info.build_id})"
                        )
                        dwarf_available = False
                        capabilities = [c for c in capabilities if c != "DWARF_DEBUG_INFO"]
                        build_id = None
                    elif not build_id:
                        build_id = companion_info.build_id
                if not executable_identity:
                    executable_identity = companion_elf
            except Exception:
                pass

        return TargetAssessmentResult(
            pid=pid,
            accessible=accessible,
            thread_count=thread_count,
            memory_regions_count=memory_regions_count,
            rss_kb=rss_kb,
            companion_elf_path=companion_elf,
            companion_elf_valid=elf_valid,
            dwarf_available=dwarf_available,
            capabilities=capabilities,
            limitations=limitations,
            prerequisites_met=prerequisites_met,
            target_host=target_host,
            memory_readable=memory_readable,
            mode=mode,
            allocator_type=allocator_det.allocator_type.value if allocator_det else "UNKNOWN",
            allocator_confidence=allocator_det.confidence if allocator_det else "UNKNOWN",
            allocator_basis=allocator_det.basis if allocator_det else "",
            allocator_inspector=allocator_det.inspector if allocator_det else None,
            build_id=build_id,
            process_identity=proc_identity,
            executable_identity=executable_identity,
            build_id_check=build_id_check,
            target_abi=allocator_abi.to_dict() if allocator_abi is not None else None,
        )


# -----------------------------------------------------------------------------
# 5. Stage C: Investigation Planner & Step Representation
# -----------------------------------------------------------------------------

# Recipes whose confirmed growth schedules the heap follow-ups (the recipe ids containing "GROWTH" when the former
# substring test was written; explicit so a new recipe is added deliberately)
_GROWTH_FOLLOWUP_TRIGGERS = frozenset({"RECIPE_PROCESS_MEMORY_GROWTH", "RECIPE_HEAP_GROWTH", "RECIPE_MAPPING_GROWTH"})


@dataclass
class InvestigationStep:
    """An executable step in an investigation plan."""
    step_id: str
    recipe_id: str
    recipe_name: str
    category: str
    domain: str
    rationale: str
    priority: int
    cost_score: float  # Higher means cheaper/better
    safety_score: float  # Higher means safer
    expected_info_gain: float  # 0.0 to 1.0
    multi_factor_score: float  # Combined score
    status: str = "PENDING"  # PENDING, RUNNING, COMPLETED, SKIPPED, FAILED
    result: Optional[Dict[str, Any]] = None
    executed_at: Optional[str] = None
    dynamic_followup: bool = False  # scheduled by a confirmed growth step (IMP-004); structured, not the rationale
    # Time budget of the default checks (extractor.check_budget): a baseline step the symptom did not ask for is a
    # default check; one left out records not_run_reason "time_budget" and the numbers of the decision in ``budget``
    # ({expected_cost_s, spent_s, total_s, per_check_s, limit}); an executed default check records its estimate there.
    default_check: bool = False
    not_run_reason: Optional[str] = None
    budget: Optional[Dict[str, Any]] = None
    # An optional follow-up the adaptive loop added (a discriminating check after a clean result, a growth follow-up
    # after a supported trend), as opposed to a check the symptom asked for or a baseline check.  Only these are
    # decided by their expected outcome when expensive (extractor.followup_value).
    optional_followup: bool = False


@dataclass
class InvestigationPlan:
    """Ordered, scored investigation plan."""
    steps: List[InvestigationStep]
    current_step_index: int = 0
    total_steps: int = 0
    estimated_overhead_ms: float = 0.0
    plan_rationale: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "steps": [asdict(s) for s in self.steps],
            "current_step_index": self.current_step_index,
            "total_steps": self.total_steps,
            "estimated_overhead_ms": self.estimated_overhead_ms,
            "plan_rationale": self.plan_rationale,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "InvestigationPlan":
        steps = [InvestigationStep(**s) for s in data.get("steps", [])]
        return cls(
            steps=steps,
            current_step_index=data.get("current_step_index", 0),
            total_steps=data.get("total_steps", len(steps)),
            estimated_overhead_ms=data.get("estimated_overhead_ms", 0.0),
            plan_rationale=data.get("plan_rationale", ""),
        )


class InvestigationPlanner:
    """Maps problem categories to diagnostic recipes and ranks them by multi-factor score."""

    def __init__(self, recipe_registry: Optional[DiagnosticRecipeRegistry] = None):
        self.recipe_registry = recipe_registry or DiagnosticRecipeRegistry()

    def score_and_build_step(
        self,
        recipe: DiagnosticRecipe,
        rel_weight: float,
        step_id: str,
        priority: int,
        target_assessment: Optional[TargetAssessmentResult] = None,
        rationale_override: Optional[str] = None,
    ) -> InvestigationStep:
        """Computes multi-factor score and constructs a valid InvestigationStep."""
        diag_val = 0.85 if len(recipe.verification_procedure) >= 2 else 0.70
        info_gain = 0.80
        avail = 0.90
        caps = target_assessment.capabilities if target_assessment else []
        if "DWARF_DEBUG_INFO" not in caps:
            if "DWARF" in recipe.output_structure or "vtable" in recipe.recipe_id.lower():
                avail = 0.50
        cost_score = 0.95
        safety_score = 1.00
        combined_score = round(
            0.30 * rel_weight +
            0.25 * diag_val +
            0.20 * info_gain +
            0.15 * avail +
            0.05 * cost_score +
            0.05 * safety_score,
            3
        )
        rationale = rationale_override or (
            f"Evaluates {recipe.problem_category} in domain {recipe.domain} "
            f"with multi-factor score {combined_score:.2f} (relevance={rel_weight:.2f}, "
            f"availability={avail:.2f})."
        )
        return InvestigationStep(
            step_id=step_id,
            recipe_id=recipe.recipe_id,
            recipe_name=recipe.name,
            category=recipe.problem_category,
            domain=recipe.domain,
            rationale=rationale,
            priority=priority,
            cost_score=cost_score,
            safety_score=safety_score,
            expected_info_gain=info_gain,
            multi_factor_score=combined_score,
        )

    def create_plan(
        self,
        classification: ProblemClassificationResult,
        target_assessment: TargetAssessmentResult,
    ) -> InvestigationPlan:
        steps: List[InvestigationStep] = []
        candidate_recipes: List[Tuple[DiagnosticRecipe, float]] = []

        if classification.is_vague:
            # Broad screening: take representative recipes from each of the 4 domains
            domain_reps = [
                "RECIPE_INVALID_MEMORY_ACCESS",
                "RECIPE_PROCESS_MEMORY_GROWTH",
                "RECIPE_SUSPICIOUS_LOCK_OWNERSHIP",
                "RECIPE_POTENTIAL_DEADLOCK_PATTERNS",
            ]
            for r_id in domain_reps:
                r = self.recipe_registry.get_plannable_recipe(r_id)
                if r:
                    candidate_recipes.append((r, 0.75))
        else:
            # Map candidate categories to matching recipes
            for cat, weight in classification.candidate_categories:
                recs = self.recipe_registry.get_recipes_for_category(cat, plannable_only=True)
                for r in recs:
                    if not any(cr[0].recipe_id == r.recipe_id for cr in candidate_recipes):
                        candidate_recipes.append((r, weight))

        # If no recipes found, fallback to generic screening
        if not candidate_recipes:
            for r in self.recipe_registry.list_recipes(plannable_only=True)[:4]:
                candidate_recipes.append((r, 0.5))

        # Baseline checks always run; the symptom only orders them (relevance) and adds recipes around them.
        for r_id in BASELINE_RECIPE_IDS:
            if not any(cr[0].recipe_id == r_id for cr in candidate_recipes):
                r = self.recipe_registry.get_recipe(r_id)
                if r:
                    candidate_recipes.append((r, 0.4))

        # Multi-factor scoring for each candidate recipe
        # Weights: relevance (0.30), diagnostic value (0.25), info gain (0.20),
        #          availability (0.15), cost (0.05), safety (0.05)
        step_id_counter = 1
        for recipe, rel_weight in candidate_recipes:
            steps.append(self.score_and_build_step(
                recipe=recipe,
                rel_weight=rel_weight,
                step_id=f"STEP_{step_id_counter:02d}",
                priority=step_id_counter,
                target_assessment=target_assessment,
            ))
            step_id_counter += 1

        # Sort steps by multi-factor score descending
        steps.sort(key=lambda s: s.multi_factor_score, reverse=True)
        # Re-number priorities and step IDs after sorting
        for idx, s in enumerate(steps, 1):
            s.priority = idx
            s.step_id = f"STEP_{idx:02d}"

        plan_rationale = (
            f"Synthesized {len(steps)} deterministic investigation steps for primary "
            f"category '{classification.primary_category}'. Ordered by relevance, diagnostic value, "
            f"and zero-stop safety. Baseline checks always planned: {', '.join(BASELINE_RECIPE_IDS)}."
        )
        if not getattr(classification, "understood", True):
            plan_rationale = (
                "Symptom not understood specifically (low classification confidence): broad multi-domain plan "
                "used instead of a narrow one. " + plan_rationale
            )

        return InvestigationPlan(
            steps=steps,
            current_step_index=0,
            total_steps=len(steps),
            estimated_overhead_ms=len(steps) * 2.5,
            plan_rationale=plan_rationale,
        )


# -----------------------------------------------------------------------------
# 6. Stage E: Falsifiable Hypothesis Representation
# -----------------------------------------------------------------------------

@dataclass
class ExpertHypothesis:
    """Structured, falsifiable hypothesis defining deterministic criteria."""
    hypothesis_id: str
    problem_statement: str
    category: str
    domain: str
    status: str  # PROPOSED, SUPPORTED, CONTRADICTED, CONFIRMED, REFUTED, INCONCLUSIVE
    confidence: float
    confidence_basis: str
    supporting_evidence: List[Dict[str, Any]] = field(default_factory=list)
    contradicting_evidence: List[Dict[str, Any]] = field(default_factory=list)
    supporting_evidence_ids: List[str] = field(default_factory=list)
    contradicting_evidence_ids: List[str] = field(default_factory=list)
    missing_evidence: List[str] = field(default_factory=list)
    applicable_diagnostic_rules: List[str] = field(default_factory=list)
    verification_criteria: Any = field(default_factory=list)
    verification_execution_results: List[Dict[str, Any]] = field(default_factory=list)
    recommended_next_action: str = ""
    source_locations: List[Dict[str, Any]] = field(default_factory=list)
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    updated_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    @property
    def problem_category(self) -> str:
        return self.category

    @property
    def recommended_action(self) -> str:
        return self.recommended_next_action

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["problem_category"] = self.category
        d["recommended_action"] = self.recommended_next_action
        return d

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ExpertHypothesis":
        clean = dict(data)
        if "problem_category" in clean and "category" not in clean:
            clean["category"] = clean.pop("problem_category")
        elif "problem_category" in clean:
            clean.pop("problem_category")
        if "recommended_action" in clean and "recommended_next_action" not in clean:
            clean["recommended_next_action"] = clean.pop("recommended_action")
        elif "recommended_action" in clean:
            clean.pop("recommended_action")
        # Ensure optional list fields exist
        for fld in ("supporting_evidence_ids", "contradicting_evidence_ids", "applicable_diagnostic_rules", "verification_execution_results"):
            if fld not in clean:
                clean[fld] = []
        return cls(**clean)


# -----------------------------------------------------------------------------
# 7. Stage 6: Evidence-to-Source Correlator Pipeline
# -----------------------------------------------------------------------------

class EvidenceToSourceCorrelator:
    """Completes the 7-step mapping:
    Observation -> Memory address/object -> C++ type and field -> DWARF information ->
    Source file/line -> Function candidates -> Hypothesis -> Verification.
    """

    def __init__(self, companion_elf: Optional[str] = None, adapter: Optional[Any] = None):
        self.companion_elf = companion_elf
        self.adapter = adapter   # a remote adapter supplies /proc/<pid>/maps (a local file would be another host's)
        self._remote_maps: Dict[int, List[Dict[str, Any]]] = {}   # per pid: the load bias does not change mid-diagnosis

    def _remote_proc_maps(self, pid: int) -> List[Dict[str, Any]]:
        if pid not in self._remote_maps:
            self._remote_maps[pid] = list(self.adapter.get_proc_maps(pid) or [])
        return self._remote_maps[pid]

    def correlate(
        self,
        observation: Dict[str, Any],
        target_pid: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Correlates a raw observation to C++ types, DWARF symbols, and source code,
        accounting for ASLR load bias using PT_LOAD, validating Build IDs, and
        returning unresolved results instead of incorrect source mappings.
        """
        address = observation.get("address") if observation.get("address") is not None else (
            observation.get("target_address") if observation.get("target_address") is not None else observation.get("faulting_address")
        )
        if isinstance(address, str) and address.startswith("0x"):
            try:
                address = int(address, 16)
            except Exception:
                pass

        raw_symbol = observation.get("symbol") or observation.get("function") or observation.get("pointer_name")
        raw_type = observation.get("type") or observation.get("type_name")
        raw_val = observation.get("value") if observation.get("value") is not None else observation.get("observed_value")

        # 1. Demangle symbol if mangled
        demangled_func = demangle_symbol(raw_symbol) if raw_symbol else None

        # 2. Account for ASLR and module load bias using PT_LOAD and Build ID validation
        load_bias = 0
        load_bias_status = "UNRESOLVED"
        build_id_status = "NOT_AVAILABLE"
        elf_addr = address
        target_build_id = observation.get("build_id")

        if self.companion_elf and os.path.exists(self.companion_elf):
            try:
                elf_info = inspect_elf(self.companion_elf)
                elf_type = getattr(elf_info, "elf_type", None)
                elf_build_id = getattr(elf_info, "build_id", None)

                # Validate Build ID equality if target build id is provided
                if target_build_id and elf_build_id:
                    if target_build_id != elf_build_id:
                        build_id_status = "MISMATCH"
                    else:
                        build_id_status = "VERIFIED"

                if build_id_status != "MISMATCH":
                    if elf_type == "ET_EXEC":
                        load_bias = 0
                        load_bias_status = "RESOLVED"
                    elif target_pid and target_pid > 0:
                        maps_path = f"/proc/{target_pid}/maps"
                        remote = self.adapter is not None and self.adapter.is_remote()
                        if remote or os.path.exists(maps_path):
                            elf_base = os.path.basename(self.companion_elf)
                            mappings = []
                            if remote:
                                for m in self._remote_proc_maps(target_pid):
                                    if elf_base in str(m.get("pathname") or ""):
                                        mappings.append({
                                            "start": m["start_int"], "end": m["end_int"],
                                            "permissions": m["permissions"], "offset": m["offset_int"],
                                            "pathname": m["pathname"],
                                        })
                            else:
                                with open(maps_path, "r", errors="replace") as f:
                                    for line in f:
                                        parts = line.split()
                                        if len(parts) >= 6 and elf_base in parts[5]:
                                            addr_range = parts[0].split("-")
                                            mappings.append({
                                                "start": int(addr_range[0], 16),
                                                "end": int(addr_range[1], 16),
                                                "permissions": parts[1],
                                                "offset": int(parts[2], 16),
                                                "pathname": parts[5],
                                            })
                            if mappings and elf_info:
                                try:
                                    load_bias = ModuleAddressResolver.calculate_load_bias(mappings, elf_info)
                                    load_bias_status = "RESOLVED"
                                except Exception:
                                    first_pt = elf_info.pt_loads[0] if elf_info.pt_loads else {}
                                    p_vaddr = first_pt.get("p_vaddr", 0)
                                    load_bias = mappings[0]["start"] - p_vaddr
                                    load_bias_status = "RESOLVED"
            except Exception:
                pass

        # 3. Extract source file and line if available
        source_file = observation.get("source_file") or observation.get("file")
        source_line = observation.get("source_line") or observation.get("line")

        # Compute relative ELF file address for addr2line
        if address and isinstance(address, int):
            if load_bias_status == "RESOLVED":
                elf_addr = address - load_bias
                if elf_addr < 0:
                    load_bias_status = "UNRESOLVED"
                    elf_addr = None
            else:
                elf_addr = None

        # If we have an address and a companion ELF with DWARF, attempt addr2line lookup
        if elf_addr and isinstance(elf_addr, int) and load_bias_status == "RESOLVED" and build_id_status != "MISMATCH" and self.companion_elf and os.path.exists(self.companion_elf) and (not source_file or not source_line):
            addr_hex = f"0x{elf_addr:x}"
            try:
                proc = subprocess.run(
                    ["addr2line", "-e", self.companion_elf, "-f", "-C", addr_hex],
                    capture_output=True,
                    text=True,
                    timeout=2.0,
                    check=False,
                )
                if proc.returncode == 0:
                    lines = [l.strip() for l in proc.stdout.strip().splitlines() if l.strip()]
                    if len(lines) >= 2:
                        func_line = lines[0]
                        file_line_part = lines[1].split(":")
                        if "??" not in func_line and func_line != "?":
                            demangled_func = demangled_func or func_line
                        if len(file_line_part) >= 2 and "??" not in file_line_part[0] and file_line_part[0] != "?":
                            source_file = file_line_part[0]
                            try:
                                source_line = int(file_line_part[1].split()[0])
                            except Exception:
                                pass
            except Exception:
                pass

        # Check if addr2line returned '??'
        if demangled_func and ("??" in demangled_func or demangled_func == "?"):
            demangled_func = raw_symbol or None
        if source_file and ("??" in source_file or source_file == "?"):
            source_file = None
            source_line = None

        # 4. Read context source lines if source_file exists
        source_context: List[str] = []
        if source_file and os.path.exists(source_file) and isinstance(source_line, int) and source_line > 0:
            try:
                with open(source_file, "r", errors="replace") as f:
                    all_lines = f.readlines()
                    start_idx = max(0, source_line - 4)
                    end_idx = min(len(all_lines), source_line + 4)
                    for idx in range(start_idx, end_idx):
                        prefix = ">> " if (idx + 1) == source_line else "   "
                        source_context.append(f"{prefix}{idx+1:4d} | {all_lines[idx].rstrip()}")
            except Exception:
                pass

        # Extract evidence IDs
        evidence_ids: List[str] = []
        if observation.get("evidence_id"):
            evidence_ids.append(observation["evidence_id"])
        elif observation.get("evidence_ids"):
            evidence_ids.extend(observation["evidence_ids"])

        observed_type = observation.get("observed_type")
        inferred_type = observation.get("inferred_type") or (raw_type if not observed_type else None)

        # 5. Synthesize correlation output
        return {
            "runtime_address": address,
            "address": address,
            "elf_address": f"0x{elf_addr:x}" if isinstance(elf_addr, int) else None,
            "load_bias": f"0x{load_bias:x}" if load_bias_status == "RESOLVED" else f"0x{load_bias:x}",
            "load_bias_status": load_bias_status,
            "build_id_status": build_id_status,
            "raw_symbol": raw_symbol,
            "demangled_symbol": demangled_func or raw_symbol,
            "observed_type": observed_type,
            "inferred_type": inferred_type,
            "value": (
                {"_omitted_large_value": True, "type": type(raw_val).__name__, "length": len(raw_val)}
                if isinstance(raw_val, (dict, list)) and len(raw_val) > 8
                else raw_val
            ),
            "source_file": source_file,
            "source_line": source_line,
            "source_context": source_context,
            "allocation_site": observation.get("allocation_site"),
            "function_candidates": [demangled_func] if demangled_func else [],
            "evidence_ids": evidence_ids,
            "correlated": bool(source_file and source_line),
        }


# -----------------------------------------------------------------------------
# 8. Adaptive Investigation Session & State Machine
# -----------------------------------------------------------------------------

_INCONCLUSIVE_BUDGET_STOP_REASONS = frozenset({
    "BUDGET_EXHAUSTED",
    "STEP_BUDGET_REACHED",
    "RECIPE_BUDGET_EXHAUSTED",
    "COLLECTION_BUDGET_EXHAUSTED",
})

_INCONCLUSIVE_UNRESPONSIVE_STOP_REASONS = frozenset({
    "TARGET_INACCESSIBLE",
    "REMOTE_CONNECTION_LOST",
    "TARGET_UNRESPONSIVE",
    "TARGET_EXITED",
    "PROCESS_DIED",
    "PID_REUSE",
    "IDENTITY_MISMATCH",
    "TARGET_UNREACHABLE",
})

_INCONCLUSIVE_CONFLICTING_STOP_REASONS = frozenset({
    "CONFLICTING_EVIDENCE",
    "CONTRADICTION_DISPUTE",
})


@dataclass
class DiagnosticConclusion:
    """Final diagnostic report bundle."""
    investigation_id: str
    target_pid: Optional[int]
    status: str  # COMPLETED, INCONCLUSIVE, BLOCKED, FAILED
    stop_reason: str
    executive_summary: str
    primary_finding: Optional[str]
    confidence: float
    confidence_basis: str
    supporting_evidence_chain: List[Dict[str, Any]]
    rejected_alternatives: List[Dict[str, Any]]
    missing_evidence_and_unknowns: List[str]
    recommended_remediations: List[str]
    diagnostic_limitations: List[str]
    completed_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    overall_verdict: Optional[str] = None
    inconclusive_reason: Optional[str] = None
    what_was_determined: List[str] = field(default_factory=list)
    what_remains_unknown: List[str] = field(default_factory=list)
    missing_evidence_needed: List[str] = field(default_factory=list)
    early_stop_rationale: Optional[Dict[str, Any]] = None
    progress_summary: Optional[Dict[str, Any]] = None
    recipe_dispositions: List[Dict[str, Any]] = field(default_factory=list)
    failure_classification: Optional[Dict[str, Any]] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


# States in which a session without any executed check still has a truthful report: it says why nothing ran.
_REPORTABLE_WITHOUT_CHECKS = {STATE_BLOCKED, STATE_FAILED, STATE_BUDGET_EXHAUSTED, STATE_INCONCLUSIVE}


# run_to_completion without an explicit max_steps: at least DEFAULT_MIN_STEP_CAP steps, and never fewer than the
# plan's own steps plus STEP_MARGIN_BEYOND_PLAN.
DEFAULT_MIN_STEP_CAP = 30
STEP_MARGIN_BEYOND_PLAN = 10



MAX_CONSECUTIVE_REMOTE_FAILURES = 3
REMOTE_CHECKPOINT_INTERVAL_S = 15.0


def _is_remote_transport_error(err: BaseException) -> bool:
    """Return True if ``err`` indicates a remote transport/SSH/timeout/disconnect failure."""
    if isinstance(err, (TimeoutError, ConnectionError, BrokenPipeError)):
        return True
    name = type(err).__name__
    if name in ("DaemonChannelError", "TimeoutExpired", "SSHException"):
        return True
    msg = str(err).lower()
    return any(tok in msg for tok in (
        "timed out",
        "deadline exceeded",
        "connection refused",
        "connection reset",
        "broken pipe",
        "no route to host",
        "network is unreachable",
        "host is down",
        "ssh execution error",
        "ssh command timed out",
        "shared connection",
        "control socket",
        "daemon reply",
        "daemon closed",
    ))


def _is_ledger_admitted_evidence_entry(entry: Dict[str, Any]) -> bool:
    """Return True if a collected evidence entry was not failed or quarantined during ledger admission."""
    adm = entry.get("ledger_admission_state")
    if adm in ("FAILED", "QUARANTINED", "REJECTED"):
        return False
    status = entry.get("ledger_status")
    if not isinstance(status, str) or not status:
        return True
    prefix = status.split(":", 1)[0].strip().upper()
    return prefix not in ("FAILED", "QUARANTINED", "REJECTED")


def _recipe_snapshot_domains(recipe: Any) -> Set[str]:
    """Computes the minimal set of snapshot domains needed for a recipe."""
    domains = {"basic"}
    if recipe is None:
        return {"basic", "maps", "threads", "fds"}
    r_id = getattr(recipe, "recipe_id", str(recipe)).upper()
    r_domain = getattr(recipe, "domain", "").upper()
    if "FD" in r_id or "FILE_DESCRIPTOR" in r_id:
        domains.add("fds")
    if any(k in r_id for k in ("THREAD", "LOCK", "DEADLOCK", "MUTEX", "CONTENTION")) or \
       any(k in r_domain for k in ("CONCURRENCY", "THREAD", "LOCK")):
        domains.add("threads")
    if (any(k in r_id for k in ("MAP", "MEMORY", "HEAP", "CORRUPTION")) or \
       (any(k in r_id for k in ("LEAK", "GROWTH")) and not any(k in r_id for k in ("THREAD", "FD"))) or \
       any(k in r_domain for k in ("MEMORY", "HEAP"))) and not ("THREAD" in r_id or "FD" in r_id):
        domains.add("maps")
    return domains


class AdaptiveInvestigationSession:
    """Represents a single active or completed expert investigation session."""

    # Optional read-only observer of the timeline (web UI progress events): callable(session, entry); never affects a diagnosis.
    timeline_listener: Optional[Callable[["AdaptiveInvestigationSession", Dict[str, Any]], None]] = None

    def __init__(
        self,
        investigation_id: str,
        problem_statement: str,
        pid: Optional[int] = None,
        companion_elf: Optional[str] = None,
        corpus_dir: Optional[str] = None,
        adapter: Optional[TargetExecutionAdapter] = None,
        expert_overrides: Optional[List[Any]] = None,
        manual_invariants: Optional[List[Any]] = None,
        observation_interval: Optional[float] = None,
        observation_duration: Optional[float] = None,
        target_recipe: Optional[str] = None,
        target_expressions: Optional[List[str]] = None,
        recipe_thresholds: Optional[Dict[str, Any]] = None,
        budget_tracker: Optional[ObservationBudgetTracker] = None,
        budget_limits: Optional[ObservationBudgetLimits] = None,
        symptom_fields: Any = None,
        default_check_budget: Any = None,
        focus_selection: Optional[Dict[str, Any]] = None,
        _persist_on_create: bool = True,
    ):
        from .symptom_interpretation import parse_symptom_fields
        from .check_budget import DefaultCheckBudget
        # time budget of the default checks: a DefaultCheckBudget, a dict {total_s, per_check_s}, or None (environment
        # / defaults; extractor.check_budget)
        self.default_check_budget = (DefaultCheckBudget.from_dict(default_check_budget)
                                     if default_check_budget is not None else DefaultCheckBudget.resolve())
        self.investigation_id = investigation_id
        self.raw_problem_statement = problem_statement
        self.symptom_fields = parse_symptom_fields(symptom_fields)   # structured symptom input (stage 2), or None
        self.pid = pid
        self.companion_elf = companion_elf
        from .corpus_retention import resolve_corpus_dir
        self.corpus_dir = resolve_corpus_dir(corpus_dir)
        os.makedirs(self.corpus_dir, mode=0o700, exist_ok=True)
        try:
            os.chmod(self.corpus_dir, 0o700)
        except Exception:
            pass
        self._investigations_dir = os.path.join(self.corpus_dir, "investigations")
        os.makedirs(self._investigations_dir, exist_ok=True)
        self.adapter = adapter or LocalTargetAdapter()
        from .capture_backend import get_default_trust_store, DurableTrustStore
        eff_ts = getattr(self.adapter, "trust_store", None) or get_default_trust_store()
        if eff_ts is None:
            ts_path = os.path.join(self.corpus_dir, "trust_store.json")
            eff_ts = DurableTrustStore(ts_path)
            self.adapter.trust_store = eff_ts
        self.expert_overrides = expert_overrides or []
        self.manual_invariants = manual_invariants or []
        self.observation_interval = observation_interval or 0.05
        self.observation_duration = observation_duration or 1.0
        self.target_recipe = target_recipe
        self.target_expressions = list(target_expressions or [])
        self.focus_selection: Optional[Dict[str, Any]] = None
        self.focus_application: Optional[Dict[str, Any]] = None
        if isinstance(focus_selection, dict):
            from .preflight_focus import normalize_and_validate_focus_selection
            self.focus_selection = normalize_and_validate_focus_selection(focus_selection)
            for _b in self.focus_selection.get("buffers") or []:
                _expr = str(_b.get("expression") or _b.get("symbol_path") or "").strip()
                if _expr and _expr not in self.target_expressions:
                    self.target_expressions.append(_expr)
            _bver = focus_selection.get("_binding_verification") if isinstance(focus_selection, dict) else None
            self._focus_collected = False
            self.focus_application = {
                "schema_version": self.focus_selection.get("schema_version", "1.0"),
                "status": "pending",
                "binding_verification_status": (_bver.get("verification_status") if isinstance(_bver, dict) else "UNVERIFIED"),
                "binding_reasons": (list(_bver.get("reasons") or []) if isinstance(_bver, dict) else []),
                "mode": self.focus_selection.get("mode", "auto"),
                "focus_digest": self.focus_selection.get("selection_digest", ""),
                "selected_buffers": [
                    {
                        "expression": b.get("expression"),
                        "type_name": b.get("type_name"),
                        "pool_expression": b.get("pool_expression"),
                        "slot_index": b.get("slot_index"),
                        "evidence_basis": b.get("evidence_basis"),
                    }
                    for b in (self.focus_selection.get("buffers") or [])
                ],
                "selected_threads": [
                    {
                        "tid": t.get("tid"),
                        "thread_name": t.get("thread_name"),
                        "evidence_basis": t.get("evidence_basis"),
                    }
                    for t in (self.focus_selection.get("threads") or [])
                ],
                "prioritized_recipes": [],
                "planned_focused_checks": [],
                "executed_focused_checks": [],
                "inspected_buffers": [],
                "unresolved_buffers": [],
                "inspected_threads": [],
                "unresolved_threads": [],
                "observed_relationships": [],
                "evidence_ids": [],
                "evidence_basis": list(self.focus_selection.get("evidence_basis") or []),
            }
        self.recipe_thresholds = dict(recipe_thresholds or {})

        # Budget Tracker
        if budget_tracker is not None:
            self.budget_tracker = budget_tracker
        elif budget_limits is not None:
            self.budget_tracker = ObservationBudgetTracker(limits=budget_limits)
        else:
            self.budget_tracker = ObservationBudgetTracker(limits=ObservationBudgetLimits())

        # Components
        self.classifier = ProblemClassifier()
        self.assessor = TargetAssessor()
        self.recipe_registry = DiagnosticRecipeRegistry()
        self.planner = InvestigationPlanner(self.recipe_registry)
        self.correlator = EvidenceToSourceCorrelator(companion_elf, self.adapter)
        self.ledger = EvidenceLedger(session_id=self.investigation_id)
        if hasattr(self.ledger, "trust_store") and getattr(self.ledger, "trust_store", None) is None:
            self.ledger.trust_store = eff_ts
        self.evidence_adapter = EvidenceAdapter()
        self.evidence_provider = RuntimeEvidenceProvider(
            adapter=self.adapter,
            corpus_dir=self.corpus_dir,
            budget_tracker=self.budget_tracker,
        )
        if self.focus_selection is not None:
            self.evidence_provider.focus_selection = self.focus_selection
        # IMP-010: thread time-series sampling is configurable through the recipe thresholds
        self.evidence_provider.thread_sampling_overrides = {
            k: v for k, v in self.recipe_thresholds.items()
            if k in ("thread_sample_count", "thread_sample_interval_sec", "runaway_cpu_share")
        }
        # One thread sample series per run, shared by the thread recipes (the baseline runs two of them)
        self.evidence_provider.thread_series_cache = {}
        # IMP-008: memory is observed >= 3 times per run at the session's interval / window (cheap /proc samples
        # share the thread-sampling window; heap walks only when the trend or the run asks about memory).
        from .leak_attribution import MemoryObservationConfig
        self.evidence_provider.memory_observation = MemoryObservationConfig.from_session(
            self.observation_interval, self.observation_duration, self.recipe_thresholds, target_recipe=self.target_recipe)
        self.temporal_memory_samples: List[Dict[str, Any]] = []
        self.observation_window = ObservationWindow(
            target_pid=pid or 0,
            target_identity=str(self.adapter.target_host()),
            default_interval=self.observation_interval,
        )
        self.competing_hypotheses: List[CompetingHypothesis] = []
        self.observation_selection_log: List[Dict[str, Any]] = []  # discriminating-selector decisions (replanning)
        from .investigation_progress import InvestigationProgressTracker
        self.progress_tracker = InvestigationProgressTracker()
        # expensive optional follow-ups decided by their expected outcome (extractor.followup_value), in order
        self.followup_decisions: List[Dict[str, Any]] = []
        self.invariant_evaluator = InvariantEvaluator()
        self.allocator_inspector: Optional[AllocatorInspector] = None
        self.structural_discovery = CppStructuralDiscovery()
        self.concurrency_graph = WaitForGraph()
        self.perf_tracker = DiagnosticPerformanceTracker()

        # State machine
        self.state = STATE_CREATED
        self.is_paused = False
        self.timeline: List[Dict[str, Any]] = []

        # Data artifacts
        self._session_target_identity: Optional[Dict[str, Any]] = None
        self.classification_result: Optional[ProblemClassificationResult] = None
        self.target_assessment: Optional[TargetAssessmentResult] = None
        self.plan: Optional[InvestigationPlan] = None
        self.collected_evidence: List[Dict[str, Any]] = []
        self.collected_evidence_records: List[RuntimeEvidenceRecord] = []
        self.active_hypotheses: List[ExpertHypothesis] = []
        self.rejected_hypotheses: List[ExpertHypothesis] = []
        self.conclusion: Optional[DiagnosticConclusion] = None
        self.verified_checks_count: int = 0
        self.methodology: Optional[DiagnosticMethodology] = None
        self.checks: List[DiagnosticCheck] = []
        self.early_stop_rationale: Optional[Dict[str, Any]] = None

        self._record_timeline_event("SESSION_CREATED", {"investigation_id": investigation_id, "pid": pid})
        if _persist_on_create:
            # A reload (from_dict) must not overwrite the file it is being restored from with an empty session.
            self._save_to_disk()

    def _save_to_disk(self) -> DurableCommitOutcome:
        """Persists authoritative investigation state atomically to disk.
        
        Durability and Trust Boundaries:
        1. Atomic File Replacement: Relies on POSIX rename semantics via os.replace().
        2. Pre-commit Durability: Writes to temporary file with mode 0600, explicit chmod verification,
           and fsync() before replacement.
        3. Durable Commit Point: os.replace(tmp_path, target_path) atomically replaces the target file.
           Prior to replace, outcome is NOT_COMMITTED.
        4. Post-replacement Durability: Calls os.fsync() on parent directory. If a failure occurs
           following replacement during directory fsync, outcome is COMMIT_UNKNOWN.
        5. Fail-Closed Boundaries: Rejects symlink directories and targets.
        """
        target_path = os.path.join(self._investigations_dir, f"{self.investigation_id}.json")
        tmp_path = os.path.join(self._investigations_dir, f".tmp_{self.investigation_id}_{uuid.uuid4().hex[:8]}")
        outcome = DurableCommitOutcome.NOT_COMMITTED
        _t_cp0 = time.monotonic()

        try:
            # 1. Symlink and trust-boundary check
            if os.path.islink(self._investigations_dir):
                raise InvestigationPersistenceError(
                    f"Refusing to persist to symlink directory: {self._investigations_dir}",
                    outcome=DurableCommitOutcome.NOT_COMMITTED,
                )
            if os.path.lexists(target_path) and os.path.islink(target_path):
                raise InvestigationPersistenceError(
                    f"Refusing to overwrite symlink target: {target_path}",
                    outcome=DurableCommitOutcome.NOT_COMMITTED,
                )

            os.makedirs(self._investigations_dir, mode=0o700, exist_ok=True)
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
            if hasattr(os, "O_NOFOLLOW"):
                flags |= os.O_NOFOLLOW

            # Serialized before the temp file exists: an encoding failure leaves nothing behind (NOT_COMMITTED).
            # Each large observation is serialized once and stored once (extractor.session_store); C encoder only
            # (json.dump() and indent= run the pure-Python encoder).
            text = self._persist_text()
            fd = os.open(tmp_path, flags, 0o600)
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    f.write(text)
                    f.flush()
                    # Apply and verify chmod 0600 - DO NOT SWALLOW
                    os.chmod(tmp_path, 0o600)
                    st = os.stat(tmp_path)
                    if (st.st_mode & 0o777) != 0o600:
                        raise InvestigationPersistenceError(
                            f"Permissions verification failed on {tmp_path}: mode {oct(st.st_mode & 0o777)} != 0600",
                            outcome=DurableCommitOutcome.NOT_COMMITTED,
                        )
                    os.fsync(f.fileno())
            except BaseException as pre_commit_err:
                try:
                    os.close(fd)
                except OSError:
                    pass
                if isinstance(pre_commit_err, InvestigationPersistenceError):
                    raise
                raise InvestigationPersistenceError(
                    f"Pre-commit operations failed for '{self.investigation_id}': {pre_commit_err}",
                    outcome=DurableCommitOutcome.NOT_COMMITTED,
                    cause=pre_commit_err,
                ) from pre_commit_err

            # 2. Durable Commit Point: Atomic rename
            try:
                os.replace(tmp_path, target_path)
            except Exception as replace_err:
                raise InvestigationPersistenceError(
                    f"Atomic replacement failed for {target_path}: {replace_err}",
                    outcome=DurableCommitOutcome.NOT_COMMITTED,
                    cause=replace_err,
                ) from replace_err

            # Once replaced, the state is committed on disk
            outcome = DurableCommitOutcome.COMMITTED

            # 3. Post-replacement parent directory fsync
            try:
                dir_flags = os.O_RDONLY
                if hasattr(os, "O_DIRECTORY"):
                    dir_flags |= os.O_DIRECTORY
                dir_fd = os.open(self._investigations_dir, dir_flags)
                try:
                    os.fsync(dir_fd)
                finally:
                    os.close(dir_fd)
            except Exception as dir_err:
                outcome = DurableCommitOutcome.COMMIT_UNKNOWN
                raise InvestigationPersistenceError(
                    f"Parent directory fsync failed after replacement: {dir_err}",
                    outcome=DurableCommitOutcome.COMMIT_UNKNOWN,
                    cause=dir_err,
                ) from dir_err

            return DurableCommitOutcome.COMMITTED
        except InvestigationPersistenceError:
            if "tmp_path" in locals() and os.path.exists(tmp_path):
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
            raise
        except Exception as e:
            if "tmp_path" in locals() and os.path.exists(tmp_path):
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
            raise InvestigationPersistenceError(
                f"Authoritative persistence failure for investigation '{self.investigation_id}': {e}",
                outcome=outcome,
                cause=e,
            ) from e
        finally:
            if hasattr(self, "perf_tracker"):
                self.perf_tracker.metrics.checkpoint_s += max(0.0, time.monotonic() - _t_cp0)

    def _record_timeline_event(self, event_type: str, details: Dict[str, Any]) -> None:
        """Appends an event to the chronological timeline."""
        entry = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "state": self.state,
            "event_type": event_type,
            "details": details,
        }
        self.timeline.append(entry)
        listener = self.timeline_listener
        if listener is not None:
            try:
                listener(self, entry)
            except Exception:  # noqa: BLE001 - an observer must never be able to affect a diagnosis
                pass

    def pause(self) -> None:
        """Pauses the investigation session."""
        self.is_paused = True
        self._record_timeline_event("SESSION_PAUSED", {})
        self._save_to_disk()

    def resume(self) -> None:
        """Resumes a paused investigation session."""
        self.is_paused = False
        self._record_timeline_event("SESSION_RESUMED", {})
        self._save_to_disk()

    def step(self) -> Dict[str, Any]:
        """Advances the investigation session by exactly one state transition or collection step.

        A caller-driven step (MCP / web step tools, tests) is a durable point: the session is saved after it so a
        restarted server can reload it.  ``run_to_completion`` advances through ``_advance`` instead and saves only at
        its own durable points (see there)."""
        res = self._advance()
        if res.get("status") not in ("PAUSED", "TERMINATED"):
            self._save_to_disk()
        return res

    def _advance(self) -> Dict[str, Any]:
        """One state transition without persisting (the caller decides when the session is durable)."""
        if self.is_paused:
            return {"status": "PAUSED", "state": self.state, "investigation_id": self.investigation_id}

        if self.state in TERMINAL_STATES:
            return {
                "status": "TERMINATED",
                "state": self.state,
                "investigation_id": self.investigation_id,
                "conclusion": asdict(self.conclusion) if self.conclusion else None,
            }

        # Dispatch based on current state
        res: Dict[str, Any] = {}
        if self.state == STATE_CREATED or self.state == STATE_CLASSIFYING:
            res = self._step_classify()
        elif self.state == STATE_ASSESSING:
            res = self._step_assess()
        elif self.state == STATE_PLANNING:
            res = self._step_plan()
        elif self.state == STATE_COLLECTING:
            res = self._step_collect_next()
        elif self.state == STATE_ANALYZING:
            res = self._step_analyze()
        elif self.state == STATE_VERIFYING:
            res = self._step_verify()
        elif self.state == STATE_NARROWING:
            res = self._step_narrow()
        else:
            res = {"status": "UNKNOWN_STATE", "state": self.state}
        return res

    def run_to_completion(self, max_steps: Optional[int] = None) -> DiagnosticConclusion:
        """Runs the investigation state machine iteratively until a terminal state is reached.

        ``max_steps``: an explicit number is a hard cap (the run ends INCONCLUSIVE / STEP_BUDGET_REACHED when it is
        hit).  None (the default) sizes the cap from the plan, so a plan is never cut short by a constant chosen
        when there were fewer baseline recipes.
        """
        steps_executed = 0

        def limit() -> int:
            if max_steps is not None:
                return int(max_steps)
            # Auto: the guard against a state machine that never terminates.  The plan grows with every registered
            # baseline recipe (recipe_plugins); allow its steps plus a margin for classify / assess / plan /
            # replan / conclude.
            planned = int(getattr(self.plan, "total_steps", 0) or 0) if self.plan is not None else 0
            return max(DEFAULT_MIN_STEP_CAP, planned + STEP_MARGIN_BEYOND_PLAN)

        # Durable points of a run: the plan (a crashed / restarted run reloads it and can be continued from the
        # collection phase) and the end (a completed diagnosis is fully on disk before its result is returned).
        # Nothing reads the investigation file between those points: the web progress stream and the MCP tools read
        # the in-memory session.  Saving after every collection step rewrote the whole, growing session each time
        # (tens of MB per save on a many-thread target; most of a diagnosis's CPU time).
        _is_remote_adapter = False
        try:
            _is_remote_adapter = bool(self.adapter is not None and self.adapter.is_remote())
        except Exception:  # noqa: BLE001
            _is_remote_adapter = False
        _last_checkpoint = time.monotonic()

        while self.state not in TERMINAL_STATES and steps_executed < limit():
            if self.is_paused:
                break
            if self.budget_tracker is not None and not self.budget_tracker.can_continue():
                self._halt_on_budget()
                break
            before = self.state
            self._advance()
            steps_executed += 1
            if before != STATE_COLLECTING and self.state == STATE_COLLECTING:
                self._save_to_disk()
                _last_checkpoint = time.monotonic()
            elif (
                _is_remote_adapter
                and self.state == STATE_COLLECTING
                and (time.monotonic() - _last_checkpoint) >= REMOTE_CHECKPOINT_INTERVAL_S
            ):
                try:
                    self._save_to_disk()
                except Exception:  # noqa: BLE001 - periodic checkpoint must not abort active collection
                    pass
                _last_checkpoint = time.monotonic()

        if self.state not in TERMINAL_STATES and steps_executed >= limit():
            self._synthesize_collected_evidence_before_stop()
            self.state = STATE_INCONCLUSIVE
            self._finalize_conclusion(
                stop_reason="STEP_BUDGET_REACHED",
                summary="Investigation reached maximum iteration budget without fully separating hypotheses.",
            )

        self._save_to_disk()
        return self.conclusion or self._finalize_conclusion("TERMINATED", "Session finished.")

    # -------------------------------------------------------------------------
    # State Transition Steps
    # -------------------------------------------------------------------------

    def _step_classify(self) -> Dict[str, Any]:
        self.state = STATE_CLASSIFYING
        self.classification_result = self.classifier.classify(self.raw_problem_statement, self.symptom_fields)
        if self.target_expressions:
            for exp in self.target_expressions:
                if exp not in self.classification_result.extracted_entities.setdefault("variables", []):
                    self.classification_result.extracted_entities["variables"].append(exp)
                if exp not in self.classification_result.extracted_entities.setdefault("pointers", []):
                    self.classification_result.extracted_entities["pointers"].append(exp)
        # Generate initial competing hypotheses bound to session ledger and target identity
        self.competing_hypotheses = CompetingHypothesisManager.generate_competing_hypotheses_for_symptom(
            self.classification_result.primary_category,
            {
                "pid": self.pid,
                "target_pid": self.pid,
                "investigation_id": self.investigation_id,
                "ledger": self.ledger,
                "entities": self.classification_result.extracted_entities,
            },
        )
        self._record_timeline_event("PROBLEM_CLASSIFIED", {
            "primary_category": self.classification_result.primary_category,
            "confidence": self.classification_result.confidence,
            "is_vague": self.classification_result.is_vague,
            "symptom_class": self.classification_result.symptom_class,
            "understood": self.classification_result.understood,
            "confidence_level": self.classification_result.confidence_level,
            "extracted_entities": self.classification_result.extracted_entities,
            "competing_hypotheses_count": len(self.competing_hypotheses),
        })
        self.state = STATE_ASSESSING
        return {"action": "CLASSIFY", "state": self.state, "primary_category": self.classification_result.primary_category}

    def _step_assess(self) -> Dict[str, Any]:
        snap_ctx = self.adapter.snapshot_scope(self.pid, domains={"basic", "maps", "threads"}) if (self.pid and hasattr(self.adapter, "snapshot_scope")) else contextlib.nullcontext()
        with snap_ctx:
            self.target_assessment = self.assessor.assess(
                pid=self.pid,
                companion_elf=self.companion_elf,
                adapter=self.adapter,
            )
            if self.target_assessment and getattr(self.target_assessment, "process_identity", None):
                self._session_target_identity = {
                    "pid": self.pid,
                    "process_identity": self.target_assessment.process_identity,
                    "executable_identity": self.target_assessment.executable_identity,
                    "build_id": self.target_assessment.build_id,
                }
        self._record_timeline_event("TARGET_ASSESSED", {
            "accessible": self.target_assessment.accessible,
            "thread_count": self.target_assessment.thread_count,
            "dwarf_available": self.target_assessment.dwarf_available,
            "memory_readable": self.target_assessment.memory_readable,
            "limitations": self.target_assessment.limitations,
        })
        if not self.target_assessment.prerequisites_met and self.pid is not None:
            self.state = STATE_BLOCKED
            self._finalize_conclusion(
                stop_reason="TARGET_INACCESSIBLE",
                summary=f"Target PID {self.pid} is inaccessible or memory is unreadable: {'; '.join(self.target_assessment.limitations)}",
            )
            return {"action": "ASSESS", "state": self.state, "status": "BLOCKED"}

        if self.target_assessment and self.target_assessment.allocator_inspector:
            self.allocator_inspector = self.target_assessment.allocator_inspector

        # Select first-class diagnostic methodology
        self.methodology = MethodologySelector.select_methodology(
            category=self.classification_result.primary_category if self.classification_result else "UNKNOWN",
            problem_statement=self.raw_problem_statement,
            target_capabilities=self.target_assessment.capabilities if self.target_assessment else [],
            context={"pid": self.pid, "companion_elf": self.companion_elf},
        )

        self.state = STATE_PLANNING
        return {"action": "ASSESS", "state": self.state, "capabilities": self.target_assessment.capabilities}

    def _step_plan(self) -> Dict[str, Any]:
        _t_plan0 = time.monotonic()
        if not self.classification_result or not self.target_assessment:
            self.state = STATE_FAILED
            return {"action": "PLAN", "state": self.state, "error": "Missing prerequisites for planning"}

        try:
            if self.target_recipe:
                r_meta = self.recipe_registry.get_recipe(self.target_recipe)
                if r_meta:
                    primary_step = InvestigationStep(
                        step_id=f"step_{r_meta.recipe_id.lower()}_01",
                        recipe_id=r_meta.recipe_id,
                        recipe_name=r_meta.name,
                        category=r_meta.problem_category,
                        domain=r_meta.domain,
                        rationale=f"Targeted execution of diagnostic recipe {r_meta.name}",
                        priority=1,
                        cost_score=0.9,
                        safety_score=1.0,
                        expected_info_gain=0.9,
                        multi_factor_score=0.95,
                    )
                    self.plan = InvestigationPlan(
                        steps=[primary_step],
                        total_steps=1,
                        current_step_index=0,
                        plan_rationale=f"Targeted execution of diagnostic recipe {r_meta.recipe_id}",
                    )

            if not self.plan:
                self.plan = self.planner.create_plan(
                    classification=self.classification_result,
                    target_assessment=self.target_assessment,
                )

            # Incorporate Expert Overrides into plan (Case P)
            if self.expert_overrides:
                for ov in reversed(self.expert_overrides):
                    ov_vars = getattr(ov, "related_variables", []) or ([getattr(ov, "variable_expression")] if getattr(ov, "variable_expression", None) else [])
                    ov_recipe = "RECIPE_INCONSISTENT_RELATED_VARIABLES" if len(ov_vars) >= 2 else "RECIPE_UNEXPECTED_VARIABLE_CHANGES"
                    r_meta = self.recipe_registry.get_recipe(ov_recipe)
                    if r_meta:
                        override_step = InvestigationStep(
                            step_id=f"step_expert_{len(self.plan.steps)+1:02d}",
                            recipe_id=ov_recipe,
                            recipe_name=f"[Expert Override] {r_meta.name}",
                            category=getattr(ov, "problem_category", None) or r_meta.problem_category,
                            domain=r_meta.domain,
                            rationale=f"Expert override prioritization: targeting {ov_vars}",
                            priority=1,
                            cost_score=0.95,
                            safety_score=1.0,
                            expected_info_gain=0.85,
                            multi_factor_score=0.80,
                        )
                        self.plan.steps.insert(0, override_step)
                self.plan.total_steps = len(self.plan.steps)

            # Incorporate validated runtime focus_selection into planning priority
            # (prioritizes matching domain recipes while preserving essential baseline & cross-domain checks;
            # user selection itself is NOT diagnostic evidence and never inflates confidence).
            if self.focus_selection and self.plan:
                _sel_bufs = list(self.focus_selection.get("buffers") or [])
                _sel_thrs = list(self.focus_selection.get("threads") or [])
                _want_rids: List[str] = []
                if _sel_bufs:
                    _want_rids.extend([
                        "RECIPE_INCONSISTENT_RELATED_VARIABLES" if len(_sel_bufs) >= 2 else "RECIPE_UNEXPECTED_VARIABLE_CHANGES",
                        "RECIPE_MEMORY_LEAK_OR_GROWTH",
                        "RECIPE_HEAP_CORRUPTION",
                    ])
                if _sel_thrs:
                    _want_rids.extend([
                        "RECIPE_THREAD_DEADLOCK",
                        "RECIPE_LOCK_CONTENTION",
                        "RECIPE_THREAD_STALL",
                    ])
                _existing_by_rid = {s.recipe_id: s for s in self.plan.steps}
                _prioritized: List[str] = []
                _insert_pos = 0
                for _rid in _want_rids:
                    if _rid in _prioritized:
                        continue
                    if _rid in _existing_by_rid:
                        _st = _existing_by_rid[_rid]
                        self.plan.steps.remove(_st)
                        _st.priority = 1
                        _st.rationale = f"[Focus] {_st.rationale}"
                        self.plan.steps.insert(_insert_pos, _st)
                        _insert_pos += 1
                        _prioritized.append(_rid)
                    else:
                        _rm = self.recipe_registry.get_recipe(_rid)
                        if _rm is not None:
                            _fst = InvestigationStep(
                                step_id=f"step_focus_{len(self.plan.steps)+1:02d}",
                                recipe_id=_rm.recipe_id,
                                recipe_name=f"[Focus] {_rm.name}",
                                category=_rm.problem_category,
                                domain=_rm.domain,
                                rationale=f"User focus selection prioritization ({self.focus_selection.get('mode')})",
                                priority=1,
                                cost_score=0.9,
                                safety_score=1.0,
                                expected_info_gain=0.85,
                                multi_factor_score=0.85,
                            )
                            self.plan.steps.insert(_insert_pos, _fst)
                            _insert_pos += 1
                            _prioritized.append(_rid)
                self.plan.total_steps = len(self.plan.steps)
                if self.focus_application is not None:
                    self.focus_application["prioritized_recipes"] = list(_prioritized)
                    _planned_fc = [f"FOCUS_BUFFER:{b.get('expression')}" for b in _sel_bufs if b.get("expression")] + [
                        f"FOCUS_THREAD:{t.get('tid')}" for t in _sel_thrs if t.get("tid") is not None
                    ]
                    self.focus_application["planned_focused_checks"] = _planned_fc
                    self.focus_application["status"] = "planned" if (_planned_fc or _prioritized) else "unavailable"

            self._mark_and_order_default_checks()
            self._record_timeline_event("PLAN_GENERATED", {
                "total_steps": self.plan.total_steps,
                "rationale": self.plan.plan_rationale,
                "has_expert_overrides": bool(self.expert_overrides),
                "has_focus_selection": bool(self.focus_selection),
                "focus_digest": (self.focus_selection or {}).get("selection_digest"),
            })
            self.state = STATE_COLLECTING
            return {"action": "PLAN", "state": self.state, "plan": self.plan.to_dict()}
        finally:
            if hasattr(self, "perf_tracker"):
                self.perf_tracker.metrics.plan_generation_s += max(0.0, time.monotonic() - _t_plan0)
                if self.plan:
                    self.perf_tracker.metrics.recipes_planned_count = len(self.plan.steps)

    # ---- time budget of the default checks (roadmap decision 6.1-2; extractor.check_budget) ----
    def _symptom_categories(self) -> List[str]:
        """The problem categories a specific symptom asks about (none for a vague / general health check)."""
        cls = self.classification_result
        if cls is None or cls.is_vague or not getattr(cls, "understood", True):
            return []
        return [str(c) for c, _w in (cls.candidate_categories or [])]

    def _recipe_cost_s(self, recipe_id: str, collected: Any = None) -> float:
        """Declared cost on this target; ``collected``: shared collections already paid (None: all of them)."""
        from .check_budget import SHARED_COSTS, declared_cost_s
        r = self.recipe_registry.get_recipe(recipe_id)
        threads = int(getattr(self.target_assessment, "thread_count", 0) or 0)
        return declared_cost_s(r, threads, SHARED_COSTS if collected is None else collected) if r else 0.0

    def _mark_and_order_default_checks(self) -> None:
        """Mark the plan's default checks (baseline recipes the symptom did not ask for) and order them: the steps
        the symptom asked for keep their order and run first; default checks follow, cheapest expected cost first,
        so the time budget leaves out the costliest ones."""
        from .check_budget import is_default_check
        if not self.plan:
            return
        cats = self._symptom_categories()
        for s in self.plan.steps:
            r = self.recipe_registry.get_recipe(s.recipe_id)
            rcats = list(dict.fromkeys([r.problem_category] + list(r.applicable_problem_categories or []))) if r else []
            s.default_check = is_default_check(s.recipe_id, BASELINE_RECIPE_IDS, cats, rcats, self.target_recipe)
        requested = [s for s in self.plan.steps if not s.default_check]
        default = sorted((s for s in self.plan.steps if s.default_check),
                         key=lambda s: self._recipe_cost_s(s.recipe_id))
        self.plan.steps = requested + default
        for i, s in enumerate(self.plan.steps, 1):
            s.priority = i

    def _default_check_spending(self) -> Tuple[float, float, Set[str]]:
        """(seconds spent by the default checks run so far, the run's cost correction, shared collections paid)."""
        from .check_budget import correction
        steps = {s.recipe_id: s for s in (self.plan.steps if self.plan else []) if s.default_check}
        spent = 0.0
        pairs = []
        collected: Set[str] = set()
        for c in self.checks:
            r = self.recipe_registry.get_recipe(c.recipe_id)
            if r is not None and getattr(r, "shared_cost", ""):
                collected.add(r.shared_cost)
            st = steps.get(c.recipe_id)
            if st is None or not isinstance(c.duration_seconds, (int, float)):
                continue
            spent += float(c.duration_seconds)
            est = (st.budget or {}).get("expected_cost_s")
            pairs.append((est, float(c.duration_seconds)))
        return spent, correction(pairs), collected

    def _time_budget_decision(self, step: InvestigationStep) -> str:
        """Decide a default check against the time budget: "run", "skip" (SKIPPED with the structured reason) or
        "defer" (once: it is over the per-check limit only because of a shared collection no check has paid yet; a
        later step may pay it, so it is decided again at the end of the plan)."""
        from .check_budget import LIMIT_PER_CHECK, NOT_RUN_TIME_BUDGET
        budget = self.default_check_budget
        spent, corr, collected = self._default_check_spending()
        expected = round(self._recipe_cost_s(step.recipe_id, collected) * corr, 4)
        limit = budget.decide(expected, spent)
        deferred = bool((step.budget or {}).get("deferred"))
        step.budget = {"expected_cost_s": expected, "spent_s": round(spent, 4), "correction": round(corr, 3),
                       **budget.to_dict(), "limit": limit, "deferred": deferred}
        if limit is None:
            return "run"
        r = self.recipe_registry.get_recipe(step.recipe_id)
        shared = getattr(r, "shared_cost", "") if r is not None else ""
        if limit == LIMIT_PER_CHECK and shared and shared not in collected and not deferred:
            step.budget["deferred"] = True
            return "defer"
        step.status = "SKIPPED"
        step.not_run_reason = NOT_RUN_TIME_BUDGET
        self._record_timeline_event("CHECK_NOT_RUN_TIME_BUDGET", {"step_id": step.step_id, "recipe_id": step.recipe_id,
                                                                   **step.budget})
        return "skip"

    # ---- expensive optional follow-ups: expected outcomes and stop condition (extractor.followup_value) ----
    def _followup_cost_s(self, recipe_id: str) -> float:
        """Expected seconds of a follow-up run now: declared cost (shared collections not yet paid included) x the
        run's measured correction (the same estimate as the default-check time budget)."""
        _spent, corr, collected = self._default_check_spending()
        return round(self._recipe_cost_s(recipe_id, collected) * corr, 4)

    def _followup_context(self) -> Dict[str, Any]:
        """What an expected-outcome table needs: the open competing causes, the signals observed so far, the signals
        and direct-evidence categories of the pending required checks, the categories already decided directly."""
        from .cause_predictions import OUTCOME_REFUTED, evaluate_causes, observe_signals
        from .recipe_metadata import EVIDENCE_DIRECT, proof_of
        observed = observe_signals(self.collected_evidence)
        outcomes = evaluate_causes([(c.hypothesis_id, c.domain) for c in self.competing_hypotheses],
                                   self.collected_evidence, observed=observed)
        open_causes = [cid for cid, o in outcomes.items() if o["outcome"] != OUTCOME_REFUTED]
        idx = self.plan.current_step_index if self.plan else 0
        pending = [s for s in (self.plan.steps[idx + 1:] if self.plan else [])
                   if s.status == "PENDING" and not s.optional_followup]
        pending_signals: Set[str] = set()
        pending_direct: Set[str] = set()
        for s in pending:
            pr = proof_of(s.recipe_id)
            if pr is None:
                continue
            pending_signals.update(pr.observes)
            if pr.evidence == EVIDENCE_DIRECT:
                pending_direct.update(pr.supports)
        decided: Set[str] = set()
        for c in self.checks:
            pr = proof_of(c.recipe_id)
            if pr is not None and pr.evidence == EVIDENCE_DIRECT and c.status in (CheckStatus.PASS, CheckStatus.FAIL):
                decided.update(pr.supports)
        return {"open_causes": open_causes, "observed": set(observed), "pending_signals": pending_signals,
                "pending_direct": pending_direct, "decided": decided}

    def _evaluate_followup(self, recipe_id: str, after_recipe: str,
                           ctx: Optional[Dict[str, Any]] = None) -> Optional[Dict[str, Any]]:
        """None for a cheap follow-up (fixed order, nothing decided); for an expensive one its expected-outcome table,
        gain and decision, recorded in ``followup_decisions``."""
        from .followup_value import evaluate_followup, is_expensive
        cost = self._followup_cost_s(recipe_id)
        if not is_expensive(cost):
            return None
        ctx = ctx or self._followup_context()
        ev = evaluate_followup(recipe_id, cost, ctx["open_causes"], ctx["observed"], ctx["pending_signals"],
                               ctx["decided"], ctx["pending_direct"])
        ev["after_recipe"] = after_recipe
        self.followup_decisions.append(ev)
        self._record_timeline_event("FOLLOWUP_EVALUATED", {k: ev[k] for k in ("recipe_id", "decision", "gain",
                                                                              "expected_cost_s", "after_recipe")})
        return ev

    def _has_confirmed_fault_for_symptom(self) -> bool:
        """True if the primary symptom hypothesis has been confirmed with high confidence (>= 0.85)."""
        cls = self.classification_result
        if cls is not None and (cls.is_vague or not getattr(cls, "understood", True)):
            return any(
                getattr(c, "status", None) == CheckStatus.FAIL and
                bool(getattr(c, "decision_criteria", {}).get("confirmed_fault", False) or
                     (isinstance(c.actual_observations, dict) and c.actual_observations.get("cycle_detected")))
                for c in self.checks
            )
        cats = set(self._symptom_categories())
        if not cats:
            return False
        for c in self.checks:
            r = self.recipe_registry.get_recipe(c.recipe_id)
            rcat = r.problem_category if r else ""
            if rcat in cats and getattr(c, "status", None) == CheckStatus.FAIL:
                return True
        return False

    def _inventory_reusable_evidence(self, recipe: Any) -> Tuple[Optional[Dict[str, Any]], List[RuntimeEvidenceRecord]]:
        """Phase 3: Evidence Inventory First. Inventories already-collected records in session/ledger.
        Reuses if valid, fresh (< 5.0s), matching target identity, and uncontradicted."""
        if not self.pid or self.pid <= 0:
            return None, []
        r_id = getattr(recipe, "recipe_id", str(recipe))
        if any(k in r_id for k in ("GROWTH", "TREND", "SERIES", "TEMPORAL")):
            return None, []
        
        collected = getattr(self, "collected_evidence_records", None) or ()
        matching = [
            r for r in collected
            if getattr(r, "target_pid", None) == self.pid
            and getattr(r, "collection_method", "") == r_id
            and getattr(r, "collection_status", "") == "SUCCESS"
        ]
        if not matching:
            return None, []

        latest_rec = matching[-1]
        rec_dur = getattr(latest_rec, "raw_details", {}).get("timestamp", 0.0) if isinstance(latest_rec.raw_details, dict) else 0.0
        if rec_dur > 0 and (time.time() - rec_dur) > 5.0:
            return None, []

        # Validate target identity before reusing cached evidence (allow recent verified identity up to 2.0s)
        if hasattr(self.adapter, "verify_pinned_identity"):
            ok, _ = self.adapter.verify_pinned_identity(self.pid, _allow_recent_sec=2.0)
            if not ok:
                self._session_target_identity = None
                return None, []

        raw_obs = getattr(latest_rec, "raw_observation", None)
        if isinstance(raw_obs, dict) and raw_obs:
            return dict(raw_obs), [latest_rec]
        return None, []

    def adaptive_stop_record(self) -> Optional[Dict[str, Any]]:
        """Why the loop stopped adding follow-ups: the expensive follow-ups left out (last decision per check, only
        checks that never ran), with gain, cost and expected-outcome table (followup_value.stop_record)."""
        from .followup_value import DECISION_RUN, stop_record
        ran = {c.recipe_id for c in self.checks}
        last: Dict[str, Dict[str, Any]] = {}
        for d in self.followup_decisions:
            last[str(d.get("recipe_id"))] = d
        return stop_record([d for rid, d in last.items() if rid not in ran and d.get("decision") != DECISION_RUN])

    def _select_followup(self, after_recipe: str, select: Callable[[Set[str]], Tuple[Optional[str], Any, str]],
                         plan_ids: Set[str]) -> Tuple[Optional[str], Any, str, List[Dict[str, Any]], Set[str]]:
        """Run the discriminating selector, deciding the expensive new follow-ups it proposes by expected outcome.

        ``select(excluded)`` is the selector over the candidate recipes minus ``excluded``.  A pick that is already in
        the plan (a required check moved forward) or a cheap new follow-up is returned as the selector made it.  An
        expensive new pick is decided with every other expensive new candidate: the one with most gain per expected
        second runs; those that cannot change the causes or the verdict, or whose gain is below their cost, are left
        out and the selector is asked again without them.  Returns (pick, log, rationale, evaluations, left out)."""
        _t_replan0 = time.monotonic()
        try:
            from .followup_value import choose
            excluded: Set[str] = set()
            evaluations: List[Dict[str, Any]] = []
            ctx: Optional[Dict[str, Any]] = None
            while True:
                sel_rid, sel_log, sel_why = select(excluded)
                if not sel_rid or sel_rid in plan_ids:
                    return sel_rid, sel_log, sel_why, evaluations, excluded
                ctx = ctx or self._followup_context()
                first = self._evaluate_followup(sel_rid, after_recipe, ctx)
                if first is None:
                    return sel_rid, sel_log, sel_why, evaluations, excluded
                evs = [first]
                for entry in sel_log or []:
                    rid = entry.get("recipe_id")
                    if entry.get("eligible") and rid not in plan_ids and rid != sel_rid and rid not in excluded:
                        e = self._evaluate_followup(rid, after_recipe, ctx)
                        if e is not None:
                            evs.append(e)
                evaluations += evs
                best = choose(evs)
                if best is not None:
                    why = (f"Expected outcomes: {best['recipe_id']} separates {best['separates']} "
                           f"(gain {best['gain']}, {best['expected_cost_s']} s): " + "; ".join(best["outcome_lines"]))
                    return best["recipe_id"], sel_log, why, evaluations, excluded
                excluded.update(e["recipe_id"] for e in evs)
        finally:
            if hasattr(self, "perf_tracker"):
                self.perf_tracker.metrics.replanning_s += max(0.0, time.monotonic() - _t_replan0)
                self.perf_tracker.record_replan()

    def _step_start_collection(self) -> Dict[str, Any]:
        return self._step_collect_next()

    def _record_authoritative_evidence_in_ledger(
        self,
        ev_id: str,
        recipe_id: str,
        observation_text: str,
        prov_class: str,
        enriched_ev: Dict[str, Any],
    ) -> str:
        """Records an authoritative or unverified EvidenceRecord into self.ledger via canonical EvidenceAdapter."""
        _t_norm0 = time.monotonic()
        payload_size = 0
        try:
            payload_size = len(json.dumps(enriched_ev, default=str).encode("utf-8", "replace"))
        except Exception:
            pass
        try:
            eff_pid = int(self.pid) if (self.pid is not None and self.pid > 0) else None
            t_ident: Dict[str, Any] = {}
            if eff_pid:
                t_ident["pid"] = eff_pid

            # Single target identity lookup if not already in target_assessment
            cached_ident: Optional[Dict[str, Any]] = None
            if eff_pid and not (getattr(self.target_assessment, "process_identity", None) and getattr(self.target_assessment, "executable_identity", None) and (getattr(self.target_assessment, "build_id", None) or getattr(self.target_assessment, "build_id_check", None) is not None)):
                if getattr(self, "_session_target_identity", None) is not None and self._session_target_identity.get("pid") == eff_pid:
                    cached_ident = self._session_target_identity
                else:
                    try:
                        cached_ident = self.adapter.get_process_identity(eff_pid)
                        if isinstance(cached_ident, dict) and cached_ident.get("pid") == eff_pid:
                            self._session_target_identity = cached_ident
                    except Exception:
                        cached_ident = None

            ev_ti = enriched_ev.get("target_identity") if isinstance(enriched_ev.get("target_identity"), dict) else {}
            is_tx_scoped_ti = bool(ev_ti.get("schema_version") or "live_build_id" in ev_ti)

            # Prefer transaction-scoped identity when available; never substitute companion ELF for live identity
            proc_id = (
                ev_ti.get("process_identity")
                or (None if is_tx_scoped_ti else getattr(self.target_assessment, "process_identity", None))
                or enriched_ev.get("process_identity")
                or (cached_ident.get("process_identity") if cached_ident else None)
            )
            if proc_id:
                t_ident["process_identity"] = proc_id

            exe_id = (
                ev_ti.get("executable_identity")
                or (None if is_tx_scoped_ti else getattr(self.target_assessment, "executable_identity", None))
                or enriched_ev.get("executable_identity")
                or (None if is_tx_scoped_ti else self.companion_elf)
                or (cached_ident.get("executable_identity") if cached_ident else None)
            )
            if exe_id:
                t_ident["executable_identity"] = exe_id

            if is_tx_scoped_ti:
                # Preserve canonical identity fields without semantic loss or companion-for-live substitution
                for _ck in (
                    "schema_version",
                    "host_identity",
                    "boot_id",
                    "process_start_time",
                    "executable_path",
                    "live_build_id",
                    "companion_build_id",
                    "selection_build_id",
                    "capture_epoch",
                ):
                    if _ck in ev_ti:
                        t_ident[_ck] = ev_ti[_ck]
                if ev_ti.get("live_build_id"):
                    t_ident["build_id"] = ev_ti["live_build_id"]
            else:
                bid = (
                    ev_ti.get("live_build_id")
                    or ev_ti.get("build_id")
                    or getattr(self.target_assessment, "build_id", None)
                    or enriched_ev.get("build_id")
                    or (cached_ident.get("build_id") if cached_ident else None)
                )
                if bid:
                    t_ident["build_id"] = bid

            # Strict trust boundary:
            # LiveCaptureReceipt must originate authentically from trusted capture backend.
            # Never manufacture receipts in this recording method.
            rcpt_raw = (
                enriched_ev.get("live_capture_receipt")
                or (enriched_ev.get("provenance") or {}).get("live_capture_receipt")
            )
            if prov_class == "LIVE_RUNTIME_CAPTURE":
                if rcpt_raw is None:
                    # Missing receipt: fail-closed downgrade to untrusted
                    prov_class = PROVENANCE_CLASS_IMPORTED_UNVERIFIED
                else:
                    from .capture_backend import LiveCaptureReceipt
                    try:
                        rcpt_obj = rcpt_raw if isinstance(rcpt_raw, LiveCaptureReceipt) else LiveCaptureReceipt.from_dict(rcpt_raw)
                        # Reject if target identity is incomplete
                        if eff_pid is None or not t_ident.get("process_identity") or not t_ident.get("executable_identity"):
                            prov_class = PROVENANCE_CLASS_IMPORTED_UNVERIFIED
                            rcpt_raw = None
                        else:
                            ok, reason = rcpt_obj.verify(
                                expected_session_id=self.ledger.session_id,
                                expected_pid=eff_pid,
                                expected_process_identity=t_ident.get("process_identity"),
                                expected_executable_identity=t_ident.get("executable_identity"),
                                expected_build_id=t_ident.get("build_id"),
                                require_production_authority=True,
                            )
                            if not ok:
                                prov_class = PROVENANCE_CLASS_IMPORTED_UNVERIFIED
                                rcpt_raw = None
                    except Exception:
                        prov_class = PROVENANCE_CLASS_IMPORTED_UNVERIFIED
                        rcpt_raw = None

            tool_result = dict(enriched_ev)
            tool_result["evidence_id"] = ev_id
            if "finding" not in tool_result or not tool_result["finding"]:
                tool_result["finding"] = observation_text
            tool_result["recipe_id"] = recipe_id
            tool_result["provenance_class"] = prov_class
            if rcpt_raw is not None and prov_class == "LIVE_RUNTIME_CAPTURE":
                tool_result["live_capture_receipt"] = rcpt_raw.to_dict() if hasattr(rcpt_raw, "to_dict") else rcpt_raw
            else:
                tool_result.pop("live_capture_receipt", None)
                if "provenance" in tool_result and isinstance(tool_result["provenance"], dict):
                    tool_result["provenance"].pop("live_capture_receipt", None)

            # Preserve nature: Never turn an inference or hypothesis into an observation fact
            eff_nature = enriched_ev.get("nature")
            if not eff_nature:
                fc = str(enriched_ev.get("finding_classification") or "").upper()
                if fc in ("INFERENCE", "DERIVED") or enriched_ev.get("is_inference"):
                    eff_nature = NATURE_INFERENCE
                elif fc in ("HYPOTHESIS", "SPECULATION") or enriched_ev.get("is_hypothesis"):
                    eff_nature = NATURE_HYPOTHESIS
                else:
                    eff_nature = NATURE_OBSERVATION

            # Canonical adaptation through EvidenceAdapter
            eff_epoch = getattr(rcpt_obj, "capture_epoch", None) if rcpt_raw else (getattr(self.adapter, "capture_epoch", None) or (getattr(self.plan, "current_step_index", 0) if self.plan else 0))
            rec_obj = self.evidence_adapter.adapt_generic_tool_output(
                tool_name=recipe_id,
                tool_result=tool_result,
                evidence_type=EVIDENCE_TYPE_DIAGNOSTIC,
                nature=eff_nature,
                target_identity=t_ident,
                session_id=self.ledger.session_id,
                ledger=self.ledger,
                epoch=eff_epoch,
                evidence_id=ev_id,
                observation=observation_text,
            )

            # Canonical registration into EvidenceLedger via EvidenceAdapter (fail-closed, no private collection mutation)
            if hasattr(self.ledger, "has") and self.ledger.has(ev_id):
                dup = self.ledger.get_record(ev_id) if hasattr(self.ledger, "get_record") else None
                return f"DUPLICATE: {dup.evidence_id if dup else ev_id}"

            added = self.evidence_adapter.record_into_ledger(rec_obj, self.ledger, raise_on_error=True)
            if not added:
                sem_dig = (rec_obj.details or {}).get("semantic_digest")
                dup = self.ledger.find_by_semantic_digest(sem_dig) if sem_dig else None
                if dup is None and self.ledger.has(ev_id):
                    dup = self.ledger.get_record(ev_id)
                if dup is not None:
                    return f"DUPLICATE: {dup.evidence_id}"
                return "FAILED: Record was not admitted by ledger"

            rec_in_ledger = self.ledger.get_record(ev_id) if hasattr(self.ledger, "get_record") else None
            if rec_in_ledger and getattr(rec_in_ledger, "admission_state", None) == EvidenceAdmissionState.QUARANTINED:
                return f"QUARANTINED: {rec_in_ledger.admission_reason or 'Record quarantined due to dangling lineage or unverified provenance'}"

            res_status = "RECORDED"
            if prov_class in ("LIVE_RUNTIME_CAPTURE", "CONTROLLED_RUNTIME_REPRODUCTION") and hasattr(self.ledger, "accept_record"):
                self.ledger.accept_record(ev_id)
                res_status = "ACCEPTED"
            if hasattr(self, "perf_tracker"):
                _norm_dur = max(0.0, time.monotonic() - _t_norm0)
                self.perf_tracker.record_evidence_normalization(recipe_id, _norm_dur, payload_size)
            return res_status
        except Exception as le:
            if hasattr(self, "perf_tracker"):
                _norm_dur = max(0.0, time.monotonic() - _t_norm0)
                self.perf_tracker.record_evidence_normalization(recipe_id, _norm_dur, 0)
            return f"FAILED: {type(le).__name__}: {le}"

    def _synthesize_collected_evidence_before_stop(self) -> None:
        """Synthesizes hypotheses (_step_analyze) and runs in-memory verification (_step_verify) over all evidence
        already collected so far, without touching the target.  Guarantees that collected data is always diagnosed
        even when the session stops early due to budget or step limits."""
        if not self.collected_evidence:
            return
        saved_state = self.state
        try:
            if not self.active_hypotheses:
                self._step_analyze()
            if any(isinstance(e, dict) and e.get("status") == "SUPPORTED" for e in self.collected_evidence):
                for hyp in list(self.active_hypotheses):
                    if not hyp.verification_execution_results:
                        self._execute_verification_for_hypothesis(hyp)
                self._bind_competing_candidates()
        except Exception as exc:  # noqa: BLE001
            self._record_timeline_event("ANALYZE_AFTER_BUDGET_FAILED", {"error": f"{type(exc).__name__}: {exc}"})
        finally:
            self.state = saved_state

    def evaluate_precollected_steps(self) -> int:
        """Evaluates all pending or time-budget-skipped plan steps whose required observations were ALREADY
        collected/co-sampled in memory, performing zero new target I/O."""
        if not self.plan:
            return 0
        already_exec = {c.recipe_id for c in self.checks if c.status not in (CheckStatus.NOT_EXECUTED, CheckStatus.SKIPPED)}
        evaluated = 0
        saved_bt = self.budget_tracker
        saved_dcb = self.default_check_budget
        try:
            # Temporarily detach budget_tracker and default_check_budget so in-memory evaluation of already-collected data is never blocked
            self.budget_tracker = None
            self.evidence_provider.budget_tracker = None
            self.default_check_budget = DefaultCheckBudget.resolve(total_s=0, per_check_s=0)
            for idx, step in enumerate(list(self.plan.steps)):
                if step.recipe_id in already_exec:
                    continue
                recipe = self.recipe_registry.get_recipe(step.recipe_id)
                if not recipe:
                    continue
                if not self.evidence_provider.has_precollected_data(recipe, self.pid, self.companion_elf):
                    continue
                step.status = "PENDING"
                step.not_run_reason = None
                self.plan.current_step_index = idx
                self.state = STATE_COLLECTING
                self._step_collect_next()
                already_exec.add(step.recipe_id)
                evaluated += 1
        finally:
            self.budget_tracker = saved_bt
            self.evidence_provider.budget_tracker = saved_bt
            self.default_check_budget = saved_dcb
        return evaluated

    def continue_investigation(
        self,
        *,
        collected_only: bool = False,
        additional_wall_clock_s: float = 120.0,
        additional_bytes: int = 64 * 1024 * 1024,
        additional_samples: int = 200,
        disable_default_check_budget: bool = True,
        max_steps: Optional[int] = None,
    ) -> DiagnosticConclusion:
        """Continues diagnosing a session that previously stopped due to budget exhaustion, step limits,
        default-check time budget, or user pause, reusing 100% of already-collected observations.

        * ``collected_only=True``: diagnoses all remaining recipes that have pre-collected/co-sampled data
          purely from memory/disk without performing any new target reads, then runs analyze -> verify -> narrow.
        * ``collected_only=False``: expands observation budgets, re-opens any steps skipped by time_budget,
          evaluates pre-collected steps first, and runs remaining steps against the target to completion.
        """
        self.is_paused = False
        self.conclusion = None
        if getattr(self, "focus_selection", None) is not None:
            self._reconcile_focus_ledger_on_resume(new_focus_epoch=False)
        if disable_default_check_budget:
            self.default_check_budget = DefaultCheckBudget.resolve(total_s=0, per_check_s=0)
        if self.plan:
            already_exec = {c.recipe_id for c in self.checks if c.status not in (CheckStatus.NOT_EXECUTED, CheckStatus.SKIPPED)}
            self.checks = [c for c in self.checks if c.status not in (CheckStatus.NOT_EXECUTED, CheckStatus.SKIPPED)]
            for s in self.plan.steps:
                if s.recipe_id not in already_exec and (s.status in ("SKIPPED", "NOT_EXECUTED", "RUNNING") or s.not_run_reason):
                    s.status = "PENDING"
                    s.not_run_reason = None
            first_pending = next((i for i, s in enumerate(self.plan.steps) if s.status == "PENDING" and s.recipe_id not in already_exec), len(self.plan.steps))
            self.plan.current_step_index = first_pending

        # 1. Always evaluate any pending steps whose observations are already pre-collected in memory
        self.evaluate_precollected_steps()

        if collected_only:
            self._step_analyze()
            self._step_verify()
            self._step_narrow()
            self._save_to_disk()
            return self.conclusion

        # 2. Expand budget tracker limits for live continuation (use live elapsed_ms, reset transient failure counters)
        self._consecutive_remote_failures = 0
        if self.budget_tracker is not None:
            lim = self.budget_tracker.limits
            met = self.budget_tracker.metrics
            cur_elapsed_ms = max(
                float(self.budget_tracker.elapsed_ms),
                float(getattr(met, "wall_clock_elapsed_ms", 0.0) or 0.0),
            )
            lim.max_wall_clock_ms = max(
                float(lim.max_wall_clock_ms),
                cur_elapsed_ms + float(additional_wall_clock_s) * 1000.0,
            )
            lim.max_bytes_read = max(int(lim.max_bytes_read), int(met.bytes_read) + int(additional_bytes))
            lim.max_samples = max(int(lim.max_samples), int(met.samples_collected) + int(additional_samples))
            lim.max_total_read_failures = max(
                int(lim.max_total_read_failures),
                int(getattr(met, "total_read_failures", 0) or 0) + 10,
            )
            if lim.max_target_cpu_ms is not None:
                cur_cpu_ms = float(getattr(met, "target_cpu_ms", 0.0) or 0.0)
                lim.max_target_cpu_ms = max(
                    float(lim.max_target_cpu_ms),
                    cur_cpu_ms + float(additional_wall_clock_s) * 250.0,
                )
            met.consecutive_read_failures = 0
            met.is_budget_exhausted = False
            met.exhaustion_reason = None
            if hasattr(met, "exhausted_dimension"):
                met.exhausted_dimension = None

        if self.plan:
            already_exec = {c.recipe_id for c in self.checks if c.status not in (CheckStatus.NOT_EXECUTED, CheckStatus.SKIPPED)}
            first_pending = next((i for i, s in enumerate(self.plan.steps) if s.status == "PENDING" and s.recipe_id not in already_exec), len(self.plan.steps))
            self.plan.current_step_index = first_pending
            self.state = STATE_COLLECTING if first_pending < len(self.plan.steps) else STATE_ANALYZING
        else:
            self.state = STATE_CLASSIFYING

        return self.run_to_completion(max_steps=max_steps)

    def _halt_on_budget(self) -> str:
        """End the collection because the observation budget ran out.

        What the checks that DID run found is kept: when one of them supported a problem, the hypotheses are formed
        from the evidence already collected (``_step_analyze`` groups that evidence; it reads nothing from the
        target) before the conclusion is sealed.  Otherwise a check that had already found the problem (e.g. lock
        contention, a spinning thread) was dropped whenever a loaded host made the run slower than the budget, and
        the verdict said "no problem finding was produced".  The findings stay probable (the verify / narrow steps
        that could confirm them did not run) and the run is still never HEALTHY: budget_exhausted blocks it."""
        try:
            self.evaluate_precollected_steps()
        except Exception:  # noqa: BLE001
            pass
        self.state = STATE_BUDGET_EXHAUSTED
        reason = self.budget_tracker.exhaustion_reason or "Observation resource budget exhausted."
        if any(isinstance(e, dict) and e.get("status") == "SUPPORTED" for e in self.collected_evidence):
            try:
                self._step_analyze()
            except Exception as exc:  # noqa: BLE001 - never let the synthesis hide the budget stop
                self._record_timeline_event("ANALYZE_AFTER_BUDGET_FAILED", {"error": f"{type(exc).__name__}: {exc}"})
            self.state = STATE_BUDGET_EXHAUSTED
        self._finalize_conclusion(
            stop_reason="BUDGET_EXHAUSTED",
            summary=f"Investigation halted: {reason}",
        )
        return reason

    def _admit_focus_record_to_ledger(
        self,
        rec: RuntimeEvidenceRecord,
        *,
        focus_rcpt: Any = None,
        capture_epoch: Any = 1,
        nature: Optional[str] = None,
        parent_evidence_ids: Optional[List[str]] = None,
    ) -> Tuple[str, str]:
        """Admit one focus RuntimeEvidenceRecord into canonical self.ledger via _record_authoritative_evidence_in_ledger.

        Returns (admission_status_string, effective_provenance_class).
        Never manufactures a LiveCaptureReceipt; missing/invalid receipts are downgraded to unverified.
        """
        raw_d = dict(rec.raw_details) if isinstance(rec.raw_details, dict) else {}
        enriched_ev: Dict[str, Any] = {
            "evidence_id": rec.evidence_id,
            "source_variable": rec.source_variable,
            "collection_method": rec.collection_method,
            "collection_scope": rec.collection_scope,
            "collection_status": rec.collection_status,
            "target_pid": rec.target_pid,
            "address": hex(rec.address) if isinstance(rec.address, int) and rec.address > 0 else raw_d.get("address"),
            "observed_value": rec.observed_value,
            "limitations": list(rec.limitations or []),
            "focus_digest": raw_d.get("focus_digest") or (self.focus_selection or {}).get("selection_digest"),
            "capture_epoch": capture_epoch,
            "reused_from_cache": bool(raw_d.get("reused_from_cache", False)),
            "transaction_id": raw_d.get("transaction_id"),
            "receipt_id": getattr(focus_rcpt, "receipt_id", None) if focus_rcpt is not None else None,
            "measured_bytes_read": int(raw_d.get("measured_bytes_read") or 0),
            "estimated_bytes_read": int(raw_d.get("estimated_bytes_read") or 0),
            "physical_read_operations": int(raw_d.get("physical_read_operations") or 0),
            "remote_command_count": int(raw_d.get("remote_command_count") or 0),
            "sampling_mode": raw_d.get("sampling_mode"),
            "host_identity": raw_d.get("host_identity"),
            "boot_id": raw_d.get("boot_id"),
            "process_start_time": raw_d.get("process_start_time"),
            "build_id": (raw_d.get("target_identity") or {}).get("live_build_id") if isinstance(raw_d.get("target_identity"), dict) else None,
            "target_identity": (
                dict(raw_d["target_identity"])
                if isinstance(raw_d.get("target_identity"), dict) and raw_d["target_identity"]
                else {
                    "schema_version": "1.0",
                    "pid": rec.target_pid,
                    "host_identity": raw_d.get("host_identity"),
                    "boot_id": raw_d.get("boot_id"),
                    "process_start_time": raw_d.get("process_start_time"),
                    "executable_path": None,
                    "executable_identity": None,
                    "live_build_id": None,
                    "companion_build_id": raw_d.get("build_id"),
                    "selection_build_id": ((self.focus_selection or {}).get("debug_image") or {}).get("build_id") or None,
                    "capture_epoch": capture_epoch,
                    "process_identity": None,
                    "build_id": None,
                }
            ),
            "details": raw_d,
        }
        if nature:
            enriched_ev["nature"] = nature
            if nature == NATURE_INFERENCE:
                enriched_ev["is_inference"] = True
        if parent_evidence_ids:
            enriched_ev["parent_evidence_ids"] = list(parent_evidence_ids)
            enriched_ev["derived_from"] = parent_evidence_ids[0]
        if focus_rcpt is not None:
            enriched_ev["live_capture_receipt"] = focus_rcpt.to_dict() if hasattr(focus_rcpt, "to_dict") else focus_rcpt

        obs_text = (
            f"Focus {rec.collection_scope or 'OBSERVATION'} {rec.source_variable} "
            f"status={rec.collection_status} epoch={capture_epoch}"
        )
        # Pass LIVE_RUNTIME_CAPTURE; _record_authoritative_evidence_in_ledger enforces strict trust boundary
        # and automatically downgrades to IMPORTED_UNVERIFIED when no valid production receipt is present.
        status_str = self._record_authoritative_evidence_in_ledger(
            ev_id=rec.evidence_id,
            recipe_id="FOCUS_RUNTIME_COLLECTION",
            observation_text=obs_text,
            prov_class="LIVE_RUNTIME_CAPTURE",
            enriched_ev=enriched_ev,
        )
        rec_in_ledger = self.ledger.get_record(rec.evidence_id) if (self.ledger and hasattr(self.ledger, "get_record") and self.ledger.has(rec.evidence_id)) else None
        eff_prov = (
            getattr(rec_in_ledger, "provenance_class", None)
            or (rec_in_ledger.provenance.get("provenance_class") if (rec_in_ledger and isinstance(getattr(rec_in_ledger, "provenance", None), dict)) else None)
            or PROVENANCE_CLASS_IMPORTED_UNVERIFIED
        )
        return str(status_str), str(eff_prov)

    def _reconcile_focus_ledger_on_resume(self, *, new_focus_epoch: bool = False) -> None:
        """Reconcile focus evidence and ledger admission on session resume without duplicating records."""
        if not self.focus_selection:
            return
        if new_focus_epoch:
            self._focus_collected = False
            self._focus_epoch = int(getattr(self, "_focus_epoch", 1) or 1) + 1
            return

        fa = self.focus_application
        if not isinstance(fa, dict):
            return
        def _fail_closed_stale_resume(reason: str, snap: Optional[Dict[str, Any]] = None) -> None:
            fa["stale_identity_invalidated"] = True
            fa["stale_identity_reason"] = reason
            fa["identity_verified"] = False
            fa["requires_new_capture_epoch"] = True
            fa["status"] = "stale_identity"
            if isinstance(snap, dict):
                fa["current_target_identity"] = snap
            if hasattr(self.evidence_provider, "_focus_epoch_cache"):
                self.evidence_provider._focus_epoch_cache.clear()
            _pt_s = fa.setdefault("provenance_trust", {
                "authoritative_ids": [], "unverified_ids": [], "has_production_receipt": False,
            })
            _hist = list(_pt_s.get("historical_unverified_ids") or [])
            for _aid in list(_pt_s.get("authoritative_ids") or []) + list(fa.get("evidence_ids") or []):
                if _aid and _aid not in _hist:
                    _hist.append(_aid)
            _pt_s["historical_unverified_ids"] = _hist
            _pt_s["authoritative_ids"] = []
            _pt_s["has_production_receipt"] = False
            _pt_s["receipt_rejection_reason"] = reason
            _ob = fa.setdefault("observation_breakdown", {"fresh": 0, "cached": 0, "historical": 0})
            _ob["historical"] = len(_hist)
            _ob["fresh"] = 0
            self._focus_collected = True
            if self.target_assessment is not None:
                _lim = f"Stale Focus target identity invalidated on resume ({reason}); new capture epoch required"
                if _lim not in self.target_assessment.limitations:
                    self.target_assessment.limitations.append(_lim)

        # P0-2: Strictly fail-closed identity verification on resume.
        # Missing PID, missing adapter, timeout, exception, or malformed identity NEVER allows reuse.
        if not self.pid or isinstance(self.pid, bool) or int(self.pid) <= 1:
            _fail_closed_stale_resume("invalid_or_missing_pid_on_resume")
            return
        if self.adapter is None:
            _fail_closed_stale_resume("missing_adapter_on_resume")
            return
        try:
            from .preflight_focus import verify_focus_target_identity
            _res_id_ok, _res_id_reason, _res_id_snap = verify_focus_target_identity(
                self.adapter,
                int(self.pid),
                self.focus_selection,
                self.companion_elf,
                capture_epoch=fa.get("capture_epoch", getattr(self, "_focus_epoch", 1)),
                force_live=True,
            )
        except Exception as _res_exc:
            _fail_closed_stale_resume(f"resume_identity_check_error:{type(_res_exc).__name__}")
            return
        if not _res_id_ok:
            _fail_closed_stale_resume(_res_id_reason or "resume_identity_verification_failed", _res_id_snap)
            return
        # Check whether collected focus records exist in memory/disk that were not yet admitted to ledger
        existing_focus_recs = [
            r for r in (self.collected_evidence_records or [])
            if str(getattr(r, "evidence_id", "")).startswith("ev_focus_")
        ]
        if not existing_focus_recs:
            return
        admitted_info = fa.setdefault("ledger_admission", {
            "admitted_ids": [], "duplicate_ids": [], "quarantined_ids": [], "rejected_ids": [], "rejections": [],
        })
        prov_info = fa.setdefault("provenance_trust", {
            "authoritative_ids": [], "unverified_ids": [], "has_production_receipt": False,
        })
        cur_ep = fa.get("capture_epoch", getattr(self, "_focus_epoch", 1))
        recovered_any = False
        for rec in existing_focus_recs:
            if self.ledger is not None and self.ledger.has(rec.evidence_id):
                if rec.evidence_id not in admitted_info["admitted_ids"]:
                    admitted_info["admitted_ids"].append(rec.evidence_id)
                continue
            st_str, eff_prov = self._admit_focus_record_to_ledger(rec, focus_rcpt=None, capture_epoch=cur_ep)
            recovered_any = True
            if st_str in ("ACCEPTED", "RECORDED", "ADMITTED"):
                if rec.evidence_id not in admitted_info["admitted_ids"]:
                    admitted_info["admitted_ids"].append(rec.evidence_id)
            elif st_str.startswith("DUPLICATE"):
                if rec.evidence_id not in admitted_info["duplicate_ids"]:
                    admitted_info["duplicate_ids"].append(rec.evidence_id)
            elif st_str.startswith("QUARANTINED"):
                if rec.evidence_id not in admitted_info["quarantined_ids"]:
                    admitted_info["quarantined_ids"].append(rec.evidence_id)
            else:
                if rec.evidence_id not in admitted_info["rejected_ids"]:
                    admitted_info["rejected_ids"].append(rec.evidence_id)
                    admitted_info["rejections"].append({"evidence_id": rec.evidence_id, "reason": st_str})
            if eff_prov == "LIVE_RUNTIME_CAPTURE":
                if rec.evidence_id not in prov_info["authoritative_ids"]:
                    prov_info["authoritative_ids"].append(rec.evidence_id)
            else:
                if rec.evidence_id not in prov_info["unverified_ids"]:
                    prov_info["unverified_ids"].append(rec.evidence_id)
        if recovered_any:
            insp_n = len(fa.get("inspected_buffers") or []) + len(fa.get("inspected_threads") or [])
            unres_n = len(fa.get("unresolved_buffers") or []) + len(fa.get("unresolved_threads") or [])
            rej_n = len(admitted_info.get("rejected_ids") or [])
            adm_n = len(admitted_info.get("admitted_ids") or []) + len(admitted_info.get("duplicate_ids") or [])
            if insp_n > 0 and unres_n == 0 and rej_n == 0 and adm_n > 0:
                fa["status"] = "applied"
            elif adm_n > 0:
                fa["status"] = "partially_applied"
            else:
                fa["status"] = "unavailable"
            self._focus_collected = True

    def _execute_focus_collection(self, *, force_new_epoch: bool = False) -> None:
        """Consume selected focus buffers & TIDs through RuntimeEvidenceProvider and admit into canonical EvidenceLedger."""
        if not self.focus_selection:
            return
        if not force_new_epoch and getattr(self, "_focus_collected", False):
            return
        self._focus_collected = True
        if not self.pid or self.pid <= 0 or not hasattr(self.evidence_provider, "collect_focus_observations"):
            if self.focus_application is not None:
                self.focus_application["status"] = "unavailable"
            return

        cur_epoch = int(getattr(self, "_focus_epoch", 1) or 1)
        if force_new_epoch:
            cur_epoch += 1
            self._focus_epoch = cur_epoch

        focus_rcpt = None
        receipt_rejection_reason: Optional[str] = None
        tx_measured_bytes = 0
        tx_measured_ops = 0
        try:
            # Phase 1.2-B: Strictly fail-closed target identity verification across all 6 mandatory fields:
            # PID, host_identity, boot_id, process_start_time, live executable Build ID, companion ELF Build ID.
            from .preflight_focus import verify_focus_target_identity
            _comp_bid_hint = (
                (getattr(self.target_assessment, "build_id_check", None) or {}).get("debug_build_id")
                if self.target_assessment is not None
                else None
            )
            _id_ok, _identity_mismatch, _verified_identity = verify_focus_target_identity(
                self.adapter,
                int(self.pid),
                self.focus_selection,
                self.companion_elf,
                companion_build_id=_comp_bid_hint,
                capture_epoch=cur_epoch,
                force_live=True,
            )
            _allow_rcpts = bool(_id_ok)
            if not _id_ok:
                receipt_rejection_reason = _identity_mismatch or "target_identity_verification_failed"
                if hasattr(self.evidence_provider, "_focus_epoch_cache"):
                    self.evidence_provider._focus_epoch_cache.clear()

            f_obs, f_recs = self.evidence_provider.collect_focus_observations(
                pid=int(self.pid),
                companion_elf=self.companion_elf,
                focus_selection=self.focus_selection,
                epoch_id=cur_epoch,
                session_id=self.investigation_id,
                ledger_session_id=self.ledger.session_id if self.ledger else self.investigation_id,
                companion_build_id=_verified_identity.get("companion_build_id"),
                allow_receipts=_allow_rcpts,
            )

            rec_receipt_map: Dict[str, Any] = dict(f_obs.pop("_receipt_by_evidence_id", None) or {})
            tx_measured_bytes = int(f_obs.pop("_tx_measured_bytes_read", 0) or 0)
            tx_measured_ops = int(f_obs.pop("_tx_physical_read_operations", 0) or 0)
            _issued_ids = list(f_obs.pop("_issued_receipt_ids", None) or [])
            _tx_rej = f_obs.pop("_tx_rejection_reason", None)
            _tx_vident = f_obs.pop("_verified_tx_identity", None)
            if _tx_rej and receipt_rejection_reason is None:
                receipt_rejection_reason = str(_tx_rej)
            if rec_receipt_map:
                focus_rcpt = next(iter(rec_receipt_map.values()))
            elif receipt_rejection_reason is None:
                receipt_rejection_reason = "no_measured_physical_reads"

            # Deduplicate collected_evidence_records by evidence_id
            existing_ids = {r.evidence_id for r in self.collected_evidence_records}
            for r in f_recs:
                if r.evidence_id not in existing_ids:
                    self.collected_evidence_records.append(r)
                    existing_ids.add(r.evidence_id)

            # Canonical admission of every Focus Buffer & Thread observation into self.ledger via EvidenceAdapter
            admitted_ids: List[str] = []
            duplicate_ids: List[str] = []
            quarantined_ids: List[str] = []
            rejected_ids: List[str] = []
            rejections: List[Dict[str, Any]] = []
            authoritative_ids: List[str] = []
            unverified_ids: List[str] = []

            for rec in f_recs:
                # Per-record provenance: cached or unmeasured records NEVER inherit a fresh record's receipt.
                # Secondary records from a multi-record transaction derive explicitly from their primary record.
                rec_raw = rec.raw_details if isinstance(rec.raw_details, dict) else {}
                rec_reused = bool(rec_raw.get("reused_from_cache", False))
                rec_measured_bytes = int(rec_raw.get("measured_bytes_read") or 0)
                rec_measured_ops = int(rec_raw.get("physical_read_operations") or 0)
                is_derived_secondary = bool(rec_raw.get("derived_from_same_capture")) and bool(rec_raw.get("parent_evidence_ids"))
                if is_derived_secondary:
                    p_ids = list(rec_raw.get("parent_evidence_ids") or [])
                    p_primary = p_ids[0] if p_ids else None
                    p_rcpt = rec_receipt_map.get(p_primary) if (p_primary and p_primary in authoritative_ids and not rec_reused) else None
                    st_str, eff_prov = self._admit_focus_record_to_ledger(
                        rec,
                        focus_rcpt=p_rcpt,
                        capture_epoch=cur_epoch,
                        nature=NATURE_INFERENCE,
                        parent_evidence_ids=p_ids,
                    )
                else:
                    own_rcpt = rec_receipt_map.get(rec.evidence_id)
                    rec_rcpt = (
                        own_rcpt
                        if (own_rcpt is not None and not rec_reused and rec_measured_bytes > 0 and rec_measured_ops > 0)
                        else None
                    )
                    st_str, eff_prov = self._admit_focus_record_to_ledger(
                        rec,
                        focus_rcpt=rec_rcpt,
                        capture_epoch=cur_epoch,
                        nature=NATURE_OBSERVATION,
                    )
                if st_str in ("ACCEPTED", "RECORDED", "ADMITTED"):
                    admitted_ids.append(rec.evidence_id)
                elif st_str.startswith("DUPLICATE"):
                    duplicate_ids.append(rec.evidence_id)
                elif st_str.startswith("QUARANTINED"):
                    quarantined_ids.append(rec.evidence_id)
                else:
                    rejected_ids.append(rec.evidence_id)
                    rejections.append({"evidence_id": rec.evidence_id, "source": rec.source_variable, "reason": st_str})
                if eff_prov == "LIVE_RUNTIME_CAPTURE":
                    authoritative_ids.append(rec.evidence_id)
                else:
                    unverified_ids.append(rec.evidence_id)

            # Register derived Buffer-to-Thread relationships as NATURE_INFERENCE referencing source evidence IDs
            import hashlib as _hl
            for rel_idx, rel in enumerate(f_obs.get("observed_relationships") or []):
                src_ids = list(rel.get("source_evidence_ids") or [])
                _rel_k = f"{self.investigation_id}:{cur_epoch}:{rel.get('buffer')}:{rel.get('tid')}:{rel_idx}"
                rel_id = f"ev_focus_rel_{_hl.sha256(_rel_k.encode('utf-8')).hexdigest()[:10]}"
                rel_all_auth = bool(src_ids) and all(sid in authoritative_ids for sid in src_ids)
                primary_parent_rcpt = rec_receipt_map.get(src_ids[0]) if src_ids else None
                rel_rcpt = primary_parent_rcpt if (primary_parent_rcpt is not None and rel_all_auth) else None
                rel_rec = RuntimeEvidenceRecord(
                    evidence_id=rel_id,
                    collection_method="focus_derived_relationship",
                    target_pid=int(self.pid),
                    source_variable=f"{rel.get('buffer')}->{rel.get('tid')}",
                    observed_value=rel,
                    collection_scope="FOCUSED_RELATIONSHIP",
                    collection_status="SUCCESS",
                    limitations=["Derived from same physical capture; not independent corroboration"],
                    provenance_class="LIVE_RUNTIME_CAPTURE" if rel_rcpt is not None else PROVENANCE_CLASS_IMPORTED_UNVERIFIED,
                    raw_details={
                        **rel,
                        "focus_digest": f_obs.get("focus_digest"),
                        "capture_epoch": cur_epoch,
                        "derived_from_same_capture": True,
                        "parent_evidence_ids": src_ids,
                        "measured_bytes_read": 0,
                        "estimated_bytes_read": 0,
                        "physical_read_operations": 0,
                    },
                )
                if rel_id not in existing_ids:
                    self.collected_evidence_records.append(rel_rec)
                    existing_ids.add(rel_id)
                rel["evidence_id"] = rel_id
                st_r, eff_p = self._admit_focus_record_to_ledger(
                    rel_rec,
                    focus_rcpt=rel_rcpt,
                    capture_epoch=cur_epoch,
                    nature=NATURE_INFERENCE,
                    parent_evidence_ids=src_ids,
                )
                if st_r in ("ACCEPTED", "RECORDED", "ADMITTED"):
                    admitted_ids.append(rel_id)
                elif st_r.startswith("DUPLICATE"):
                    duplicate_ids.append(rel_id)
                elif st_r.startswith("QUARANTINED"):
                    quarantined_ids.append(rel_id)
                else:
                    rejected_ids.append(rel_id)
                    rejections.append({"evidence_id": rel_id, "source": rel_rec.source_variable, "reason": st_r})
                if eff_p == "LIVE_RUNTIME_CAPTURE":
                    authoritative_ids.append(rel_id)
                else:
                    unverified_ids.append(rel_id)

            # Attach factual aggregate TypedEvidence (POLARITY_NEUTRAL: user selection NEVER inflates confidence)
            from .typed_evidence import POLARITY_NEUTRAL, TYPED_EVIDENCE_KEY, TypedEvidence
            te = TypedEvidence(
                kind="focus_selection_observation",
                rule="FOCUS_RUNTIME_COLLECTION",
                category="FOCUS_OBSERVATION",
                polarity=POLARITY_NEUTRAL,
                measured={
                    "inspected_buffers_count": len(f_obs.get("inspected_buffers") or []),
                    "unresolved_buffers_count": len(f_obs.get("unresolved_buffers") or []),
                    "inspected_threads_count": len(f_obs.get("inspected_threads") or []),
                    "unresolved_threads_count": len(f_obs.get("unresolved_threads") or []),
                    "observed_relationships_count": len(f_obs.get("observed_relationships") or []),
                    "admitted_count": len(admitted_ids) + len(duplicate_ids),
                    "rejected_count": len(rejected_ids),
                },
                scope={
                    "focus_digest": f_obs.get("focus_digest"),
                    "capture_epoch": cur_epoch,
                    "buffers": [b.get("expression") for b in (f_obs.get("inspected_buffers") or [])],
                    "tids": [t.get("tid") for t in (f_obs.get("inspected_threads") or [])],
                },
                complete=bool(f_obs.get("complete") and not rejected_ids),
                incomplete_reasons=[
                    *(f"unresolved_buffer:{u.get('expression')}:{u.get('reason')}" for u in (f_obs.get("unresolved_buffers") or [])),
                    *(f"unresolved_thread:{u.get('tid')}:{u.get('reason')}" for u in (f_obs.get("unresolved_threads") or [])),
                    *(f"ledger_rejected:{rej.get('evidence_id')}:{rej.get('reason')}" for rej in rejections),
                ],
                has_observation=bool(f_obs.get("inspected_buffers") or f_obs.get("inspected_threads")),
                subject="focus_selection",
            )
            self.collected_evidence.append({
                "recipe_id": "FOCUS_RUNTIME_COLLECTION",
                "step_id": f"step_focus_collection_ep{cur_epoch}",
                "observation_data": f_obs,
                "evidence_record_ids": list(f_obs.get("evidence_ids") or []),
                "admitted_evidence_ids": list(admitted_ids) + list(duplicate_ids),
                TYPED_EVIDENCE_KEY: te.to_dict(),
            })

            insp_n = len(f_obs.get("inspected_buffers") or []) + len(f_obs.get("inspected_threads") or [])
            unres_n = len(f_obs.get("unresolved_buffers") or []) + len(f_obs.get("unresolved_threads") or [])
            adm_ok_n = len(admitted_ids) + len(duplicate_ids)
            if self.focus_application is not None:
                self.focus_application["capture_epoch"] = cur_epoch
                self.focus_application["executed_focused_checks"] = list(f_obs.get("executed_focused_checks") or [])
                self.focus_application["inspected_buffers"] = list(f_obs.get("inspected_buffers") or [])
                self.focus_application["unresolved_buffers"] = list(f_obs.get("unresolved_buffers") or [])
                self.focus_application["inspected_threads"] = list(f_obs.get("inspected_threads") or [])
                self.focus_application["unresolved_threads"] = list(f_obs.get("unresolved_threads") or [])
                self.focus_application["observed_relationships"] = list(f_obs.get("observed_relationships") or [])
                self.focus_application["evidence_ids"] = list(f_obs.get("evidence_ids") or [])
                self.focus_application["thread_sampling_mode"] = f_obs.get("thread_sampling_mode", "none")
                self.focus_application["cache_reuse"] = dict(f_obs.get("cache_reuse") or {})
                self.focus_application["collection_cost"] = dict(f_obs.get("collection_cost") or {})
                self.focus_application["budget_exhausted"] = bool(f_obs.get("budget_exhausted", False))
                self.focus_application["ledger_admission"] = {
                    "admitted_ids": admitted_ids,
                    "duplicate_ids": duplicate_ids,
                    "quarantined_ids": quarantined_ids,
                    "rejected_ids": rejected_ids,
                    "rejections": rejections,
                }
                _eff_ident = _tx_vident if isinstance(_tx_vident, dict) else _verified_identity
                _fresh_n = sum(
                    1 for _r in f_recs
                    if not (isinstance(_r.raw_details, dict) and _r.raw_details.get("reused_from_cache"))
                )
                _cached_n = sum(
                    1 for _r in f_recs
                    if isinstance(_r.raw_details, dict) and _r.raw_details.get("reused_from_cache")
                )
                _tx_ids = []
                for _r in f_recs:
                    _tid_r = (_r.raw_details or {}).get("transaction_id") if isinstance(_r.raw_details, dict) else None
                    if _tid_r and _tid_r not in _tx_ids:
                        _tx_ids.append(_tid_r)
                self.focus_application["identity_verified"] = bool(_id_ok and not _tx_rej)
                self.focus_application["target_identity"] = dict(_eff_ident) if isinstance(_eff_ident, dict) else {}
                self.focus_application["stale_identity_invalidated"] = bool(_tx_rej is not None)
                if _tx_rej:
                    self.focus_application["stale_identity_reason"] = str(_tx_rej)
                self.focus_application["observation_breakdown"] = {
                    "fresh": _fresh_n,
                    "cached": _cached_n,
                    "historical": 0,
                }
                self.focus_application["transaction_ids"] = _tx_ids
                self.focus_application["receipt_ids"] = list(_issued_ids)
                self.focus_application["provenance_trust"] = {
                    "authoritative_ids": authoritative_ids,
                    "unverified_ids": unverified_ids,
                    "historical_unverified_ids": [],
                    "has_production_receipt": bool(focus_rcpt is not None),
                    "receipt_id": getattr(focus_rcpt, "receipt_id", None) if focus_rcpt is not None else None,
                    "receipt_ids": list(_issued_ids),
                    "transaction_ids": _tx_ids,
                    "tx_measured_bytes_read": tx_measured_bytes,
                    "tx_physical_read_operations": tx_measured_ops,
                    "receipt_rejection_reason": receipt_rejection_reason,
                }
                # Never mark status="applied" if any focus observation was rejected by EvidenceLedger or unresolved!
                if insp_n > 0 and unres_n == 0 and not rejected_ids and adm_ok_n > 0:
                    self.focus_application["status"] = "applied"
                elif (insp_n > 0 or adm_ok_n > 0) and (unres_n > 0 or rejected_ids or quarantined_ids):
                    self.focus_application["status"] = "partially_applied"
                else:
                    self.focus_application["status"] = "unavailable"

            if (unres_n > 0 or rejected_ids) and self.target_assessment is not None:
                for u in (f_obs.get("unresolved_buffers") or []):
                    self.target_assessment.limitations.append(
                        f"Focused buffer '{u.get('expression')}' could not be resolved: {u.get('reason')}"
                    )
                for u in (f_obs.get("unresolved_threads") or []):
                    self.target_assessment.limitations.append(
                        f"Focused thread TID {u.get('tid')} could not be inspected: {u.get('reason')}"
                    )
                for rej in rejections:
                    self.target_assessment.limitations.append(
                        f"Focused evidence '{rej.get('evidence_id')}' rejected by EvidenceLedger: {rej.get('reason')}"
                    )

            self._record_timeline_event("FOCUS_COLLECTION_COMPLETED", {
                "status": (self.focus_application or {}).get("status"),
                "capture_epoch": cur_epoch,
                "inspected_buffers": len(f_obs.get("inspected_buffers") or []),
                "inspected_threads": len(f_obs.get("inspected_threads") or []),
                "unresolved_count": unres_n,
                "admitted_count": adm_ok_n,
                "rejected_count": len(rejected_ids),
                "evidence_ids": list(f_obs.get("evidence_ids") or []),
            })
        except Exception as exc:  # noqa: BLE001 - isolate focus failure without cancelling remaining diagnosis
            if focus_tx is not None:
                try:
                    self.adapter.rollback_capture_transaction(focus_tx, f"Focus collection exception: {exc}")
                except Exception:
                    pass
            if self.focus_application is not None:
                self.focus_application["status"] = "unavailable"
                self.focus_application["error"] = f"{type(exc).__name__}: {exc}"
            if self.target_assessment is not None:
                self.target_assessment.limitations.append(f"Focused runtime collection failed: {type(exc).__name__}: {exc}")

    def _step_collect_next(self) -> Dict[str, Any]:
        self._execute_focus_collection()
        if self.budget_tracker and not self.budget_tracker.can_continue():
            reason = self._halt_on_budget()
            return {"action": "BUDGET_EXHAUSTED", "state": self.state, "reason": reason}

        if not self.plan:
            self.state = STATE_ANALYZING
            return {"action": "COLLECT_COMPLETE", "state": self.state}

        # Skip any steps marked SKIPPED or already executed in this session (Part D: avoid repeating identical checks)
        already_exec_recipes = {c.recipe_id for c in self.checks}
        while self.plan.current_step_index < len(self.plan.steps):
            cand_step = self.plan.steps[self.plan.current_step_index]
            if cand_step.status == "SKIPPED":
                self.plan.current_step_index += 1
                continue
            if cand_step.recipe_id in already_exec_recipes and not cand_step.step_id.startswith("step_override"):
                cand_step.status = "SKIPPED"
                cand_step.not_run_reason = "already_executed_in_session"
                if hasattr(self, "perf_tracker"):
                    self.perf_tracker.metrics.recipes_skipped_count += 1
                self.plan.current_step_index += 1
                continue
            if cand_step.default_check and cand_step.status == "PENDING":
                decision = self._time_budget_decision(cand_step)
                if decision == "defer":
                    self.plan.steps.append(self.plan.steps.pop(self.plan.current_step_index))
                    continue
                if decision == "skip":
                    if hasattr(self, "perf_tracker"):
                        self.perf_tracker.metrics.recipes_skipped_count += 1
                    self.plan.current_step_index += 1
                    continue
            break

        if self.budget_tracker and not self.budget_tracker.can_continue():
            self._halt_on_budget()
            return {"action": "BUDGET_EXHAUSTED", "state": self.state}

        if self.plan.current_step_index >= len(self.plan.steps):
            self.state = STATE_ANALYZING
            return {"action": "COLLECT_COMPLETE", "state": self.state}

        step = self.plan.steps[self.plan.current_step_index]
        step.status = "RUNNING"
        step.executed_at = datetime.now(timezone.utc).isoformat()

        recipe = self.recipe_registry.get_recipe(step.recipe_id)
        if not recipe:
            step.status = "FAILED"
            self.plan.current_step_index += 1
            return {"action": "COLLECT_STEP", "step_id": step.step_id, "status": "FAILED"}

        # Track first-class DiagnosticCheck
        check_id = f"CHK_{step.recipe_id}_{len(self.checks) + 1:03d}"
        diagnostic_check = DiagnosticCheck(
            check_id=check_id,
            methodology_id=self.methodology.methodology_id if self.methodology else "METH_GENERAL",
            recipe_id=recipe.recipe_id,
            recipe_version=getattr(recipe, "version", "2.1.0"),
            name=recipe.name,
            description=recipe.name,
            technical_rationale=recipe.domain,
            preconditions=list(getattr(recipe, "required_prerequisites", [])),
            applicability_criteria={"required_capabilities": list(getattr(recipe, "applicable_target_capabilities", []))},
            decision_criteria=dict(getattr(recipe, "thresholds_and_conditions", {})),
            expected_evidence=list(getattr(recipe, "required_evidence", [])),
            inspected_entity=f"Target PID {self.pid} ({recipe.domain})",
        )
        diagnostic_check.start()

        # Phase 3: Evidence Inventory First - check for existing fresh valid evidence
        inv_obs, inv_recs = self._inventory_reusable_evidence(recipe)
        is_precollected = (inv_obs is not None) or self.evidence_provider.has_precollected_data(recipe, self.pid, self.companion_elf)

        # Prefetch targeted target snapshot for live remote target (Phase 3 targeted snapshot collection)
        if not is_precollected and self.pid and self.pid > 0 and hasattr(self.adapter, "prefetch_snapshot"):
            try:
                recipe_req_domains = _recipe_snapshot_domains(recipe)
                self.adapter.prefetch_snapshot(self.pid, domains=recipe_req_domains)
            except Exception:
                pass

        # Record real temporal memory sample for session persistence (Section 4)
        if not is_precollected and self.pid and self.pid > 0:
            try:
                p_st = None
                if hasattr(self.adapter, "_active_snapshot"):
                    active_snap = self.adapter._active_snapshot(self.pid, max_age_s=2.0)
                    if isinstance(active_snap, dict) and isinstance(active_snap.get("status"), dict):
                        p_st = active_snap["status"]
                if p_st is None:
                    p_st = self.adapter.get_process_status(self.pid)
                sample_rss = int(p_st.get("VmRSS", 0)) if "VmRSS" in p_st else None
                sample_vsz = int(p_st.get("VmSize", 0)) if "VmSize" in p_st else None
                step_idx = self.plan.current_step_index if self.plan else 0
                existing_step_sample = next((s for s in self.temporal_memory_samples if s.get("step_index") == step_idx), None)
                if existing_step_sample is None:
                    self.temporal_memory_samples.append({
                        "monotonic_ns": time.monotonic_ns(),
                        "timestamp": time.time(),
                        "rss_kb": sample_rss,
                        "vsize_kb": sample_vsz,
                        "step_index": step_idx,
                        "recipe_id": recipe.recipe_id,
                    })
            except Exception:
                pass

        # Compute bounded per-recipe deadline so a single slow/hung remote collection cannot exhaust the entire budget
        _step_deadline_ctx = contextlib.nullcontext()
        if not is_precollected and hasattr(self.adapter, "collection_deadline"):
            rem_ms = None
            if self.budget_tracker is not None:
                rem_ms = max(0.0, float(self.budget_tracker.limits.max_wall_clock_ms) - float(self.budget_tracker.elapsed_ms))
            pending_cnt = sum(1 for _s in (self.plan.steps[self.plan.current_step_index:] if self.plan else []) if _s.status == "PENDING")
            if rem_ms is not None and rem_ms > 0:
                rem_s = rem_ms / 1000.0
                per_step_s = max(1.5, min(15.0, rem_s / max(1, min(pending_cnt, 3)))) if rem_s < 4.0 else max(4.0, min(15.0, rem_s / max(1, min(pending_cnt, 3))))
            else:
                per_step_s = 12.0
            _step_deadline_ctx = self.adapter.collection_deadline(per_step_s)

        _is_remote_step = False
        try:
            _is_remote_step = bool(self.adapter is not None and self.adapter.is_remote())
        except Exception:  # noqa: BLE001
            _is_remote_step = False

        def _fail_step_and_continue(err: BaseException, stage_label: str) -> Dict[str, Any]:
            err_msg = f"{stage_label}: {type(err).__name__}: {err}"
            step.status = "FAILED"
            step.result = {"status": "ERROR", "error": err_msg}
            if hasattr(self, "perf_tracker"):
                self.perf_tracker.metrics.failed_recipes_count += 1
            diagnostic_check.complete(
                status=CheckStatus.ERROR,
                actual_observations={"error": err_msg},
                technical_interpretation=err_msg,
                limitations=[err_msg],
                error_details=err_msg,
            )
            self.checks.append(diagnostic_check)
            if self.methodology:
                self.methodology.add_check(diagnostic_check)
            if getattr(self, "progress_tracker", None) is not None:
                self.progress_tracker.record_step(
                    recipe_id=step.recipe_id,
                    domain=getattr(recipe, "domain", getattr(step, "domain", "")),
                    eval_status="ERROR",
                    error=err_msg,
                )
            self._record_timeline_event("STEP_FAILED", {
                "step_id": step.step_id,
                "recipe_id": step.recipe_id,
                "error": err_msg,
            })
            self.plan.current_step_index += 1

            # Circuit breaker for dead/severed remote transport links: avoid burning the entire budget
            # retrying every remaining recipe against an unreachable remote host.
            if _is_remote_step and _is_remote_transport_error(err):
                self._consecutive_remote_failures = int(getattr(self, "_consecutive_remote_failures", 0)) + 1
                if self._consecutive_remote_failures >= MAX_CONSECUTIVE_REMOTE_FAILURES:
                    for rem_step in self.plan.steps[self.plan.current_step_index:]:
                        if rem_step.status == "PENDING":
                            rem_step.status = "SKIPPED"
                            rem_step.not_run_reason = "remote_connection_lost"
                    self.plan.current_step_index = len(self.plan.steps)
                    self._record_timeline_event("REMOTE_CONNECTION_LOST", {
                        "consecutive_failures": self._consecutive_remote_failures,
                        "last_error": err_msg,
                    })
                    try:
                        self.evaluate_precollected_steps()
                    except Exception:  # noqa: BLE001
                        pass
                    self._synthesize_collected_evidence_before_stop()
                    self.state = STATE_INCONCLUSIVE
                    self._finalize_conclusion(
                        stop_reason="REMOTE_CONNECTION_LOST",
                        summary=(
                            f"Remote collection halted after {self._consecutive_remote_failures} consecutive "
                            f"transport/timeout failures ({err_msg}). Collected findings were preserved."
                        ),
                    )
                    return {
                        "action": "REMOTE_CONNECTION_LOST",
                        "step_id": step.step_id,
                        "recipe_id": step.recipe_id,
                        "error": err_msg,
                    }

            if self.plan.current_step_index >= len(self.plan.steps):
                self.state = STATE_ANALYZING
            return {"action": "COLLECT_STEP_FAILED", "step_id": step.step_id, "recipe_id": step.recipe_id, "error": err_msg}

        # Open transaction & perform live acquisition within the per-step remote deadline
        step_tx = None
        _t0_collect = time.monotonic()
        if inv_obs is not None:
            obs_data = inv_obs
            ev_records = inv_recs
        else:
            try:
                with _step_deadline_ctx:
                    if not is_precollected and self.pid and self.pid > 0 and hasattr(self.adapter, "begin_capture_transaction"):
                        try:
                            step_tx = self.adapter.begin_capture_transaction(
                                session_id=self.ledger.session_id,
                                pid=int(self.pid),
                                operation_type="diagnostic",
                                snapshot_binding=f"snap_{self.investigation_id}_{step.step_id}",
                                require_lifecycle_persistence=True,
                            )
                        except Exception as tx_begin_err:
                            return _fail_step_and_continue(tx_begin_err, "Capture transaction failed")

                    cur_epoch = (self.plan.current_step_index + 1) if self.plan else 1
                    obs_data, ev_records = self.evidence_provider.collect_for_recipe(
                        recipe=recipe,
                        pid=self.pid,
                        companion_elf=self.companion_elf,
                        target_assessment=self.target_assessment,
                        classification=self.classification_result,
                        session_id=self.investigation_id,
                        epoch_id=cur_epoch,
                    )
            except (KeyboardInterrupt, SystemExit):
                raise
            except BaseException as collect_err:
                if step_tx is not None:
                    from .capture_backend import OperationLifecycleState
                    terminal = (OperationLifecycleState.CANCELLED
                                if type(collect_err).__name__ in ("CancelledError", "KeyboardInterrupt", "InterruptedError")
                                else OperationLifecycleState.FAILED)
                    try:
                        self.adapter.rollback_capture_transaction(
                            step_tx, f"Collection {terminal.value.lower()}: {collect_err}", terminal_state=terminal
                        )
                    except Exception:
                        pass
                return _fail_step_and_continue(collect_err, "Collection failed")

        step_rcpt = None
        if step_tx is not None:
            if step_tx.physical_bytes_read > 0:
                try:
                    committed_tx = self.adapter.commit_capture_transaction(step_tx)
                    bid = getattr(self.target_assessment, "build_id", None)
                    step_rcpt = self.adapter.issue_live_receipt_for_session(
                        session_id=self.ledger.session_id,
                        pid=int(self.pid),
                        snapshot_binding=committed_tx.snapshot_binding,
                        companion_build_id=bid,
                        transaction=committed_tx,
                    )
                except Exception as tx_err:
                    if not getattr(step_tx, "committed", False) and not getattr(step_tx, "aborted", False):
                        try:
                            self.adapter.rollback_capture_transaction(step_tx, str(tx_err))
                        except Exception as rollback_err:
                            if getattr(step_tx, "require_lifecycle_persistence", False):
                                raise RuntimeError(
                                    f"Mandatory capture transaction failed and rollback persistence failed: {rollback_err}"
                                ) from tx_err
                    step_rcpt = None
                    if getattr(step_tx, "require_lifecycle_persistence", False):
                        raise RuntimeError(
                            f"Mandatory capture transaction failed; evidence will not be treated as a successful collection: {tx_err}"
                        ) from tx_err
            else:
                try:
                    self.adapter.rollback_capture_transaction(step_tx, "No physical memory reads performed during recipe step")
                except Exception:
                    pass
                step_rcpt = None

        _collect_dur_sec = round(max(0.0001, time.monotonic() - _t0_collect), 6)
        for _er in ev_records:
            if isinstance(_er.raw_details, dict) and "duration_sec" not in _er.raw_details:
                _er.raw_details["duration_sec"] = _collect_dur_sec
        self.collected_evidence_records.extend(ev_records)
        if hasattr(self, "perf_tracker"):
            self.perf_tracker.record_recipe_collection(recipe.recipe_id, _collect_dur_sec)
            self.perf_tracker.metrics.recipes_executed_count += 1
            if is_precollected:
                self.perf_tracker.record_reused_observation()
                self.perf_tracker.metrics.remote_calls_avoided_count += 1

        # Incorporate session temporal memory samples into recipe context
        if self.temporal_memory_samples:
            persisted_rss = [s["rss_kb"] for s in self.temporal_memory_samples if s.get("rss_kb")]
            if len(persisted_rss) > len(obs_data.get("rss_history_kb", [])):
                obs_data["rss_history_kb"] = persisted_rss
                obs_data["epoch_count"] = len(persisted_rss)

        # Merge live observation data into deterministic recipe context
        eval_context: Dict[str, Any] = {
            "pid": self.pid,
            "companion_elf": self.companion_elf,
            "entities": self.classification_result.extracted_entities if self.classification_result else {},
            "capabilities": self.target_assessment.capabilities if self.target_assessment else [],
            "rss_kb": self.target_assessment.rss_kb if self.target_assessment else 0,
            "allocator_inspector": self.allocator_inspector,
            "allocator": self.allocator_inspector,
            "structural_discovery": self.structural_discovery,
            "invariant_evaluator": self.invariant_evaluator,
            "concurrency_graph": self.concurrency_graph,
            "wait_for_graph": self.concurrency_graph,
            "observation_window": self.observation_window,
            "window": self.observation_window,
            **self.recipe_thresholds,
            **obs_data,
        }

        if _is_remote_step and not is_precollected:
            self._consecutive_remote_failures = 0

        # Deterministic recipe evaluation against real acquired observations (isolated per step)
        try:
            eval_result = self.recipe_registry.evaluate_recipe(recipe, eval_context)
        except Exception as eval_err:  # noqa: BLE001
            return _fail_step_and_continue(eval_err, "Recipe evaluation failed")
        # The evaluated rules are done with live objects; what is recorded in checks / reports must be plain data
        # (an object repr carries a memory address and differs between a session and its reloaded copy).
        for _k, _v in list(obs_data.items()):
            if isinstance(_v, ObservationWindow):
                obs_data[_k] = {"observation_window_samples": _v.sample_count()}
        consumed_step_ev_ids: List[str] = []

        eff_step_prov = PROVENANCE_CLASS_LIVE_RUNTIME_CAPTURE if step_rcpt is not None else (
            PROVENANCE_CLASS_IMPORTED_UNVERIFIED if self.pid else PROVENANCE_CLASS_SYNTHETIC_FIXTURE
        )
        inherited_parent_id: Optional[str] = None
        if step_rcpt is None and self.pid and self.pid > 0 and hasattr(self.adapter, "_issued_live_receipts"):
            matching_rcpts = [
                r for r in self.adapter._issued_live_receipts
                if getattr(r, "pid", None) == int(self.pid) and getattr(r, "session_id", None) == self.ledger.session_id
            ]
            if matching_rcpts and (any(getattr(r, "provenance_class", None) in ("LIVE_RUNTIME_CAPTURE", "CONTROLLED_RUNTIME_REPRODUCTION") for r in ev_records) or (isinstance(obs_data, dict) and "shared with the integrity" in str(obs_data))):
                step_rcpt = matching_rcpts[-1]
                eff_step_prov = PROVENANCE_CLASS_LIVE_RUNTIME_CAPTURE
                op_id = getattr(step_rcpt, "operation_id", None)
                if self.ledger and op_id and op_id in getattr(self.ledger, "_operation_to_evidence_ids", {}):
                    inherited_parent_id = self.ledger._operation_to_evidence_ids[op_id][0]

        rcpt_dict_payload = step_rcpt.to_dict() if step_rcpt is not None else None

        # Enrich and correlate evidence records (Section 7: 1:1 finding-to-evidence relationship)
        primary_step_ev_id: Optional[str] = None
        for i, fact in enumerate(eval_result.supporting_facts):
            obs_actual_val = obs_data.get("observed_value") if obs_data.get("observed_value") is not None else (
                obs_data.get("value") if obs_data.get("value") is not None else (
                    obs_data.get("current_rss_kb") if obs_data.get("current_rss_kb") is not None else (
                        obs_data.get("pointer_value") if obs_data.get("pointer_value") is not None else obs_data
                    )
                )
            )

            if i < len(ev_records):
                matching_rec = ev_records[i]
                ev_id = matching_rec.evidence_id
                prov_class = eff_step_prov
            else:
                ev_id = f"ev_{uuid.uuid4().hex[:12]}"
                prov_class = eff_step_prov
                is_derived_step = bool(i > 0 and primary_step_ev_id and isinstance(obs_data, dict))
                step_raw_obs = (
                    {"_ref_evidence_id": primary_step_ev_id, "_ref_field": "raw_observation", "recipe_id": recipe.recipe_id}
                    if is_derived_step
                    else obs_data
                )
                step_obs_val = (
                    {"_ref_evidence_id": primary_step_ev_id, "_ref_field": "observed_value", "recipe_id": recipe.recipe_id}
                    if (is_derived_step and isinstance(obs_actual_val, (dict, list)) and len(obs_actual_val) > 8)
                    else obs_actual_val
                )
                matching_rec = RuntimeEvidenceRecord(
                    evidence_id=ev_id,
                    collection_method=recipe.recipe_id,
                    target_pid=self.pid,
                    observed_value=step_obs_val,
                    raw_observation=step_raw_obs,
                    normalized_observation=step_obs_val,
                    provenance_class=prov_class,
                )
                self.collected_evidence_records.append(matching_rec)

            if i == 0:
                primary_step_ev_id = ev_id
                if inherited_parent_id:
                    matching_rec.parent_evidence_ids = [inherited_parent_id]
                    if isinstance(matching_rec.raw_details, dict):
                        matching_rec.raw_details["derived_from"] = inherited_parent_id
            elif primary_step_ev_id:
                matching_rec.parent_evidence_ids = [primary_step_ev_id]
                if isinstance(matching_rec.raw_details, dict):
                    matching_rec.raw_details["derived_from"] = primary_step_ev_id

            consumed_step_ev_ids.append(ev_id)
            is_derived_step = bool(i > 0 and primary_step_ev_id and isinstance(obs_data, dict))
            _prim_rec_for_ref = (
                self.ledger.get_authoritative_record(primary_step_ev_id)
                if (is_derived_step and self.ledger is not None)
                else None
            )
            _prim_details_for_ref = getattr(_prim_rec_for_ref, "details", None)
            if is_derived_step:
                step_ev_details = {
                    k: (
                        {"_ref_evidence_id": primary_step_ev_id, "_ref_field": f"details.{k}"}
                        if (
                            isinstance(v, (dict, list))
                            and len(v) > 8
                            and isinstance(_prim_details_for_ref, dict)
                            and k in _prim_details_for_ref
                        )
                        else v
                    )
                    for k, v in eval_result.details.items()
                }
            else:
                step_ev_details = dict(eval_result.details)
            eff_parents = [primary_step_ev_id] if (i > 0 and primary_step_ev_id) else ([inherited_parent_id] if inherited_parent_id else [])
            if eff_parents:
                step_ev_details["derived_from"] = eff_parents[0]

            # Build full payload for correlation & typed_evidence extraction first so semantic output
            # is identical to pre-deduplication; then compact bulky duplicate fields on derived records.
            ev_payload = {
                "evidence_id": ev_id,
                # The observed rule decides the category (e.g. a runaway thread is PROCESS_INSTABILITY, not a
                # deadlock); recipes that do not say fall back to their primary category.
                "problem_category": eval_result.details.get("finding_category") or recipe.problem_category,
                "recipe_id": recipe.recipe_id,
                "domain": recipe.domain,
                "finding": fact,
                "finding_classification": "OBSERVED_FACT",
                "status": "SUPPORTED",
                "details": step_ev_details,
                "address": obs_data.get("address") or obs_data.get("faulting_address"),
                "symbol": obs_data.get("pointer_name") or obs_data.get("variable_name"),
                "observed_value": obs_actual_val,
                "raw_observation": obs_data,
                "normalized_observation": obs_actual_val,
                "provenance_class": prov_class,
                **({"parent_evidence_ids": eff_parents} if eff_parents else {}),
                **({"live_capture_receipt": rcpt_dict_payload} if rcpt_dict_payload else {}),
            }
            _t_corr0 = time.monotonic()
            try:
                correlated = self.correlator.correlate(ev_payload, target_pid=self.pid)
            except Exception:  # noqa: BLE001
                correlated = {}
            finally:
                if hasattr(self, "perf_tracker"):
                    self.perf_tracker.metrics.correlation_s += max(0.0, time.monotonic() - _t_corr0)
            enriched_ev = attach_typed_evidence({**ev_payload, "correlation": correlated, "step_id": step.step_id})
            if is_derived_step:
                enriched_ev["raw_observation"] = {
                    "_ref_evidence_id": primary_step_ev_id,
                    "_ref_field": "raw_observation",
                    "recipe_id": recipe.recipe_id,
                }
                if isinstance(enriched_ev.get("observed_value"), (dict, list)) and len(enriched_ev["observed_value"]) > 8:
                    enriched_ev["observed_value"] = {
                        "_ref_evidence_id": primary_step_ev_id,
                        "_ref_field": "observed_value",
                        "recipe_id": recipe.recipe_id,
                    }
                if isinstance(enriched_ev.get("normalized_observation"), (dict, list)) and len(enriched_ev["normalized_observation"]) > 8:
                    enriched_ev["normalized_observation"] = {
                        "_ref_evidence_id": primary_step_ev_id,
                        "_ref_field": "normalized_observation",
                        "recipe_id": recipe.recipe_id,
                    }
                if isinstance(enriched_ev.get("correlation"), dict) and isinstance(enriched_ev["correlation"].get("value"), (dict, list)) and len(enriched_ev["correlation"]["value"]) > 8:
                    corr_compact = dict(enriched_ev["correlation"])
                    corr_compact["value"] = {
                        "_ref_evidence_id": primary_step_ev_id,
                        "_ref_field": "observed_value",
                        "recipe_id": recipe.recipe_id,
                    }
                    enriched_ev["correlation"] = corr_compact

            ledger_status = self._record_authoritative_evidence_in_ledger(
                ev_id=ev_id,
                recipe_id=recipe.recipe_id,
                observation_text=str(fact),
                prov_class=prov_class,
                enriched_ev=enriched_ev,
            )
            enriched_ev["ledger_status"] = ledger_status
            self.collected_evidence.append(enriched_ev)

        for j, fact in enumerate(eval_result.contradicting_facts):
            contra_ev_id = f"ev_contra_{uuid.uuid4().hex[:10]}"
            consumed_step_ev_ids.append(contra_ev_id)
            obs_contra_val = obs_data.get("observed_value") if obs_data.get("observed_value") is not None else (
                obs_data.get("value") if obs_data.get("value") is not None else None
            )
            contra_details = dict(eval_result.details)
            eff_contra_parents = [primary_step_ev_id] if (primary_step_ev_id and primary_step_ev_id != contra_ev_id) else ([inherited_parent_id] if inherited_parent_id else [])
            if eff_contra_parents:
                contra_details["derived_from"] = eff_contra_parents[0]
            elif j == 0:
                primary_step_ev_id = contra_ev_id

            contra_rec = RuntimeEvidenceRecord(
                evidence_id=contra_ev_id,
                collection_method=recipe.recipe_id,
                target_pid=self.pid,
                observed_value=obs_contra_val,
                raw_observation=obs_data,
                normalized_observation=obs_contra_val,
                provenance_class=eff_step_prov,
            )
            if eff_contra_parents:
                contra_rec.parent_evidence_ids = eff_contra_parents
            self.collected_evidence_records.append(contra_rec)

            ev_payload = {
                "evidence_id": contra_ev_id,
                "problem_category": recipe.problem_category,
                "recipe_id": recipe.recipe_id,
                "domain": recipe.domain,
                "counter_indicator": fact,
                "finding_classification": "OBSERVED_FACT",
                "status": "CONTRADICTED",
                "details": contra_details,
                "address": obs_data.get("address"),
                "observed_value": obs_contra_val,
                "raw_observation": obs_data,
                "normalized_observation": obs_contra_val,
                "provenance_class": eff_step_prov,
                **({"parent_evidence_ids": eff_contra_parents} if eff_contra_parents else {}),
                **({"live_capture_receipt": rcpt_dict_payload} if rcpt_dict_payload else {}),
            }
            _t_corr0 = time.monotonic()
            try:
                correlated = self.correlator.correlate(ev_payload, target_pid=self.pid)
            except Exception:  # noqa: BLE001
                correlated = {}
            finally:
                if hasattr(self, "perf_tracker"):
                    self.perf_tracker.metrics.correlation_s += max(0.0, time.monotonic() - _t_corr0)
            enriched_ev = attach_typed_evidence({**ev_payload, "correlation": correlated, "step_id": step.step_id})
            enriched_ev["ledger_status"] = self._record_authoritative_evidence_in_ledger(
                ev_id=contra_ev_id,
                recipe_id=recipe.recipe_id,
                observation_text=str(fact),
                prov_class=enriched_ev["provenance_class"],
                enriched_ev=enriched_ev,
            )
            self.collected_evidence.append(enriched_ev)

        if not eval_result.supporting_facts and not eval_result.contradicting_facts:
            base_ev_id = f"ev_obs_{uuid.uuid4().hex[:10]}"
            consumed_step_ev_ids.append(base_ev_id)
            obs_base_val = obs_data.get("observed_value") if obs_data.get("observed_value") is not None else (
                obs_data.get("value") if obs_data.get("value") is not None else (
                    obs_data.get("current_rss_kb") if obs_data.get("current_rss_kb") is not None else obs_data
                )
            )
            base_rec = RuntimeEvidenceRecord(
                evidence_id=base_ev_id,
                collection_method=recipe.recipe_id,
                target_pid=self.pid,
                observed_value=obs_base_val,
                raw_observation=obs_data,
                normalized_observation=obs_base_val,
                provenance_class=eff_step_prov,
            )
            self.collected_evidence_records.append(base_rec)

            ev_payload = {
                "evidence_id": base_ev_id,
                "problem_category": recipe.problem_category,
                "recipe_id": recipe.recipe_id,
                "domain": recipe.domain,
                "finding_classification": "OBSERVED_FACT",
                "status": eval_result.status,
                "details": eval_result.details,
                "observed_value": obs_base_val,
                "raw_observation": obs_data,
                "normalized_observation": obs_base_val,
                "provenance_class": eff_step_prov,
                **({"live_capture_receipt": rcpt_dict_payload} if rcpt_dict_payload else {}),
            }
            _t_corr0 = time.monotonic()
            try:
                correlated = self.correlator.correlate(ev_payload, target_pid=self.pid)
            except Exception:  # noqa: BLE001
                correlated = {}
            finally:
                if hasattr(self, "perf_tracker"):
                    self.perf_tracker.metrics.correlation_s += max(0.0, time.monotonic() - _t_corr0)
            enriched_ev = attach_typed_evidence({**ev_payload, "correlation": correlated, "step_id": step.step_id})
            enriched_ev["ledger_status"] = self._record_authoritative_evidence_in_ledger(
                ev_id=base_ev_id,
                recipe_id=recipe.recipe_id,
                observation_text=f"{recipe.recipe_id}:{eval_result.status}",
                prov_class=enriched_ev["provenance_class"],
                enriched_ev=enriched_ev,
            )
            self.collected_evidence.append(enriched_ev)

        # Record in ObservationWindow
        if self.pid and self.pid > 0:
            now_mono = time.monotonic()
            now_wall = time.time()
            sample_rss_val = int(p_st.get("VmRSS", 0)) if "p_st" in locals() else (obs_data.get("current_rss_kb") or 0)
            sample_vsz_val = int(p_st.get("VmSize", 0)) if "p_st" in locals() else 0
            sample = MemorySample(
                epoch_id=self.observation_window.sample_count(),
                monotonic_timestamp=now_mono,
                rss_kb=sample_rss_val,
                wall_clock_timestamp=now_wall,
                timestamp=now_mono,
                vsize_kb=sample_vsz_val,
                heap_vma_kb=obs_data.get("heap_kb"),
                container_sizes={obs_data.get("container_name"): obs_data.get("active_chunk_count")} if obs_data.get("container_name") else {},
                alloc_counter=obs_data.get("alloc_count"),
                free_counter=obs_data.get("free_count"),
            )
            self.observation_window.record_sample(sample)

        # Update competing hypotheses with observed facts and authoritative ledger context
        primary_ev_id = consumed_step_ev_ids[0] if consumed_step_ev_ids else None
        _ch_ctx = {"ledger": self.ledger, "investigation_id": self.investigation_id, "target_pid": self.pid}
        for ch in self.competing_hypotheses:
            ch.ledger = self.ledger
            if recipe.recipe_id in ch.applicable_diagnostic_rules or recipe.problem_category == ch.category:
                for fact in eval_result.supporting_facts:
                    try:
                        ch.add_supporting_observation(fact, evidence_id=primary_ev_id, target_context=_ch_ctx)
                    except Exception:  # noqa: BLE001
                        pass
                for fact in eval_result.contradicting_facts:
                    try:
                        ch.add_contradicting_observation(fact, evidence_id=primary_ev_id, target_context=_ch_ctx)
                    except Exception:  # noqa: BLE001
                        pass

        step.status = "COMPLETED"
        step.result = {
            "status": eval_result.status,
            "confidence": eval_result.confidence,
            "confidence_basis": eval_result.confidence_basis,
            "supporting_facts": eval_result.supporting_facts,
            "contradicting_facts": eval_result.contradicting_facts,
            "missing_evidence": eval_result.missing_evidence,
            "consumed_evidence_ids": consumed_step_ev_ids,
            "details": eval_result.details,
        }
        # Determine explicit CheckStatus (IMP-001: only count verified clean PASS checks)
        if eval_result.status == RECIPE_STATUS_SUPPORTED:
            chk_status = CheckStatus.FAIL  # Problem invariant was violated / fault observed
        elif eval_result.status == RECIPE_STATUS_CONTRADICTED:
            chk_status = CheckStatus.PASS  # Invariant satisfied / clean
            self.verified_checks_count += 1
        elif eval_result.status == RECIPE_STATUS_NOT_APPLICABLE:
            chk_status = CheckStatus.NOT_APPLICABLE
        else:
            chk_status = CheckStatus.INCONCLUSIVE

        supp_ids = [e["evidence_id"] for e in self.collected_evidence if e.get("step_id") == step.step_id and e.get("status") == "SUPPORTED"]
        contra_ids = [e["evidence_id"] for e in self.collected_evidence if e.get("step_id") == step.step_id and e.get("status") == "CONTRADICTED"]

        diagnostic_check.complete(
            status=chk_status,
            actual_observations=obs_data,
            technical_interpretation="; ".join(str(f) for f in (eval_result.supporting_facts or eval_result.contradicting_facts or []) if f is not None) or eval_result.details.get("reason", "Check executed"),
            supporting_evidence_ids=supp_ids,
            contradicting_evidence_ids=contra_ids,
            limitations=eval_result.details.get("limitations", []),
            missing_evidence=eval_result.details.get("missing_evidence", []),
        )
        self.checks.append(diagnostic_check)
        if self.methodology:
            self.methodology.add_check(diagnostic_check)

        self._record_timeline_event("STEP_EXECUTED", {
            "step_id": step.step_id,
            "recipe_id": step.recipe_id,
            "eval_status": eval_result.status,
            "confidence": eval_result.confidence,
            "consumed_evidence_ids": consumed_step_ev_ids,
        })

        # ---------------------------------------------------------------------
        # Adaptive Feedback Loop & Dynamic Replanning (Section 10 & Case O)
        # ---------------------------------------------------------------------
        remaining_steps = self.plan.steps[self.plan.current_step_index + 1:]
        if eval_result.status == RECIPE_STATUS_SUPPORTED:
            # If RSS growth was observed, dynamically schedule heap growth and object accumulation
            dynamic_followups: List[InvestigationStep] = []
            if recipe.recipe_id in _GROWTH_FOLLOWUP_TRIGGERS:
                followup_ids = ["RECIPE_HEAP_GROWTH", "RECIPE_LONG_LIVED_OBJECT_ACCUMULATION"]
                for fid in reversed(followup_ids):
                    if (
                        fid != recipe.recipe_id
                        and not any(s.recipe_id == fid for s in self.plan.steps)
                        and not any(s.recipe_id == fid for s in remaining_steps)
                    ):
                        f_rec = self.recipe_registry.get_recipe(fid)
                        if f_rec:
                            new_step = self.planner.score_and_build_step(
                                recipe=f_rec,
                                rel_weight=0.95,
                                step_id=f"step_{len(self.plan.steps) + len(remaining_steps) + 1:02d}",
                                priority=self.plan.current_step_index + 2,
                                target_assessment=self.target_assessment,
                                rationale_override=f"Dynamic follow-up: isolated from confirmed {recipe.recipe_id}",
                            )
                            new_step.dynamic_followup = True
                            remaining_steps.insert(0, new_step)
                            dynamic_followups.append(new_step)

            # Prioritize relevant follow-up steps for this category
            related_steps = [s for s in remaining_steps if s.category == recipe.problem_category]
            unrelated_steps = [s for s in remaining_steps if s.category != recipe.problem_category]
            self.plan.steps = self.plan.steps[:self.plan.current_step_index + 1] + related_steps + unrelated_steps
            self.plan.total_steps = len(self.plan.steps)

            # Phase 3.2 Principled Evidence Sufficiency & Early Stop Criteria
            # Early stop condition: if definitive fault confirmed with high confidence (>= 0.90) and no contradiction
            if eval_result.confidence >= 0.90 and not eval_result.contradicting_facts:
                leading_hyp = None
                for ch in self.competing_hypotheses:
                    if recipe.recipe_id in ch.applicable_diagnostic_rules or ch.category == recipe.problem_category:
                        leading_hyp = ch
                        break

                num_indep = len(leading_hyp.get_independent_root_sources(ledger=self.ledger)) if leading_hyp else 1
                skipped_rids = []
                for s in remaining_steps:
                    # Baseline checks are never skipped: a process can have two problems and the report must be
                    # able to say the other cheap checks were clean (or not).
                    if s.category != recipe.problem_category and s.recipe_id not in BASELINE_RECIPE_IDS:
                        if s.status != "SKIPPED":
                            s.status = "SKIPPED"
                            s.not_run_reason = "early_stop_sufficient_evidence"
                            skipped_rids.append(s.recipe_id)
                            if hasattr(self, "perf_tracker"):
                                self.perf_tracker.metrics.recipes_skipped_count += 1

                self.early_stop_rationale = {
                    "verdict": getattr(leading_hyp, "status", "CONFIRMED") if leading_hyp else "CONFIRMED",
                    "leading_hypothesis_id": leading_hyp.hypothesis_id if leading_hyp else recipe.problem_category,
                    "leading_hypothesis_title": getattr(leading_hyp, "title", recipe.problem_category),
                    "confidence_at_termination": float(eval_result.confidence),
                    "independent_roots_count": num_indep,
                    "evidence_supporting_stop": [primary_ev_id] if primary_ev_id else [],
                    "remaining_hypotheses_disposition": {
                        h.hypothesis_id: {
                            "status": h.status,
                            "confidence": h.confidence,
                            "disposition": "RULED_OUT" if h.status == "REFUTED" else "SUBORDINATE",
                        }
                        for h in self.competing_hypotheses if h != leading_hyp
                    },
                    "skipped_recipes": skipped_rids,
                    "why_skipped_recipes_cannot_change_verdict": (
                        f"Primary fault '{recipe.problem_category}' confirmed with confidence {eval_result.confidence:.2f} "
                        f"and sufficient independent corroboration; remaining skipped recipes test orthogonal or ruled-out categories."
                    ),
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                }

                # IMP-004: dynamically scheduled growth follow-ups must still execute; otherwise keep the
                # original early stop.  Baseline checks that have not run yet also keep the loop going.
                # (IMP-008: also the follow-ups scheduled by an EARLIER growth step - a supported first follow-up
                # must not cut off the second one.)
                if (not any(s.status == "PENDING" for s in dynamic_followups)
                        and not any(s.status == "PENDING" and s.dynamic_followup
                                    for s in remaining_steps)
                        and not any(s.status == "PENDING" and s.recipe_id in BASELINE_RECIPE_IDS
                                    for s in remaining_steps)):
                    if self.budget_tracker and obs_data.get("bytes_read"):
                        # IMP-009: the bytes this step measured count even when it ends the investigation early
                        self.budget_tracker.record_read(bytes_read=int(obs_data["bytes_read"]), stop_ms=0.0,
                                                        profile_id=step.recipe_id)
                    self.state = STATE_ANALYZING
                    self.plan.current_step_index += 1
                    return {"action": "COLLECT_STEP", "step_id": step.step_id, "eval_result": asdict(eval_result), "adaptive_action": "EARLY_ANOMALY_CONFIRMED"}

        elif eval_result.status == RECIPE_STATUS_CONTRADICTED:
            # Case O: Contradictory evidence introduced: update competing hypotheses via authoritative boundary
            for ch in self.competing_hypotheses:
                if recipe.recipe_id in ch.applicable_diagnostic_rules:
                    ch.add_contradicting_observation(
                        f"{recipe.recipe_id}: contradicted by runtime observation",
                        evidence_id=primary_ev_id,
                        target_context=_ch_ctx,
                    )

            # Re-rank competing hypotheses to find next discriminating recipe
            comp_res = CompetingHypothesisManager.compare(self.competing_hypotheses)
            # IMP-017: the discriminating-observation selector (ported from the retired adaptive engine) picks
            # the cheapest budget-feasible recipe whose declared observations test the most unresolved
            # hypotheses; the comparison's own recommendation is the fallback.
            from .observation_selector import select_discriminating_recipe
            _cand_ids = sorted({r for ch in self.competing_hypotheses for r in (ch.applicable_diagnostic_rules or [])})
            _cands = [rc for rc in (self.recipe_registry.get_plannable_recipe(r) for r in _cand_ids) if rc is not None]
            _done = {s.recipe_id for s in self.plan.steps[:self.plan.current_step_index + 1]}
            sel_rid, sel_log, sel_why = select_discriminating_recipe(
                self.competing_hypotheses, _cands, budget_tracker=self.budget_tracker, executed_recipe_ids=_done)
            self.observation_selection_log.append({"after_recipe": recipe.recipe_id, "selected": sel_rid,
                                                   "fallback": comp_res.recommended_discriminating_recipe,
                                                   "rationale": sel_why, "candidates": sel_log})
            if sel_rid:
                comp_res.recommended_discriminating_recipe = sel_rid
                comp_res.discrimination_rationale = sel_why
            if comp_res.recommended_discriminating_recipe:
                next_rec_id = comp_res.recommended_discriminating_recipe
                already_executed = any(s.recipe_id == next_rec_id for s in self.plan.steps[:self.plan.current_step_index + 1])
                already_in = any(s.recipe_id == next_rec_id for s in remaining_steps)
                if not already_executed and not already_in:
                    f_rec = self.recipe_registry.get_plannable_recipe(next_rec_id)
                    if f_rec:
                        discrim_step = self.planner.score_and_build_step(
                            recipe=f_rec,
                            rel_weight=0.90,
                            step_id=f"step_discrim_{len(self.plan.steps)+1:02d}",
                            priority=1,
                            target_assessment=self.target_assessment,
                            rationale_override=f"Information-gain discriminating step: {comp_res.discrimination_rationale}",
                        )
                        remaining_steps.insert(0, discrim_step)
                        self.plan.steps = self.plan.steps[:self.plan.current_step_index + 1] + remaining_steps
                        self.plan.total_steps = len(self.plan.steps)
                elif already_in:
                    target_s = next(s for s in remaining_steps if s.recipe_id == next_rec_id)
                    remaining_steps.remove(target_s)
                    target_s.priority = 1
                    target_s.step_id = f"step_discrim_{target_s.step_id}"
                    target_s.rationale = f"Information-gain discriminating step prioritized: {comp_res.discrimination_rationale}"
                    remaining_steps.insert(0, target_s)
                    self.plan.steps = self.plan.steps[:self.plan.current_step_index + 1] + remaining_steps
            else:
                for s in remaining_steps:
                    if s.category == recipe.problem_category and s.recipe_id not in BASELINE_RECIPE_IDS:
                        s.status = "SKIPPED"

        # Phase 3–5: Meaningful progress accounting, stagnation detection & evidence-driven replanning
        if getattr(self, "progress_tracker", None) is not None:
            _disc_ents: List[str] = []
            for _k in ("affected_threads", "contended_locks", "leaking_symbols", "corrupted_objects", "subjects"):
                _v = obs_data.get(_k) if isinstance(obs_data, dict) else None
                if isinstance(_v, list):
                    _disc_ents.extend(str(x) for x in _v[:8])
            _ev_items = list(eval_result.supporting_evidence or []) + list(eval_result.contradicting_evidence or [])
            _h_delta = {
                "strengthened": 1 if eval_result.status == RECIPE_STATUS_SUPPORTED else 0,
                "rejected": 1 if eval_result.status == RECIPE_STATUS_CONTRADICTED else 0,
            }
            self.progress_tracker.record_step(
                recipe_id=recipe.recipe_id,
                domain=recipe.domain,
                eval_status=eval_result.status,
                evidence_items=_ev_items,
                discovered_entities=_disc_ents,
                hypotheses_delta=_h_delta,
                is_reused=bool(is_precollected),
            )
            _rem_pending = [
                s for s in (self.plan.steps[self.plan.current_step_index + 1:] if self.plan else [])
                if s.status == "PENDING"
            ]
            _rem_domains = [str(getattr(s, "domain", "") or "") for s in _rem_pending]
            _planned_rids = {s.recipe_id for s in (self.plan.steps if self.plan else [])}
            _unplanned_plannable = [
                r for r in self.recipe_registry.list_recipes()
                if r.recipe_id not in _planned_rids
                and self.recipe_registry.get_plannable_recipe(r.recipe_id) is not None
                and getattr(r, "domain", "") != recipe.domain
            ]
            _stag = self.progress_tracker.detect_stagnation(
                remaining_domains=_rem_domains,
                unplanned_eligible_count=len(_unplanned_plannable),
            )
            if _stag.is_stagnant and self.plan is not None:
                if _stag.recommended_action == "SWITCH_DOMAIN" and _rem_pending:
                    _alt = next((s for s in _rem_pending if str(getattr(s, "domain", "") or "") != _stag.stagnant_domain), None)
                    if _alt is not None:
                        _tail = list(self.plan.steps[self.plan.current_step_index + 1:])
                        if _alt in _tail and _tail[0] is not _alt:
                            _tail.remove(_alt)
                            _tail.insert(0, _alt)
                            self.plan.steps = self.plan.steps[:self.plan.current_step_index + 1] + _tail
                            self.progress_tracker.record_replan(strategy_changed=True)
                            self._record_timeline_event("STAGNATION_STRATEGY_CHANGE", {
                                "from_domain": _stag.stagnant_domain,
                                "to_recipe": _alt.recipe_id,
                                "to_domain": getattr(_alt, "domain", ""),
                                "reason": _stag.reason,
                            })
                elif _stag.recommended_action == "EXPAND_CANDIDATES" and _unplanned_plannable:
                    _added = 0
                    for _ur in _unplanned_plannable[:3]:
                        _exp_step = self.planner.score_and_build_step(
                            recipe=_ur,
                            rel_weight=0.75,
                            step_id=f"step_expand_{len(self.plan.steps) + 1:02d}",
                            priority=len(self.plan.steps) + 1,
                            target_assessment=self.target_assessment,
                            rationale_override=f"Stagnation expansion: {_stag.reason}",
                        )
                        _exp_step.dynamic_followup = True
                        self.plan.steps.append(_exp_step)
                        _added += 1
                    if _added > 0:
                        self.plan.total_steps = len(self.plan.steps)
                        self.progress_tracker.record_replan(strategy_changed=True, new_candidates=_added)
                        self._record_timeline_event("PLAN_EXPANDED_ON_STAGNATION", {
                            "added_count": _added,
                            "reason": _stag.reason,
                        })

        # Deduct actual consumed resources into budget_tracker
        if self.budget_tracker:
            bytes_in_step = sum(
                len(_er.observed_value) if isinstance(_er.observed_value, (bytes, bytearray))
                else (len(str(_er.observed_value)) if _er.observed_value is not None else 0)
                for _er in ev_records
            )
            measured_bytes = int(obs_data.get("bytes_read") or obs_data.get("bytes_captured") or bytes_in_step)
            t_stop = float(obs_data.get("target_stop_ms", 0.0))
            self.budget_tracker.record_sample(profile_id=step.recipe_id)
            self.budget_tracker.record_read(
                bytes_read=measured_bytes,
                latency_us=float(_collect_dur_sec * 1_000_000.0),
                stop_ms=t_stop,
                is_failure=False,
                profile_id=step.recipe_id,
            )

        self.plan.current_step_index += 1

        if self.budget_tracker and not self.budget_tracker.can_continue():
            reason = self._halt_on_budget()
            return {"action": "BUDGET_EXHAUSTED", "step_id": step.step_id, "state": self.state, "reason": reason}

        if self.plan.current_step_index >= len(self.plan.steps):
            self.state = STATE_ANALYZING
        return {"action": "COLLECT_STEP", "step_id": step.step_id, "eval_result": asdict(eval_result)}

    def _step_analyze(self) -> Dict[str, Any]:
        """Synthesizes falsifiable hypotheses from collected observations and diagnostic rules."""
        _t_an0 = time.monotonic()
        self.active_hypotheses.clear()

        # Group collected evidence by category
        cat_evidence: Dict[str, List[Dict[str, Any]]] = {}
        for ev in self.collected_evidence:
            cat = ev.get("problem_category") or (self.classification_result.primary_category if self.classification_result else "UNKNOWN")
            cat_evidence.setdefault(cat, []).append(ev)

        hyp_counter = 1
        for cat, ev_list in cat_evidence.items():
            supp_ev = [
                e for e in ev_list
                if e.get("status") == "SUPPORTED"
                and _is_ledger_admitted_evidence_entry(e)
            ]
            contra_ev = [
                e for e in ev_list
                if e.get("status") == "CONTRADICTED"
                and _is_ledger_admitted_evidence_entry(e)
            ]

            # Build executable verification criteria for this problem category
            criteria = self._build_verification_criteria_for_category(cat)

            # Determine applicable diagnostic rules
            rules = list(dict.fromkeys(e.get("recipe_id") for e in ev_list if e.get("recipe_id")))

            # Evidence-based confidence (derived from criteria and recipe outcome, NOT count)
            if supp_ev and not contra_ev:
                base_conf = max(e.get("details", {}).get("confidence", 0.85) for e in supp_ev)
                hyp_status = "SUPPORTED"
                conf_basis = f"Confirmed by deterministic recipe evaluation ({', '.join(rules)}) with zero contradiction."
            elif supp_ev and contra_ev:
                base_conf = 0.45
                hyp_status = "PROPOSED"
                conf_basis = f"Ambiguous: observed {len(supp_ev)} indicators alongside {len(contra_ev)} counter-indicators."
            elif contra_ev and not supp_ev:
                base_conf = 0.10
                hyp_status = "CONTRADICTED"
                conf_basis = f"Contradicted by counter-indicators observed during zero-stop evaluation."
            else:
                base_conf = 0.20
                hyp_status = "INCONCLUSIVE"
                conf_basis = "Insufficient evidence collected to evaluate hypothesis criteria."

            # IMP-008: a rule may name what it observed (e.g. the growing owner path and rate) for the finding text
            summaries = list(dict.fromkeys(str(e.get("details", {}).get("finding_summary")) for e in supp_ev
                                           if e.get("details", {}).get("finding_summary")))
            hyp = ExpertHypothesis(
                hypothesis_id=f"HYP_{hyp_counter:02d}",
                problem_statement=f"Runtime anomaly in {cat}: observed {len(supp_ev)} corroborating indicators."
                                  + ("".join(" " + x for x in summaries[:2])),
                category=cat,
                domain=ev_list[0].get("domain", DOMAIN_ABNORMAL_RUNTIME_STATE),
                status=hyp_status,
                confidence=round(base_conf, 2),
                confidence_basis=conf_basis,
                supporting_evidence=supp_ev,
                contradicting_evidence=contra_ev,
                supporting_evidence_ids=[e.get("evidence_id") for e in supp_ev if e.get("evidence_id")],
                contradicting_evidence_ids=[e.get("evidence_id") for e in contra_ev if e.get("evidence_id")],
                applicable_diagnostic_rules=rules,
                verification_criteria=criteria,
                recommended_next_action=f"Execute deterministic multi-assertion verification against {cat} invariants.",
            )
            self.active_hypotheses.append(hyp)
            hyp_counter += 1

        # ---------------------------------------------------------------------
        # Null Hypothesis Handling (Section 4.4)
        # ---------------------------------------------------------------------
        has_any_supp = any(bool(h.supporting_evidence) for h in self.active_hypotheses)
        if not any(h.status == "SUPPORTED" for h in self.active_hypotheses) and not has_any_supp:
            # Check coverage: clean result requires explicit executed checks across applicable scope
            mem_readable = getattr(self.target_assessment, "memory_readable", False) if self.target_assessment else False
            if self.verified_checks_count >= 1 and mem_readable:
                self.active_hypotheses.append(ExpertHypothesis(
                    hypothesis_id=f"HYP_{hyp_counter:02d}",
                    problem_statement="No abnormal runtime indicators observed within investigated scope.",
                    category="HEALTHY",
                    domain=DOMAIN_ABNORMAL_RUNTIME_STATE,
                    status="SUPPORTED",
                    confidence=0.85,
                    confidence_basis=f"Zero-stop inspection completed with clean checks across {self.verified_checks_count} executed recipes and full memory access.",
                    applicable_diagnostic_rules=["RECIPE_CLEAN_HEALTH_CHECK"],
                    verification_criteria=[{"criterion_id": "CRIT_ZERO_ANOMALIES", "description": "All scheduled recipes completed without positive anomaly indicators", "expected": True}],
                    recommended_next_action="Conclude investigation or widen inspection scope.",
                ))
            else:
                # Coverage insufficient: return INCONCLUSIVE, not a healthy conclusion
                limits = list(self.target_assessment.limitations if self.target_assessment else ["Insufficient diagnostic coverage"])
                self.active_hypotheses.append(ExpertHypothesis(
                    hypothesis_id=f"HYP_{hyp_counter:02d}",
                    problem_statement="Diagnostic inspection inconclusive: insufficient evidence coverage or target access limitations.",
                    category="UNKNOWN",
                    domain=DOMAIN_ABNORMAL_RUNTIME_STATE,
                    status="INCONCLUSIVE",
                    confidence=0.20,
                    confidence_basis=f"Diagnostic coverage was insufficient ({'; '.join(limits)}). Process cannot be certified healthy.",
                    missing_evidence=limits,
                    applicable_diagnostic_rules=[],
                    recommended_next_action="Re-run investigation with elevated permissions or companion ELF DWARF symbols.",
                ))

        self._record_timeline_event("HYPOTHESES_FORMED", {
            "active_hypotheses_count": len(self.active_hypotheses),
        })
        self.state = STATE_VERIFYING
        if hasattr(self, "perf_tracker"):
            _an_dur = max(0.0, time.monotonic() - _t_an0)
            self.perf_tracker.metrics.local_analysis_s += _an_dur
            self.perf_tracker.metrics.time_spent_analyzing_s += _an_dur
            self.perf_tracker.record_hypotheses_count(len(self.active_hypotheses))
        return {"action": "ANALYZE", "state": self.state, "hypotheses_count": len(self.active_hypotheses)}

    def _build_verification_criteria_for_category(self, category: str) -> List[Dict[str, Any]]:
        """Constructs executable verification criteria for a problem category (its criteria family)."""
        family = criteria_family(category)
        if family == FAMILY_CORRUPTION:
            return [
                {"criterion_id": "CRIT_POINTER_VALID_VMA", "description": "Target address resides in valid mapped VMA and outside NULL page [0, 4096]", "expected": True},
                {"criterion_id": "CRIT_NO_POISON_PATTERN", "description": "Memory buffer does not contain allocator poison bytes (0xbaadbaad/0xdeadbeef)", "expected": True},
            ]
        elif family == FAMILY_GROWTH:
            return [
                {"criterion_id": "CRIT_RSS_GROWTH_STABLE", "description": "Process RSS growth rate across observation window is bounded (< 20%)", "expected": True},
                {"criterion_id": "CRIT_CHUNK_RECLAMATION", "description": "Allocated heap objects/chunks are reclaimed without sustained accumulation", "expected": True},
            ]
        elif family == FAMILY_DEADLOCK:
            return [
                {"criterion_id": "CRIT_NO_CIRCULAR_WAIT", "description": "Thread mutex wait-for graph contains no circular wait cycles", "expected": True},
                {"criterion_id": "CRIT_THREADS_PROGRESSING", "description": "Threads make execution progress without permanent futex lock stall", "expected": True},
            ]
        elif family == FAMILY_STATE:
            return [
                {"criterion_id": "CRIT_VALID_STATE_DOMAIN", "description": "State variable values remain within defined enum/boundary domains", "expected": True},
                {"criterion_id": "CRIT_LEGAL_STATE_TRANSITION", "description": "Observed state transitions conform to valid state machine edges", "expected": True},
            ]
        return [
            {"criterion_id": "CRIT_INVARIANT_PRESERVED", "description": "Deterministic operational invariants are preserved", "expected": True}
        ]

    def _step_verify(self) -> Dict[str, Any]:
        """Runs executable verification criteria engine across all active hypotheses."""
        _t_ver0 = time.monotonic()
        try:
            for hyp in list(self.active_hypotheses):
                self._execute_verification_for_hypothesis(hyp)

            # Filter out refuted hypotheses
            self.active_hypotheses = [h for h in self.active_hypotheses if h.status != "REFUTED"]
            self._bind_competing_candidates()
            self._record_timeline_event("HYPOTHESES_VERIFIED", {
                "active_count": len(self.active_hypotheses),
                "rejected_count": len(self.rejected_hypotheses),
            })
            self.state = STATE_NARROWING
            return {"action": "VERIFY", "state": self.state}
        finally:
            if hasattr(self, "perf_tracker"):
                _ver_dur = max(0.0, time.monotonic() - _t_ver0)
                self.perf_tracker.metrics.hypothesis_evaluation_s += _ver_dur
                self.perf_tracker.metrics.local_analysis_s += _ver_dur
                self.perf_tracker.metrics.time_spent_analyzing_s += _ver_dur

    def _bind_competing_candidates(self) -> None:
        """Stage 1, one hypothesis model: the verified hypotheses are the source of truth for the final verdict and
        for the report's competing candidates; each candidate becomes a view of the verified hypothesis that
        consumed its rules' evidence (competing_hypotheses.candidate_verdict_source)."""
        if hasattr(self, "perf_tracker"):
            eliminated = sum(1 for h in self.competing_hypotheses if getattr(h, "status", "") in ("REFUTED", "CONTRADICTED"))
            self.perf_tracker.record_hypotheses_eliminated(eliminated)
        verified = list(self.active_hypotheses) + list(self.rejected_hypotheses)
        if not verified:
            return
        # what the collected evidence says about each cause (declared predictions, typed evidence only)
        outcomes = evaluate_causes([(ch.hypothesis_id, ch.domain) for ch in self.competing_hypotheses],
                                   self.collected_evidence)
        for ch in self.competing_hypotheses:
            ch.bind_verdict(candidate_verdict_source(ch, verified, outcomes.get(ch.hypothesis_id)),
                            ledger=self.ledger)

    def _execute_verification_for_hypothesis(self, hyp: ExpertHypothesis) -> Dict[str, Any]:
        """Executes explicit verification criteria for a single hypothesis.

        Stage 1 (typed evidence): every decision below reads only the typed part of the evidence
        (``extractor.typed_evidence``: polarity, invariant claims, completeness, observed value / subject, certainty
        cap, confirmed fault) - never the text of a finding, counter-indicator or description.  Which list an item is
        in (supporting / contradicting) is the hypothesis's classification of it; the rationale strings are output."""
        results: List[Dict[str, Any]] = []
        has_fail = False
        has_pass = False

        criteria_list = hyp.verification_criteria if isinstance(hyp.verification_criteria, list) else []
        supp = [(e, typed_evidence_of(e)) for e in hyp.supporting_evidence]
        contra = [(e, typed_evidence_of(e)) for e in hyp.contradicting_evidence]
        both = supp + contra

        def first(pairs: List[Tuple[Dict[str, Any], Any]], pred: Callable[[Any], bool]) -> Optional[Dict[str, Any]]:
            return next((e for e, t in pairs if pred(t)), None)

        # IMP-009: stable heap metadata damage attributed to a named block (uncapped) is the memory-integrity proof;
        # the pointer / poison-word criteria (written for a single probed pointer) do not apply to it.
        heap_proof = first(supp, lambda t: t.polarity == POLARITY_SUPPORTS and t.corruption_confirmed
                           and t.certainty_cap != "PROBABLE")
        for crit in criteria_list:
            cid = crit.get("criterion_id", "")
            inv = CRITERION_INVARIANT.get(cid)
            outcome = "INCONCLUSIVE"
            rationale = "No observation evidence available to verify criterion."
            consumed_ids: List[str] = []
            missing_ev: List[str] = []

            if heap_proof is not None and cid in ("CRIT_POINTER_VALID_VMA", "CRIT_NO_POISON_PATTERN"):
                if cid == "CRIT_NO_POISON_PATTERN":
                    outcome = "FAIL"
                    consumed_ids.append(heap_proof.get("evidence_id", ""))
                    rationale = f"Stable heap metadata damage observed: {heap_proof.get('finding')}"
                else:
                    rationale = "Not applicable: the damage is proven by heap metadata, not by one probed pointer."
            # 1. Pointer & VMA check
            elif cid == "CRIT_POINTER_VALID_VMA":
                fault_ev = first(supp, lambda t: t.violates(inv))
                contra_ev = first(contra, lambda t: t.upholds(inv))
                if fault_ev:
                    outcome = "FAIL"  # Invariant violated -> fault confirmed
                    consumed_ids.append(fault_ev.get("evidence_id", ""))
                    rationale = f"Observed address violation: {fault_ev.get('finding')}"
                elif contra_ev:
                    outcome = "PASS"  # Invariant preserved -> fault contradicted
                    consumed_ids.append(contra_ev.get("evidence_id", ""))
                    rationale = "Target address resides in validly mapped readable VMA or represents clean idle pointer."
                else:
                    outcome = "INCONCLUSIVE"
                    missing_ev.append("pointer_address_or_vma_mapping")

            # 2. Poison bytes / magic check
            elif cid == "CRIT_NO_POISON_PATTERN":
                poison_ev = first(supp, lambda t: t.violates(inv))
                clean_ev = first(contra, lambda t: t.upholds(inv))
                if poison_ev:
                    outcome = "FAIL"
                    consumed_ids.append(poison_ev.get("evidence_id", ""))
                    rationale = f"Corruption pattern detected: {poison_ev.get('finding')}"
                elif clean_ev:
                    outcome = "PASS"
                    consumed_ids.append(clean_ev.get("evidence_id", ""))
                    rationale = "Memory slice verified intact with zero corruption or poison patterns."
                else:
                    # Verification scope (stage 1): an observed value is not a reading of the memory's bytes.  Only
                    # a rule that read the bytes (canaries, magic, heap headers) and found them intact clears this.
                    outcome = "INCONCLUSIVE"
                    missing_ev.append("memory_slice_read")
                    cut = first(contra, lambda t: t.claims_hold_without_scope(inv))
                    if cut is not None:
                        consumed_ids.append(cut.get("evidence_id", ""))
                        rationale = ("The memory was reported intact, but the observation did not cover it: "
                                     + ", ".join(typed_evidence_of(cut).incomplete_reasons) + ".")
                    else:
                        rationale = "No rule read the memory's bytes (canaries / magic / heap headers) for this hypothesis."

            # 3. Memory growth / leak check
            elif cid in ("CRIT_RSS_GROWTH_STABLE", "CRIT_CHUNK_RECLAMATION"):
                growth_ev = first(supp, lambda t: t.violates(inv))
                stable_ev = first(contra, lambda t: t.upholds(inv))
                if growth_ev:
                    outcome = "FAIL"
                    consumed_ids.append(growth_ev.get("evidence_id", ""))
                    rationale = f"Unbounded memory growth detected: {growth_ev.get('finding')}"
                elif stable_ev:
                    outcome = "PASS"
                    consumed_ids.append(stable_ev.get("evidence_id", ""))
                    rationale = "Memory footprint verified stable across observation intervals (plateau reached)."
                else:
                    outcome = "INCONCLUSIVE"
                    missing_ev.append("temporal_memory_epochs_min_3")

            # 4. Circular wait / deadlock check
            elif cid == "CRIT_NO_CIRCULAR_WAIT":
                incomplete_ev = first(both, lambda t: t.lock_graph_incomplete)
                deadlock_ev = first(supp, lambda t: t.violates(inv))
                acyclic_ev = first(contra, lambda t: t.upholds(inv))

                if incomplete_ev:
                    outcome = "INCONCLUSIVE"
                    consumed_ids.append(incomplete_ev.get("evidence_id", ""))
                    missing_ev.append("complete_lock_ownership_info")
                    rationale = "Lock ownership graph is incomplete (threads waiting on locks with unresolvable owner). Cannot determine whether graph is acyclic or contains cycles."
                elif deadlock_ev:
                    outcome = "FAIL"  # Circular wait confirmed
                    consumed_ids.append(deadlock_ev.get("evidence_id", ""))
                    rationale = f"Circular wait cycle confirmed in lock graph: {deadlock_ev.get('finding')}"
                elif acyclic_ev:
                    outcome = "PASS"
                    consumed_ids.append(acyclic_ev.get("evidence_id", ""))
                    rationale = "Complete lock graph verified acyclic with zero circular wait cycles."
                else:
                    outcome = "INCONCLUSIVE"
                    missing_ev.append("thread_wait_for_graph")

            # 5. State domain / transition check
            elif cid in ("CRIT_VALID_STATE_DOMAIN", "CRIT_LEGAL_STATE_TRANSITION"):
                trans_ev = first(supp, lambda t: t.violates(inv))
                valid_trans_ev = first(contra, lambda t: t.upholds(inv))
                if trans_ev:
                    outcome = "FAIL"
                    consumed_ids.append(trans_ev.get("evidence_id", ""))
                    rationale = f"State transition or invariant boundary violation detected: {trans_ev.get('finding')}"
                elif valid_trans_ev:
                    outcome = "PASS"
                    consumed_ids.append(valid_trans_ev.get("evidence_id", ""))
                    rationale = "Observed state transitions conform to valid specification."
                else:
                    # Verification scope (stage 1): reading a variable is not checking it against its domain or its
                    # transitions; without a rule that decided the invariant the criterion stays open.
                    outcome = "INCONCLUSIVE"
                    missing_ev.append("state_variable_value_checked_against_domain")
                    state_obs_ev = first(both, lambda t: bool(t.subject))
                    rationale = (f"Variable '{state_obs_ev.get('symbol')}' was read, but no rule checked it against its "
                                 "domain or transitions." if state_obs_ev else
                                 "No state variable was checked against its domain or transitions.")

            # 6. Clean check
            elif cid == "CRIT_ZERO_ANOMALIES":
                mem_readable = getattr(self.target_assessment, "memory_readable", False) if self.target_assessment else False
                if not hyp.contradicting_evidence and hyp.status == "SUPPORTED" and self.verified_checks_count >= 1 and mem_readable:
                    outcome = "PASS"
                    consumed_ids.extend([e.get("evidence_id", "") for e in self.collected_evidence if e.get("evidence_id")])
                    rationale = f"All {self.verified_checks_count} scheduled diagnostic checks verified clean with zero anomaly indicators."
                else:
                    outcome = "FAIL"
                    rationale = "Diagnostic checks could not be certified clean (unreadable memory or observed anomalies)."

            results.append({
                "criterion_id": cid,
                "description": crit.get("description", ""),
                "result": outcome,
                "rationale": rationale,
                "consumed_evidence_ids": [cid_val for cid_val in consumed_ids if cid_val],
                "missing_evidence": missing_ev,
            })
            if outcome == "FAIL":
                has_fail = True
            elif outcome == "PASS":
                has_pass = True

        hyp.verification_execution_results = results

        # Update hypothesis verdict based on criteria outcomes.  The clean (HEALTHY) hypothesis is the one the engine
        # builds with the zero-anomalies criterion; the engine's own "inconclusive" hypothesis has no criteria and
        # falls through to INCONCLUSIVE below.
        is_clean_hyp = any(c.get("criterion_id") == "CRIT_ZERO_ANOMALIES" for c in criteria_list)
        if is_clean_hyp:
            if has_pass and not has_fail:
                hyp.status = "CONFIRMED"
                hyp.confidence = 0.90
            else:
                hyp.status = "INCONCLUSIVE"
        else:
            # Fault hypothesis: criteria FAIL means safety invariant was violated (fault verified!)
            # Verification rule: CONFIRMED requires verified primary supporting observations with zero unrefuted counter-indicators
            has_primary_supp = any(t.polarity == POLARITY_SUPPORTS for _e, t in supp)

            # IMP-008: a rule can cap what its observation proves (e.g. unbounded growth of a still-referenced
            # container: the growth is measured, but leak vs intended accumulation is not decidable from memory)
            capped = [e for e, t in supp if t.certainty_cap == "PROBABLE"]
            uncapped = [e for e, t in supp if t.polarity == POLARITY_SUPPORTS
                        and t.certainty_cap != "PROBABLE" and t.fault_confirmed]
            if has_fail and has_primary_supp and not has_pass and capped and not uncapped:
                hyp.status = "LIKELY"
                hyp.confidence = min(max(hyp.confidence, 0.70), 0.85)
                hyp.confidence_basis = ("Observed fault criteria met, but the evidence caps the conclusion at probable: "
                                        + "; ".join(dict.fromkeys(str(e["details"].get("certainty_cap_reason", ""))
                                                                  for e in capped)))
            elif has_fail and has_primary_supp and not has_pass:
                eligible_records = self.ledger.get_eligible_evidence() if self.ledger else []
                eligible_evidence_ids = {r.evidence_id for r in eligible_records}
                missing_auth = [eid for eid in hyp.supporting_evidence_ids if eid not in eligible_evidence_ids] if self.ledger else []
                if missing_auth:
                    hyp.status = "INCONCLUSIVE"
                    hyp.confidence = min(hyp.confidence, 0.40)
                    hyp.confidence_basis = f"Observed fault criteria met, but supporting evidence lacks authoritative admission: {', '.join(missing_auth)}"
                else:
                    hyp.status = "CONFIRMED"
                    hyp.confidence = max(hyp.confidence, 0.92)
                    hyp.confidence_basis = f"Executable criteria verified fault: {'; '.join(r['rationale'] for r in results if r['result'] == 'FAIL')}"
            elif has_fail and has_primary_supp and has_pass:
                hyp.status = "LIKELY"
                hyp.confidence = min(max(hyp.confidence, 0.70), 0.80)
                hyp.confidence_basis = "Fault criteria triggered, but conflicting counter-evidence exists. Not confirmed."
            elif has_pass and not has_fail and hyp.contradicting_evidence:
                hyp.status = "REFUTED"
                hyp.confidence = min(hyp.confidence, 0.15)
                hyp.confidence_basis = "Refuted by contradictory evidence and satisfied safety invariants."
                self.rejected_hypotheses.append(hyp)
            elif hyp.contradicting_evidence and not hyp.supporting_evidence:
                hyp.status = "REFUTED"
                hyp.confidence = 0.10
                self.rejected_hypotheses.append(hyp)
            elif hyp.supporting_evidence:
                hyp.status = "LIKELY"
            else:
                hyp.status = "INCONCLUSIVE"

        return {
            "hypothesis_id": hyp.hypothesis_id,
            "status": hyp.status,
            "confidence": hyp.confidence,
            "verdict": hyp.status,
            "verification_results": results,
        }

    def _step_narrow(self) -> Dict[str, Any]:
        """Adaptive narrowing: selects final conclusion or declares inconclusive."""
        self.active_hypotheses.sort(key=lambda h: h.confidence, reverse=True)

        if not self.active_hypotheses:
            self.state = STATE_INCONCLUSIVE
            self._finalize_conclusion(
                stop_reason="ALL_HYPOTHESES_REFUTED",
                summary="All candidate fault hypotheses were refuted by deterministic observation evidence.",
            )
        elif self.active_hypotheses[0].status == "CONFIRMED":
            self.state = STATE_COMPLETED
            top_h = self.active_hypotheses[0]
            self._finalize_conclusion(
                stop_reason="HYPOTHESIS_CONFIRMED",
                summary=f"Strongest hypothesis confirmed: {top_h.problem_statement} with confidence {top_h.confidence:.2f}.",
                primary_finding=top_h.problem_statement,
                confidence=top_h.confidence,
                confidence_basis=top_h.confidence_basis,
            )
        elif self.active_hypotheses[0].confidence >= 0.70 or self.active_hypotheses[0].status == "LIKELY":
            self.state = STATE_COMPLETED
            top_h = self.active_hypotheses[0]
            self._finalize_conclusion(
                stop_reason="HYPOTHESIS_LIKELY",
                summary=f"Likely hypothesis identified: {top_h.problem_statement} with confidence {top_h.confidence:.2f}.",
                primary_finding=top_h.problem_statement,
                confidence=top_h.confidence,
                confidence_basis=top_h.confidence_basis,
            )
        else:
            self.state = STATE_INCONCLUSIVE
            self._finalize_conclusion(
                stop_reason="EVIDENCE_INSUFFICIENT",
                summary="Evidence collected was insufficient to confirm or refute competing hypotheses with high confidence.",
            )

        return {"action": "NARROW", "state": self.state, "conclusion": asdict(self.conclusion)}

    def _not_run_check(self, s: InvestigationStep) -> DiagnosticCheck:
        """The report row of a planned step left out for a structured reason (time budget of the default checks).
        It stays a required check: a baseline check left out is a coverage gap, never a pass."""
        b = dict(s.budget or {})
        total = b.get("total_s")
        why = (f"Not run: time budget of the default checks (expected {b.get('expected_cost_s')} s; "
               f"{b.get('spent_s')} s of {total if total is not None else 'unlimited'} s already spent; "
               f"per-check limit {b.get('per_check_s')} s; exceeded: {b.get('limit')}).")
        return DiagnosticCheck(
            check_id=f"CHK_{s.recipe_id}_NOT_RUN",
            methodology_id=self.methodology.methodology_id if self.methodology else "METH_GENERAL",
            recipe_id=s.recipe_id, recipe_version="2.1.8", name=s.recipe_name,
            description=f"Planned check {s.recipe_name}", technical_rationale=s.domain,
            status=CheckStatus.SKIPPED, inspected_entity=f"Target PID {self.pid} ({s.domain})",
            actual_observations={"not_run": {"reason": s.not_run_reason, **b}},
            technical_interpretation=why, is_required=True,
        )

    def _build_all_planned_and_executed_checks(self) -> List[DiagnosticCheck]:
        """Returns unified check list combining executed checks with SKIPPED and NOT_EXECUTED planned steps."""
        all_checks = list(self.checks)
        executed_recipe_ids = {c.recipe_id for c in all_checks}
        if self.plan:
            for s in self.plan.steps:
                if s.recipe_id not in executed_recipe_ids:
                    is_skipped = (s.status == "SKIPPED")
                    if is_skipped and s.not_run_reason:
                        all_checks.append(self._not_run_check(s))
                        continue
                    chk = DiagnosticCheck(
                        check_id=f"CHK_{s.recipe_id}_{'SKIPPED' if is_skipped else 'UNEXEC'}",
                        methodology_id=self.methodology.methodology_id if self.methodology else "METH_GENERAL",
                        recipe_id=s.recipe_id,
                        recipe_version="2.1.8",
                        name=s.recipe_name,
                        description=f"Planned check {s.recipe_name}",
                        technical_rationale=s.domain,
                        status=getattr(CheckStatus, "SKIPPED", CheckStatus.NOT_EXECUTED) if is_skipped else CheckStatus.NOT_EXECUTED,
                        inspected_entity=f"Target PID {self.pid} ({s.domain})",
                        technical_interpretation=(
                            "Check was skipped after earlier discriminating step resolved scope."
                            if is_skipped
                            else "Check was not executed before investigation concluded."
                        ),
                        is_required=not is_skipped,
                    )
                    all_checks.append(chk)
        return all_checks

    def _finalize_conclusion(
        self,
        stop_reason: str,
        summary: str,
        primary_finding: Optional[str] = None,
        confidence: float = 0.50,
        confidence_basis: str = "",
    ) -> DiagnosticConclusion:
        """Constructs and seals the final diagnostic conclusion using centralized verdict aggregation."""
        limitations: List[str] = []
        if self.target_assessment:
            limitations.extend(self.target_assessment.limitations)
        for rec in self.collected_evidence_records:
            if rec.collection_status == COLLECTION_STATUS_FAILED and rec.limitations:
                for lim in rec.limitations:
                    if lim not in limitations:
                        limitations.append(lim)

        all_checks = self._build_all_planned_and_executed_checks()
        agg = DiagnosticVerdictAggregator.aggregate(
            lifecycle_state=self.state,
            stop_reason=stop_reason,
            checks=all_checks,
            active_hypotheses=self.active_hypotheses,
            rejected_hypotheses=self.rejected_hypotheses,
            limitations=limitations,
            target_assessment=self.target_assessment,
            evidence_records=self.collected_evidence_records,
        )

        remediations: List[str] = []
        inconclusive_reason: Optional[str] = None
        what_was_determined: List[str] = []
        what_remains_unknown: List[str] = []
        missing_evidence_needed: List[str] = []

        is_inconclusive = (
            agg.overall_result in (VERDICT_INCONCLUSIVE, VERDICT_ABORTED)
            or self.state in (STATE_INCONCLUSIVE, STATE_BLOCKED, STATE_FAILED, STATE_BUDGET_EXHAUSTED)
            or (self.active_hypotheses and self.active_hypotheses[0].status == "INCONCLUSIVE")
        )

        if is_inconclusive:
            # 1. Distinguish inconclusive reason (Phase 3.2 Section 6)
            if self.state == STATE_BUDGET_EXHAUSTED or stop_reason in _INCONCLUSIVE_BUDGET_STOP_REASONS:
                inconclusive_reason = "BUDGET_EXHAUSTED"
            elif (
                stop_reason in _INCONCLUSIVE_UNRESPONSIVE_STOP_REASONS
                or (self.target_assessment and (not getattr(self.target_assessment, "accessible", True) or not getattr(self.target_assessment, "memory_readable", True)))
            ):
                inconclusive_reason = "TARGET_UNRESPONSIVE"
            elif (
                stop_reason in _INCONCLUSIVE_CONFLICTING_STOP_REASONS
                or any(getattr(ch, "is_disputed", False) for ch in self.competing_hypotheses)
                or any(len(getattr(ch, "contradicting_evidence_ids", [])) > 0 and len(getattr(ch, "supporting_evidence_ids", [])) > 0 for ch in self.competing_hypotheses)
            ):
                inconclusive_reason = "CONFLICTING_EVIDENCE"
            elif len(self.competing_hypotheses) >= 2 and all(ch.status not in (VERDICT_CONFIRMED, VERDICT_REFUTED) for ch in self.competing_hypotheses):
                confs = [ch.confidence for ch in self.competing_hypotheses if ch.is_viable]
                if len(confs) >= 2 and max(confs) - min(confs) < 0.20 and max(confs) >= 0.50:
                    inconclusive_reason = "AMBIGUOUS_EVIDENCE"
                else:
                    inconclusive_reason = "INSUFFICIENT_EVIDENCE"
            else:
                inconclusive_reason = "INSUFFICIENT_EVIDENCE"

            # 2. What was determined
            for ch in self.competing_hypotheses:
                if ch.status == VERDICT_REFUTED:
                    what_was_determined.append(f"Hypothesis {ch.hypothesis_id} ({ch.title or ch.category}) was refuted by authoritative evidence.")
            for chk in all_checks:
                if getattr(chk, "status", None) == CheckStatus.PASS:
                    what_was_determined.append(f"Diagnostic check {chk.name} verified nominal / clean runtime state.")

            # 3. What remains unknown
            for ch in self.competing_hypotheses:
                if ch.status not in (VERDICT_REFUTED, VERDICT_NOT_APPLICABLE):
                    what_remains_unknown.append(
                        f"Hypothesis {ch.hypothesis_id} ({ch.title or ch.category}) remains unresolved (confidence {ch.confidence:.2f})."
                    )

            # 4. Missing evidence needed
            for ch in self.competing_hypotheses:
                if ch.status not in (VERDICT_REFUTED, VERDICT_NOT_APPLICABLE):
                    for req in ch.required_observations:
                        if req not in missing_evidence_needed:
                            missing_evidence_needed.append(req)
            for lim in limitations:
                if lim not in missing_evidence_needed:
                    missing_evidence_needed.append(lim)

            # 5. Tailored remediations
            if inconclusive_reason == "TARGET_UNRESPONSIVE":
                remediations.append(
                    "Target process terminated or became unreachable during investigation; capture core dump or launch with GDB / supervisor for persistent tracing."
                )
            elif inconclusive_reason == "CONFLICTING_EVIDENCE":
                remediations.append(
                    "Authoritative evidence sources contradict; collect higher-fidelity kernel trace or core dump to resolve lock/heap state discrepancy."
                )
            elif inconclusive_reason == "AMBIGUOUS_EVIDENCE":
                remediations.append(
                    "Multiple competing failure modes are equally plausible; execute targeted discriminating recipes or provide debug symbols to separate them."
                )
            elif inconclusive_reason == "BUDGET_EXHAUSTED":
                remediations.append(
                    "Resource or step budget reached before complete discrimination; re-run with increased time/byte budget or targeted recipe profile."
                )
            else:
                remediations.append(
                    "Investigation inconclusive due to insufficient evidence or collection failures; verify target permissions, debug symbols, and process accessibility before re-running."
                )
        elif primary_finding and self.active_hypotheses:
            # by the leading hypothesis's category (stage 1: never by the words of the finding text)
            top = self.active_hypotheses[0]
            fam = criteria_family(top.category)
            if top.status == "INCONCLUSIVE" or top.category == "UNKNOWN":
                inconclusive_reason = "INSUFFICIENT_EVIDENCE"
                remediations.append(
                    "Investigation inconclusive due to insufficient evidence or collection failures; "
                    "verify target permissions, debug symbols, and process accessibility before re-running."
                )
            elif top.category == "HEALTHY":
                remediations.append("No active remediation required: runtime state verified clean within investigated scope.")
            elif fam == FAMILY_CORRUPTION:
                remediations.append("Audit pointer dereference bounds and verify memory mapping permissions before dereference.")
                remediations.append("Enable AddressSanitizer (ASan) during build: `-fsanitize=address -g`.")
            elif fam == FAMILY_GROWTH or top.category in ("HEAP_RETENTION", "RESOURCE_EXHAUSTION"):
                remediations.append("Profile heap allocations and verify balanced free/delete calls across container lifecycles.")
                remediations.append("Inspect long-lived container capacities and unbounded cache queue limits.")
            elif fam == FAMILY_DEADLOCK or top.category in ("LOCK_CONTENTION", "ORPHAN_LOCK"):
                remediations.append("Enforce strict global lock acquisition ordering hierarchy across all threads.")
                remediations.append("Consider replacing nested mutexes with lock-free structures or fine-grained atomics.")
            else:
                remediations.append("Review state transition logic and enforce assertions for valid enum state transitions.")
        elif agg.overall_result == VERDICT_HEALTHY:
            remediations.append("No active remediation required: runtime state verified clean within investigated scope.")
        else:
            remediations.append(
                "Diagnostic inspection did not confirm a specific fault; review collected evidence and limitations."
            )

        from .investigation_progress import build_recipe_dispositions, classify_diagnosis_failure
        _recipe_disps = build_recipe_dispositions(
            self.plan.steps if self.plan else [],
            self.checks,
            stop_reason=stop_reason,
        )
        _prog_sum = self.progress_tracker.to_dict() if getattr(self, "progress_tracker", None) is not None else None
        _fail_cls = classify_diagnosis_failure(
            verdict=agg.overall_result,
            stop_reason=stop_reason,
            dispositions=_recipe_disps,
            progress=_prog_sum,
            evidence_count=len(self.collected_evidence),
            error_message=summary,
        )

        self.conclusion = DiagnosticConclusion(
            investigation_id=self.investigation_id,
            target_pid=self.pid,
            status=self.state,
            stop_reason=stop_reason,
            executive_summary=summary,
            primary_finding=primary_finding or (self.active_hypotheses[0].problem_statement if self.active_hypotheses else "No primary fault identified"),
            confidence=confidence,
            confidence_basis=confidence_basis or "Derived from multi-factor diagnostic recipe evaluations.",
            supporting_evidence_chain=self.collected_evidence,
            rejected_alternatives=[h.to_dict() for h in self.rejected_hypotheses],
            missing_evidence_and_unknowns=list(limitations),
            recommended_remediations=remediations,
            diagnostic_limitations=limitations,
            overall_verdict=agg.overall_result,
            inconclusive_reason=inconclusive_reason,
            what_was_determined=what_was_determined,
            what_remains_unknown=what_remains_unknown,
            missing_evidence_needed=missing_evidence_needed,
            early_stop_rationale=self.early_stop_rationale,
            progress_summary=_prog_sum,
            recipe_dispositions=_recipe_disps,
            failure_classification=_fail_cls,
        )
        self._record_timeline_event("CONCLUSION_SEALED", {
            "status": self.state,
            "stop_reason": stop_reason,
            "confidence": confidence,
            "overall_verdict": agg.overall_result,
        })
        return self.conclusion

    # -------------------------------------------------------------------------
    # Public Query / MCP Helpers
    # -------------------------------------------------------------------------

    def get_status(self) -> Dict[str, Any]:
        """Returns the current investigation status, progress, and next recommended action."""
        progress = 0
        if self.state in TERMINAL_STATES:
            progress = 100
        elif self.state == STATE_CLASSIFYING:
            progress = 15
        elif self.state == STATE_ASSESSING:
            progress = 30
        elif self.state == STATE_PLANNING:
            progress = 45
        elif self.state == STATE_COLLECTING:
            if self.plan and self.plan.total_steps > 0:
                progress = 45 + int(35 * (self.plan.current_step_index / self.plan.total_steps))
            else:
                progress = 55
        elif self.state == STATE_ANALYZING:
            progress = 85
        elif self.state == STATE_VERIFYING or self.state == STATE_NARROWING:
            progress = 95

        next_action = "Execute next planned diagnostic step."
        if self.state in TERMINAL_STATES:
            next_action = "Review final conclusion report."
        elif self.state == STATE_CREATED:
            next_action = "Initiate problem classification."

        return {
            "investigation_id": self.investigation_id,
            "state": self.state,
            "progress_percentage": progress,
            "target_pid": self.pid,
            "problem_statement": self.raw_problem_statement,
            "active_hypotheses_count": len(self.active_hypotheses),
            "collected_evidence_count": len(self.collected_evidence),
            "checks_count": len(self.checks),
            "methodology_id": self.methodology.methodology_id if self.methodology else None,
            "methodology_name": self.methodology.name if self.methodology else None,
            "next_recommended_action": next_action,
            "is_paused": self.is_paused,
            "created_at": self.timeline[0]["timestamp"] if self.timeline else "",
            "overall_verdict": self.conclusion.overall_verdict if self.conclusion else None,
            "budget": self.budget_tracker.to_dict() if self.budget_tracker else None,
        }

    def get_methodology(self) -> Dict[str, Any]:
        """Returns the structured diagnostic methodology."""
        return self.methodology.to_dict() if self.methodology else {}

    def get_checks(self) -> List[Dict[str, Any]]:
        """Returns the list of executed and evaluated diagnostic checks."""
        return [c.to_dict() for c in self.checks]

    def get_plan(self) -> Dict[str, Any]:
        """Returns the current ordered investigation plan."""
        return self.plan.to_dict() if self.plan else {"steps": [], "total_steps": 0}

    def execute_step(self, step_id: Optional[str] = None) -> Dict[str, Any]:
        """Executes a specific step or the next pending step."""
        if not self.plan or not self.plan.steps:
            return self.step()
        if step_id:
            for idx, s in enumerate(self.plan.steps):
                if s.step_id == step_id:
                    self.plan.current_step_index = idx
                    break
        return self.step()

    def _resolve_compact_for_consumer(self, val: Any, *, _index: Optional[Dict[str, Any]] = None, compact_large_refs: bool = True) -> Any:
        """Resolve compact {'_ref_evidence_id': ...} markers fail-closed for user-facing consumers.

        When ``compact_large_refs=True`` and a reference resolves to a large dict/list (>4096 chars),
        validates the reference fail-closed via ``resolve_evidence_reference`` and returns a clean,
        non-marker summary referencing ``derived_from_evidence_id`` so reports/MCP responses never
        leak raw ``_ref_evidence_id`` markers AND never duplicate multi-MB observations N times.
        """
        if self.ledger is None or not isinstance(val, (dict, list)):
            return val
        from .evidence_ledger import (
            _build_record_index,
            is_evidence_reference,
            resolve_evidence_reference,
        )
        idx = _index if _index is not None else _build_record_index(self.ledger._records)
        sid = self.ledger.session_id

        def _walk(obj: Any) -> Any:
            if isinstance(obj, dict):
                if is_evidence_reference(obj):
                    resolved = resolve_evidence_reference(obj, idx, expected_session_id=sid)
                    if compact_large_refs and isinstance(resolved, (dict, list)):
                        try:
                            s = json.dumps(resolved, default=str)
                        except Exception:
                            s = str(resolved)
                        if len(s) > 4096:
                            summary: Dict[str, Any] = {
                                "derived_from_evidence_id": str(obj.get("_ref_evidence_id")),
                                "resolved_field": str(obj.get("_ref_field") or "raw_observation"),
                                "resolved_size_bytes": len(s),
                            }
                            if obj.get("recipe_id"):
                                summary["recipe_id"] = str(obj["recipe_id"])
                            if isinstance(resolved, dict):
                                summary["resolved_keys"] = list(resolved.keys())[:20]
                            return summary
                    return resolved
                # Fast zero-copy check: only rebuild dict if any child changed
                changed = False
                new_d = None
                for k, v in obj.items():
                    if isinstance(v, (dict, list)):
                        rv = _walk(v)
                        if rv is not v:
                            if new_d is None:
                                new_d = dict(obj)
                            new_d[k] = rv
                            changed = True
                return new_d if changed else obj
            if isinstance(obj, list):
                changed = False
                new_l = None
                for i, item in enumerate(obj):
                    if isinstance(item, (dict, list)):
                        ri = _walk(item)
                        if ri is not item:
                            if new_l is None:
                                new_l = list(obj)
                            new_l[i] = ri
                            changed = True
                return new_l if changed else obj
            return obj

        return _walk(val)

    def get_hypothesis_evidence(self, hypothesis_id: str) -> Dict[str, Any]:
        """Returns detailed supporting and contradicting evidence for a hypothesis."""
        _ghe_idx = None
        if self.ledger and hasattr(self.ledger, "validate_evidence_references"):
            self.ledger.validate_evidence_references()
            from .evidence_ledger import _build_record_index
            _ghe_idx = _build_record_index(self.ledger._records)

        def _res(val: Any) -> Any:
            return self._resolve_compact_for_consumer(val, _index=_ghe_idx, compact_large_refs=True)

        if not self.active_hypotheses and not self.rejected_hypotheses:
            self._step_analyze()
        for hyp in self.active_hypotheses + self.rejected_hypotheses:
            if hyp.hypothesis_id == hypothesis_id:
                return {
                    "hypothesis_id": hyp.hypothesis_id,
                    "problem_statement": hyp.problem_statement,
                    "category": hyp.category,
                    "confidence": hyp.confidence,
                    "status": hyp.status,
                    "supporting_evidence": _res(hyp.supporting_evidence),
                    "contradicting_evidence": _res(hyp.contradicting_evidence),
                    "supporting_evidence_ids": hyp.supporting_evidence_ids,
                    "contradicting_evidence_ids": hyp.contradicting_evidence_ids,
                    "missing_evidence": hyp.missing_evidence,
                    "verification_criteria": hyp.verification_criteria,
                    "verification_results": _res(hyp.verification_execution_results),
                }
        for ch in self.competing_hypotheses:
            if ch.hypothesis_id == hypothesis_id:
                ch.evaluate_verdict(ledger=self.ledger)
                return {
                    "hypothesis_id": ch.hypothesis_id,
                    "problem_statement": ch.title or ch.confidence_basis,
                    "category": ch.category,
                    "confidence": ch.confidence,
                    "status": ch.status,
                    "supporting_evidence": _res(ch.supporting_observations),
                    "contradicting_evidence": _res(ch.contradicting_observations),
                    "supporting_evidence_ids": ch.supporting_evidence_ids,
                    "contradicting_evidence_ids": ch.contradicting_evidence_ids,
                    "missing_evidence": ch.missing_evidence,
                    "decision_trace": _res(ch.decision_trace),
                }
        return {"error": f"Hypothesis '{hypothesis_id}' not found in investigation {self.investigation_id}"}

    def verify_hypothesis(self, hypothesis_id: str) -> Dict[str, Any]:
        """Executes deterministic verification for a specific hypothesis across active, rejected, and competing hypotheses."""
        _vf_idx = None
        if self.ledger and hasattr(self.ledger, "validate_evidence_references"):
            self.ledger.validate_evidence_references()
            from .evidence_ledger import _build_record_index
            _vf_idx = _build_record_index(self.ledger._records)

        def _res(val: Any) -> Any:
            return self._resolve_compact_for_consumer(val, _index=_vf_idx, compact_large_refs=True)

        if not self.active_hypotheses:
            self._step_analyze()
        for hyp in self.active_hypotheses + self.rejected_hypotheses:
            if hyp.hypothesis_id == hypothesis_id:
                res = self._execute_verification_for_hypothesis(hyp)
                res["supporting_evidence_ids"] = list(hyp.supporting_evidence_ids)
                res["contradicting_evidence_ids"] = list(hyp.contradicting_evidence_ids)
                res["missing_evidence"] = list(hyp.missing_evidence)
                return _res(res)
        for ch in self.competing_hypotheses:
            if ch.hypothesis_id == hypothesis_id:
                verdict_status = ch.evaluate_verdict(ledger=self.ledger)
                return {
                    "hypothesis_id": ch.hypothesis_id,
                    "status": verdict_status,
                    "verdict": verdict_status,
                    "confidence": ch.confidence,
                    "supporting_evidence_ids": list(ch.supporting_evidence_ids),
                    "contradicting_evidence_ids": list(ch.contradicting_evidence_ids),
                    "unverified_evidence_ids": list(ch.unverified_evidence_ids),
                    "rejected_evidence_reasons": dict(ch.rejected_evidence_reasons),
                    "independent_root_sources": sorted(ch.get_independent_root_sources(ledger=self.ledger)),
                    "decision_trace": _res(dict(ch.decision_trace)),
                    "verification_results": _res(list(ch.verification_results)),
                }
        return {"error": f"Hypothesis '{hypothesis_id}' not found"}

    def compare_hypotheses(self, hypothesis_ids: Optional[List[str]] = None) -> Dict[str, Any]:
        """Compares competing hypotheses side-by-side with explicit discrimination metrics."""
        _cmp_idx = None
        if self.ledger and hasattr(self.ledger, "validate_evidence_references"):
            self.ledger.validate_evidence_references()
            from .evidence_ledger import _build_record_index
            _cmp_idx = _build_record_index(self.ledger._records)

        def _res(val: Any) -> Any:
            return self._resolve_compact_for_consumer(val, _index=_cmp_idx, compact_large_refs=True)

        all_hyps = {h.hypothesis_id: h for h in (self.active_hypotheses + self.rejected_hypotheses)}

        if hypothesis_ids and any(hid in all_hyps for hid in hypothesis_ids):
            matched: List[Dict[str, Any]] = []
            for hid in hypothesis_ids:
                if hid in all_hyps:
                    h = all_hyps[hid]
                    matched.append({
                        "hypothesis_id": h.hypothesis_id,
                        "problem_statement": h.problem_statement,
                        "category": h.category,
                        "confidence": h.confidence,
                        "status": h.status,
                        "supporting_evidence_count": len(h.supporting_evidence),
                        "contradicting_evidence_count": len(h.contradicting_evidence),
                        "verification_results": _res(h.verification_execution_results),
                    })
            matched.sort(
                key=lambda x: (
                    100 if x["status"] == "CONFIRMED" else (70 if x["status"] == "LIKELY" else (50 if x["status"] == "SUPPORTED" else 10)),
                    x["confidence"],
                    x["supporting_evidence_count"] - 2 * x["contradicting_evidence_count"],
                ),
                reverse=True,
            )
            return {
                "investigation_id": self.investigation_id,
                "compared_count": len(matched),
                "hypotheses": matched,
                "recommendation": f"Select {matched[0]['hypothesis_id']} (highest confidence)" if matched else "No hypotheses to compare",
            }

        if self.competing_hypotheses:
            target_set = self.competing_hypotheses
            if hypothesis_ids:
                filtered = [h for h in self.competing_hypotheses if h.hypothesis_id in hypothesis_ids]
                if filtered:
                    target_set = filtered
            comp_res = CompetingHypothesisManager.compare(target_set, ledger=self.ledger)
            return {
                "investigation_id": self.investigation_id,
                "compared_count": len(target_set),
                "leading_hypothesis_id": comp_res.leading_hypothesis_id,
                "hypotheses": _res(comp_res.ranked_hypotheses),
                "discrimination_rationale": comp_res.discrimination_rationale,
                "eliminated_alternatives": comp_res.eliminated_alternatives,
                "unresolved_uncertainties": comp_res.unresolved_uncertainties,
                "recommended_discriminating_recipe": comp_res.recommended_discriminating_recipe,
                "recommendation": f"Select {comp_res.leading_hypothesis_id} ({comp_res.ranked_hypotheses[0]['title']})" if comp_res.ranked_hypotheses else "No hypotheses to compare",
            }

        matched = []
        ids_to_check = hypothesis_ids or list(all_hyps.keys())
        for hid in ids_to_check:
            if hid in all_hyps:
                h = all_hyps[hid]
                matched.append({
                    "hypothesis_id": h.hypothesis_id,
                    "problem_statement": h.problem_statement,
                    "category": h.category,
                    "confidence": h.confidence,
                    "status": h.status,
                    "supporting_evidence_count": len(h.supporting_evidence),
                    "contradicting_evidence_count": len(h.contradicting_evidence),
                    "verification_results": _res(h.verification_execution_results),
                })

        matched.sort(
            key=lambda x: (
                100 if x["status"] == "CONFIRMED" else (70 if x["status"] == "LIKELY" else (50 if x["status"] == "SUPPORTED" else 10)),
                x["confidence"],
                x["supporting_evidence_count"] - 2 * x["contradicting_evidence_count"],
            ),
            reverse=True,
        )

        rationale = (
            f"Leading candidate '{matched[0]['hypothesis_id']}' (status={matched[0]['status']}, conf={matched[0]['confidence']}) "
            f"has {matched[0]['supporting_evidence_count']} supporting facts vs {matched[0]['contradicting_evidence_count']} contradictions."
            if matched else "No hypotheses to compare"
        )

        return {
            "investigation_id": self.investigation_id,
            "compared_count": len(matched),
            "hypotheses": matched,
            "discrimination_rationale": rationale,
            "recommendation": f"Select {matched[0]['hypothesis_id']} ({matched[0]['problem_statement']})" if matched else "No hypotheses to compare",
        }

    def report_blocked_reason(self) -> Optional[str]:
        """Why no report may be produced for this session (planned-only), or None."""
        if not self.executed_check_count() and self.state not in _REPORTABLE_WITHOUT_CHECKS:
            return (f"investigation {self.investigation_id} is in state {self.state} and no check has been executed; "
                    "this report is PLANNED_ONLY and is not a diagnosis (run the investigation first)")
        return None

    def executed_check_count(self) -> int:
        return sum(1 for c in self.checks if c.status not in (CheckStatus.NOT_EXECUTED, CheckStatus.SKIPPED))

    def build_diagnostic_report(self) -> DiagnosticReport:
        """Assembles unified, master DiagnosticReport adhering to Phase 2.1.8 schema (Part E1 & E2).

        IMP-006: a report may be built at any time (unexecuted recipes appear as NOT_EXECUTED, never PASS).
        When no check was ever executed (planned-only) and the session did not end in a state that explains why
        nothing ran, the report is marked ``report_completeness: PLANNED_ONLY`` with overall_result INCONCLUSIVE
        and a limitation line; the one-call ``diagnose()`` never returns a verdict for such a session."""
        planned_only = self.report_blocked_reason()      # before finalising: that changes the state
        if not self.conclusion:
            self._finalize_conclusion("EXPORT_REQUESTED", "Diagnostic report requested prior to terminal state.")

        eligible_records = self.ledger.get_eligible_evidence() if self.ledger else []
        eligible_evidence_ids = {r.evidence_id for r in eligible_records}
        for hypothesis in self.active_hypotheses:
            if hypothesis.status == "CONFIRMED":
                missing_authority = sorted(set(hypothesis.supporting_evidence_ids) - eligible_evidence_ids)
                if missing_authority:
                    raise ValueError(
                        "Refusing to report a confirmed hypothesis with missing or unaccepted evidence: "
                        + ", ".join(missing_authority)
                    )
        report_evidence_records = [r for r in self.collected_evidence_records
                                   if r.evidence_id in eligible_evidence_ids]

        all_checks = self._build_all_planned_and_executed_checks()

        # Count check statuses
        total_chks = len(all_checks)
        passed_chks = sum(1 for c in all_checks if c.status == CheckStatus.PASS)
        failed_chks = sum(1 for c in all_checks if c.status == CheckStatus.FAIL)
        inconcl_chks = sum(1 for c in all_checks if c.status == CheckStatus.INCONCLUSIVE)
        na_chks = sum(1 for c in all_checks if c.status == CheckStatus.NOT_APPLICABLE)
        not_exec_chks = sum(1 for c in all_checks if c.status == CheckStatus.NOT_EXECUTED)
        err_chks = sum(1 for c in all_checks if c.status == CheckStatus.ERROR)
        skipped_chks = sum(1 for c in all_checks if c.status == getattr(CheckStatus, "SKIPPED", "SKIPPED"))
        unsupp_chks = sum(1 for c in all_checks if c.status == getattr(CheckStatus, "UNSUPPORTED", "UNSUPPORTED"))

        # Centralized Verdict Aggregation Policy (Single Source of Truth)
        agg_verdict = DiagnosticVerdictAggregator.aggregate(
            lifecycle_state=self.state,
            stop_reason=self.conclusion.stop_reason if self.conclusion else None,
            checks=all_checks,
            active_hypotheses=self.active_hypotheses,
            rejected_hypotheses=self.rejected_hypotheses,
            limitations=[lim for lim in (self.target_assessment.limitations if self.target_assessment else [])],
            target_assessment=self.target_assessment,
            evidence_records=report_evidence_records,
        )
        if self.conclusion:
            self.conclusion.overall_verdict = agg_verdict.overall_result

        sec_a = ExecutiveSummarySection(
            target_identity=f"PID {self.pid} ({self.companion_elf or 'live process'})",
            investigation_id=self.investigation_id,
            overall_result=agg_verdict.overall_result,
            most_important_findings=agg_verdict.confirmed_problems or agg_verdict.probable_problems or [agg_verdict.verdict_rationale],
            confirmed_problems=agg_verdict.confirmed_problems,
            probable_problems=agg_verdict.probable_problems,
            critical_risks=agg_verdict.critical_risks,
            unresolved_questions=agg_verdict.unresolved_questions,
            recommended_next_actions=agg_verdict.recommended_next_actions,
            verdict_rationale=agg_verdict.verdict_rationale,
            contributing_factors=agg_verdict.contributing_factors,
            limiting_factors=agg_verdict.limiting_factors,
            determining_checks=agg_verdict.determining_checks,
            determining_hypotheses=agg_verdict.determining_hypotheses,
            decision_rule_id=agg_verdict.decision_rule_id,
            problem_statement=self.raw_problem_statement,
        )

        # Section B: Target Context
        det_start = self.timeline[0]["timestamp"] if self.timeline else datetime.now(timezone.utc).isoformat()
        det_end = (
            self.conclusion.completed_at
            if (self.conclusion and getattr(self.conclusion, "completed_at", None))
            else (self.timeline[-1]["timestamp"] if self.timeline else det_start)
        )
        measured_stop_ms = 0.0
        if self.budget_tracker and hasattr(self.budget_tracker, "metrics"):
            measured_stop_ms = float(getattr(self.budget_tracker.metrics, "target_stop_duration_ms", 0.0) or 0.0)
        if measured_stop_ms == 0.0:
            for rec in report_evidence_records:
                if isinstance(rec.raw_details, dict):
                    measured_stop_ms += float(rec.raw_details.get("target_stop_ms") or rec.raw_details.get("stop_duration_ms") or 0.0)
        actual_collection_mode = getattr(self, "collection_mode", None) or (
            "STOPPED_LIVE_RUNTIME" if measured_stop_ms > 0.0 else "ZERO_STOP_LIVE_RUNTIME"
        )
        sec_b = TargetContextSection(
            target_process_name=os.path.basename(self.companion_elf) if self.companion_elf else f"process_{self.pid}",
            pid=self.pid,
            process_start_identity=f"proc_{self.pid}_{self.investigation_id}" if self.pid else None,
            binary_path=self.companion_elf,
            build_id=getattr(self.target_assessment, "build_id", None) if self.target_assessment else None,
            companion_elf=self.companion_elf,
            build_id_check=getattr(self.target_assessment, "build_id_check", None) if self.target_assessment else None,
            target_abi=getattr(self.target_assessment, "target_abi", None) if self.target_assessment else None,
            target_capabilities=self.target_assessment.capabilities if self.target_assessment else [],
            collection_mode=actual_collection_mode,
            target_stop_duration_ms=round(measured_stop_ms, 3),
            observation_interval_sec=self.observation_interval,
            observation_duration_sec=self.observation_duration,
            investigation_start_time=det_start,
            investigation_end_time=det_end,
            collection_failures=[rec.limitations[0] for rec in self.collected_evidence_records if rec.collection_status == COLLECTION_STATUS_FAILED and rec.limitations],
            environmental_limitations=self.target_assessment.limitations if self.target_assessment else [],
        )

        # Section C: Diagnostic Strategy
        executed_recipes = [c.recipe_id for c in self.checks]
        all_planned = [s.recipe_id for s in self.plan.steps] if self.plan else []
        prim_cat = self.classification_result.primary_category if self.classification_result else "UNKNOWN"
        excluded_recipes = []
        for rid in self.recipe_registry.list_recipe_ids():
            if rid not in all_planned:
                r_obj = self.recipe_registry.get_recipe(rid)
                r_dom = getattr(r_obj, "domain", "GENERAL") if r_obj else "GENERAL"
                r_cats = getattr(r_obj, "applicable_problem_categories", []) if r_obj else []
                _missing_caps = self.recipe_registry.missing_capabilities(rid)
                excluded_recipes.append({
                    "recipe_id": rid,
                    **({"unsupported_capability": _missing_caps[0]} if _missing_caps else {}),
                    "reason_excluded": (
                        f"Not supported in this mode: needs {', '.join(_missing_caps)}" if _missing_caps else
                        f"Excluded by adaptive planner: recipe domain '{r_dom}' (categories {r_cats}) "
                        f"did not match primary symptom classification '{prim_cat}'"
                    ),
                })

        sec_c = DiagnosticStrategySection(
            initial_classification=prim_cat,
            classification_confidence=self.classification_result.confidence if self.classification_result else 0.0,
            methodology_name=self.methodology.name if self.methodology else "General Diagnostic Methodology",
            methodology_selection_reason=self.methodology.selection_reason if self.methodology else "General investigation",
            recipes_executed=list(dict.fromkeys(executed_recipes)),
            recipes_excluded=excluded_recipes,
            scope_narrowing_sequence=[
                f"Narrowed to {len(self.active_hypotheses)} active candidate hypotheses based on live evidence",
                f"Evaluated {len(all_checks)} diagnostic checks against target address space",
            ],
            key_observations_driving_decisions=[e.get("finding") for e in self.collected_evidence if e.get("finding")],
            information_gain_prioritization=[h.problem_statement for h in self.active_hypotheses],
        )

        # Section D: Detailed Inspection Results
        req_checks = [c for c in all_checks if getattr(c, "is_required", getattr(c, "required", True))]
        req_passed = sum(1 for c in req_checks if c.status == CheckStatus.PASS)
        missing_cov = [c.check_id for c in req_checks if c.status != CheckStatus.PASS]

        sec_d = DetailedInspectionResultsSection(
            checks_total=total_chks,
            checks_passed=passed_chks,
            checks_failed=failed_chks,
            checks_inconclusive=inconcl_chks,
            checks_not_applicable=na_chks,
            checks_not_executed=not_exec_chks,
            checks_error=err_chks,
            checks_skipped=skipped_chks,
            checks_unsupported=unsupp_chks,
            required_checks_count=len(req_checks),
            required_checks_passed=req_passed,
            missing_coverage=missing_cov,
            checks=[c.to_dict() for c in all_checks],
        )

        # Section E: Findings & Root Cause Analysis (with explicit 5-level epistemic classification)
        findings_sec = FindingsSection()
        for idx, h in enumerate(self.active_hypotheses):
            f_id = f"FND_{idx+1:03d}"
            if h.status == "CONFIRMED" and h.category not in ("HEALTHY", "HEALTHY_PROCESS"):
                findings_sec.confirmed_root_causes.append(FindingRecord(
                    finding_id=f_id,
                    severity="CRITICAL" if any(k in h.problem_statement.upper() for k in ("CORRUPTION", "FREE", "DEADLOCK")) else "HIGH",
                    classification=CLASSIFICATION_CONFIRMED_ROOT_CAUSE,
                    problem_description=h.problem_statement,
                    affected_entity=h.category,
                    observed_behavior=h.confidence_basis,
                    technical_explanation=f"Deterministic criteria confirmed fault: {h.confidence_basis}",
                    supporting_evidence_ids=[e_id for e_id in h.supporting_evidence_ids if e_id in eligible_evidence_ids],
                    contradicting_evidence_ids=[e.get("evidence_id") for e in h.contradicting_evidence if e.get("evidence_id") in eligible_evidence_ids],
                    applicable_diagnostic_rules=h.applicable_diagnostic_rules,
                    confidence_basis=h.confidence_basis,
                    verification_status="CONFIRMED",
                    epistemic_level="confirmed_root_cause",
                ))
            elif h.status in ("LIKELY", "PROPOSED", "SUPPORTED") and h.category not in ("HEALTHY", "HEALTHY_PROCESS"):
                # IMP-009: a rule may mark its observation as a warning (e.g. stack nearly exhausted) or as INFO,
                # a degradation that is not a fault (e.g. heap retention; see diagnose: DEGRADED)
                sev = [e.get("details", {}).get("finding_severity") for e in h.supporting_evidence
                       if e.get("status") == "SUPPORTED"]
                findings_sec.probable_causes.append(FindingRecord(
                    finding_id=f_id,
                    severity=sev[0] if sev and sev[0] in ("WARNING", "INFO") and len(set(sev)) == 1 else "MEDIUM",
                    classification=CLASSIFICATION_PROBABLE_CAUSE,
                    problem_description=h.problem_statement,
                    affected_entity=h.category,
                    observed_behavior=h.confidence_basis,
                    technical_explanation="Evidence supports hypothesis but conclusive invariant failure or primary observation remains unverified.",
                    supporting_evidence_ids=[e_id for e_id in h.supporting_evidence_ids if e_id in eligible_evidence_ids],
                    contradicting_evidence_ids=[e.get("evidence_id") for e in h.contradicting_evidence if e.get("evidence_id") in eligible_evidence_ids],
                    applicable_diagnostic_rules=h.applicable_diagnostic_rules,
                    confidence_basis=h.confidence_basis,
                    verification_status="SUSPECTED",
                    epistemic_level="probable_cause",
                ))

        _rep_ref_index = None
        if self.ledger and hasattr(self.ledger, "validate_evidence_references"):
            self.ledger.validate_evidence_references()
            from .evidence_ledger import _build_record_index
            _rep_ref_index = _build_record_index(self.ledger._records)

        def _resolve_report_val(val: Any) -> Any:
            return self._resolve_compact_for_consumer(val, _index=_rep_ref_index, compact_large_refs=True)

        for ev in self.collected_evidence:
            if ev.get("finding") and ev.get("evidence_id") in eligible_evidence_ids:
                _obs_val = _resolve_report_val(ev.get("observed_value"))
                findings_sec.observed_symptoms.append(FindingRecord(
                    finding_id=f"SYM_{ev.get('evidence_id')}",
                    severity="LOW",
                    classification=CLASSIFICATION_OBSERVED_SYMPTOM,
                    problem_description=ev.get("finding", ""),
                    affected_entity=ev.get("symbol") or str(ev.get("address")),
                    observed_behavior=(str(json.loads(json.dumps(_obs_val, default=str))) if isinstance(_obs_val, (dict, list)) else str(_obs_val)),
                    supporting_evidence_ids=[ev.get("evidence_id", "")],
                    verification_status="OBSERVED",
                    epistemic_level="observation",
                ))

        # Section F: Competing Hypotheses & Authority Decisions
        all_hyps = self.active_hypotheses + self.rejected_hypotheses
        comp_dicts = []
        prim_rules_eval = []
        rej_ev_map: Dict[str, str] = {}
        indep_roots_union: Set[str] = set()
        dep_graph_union: Dict[str, List[str]] = {}
        missing_ident_recs: List[str] = []
        mismatched_ident_recs: List[str] = []

        for ch in self.competing_hypotheses:
            ch.evaluate_verdict(ledger=self.ledger)
            comp_dicts.append(_resolve_report_val(ch.to_dict()))
            if ch.primary_rule_audit:
                prim_rules_eval.append(dict(ch.primary_rule_audit))
            rej_ev_map.update(ch.rejected_evidence_reasons)
            indep_roots_union.update(ch.get_independent_root_sources(ledger=self.ledger))
            for k_dep, v_dep in ch.evidence_dependencies.items():
                dep_graph_union[k_dep] = list(v_dep)
            for eid_k, id_rec in ch.identity_validation_records.items():
                if id_rec.get("status") == "MISSING_IDENTITY":
                    missing_ident_recs.append(f"{eid_k}: {id_rec.get('reason')}")
                elif id_rec.get("status") == "IDENTITY_MISMATCH":
                    mismatched_ident_recs.append(f"{eid_k}: {id_rec.get('reason')}")

        sec_f = CompetingHypothesesSection(
            leading_hypothesis_id=self.active_hypotheses[0].hypothesis_id if self.active_hypotheses else (
                self.competing_hypotheses[0].hypothesis_id if self.competing_hypotheses else None
            ),
            hypotheses=[_resolve_report_val(h.to_dict()) for h in all_hyps] if all_hyps else comp_dicts,
            ranking_rationale="Ranked by verification status, confidence score, and net supporting vs counter-evidence without double-counting.",
            eliminated_alternatives=[
                {"hypothesis_id": rh.hypothesis_id, "rationale": rh.confidence_basis}
                for rh in self.rejected_hypotheses
            ] + [
                {"hypothesis_id": ch.hypothesis_id,
                 "rationale": "; ".join(ch.contradicting_observations) or ch.confidence_basis}
                for ch in self.competing_hypotheses if ch.status == "REFUTED"
            ],
            missing_evidence_preventing_conclusions=[m for h in self.active_hypotheses for m in h.missing_evidence] + [
                m for ch in self.competing_hypotheses for m in ch.missing_evidence
            ],
            double_counting_protections_applied=True,
            competing_candidates=comp_dicts,
            primary_evidence_rules_evaluated=prim_rules_eval,
            rejected_evidence=rej_ev_map,
        )

        # Section G: Evidence & Provenance Index
        ev_entries = []
        for rec in report_evidence_records:
            corr = next((e.get("correlation") for e in self.collected_evidence if e.get("evidence_id") == rec.evidence_id), None)
            assoc_checks = [c.check_id for c in self.checks if rec.evidence_id in c.supporting_evidence_ids or rec.evidence_id in c.contradicting_evidence_ids]
            assoc_hyps = [h.hypothesis_id for h in all_hyps if rec.evidence_id in h.supporting_evidence_ids or rec.evidence_id in h.contradicting_evidence_ids]
            rec_dur = 0.001
            if isinstance(rec.raw_details, dict) and isinstance(rec.raw_details.get("duration_sec"), (int, float)):
                rec_dur = float(rec.raw_details["duration_sec"])
            l_rec = self.ledger.get_authoritative_record(rec.evidence_id) if self.ledger else None
            p_ids = list(getattr(l_rec, "parent_evidence_ids", [])) if l_rec else list(dep_graph_union.get(rec.evidence_id, []))
            if not indep_roots_union and l_rec and not p_ids and rec.provenance_class in ("LIVE_RUNTIME_CAPTURE", "CONTROLLED_RUNTIME_REPRODUCTION"):
                indep_roots_union.add(rec.evidence_id)

            ev_entries.append(EvidenceIndexEntry(
                evidence_id=rec.evidence_id,
                collection_method=rec.collection_method,
                target_pid=rec.target_pid,
                timestamp=rec.collection_timestamp,
                duration_sec=rec_dur,
                provenance_class=rec.provenance_class,
                raw_observation=_resolve_report_val(rec.raw_observation if rec.raw_observation is not None else rec.observed_value),
                normalized_observation=_resolve_report_val(rec.normalized_observation if rec.normalized_observation is not None else rec.observed_value),
                correlated_source=_resolve_report_val(corr),
                associated_checks=assoc_checks,
                associated_hypotheses=assoc_hyps,
                parent_evidence_ids=p_ids,
                epistemic_level="derived_evidence" if p_ids else "observation",
                authority_status="VERIFIED" if l_rec is not None else "UNVERIFIED",
            ))
        sec_g_rejected = {
            rec.evidence_id: (rec.admission_reason or getattr(rec.admission_state, "value", str(rec.admission_state)))
            for rec in (self.ledger.get_audit_trail() if self.ledger else [])
            if rec.evidence_id not in eligible_evidence_ids
        }
        sec_g_rejected.update(rej_ev_map)
        if self.ledger and hasattr(self.ledger, "validate_evidence_references"):
            self.ledger.validate_evidence_references()
        sec_g = EvidenceAndProvenanceSection(
            evidence_count=len(ev_entries),
            evidence_records=ev_entries,
            independent_root_sources=sorted(indep_roots_union),
            dependency_graph=dep_graph_union,
            rejected_or_unverified_evidence=sec_g_rejected,
        )

        # Section H: Limitations & Unverified Areas
        sec_h = LimitationsSection(
            unexecuted_checks=[c.name for c in all_checks if c.status == CheckStatus.NOT_EXECUTED],
            unsupported_capabilities=[cap for cap in (self.methodology.required_target_capabilities if self.methodology else []) if cap not in (self.target_assessment.capabilities if self.target_assessment else [])],
            collection_failures=[rec.limitations[0] for rec in self.collected_evidence_records if rec.collection_status == COLLECTION_STATUS_FAILED and rec.limitations],
            missing_symbols_or_dwarf=["DWARF debug information missing from companion ELF"] if (self.target_assessment and not self.target_assessment.dwarf_available) else [],
            incomplete_temporal_observations=self.observation_window.limitations if hasattr(self.observation_window, "limitations") else [],
            incomplete_lock_graphs=["Lock graph incomplete due to unresolvable mutex owners"] if (hasattr(self.concurrency_graph, "unresolved_edges") and self.concurrency_graph.unresolved_edges) else [],
            unavailable_allocator_metadata=["Allocator metadata unavailable"] if (self.allocator_inspector and self.allocator_inspector.allocator_type == AllocatorType.UNKNOWN) else [],
            confidence_limiting_factors=agg_verdict.limiting_factors,
            missing_identity_records=missing_ident_recs,
            mismatched_identity_records=mismatched_ident_recs,
        )

        # Section I: Final Conclusions & Recommendations (Single Source of Truth: overall_conclusion == agg_verdict.overall_result)
        sec_i = FinalConclusionsSection(
            overall_conclusion=agg_verdict.overall_result,
            confirmed_problems=agg_verdict.confirmed_problems,
            probable_problems=agg_verdict.probable_problems,
            ruled_out_hypotheses=sec_f.eliminated_alternatives,
            remaining_uncertainties=agg_verdict.unresolved_questions or agg_verdict.limiting_factors,
            recommended_next_diagnostic_steps=agg_verdict.recommended_next_actions,
            expected_information_value=["Definitive verification of unresolved invariants" if agg_verdict.unresolved_questions else "Confirmation of clean execution"],
            safe_remediation_suggestions=self.conclusion.recommended_remediations if (self.conclusion and self.conclusion.recommended_remediations) else agg_verdict.recommended_next_actions,
            verdict_rationale=agg_verdict.verdict_rationale,
            decision_trace=agg_verdict.decision_trace,
        )

        if planned_only:
            sec_a.overall_result = "INCONCLUSIVE"
            sec_a.limiting_factors = list(sec_a.limiting_factors or []) + [planned_only]
            sec_h.unexecuted_checks = list(sec_h.unexecuted_checks or []) + [planned_only]
        return DiagnosticReport(
            report_completeness="PLANNED_ONLY" if planned_only else "COMPLETE",
            report_id=f"rep_{self.investigation_id}",
            investigation_id=self.investigation_id,
            generated_at=det_end,
            section_a_executive_summary=sec_a,
            section_b_target_context=sec_b,
            section_c_diagnostic_strategy=sec_c,
            section_d_detailed_inspection_results=sec_d,
            section_e_findings_and_root_cause=findings_sec,
            section_f_competing_hypotheses=sec_f,
            section_g_evidence_and_provenance=sec_g,
            section_h_limitations_and_unverified=sec_h,
            section_i_final_conclusions=sec_i,
        )

    def export_report(self, format: str = "json") -> Union[Dict[str, Any], str]:
        """Exports master diagnostic report as JSON, Markdown, or HTML."""
        fmt = format.lower()
        report = self.build_diagnostic_report()
        if fmt == "html":
            return report.to_html()
        elif fmt == "markdown" or fmt == "md":
            return report.to_markdown()
        elif fmt == "json_str":
            return report.to_json()

        res = report.to_dict()
        accepted_ids = {r.evidence_id for r in (self.ledger.get_eligible_evidence() if self.ledger else [])}
        accepted_observations = [r for r in self.collected_evidence_records if r.evidence_id in accepted_ids]
        res["report_13_points"] = {
            "1_problem_description": self.raw_problem_statement,
            "2_target_information": res.get("section_b_target_context", {}),
            "3_initial_classification": res.get("section_c_diagnostic_strategy", {}),
            "4_investigation_scope": {"targeted_recipes": [s.recipe_id for s in self.plan.steps] if self.plan else []},
            "5_executed_diagnostic_procedures": [c for c in res.get("section_d_detailed_inspection_results", {}).get("checks", []) if c.get("status") not in ("NOT_EXECUTED", "SKIPPED")],
            "6_actual_observations": [r.to_dict() for r in accepted_observations],
            "7_confirmed_findings": [h.to_dict() for h in self.active_hypotheses if h.status == "CONFIRMED"],
            "7_findings_detail": res.get("section_e_findings_and_root_cause", {}),
            "8_probable_causes": [h.problem_statement for h in self.active_hypotheses if h.status in ("CONFIRMED", "LIKELY")],
            "9_rejected_hypotheses": [h.to_dict() for h in self.rejected_hypotheses],
            "10_unresolved_hypotheses": [h.to_dict() for h in self.active_hypotheses if h.status in ("PROPOSED", "LIKELY", "INCONCLUSIVE")],
            "11_evidence_to_source_mapping": [corr for corr in [ev.get("correlation") for ev in self.collected_evidence] if corr],
            "12_missing_evidence": self.target_assessment.limitations if self.target_assessment else [],
            "13_recommended_next_actions": self.conclusion.recommended_remediations if self.conclusion else [],
        }
        res["investigation_id"] = self.investigation_id
        res["target_pid"] = self.pid
        res["problem_statement"] = self.raw_problem_statement
        res["status"] = self.state
        res["conclusion"] = asdict(self.conclusion) if self.conclusion else None
        res["plan"] = self.plan.to_dict() if self.plan else None
        res["active_hypotheses"] = [h.to_dict() for h in self.active_hypotheses]
        res["rejected_hypotheses"] = [h.to_dict() for h in self.rejected_hypotheses]
        res["timeline"] = self.timeline
        res["diagnostic_limitations"] = self.target_assessment.limitations if self.target_assessment else []
        return res

    def to_dict(self, _parts: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Serializes complete session state to a dictionary for persistence / recovery (Part F).

        ``_parts`` (internal, ``_persist_text``): ready-made values for the heavy keys, so the session file is built
        from the one key list below without deep-copying the observations first."""
        parts = _parts or {}

        def part(key: str, build: Callable[[], Any]) -> Any:
            return parts[key] if key in parts else build()

        return {
            "schema_version": "2.1.8",
            "investigation_id": self.investigation_id,
            "raw_problem_statement": self.raw_problem_statement,
            "symptom_fields": self.symptom_fields.to_dict() if self.symptom_fields else None,
            "pid": self.pid,
            "companion_elf": self.companion_elf,
            "corpus_dir": self.corpus_dir,
            "state": self.state,
            "is_paused": self.is_paused,
            "timeline": self.timeline,
            "plan": self.plan.to_dict() if self.plan else None,
            "collected_evidence": part("collected_evidence", lambda: self.collected_evidence),
            "collected_evidence_records": part("collected_evidence_records",
                                               lambda: [r.to_dict() for r in self.collected_evidence_records]),
            "active_hypotheses": [h.to_dict() for h in self.active_hypotheses],
            "rejected_hypotheses": [h.to_dict() for h in self.rejected_hypotheses],
            "conclusion": part("conclusion", lambda: asdict(self.conclusion) if self.conclusion else None),
            "classification_result": asdict(self.classification_result) if self.classification_result else None,
            "target_assessment": self.target_assessment.to_dict() if self.target_assessment else None,
            "verified_checks_count": self.verified_checks_count,
            "temporal_memory_samples": self.temporal_memory_samples,
            "ledger": part("ledger", lambda: self.ledger.to_dict() if self.ledger else None),
            "methodology": part("methodology", lambda: self.methodology.to_dict() if self.methodology else None),
            "checks": part("checks", lambda: [c.to_dict() for c in self.checks]),
            "competing_hypotheses": [h.to_dict() for h in self.competing_hypotheses],
            "default_check_budget": self.default_check_budget.to_dict(),
            "focus_selection": self.focus_selection,
            "focus_application": self.focus_application,
            "focus_epoch": int(getattr(self, "_focus_epoch", 1) or 1),
            "followup_decisions": self.followup_decisions,
            "precollected_state": self.evidence_provider.export_precollected_state() if hasattr(self.evidence_provider, "export_precollected_state") else {},
        }

    def _persist_text(self) -> str:
        """The session file text: the same content as ``to_dict()`` (a reload gives the same session), with every
        large observation payload serialized once and stored once (see extractor.session_store).  The heavy parts are
        handed over as the live objects (dataclasses become their fields while the tree is walked, the same result
        as their asdict-based to_dict) instead of being deep-copied first."""
        from .session_store import BlobInterner, encode_document, intern_observations
        it = BlobInterner()
        doc = self.to_dict(_parts={
            "collected_evidence": self.collected_evidence,
            "collected_evidence_records": self.collected_evidence_records,
            "conclusion": self.conclusion,
            "methodology": self.methodology,
            "checks": self.checks,
        })
        return encode_document(intern_observations(doc, it), it.blobs)

    def reconcile_durability(self) -> Dict[str, Any]:
        """Reconciles durability state after an unknown commit outcome or crash (Part F)."""
        target_path = os.path.join(self._investigations_dir, f"{self.investigation_id}.json")
        if os.path.islink(self._investigations_dir) or (os.path.lexists(target_path) and os.path.islink(target_path)):
            return {
                "investigation_id": self.investigation_id,
                "reconciled": False,
                "outcome": DurableCommitOutcome.NOT_COMMITTED.value,
                "details": "Symlink detected on investigation directory or target file",
            }
        if not os.path.exists(target_path):
            return {
                "investigation_id": self.investigation_id,
                "reconciled": False,
                "outcome": DurableCommitOutcome.NOT_COMMITTED.value,
                "details": f"Target file does not exist on disk: {target_path}",
            }
        try:
            st = os.stat(target_path)
            if (st.st_mode & 0o777) != 0o600:
                os.chmod(target_path, 0o600)
            with open(target_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            if data.get("investigation_id") != self.investigation_id:
                return {
                    "investigation_id": self.investigation_id,
                    "reconciled": False,
                    "outcome": DurableCommitOutcome.NOT_COMMITTED.value,
                    "details": "Mismatched investigation_id in persisted file",
                }
            dir_fd = os.open(self._investigations_dir, os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
            return {
                "investigation_id": self.investigation_id,
                "reconciled": True,
                "outcome": DurableCommitOutcome.COMMITTED.value,
                "details": "Persisted state verified and directory fsync completed",
            }
        except Exception as e:
            return {
                "investigation_id": self.investigation_id,
                "reconciled": False,
                "outcome": DurableCommitOutcome.COMMIT_UNKNOWN.value,
                "details": f"Reconciliation failed: {e}",
            }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "AdaptiveInvestigationSession":
        """Reconstructs session state from a serialized dictionary with schema migration and authority re-validation (Part A5 & F)."""
        if not isinstance(data, dict) or not data.get("investigation_id"):
            raise ValueError("Invalid or corrupted session dictionary: missing investigation_id")
        from .session_store import resolve_blobs
        data = resolve_blobs(data)  # a session file stores each large observation once (extractor.session_store)

        sess = cls(
            investigation_id=str(data["investigation_id"]),
            problem_statement=str(data.get("raw_problem_statement") or data.get("problem_statement") or ""),
            pid=data.get("pid"),
            companion_elf=data.get("companion_elf"),
            corpus_dir=data.get("corpus_dir"),
            symptom_fields=data.get("symptom_fields"),
            default_check_budget=data.get("default_check_budget"),
            focus_selection=data.get("focus_selection"),
            _persist_on_create=False,
        )
        if isinstance(data.get("focus_application"), dict):
            sess.focus_application = dict(data["focus_application"])
            sess._focus_collected = sess.focus_application.get("status") in ("applied", "partially_applied")
            sess._focus_epoch = int(data.get("focus_epoch") or sess.focus_application.get("capture_epoch") or 1)
        sess.state = data.get("state", STATE_CREATED)
        sess.is_paused = bool(data.get("is_paused", False))
        sess.timeline = list(data.get("timeline", []))
        if data.get("plan") and isinstance(data["plan"], dict):
            sess.plan = InvestigationPlan.from_dict(data["plan"])
        sess.collected_evidence = list(data.get("collected_evidence", []))
        sess.collected_evidence_records = [
            RuntimeEvidenceRecord.from_dict(r) for r in data.get("collected_evidence_records", [])
            if isinstance(r, dict)
        ]
        if data.get("ledger") and isinstance(data["ledger"], dict):
            sess_ts = getattr(sess.adapter, "trust_store", None)
            sess.ledger = EvidenceLedger.from_dict(data["ledger"], trust_store=sess_ts)
            if hasattr(sess.ledger, "trust_store") and getattr(sess.ledger, "trust_store", None) is None:
                sess.ledger.trust_store = sess_ts
        sess.active_hypotheses = [
            ExpertHypothesis.from_dict(h) for h in data.get("active_hypotheses", [])
            if isinstance(h, dict)
        ]
        sess.rejected_hypotheses = [
            ExpertHypothesis.from_dict(h) for h in data.get("rejected_hypotheses", [])
            if isinstance(h, dict)
        ]
        sess.verified_checks_count = int(data.get("verified_checks_count", 0))
        sess.followup_decisions = [d for d in data.get("followup_decisions") or [] if isinstance(d, dict)]
        sess.temporal_memory_samples = list(data.get("temporal_memory_samples", []))
        if data.get("classification_result") and isinstance(data["classification_result"], dict):
            valid_cr = {f.name for f in fields(ProblemClassificationResult)}
            cr_in = dict(data["classification_result"])
            cr_defaults = {
                "raw_query": sess.raw_problem_statement,
                "normalized_query": sess.raw_problem_statement.lower(),
                "primary_category": "UNKNOWN",
                "candidate_categories": [],
                "confidence": 0.5,
                "extracted_entities": {},
                "is_vague": False,
            }
            cr_defaults.update({k: v for k, v in cr_in.items() if k in valid_cr})
            sess.classification_result = ProblemClassificationResult(**cr_defaults)
        if data.get("target_assessment") and isinstance(data["target_assessment"], dict):
            valid_ta = {f.name for f in fields(TargetAssessmentResult)}
            ta_in = dict(data["target_assessment"])
            ta_defaults = {
                "pid": sess.pid,
                "accessible": False,
                "thread_count": 0,
                "memory_regions_count": 0,
                "rss_kb": 0,
                "companion_elf_path": sess.companion_elf,
                "companion_elf_valid": False,
                "dwarf_available": False,
                "capabilities": [],
                "limitations": [],
                "prerequisites_met": False,
            }
            ta_defaults.update({k: v for k, v in ta_in.items() if k in valid_ta})
            sess.target_assessment = TargetAssessmentResult(**ta_defaults)
        if data.get("conclusion") and isinstance(data["conclusion"], dict):
            valid_dc = {f.name for f in fields(DiagnosticConclusion)}
            dc_in = dict(data["conclusion"])
            dc_defaults = {
                "investigation_id": sess.investigation_id,
                "target_pid": sess.pid,
                "status": sess.state,
                "stop_reason": "UNKNOWN",
                "executive_summary": "",
                "primary_finding": "",
                "confidence": 0.0,
                "confidence_basis": "",
                "supporting_evidence_chain": [],
                "rejected_alternatives": [],
                "missing_evidence_and_unknowns": [],
                "recommended_remediations": [],
                "diagnostic_limitations": [],
            }
            dc_defaults.update({k: v for k, v in dc_in.items() if k in valid_dc})
            sess.conclusion = DiagnosticConclusion(**dc_defaults)
        if data.get("methodology") and isinstance(data["methodology"], dict):
            sess.methodology = DiagnosticMethodology.from_dict(data["methodology"])
        if data.get("checks") and isinstance(data["checks"], list):
            sess.checks = [DiagnosticCheck.from_dict(c) for c in data["checks"] if isinstance(c, dict)]
        if data.get("competing_hypotheses") and isinstance(data["competing_hypotheses"], list):
            sess.competing_hypotheses = [
                CompetingHypothesis.from_dict(h, ledger=sess.ledger)
                for h in data["competing_hypotheses"]
                if isinstance(h, dict)
            ]
        # one hypothesis model: candidates are re-bound to the verified hypotheses (never trusted from disk)
        if data.get("precollected_state") and hasattr(sess.evidence_provider, "import_precollected_state"):
            sess.evidence_provider.import_precollected_state(data.get("precollected_state"))
        if any(h.verification_execution_results for h in sess.active_hypotheses + sess.rejected_hypotheses):
            sess._bind_competing_candidates()
        return sess


# -----------------------------------------------------------------------------
# 9. Investigation Engine Registry
# -----------------------------------------------------------------------------

class ExpertDiagnosticEngine:
    """Session coordinator and registry for adaptive expert investigations."""

    # Optional read-only hook: callable(session) -> timeline listener or None, called when a session is created.
    session_listener_factory: Optional[Callable[[AdaptiveInvestigationSession], Any]] = None

    def __init__(self, corpus_dir: Optional[str] = None):
        from .corpus_retention import resolve_corpus_dir
        self.corpus_dir = resolve_corpus_dir(corpus_dir)
        os.makedirs(self.corpus_dir, mode=0o700, exist_ok=True)
        try:
            os.chmod(self.corpus_dir, 0o700)
        except Exception:
            pass
        self._investigations_dir = os.path.join(self.corpus_dir, "investigations")
        os.makedirs(self._investigations_dir, exist_ok=True)
        self.sessions: Dict[str, AdaptiveInvestigationSession] = {}

    def start_investigation(
        self,
        problem_statement: str,
        pid: Optional[int] = None,
        companion_elf: Optional[str] = None,
        investigation_id: Optional[str] = None,
        adapter: Optional[TargetExecutionAdapter] = None,
        expert_overrides: Optional[List[Any]] = None,
        manual_invariants: Optional[List[Any]] = None,
        observation_interval: Optional[float] = None,
        observation_duration: Optional[float] = None,
        target_recipe: Optional[str] = None,
        target_expressions: Optional[List[str]] = None,
        recipe_thresholds: Optional[Dict[str, Any]] = None,
        budget_tracker: Optional[ObservationBudgetTracker] = None,
        budget_limits: Optional[ObservationBudgetLimits] = None,
        symptom_fields: Any = None,
        default_check_budget: Any = None,
        focus_selection: Optional[Dict[str, Any]] = None,
    ) -> AdaptiveInvestigationSession:
        """Launches a new adaptive investigation session (symptom_fields: optional structured symptom input)."""
        inv_id = investigation_id or f"inv_{uuid.uuid4().hex[:12]}"
        session = AdaptiveInvestigationSession(
            investigation_id=inv_id,
            problem_statement=problem_statement,
            pid=pid,
            companion_elf=companion_elf,
            corpus_dir=self.corpus_dir,
            adapter=adapter,
            expert_overrides=expert_overrides,
            manual_invariants=manual_invariants,
            observation_interval=observation_interval,
            observation_duration=observation_duration,
            target_recipe=target_recipe,
            target_expressions=target_expressions,
            recipe_thresholds=recipe_thresholds,
            budget_tracker=budget_tracker,
            budget_limits=budget_limits,
            symptom_fields=symptom_fields,
            default_check_budget=default_check_budget,
            focus_selection=focus_selection,
        )
        self.sessions[inv_id] = session
        factory = self.session_listener_factory
        if factory is not None:
            try:
                session.timeline_listener = factory(session)
            except Exception:  # noqa: BLE001 - a read-only observer hook must never affect a diagnosis
                pass
        return session

    def run_recipe(
        self,
        recipe_id: str,
        pid: Optional[int] = None,
        companion_elf: Optional[str] = None,
        expressions: Optional[List[str]] = None,
        thresholds: Optional[Dict[str, Any]] = None,
        adapter: Optional[TargetExecutionAdapter] = None,
        budget: Optional[ObservationBudgetTracker] = None,
        budget_limits: Optional[ObservationBudgetLimits] = None,
    ) -> Dict[str, Any]:
        """Runs a targeted deterministic diagnostic recipe from the registry with budget enforcement."""
        from .diagnostic_recipes import DiagnosticRecipeRegistry
        recipe = DiagnosticRecipeRegistry.get_recipe(recipe_id)
        if not recipe:
            norm = recipe_id.strip().upper()
            if not norm.startswith("RECIPE_"):
                recipe = DiagnosticRecipeRegistry.get_recipe(f"RECIPE_{norm}")
            if not recipe:
                for rid in DiagnosticRecipeRegistry.list_recipe_ids():
                    if rid.upper() == norm or rid.replace("RECIPE_", "").upper() == norm:
                        recipe = DiagnosticRecipeRegistry.get_recipe(rid)
                        break
        if not recipe:
            raise ValueError(f"Recipe '{recipe_id}' not found in DiagnosticRecipeRegistry")

        session = self.start_investigation(
            problem_statement=f"Targeted execution of diagnostic recipe {recipe.recipe_id}: {recipe.name}",
            pid=pid,
            companion_elf=companion_elf,
            adapter=adapter,
            target_recipe=recipe.recipe_id,
            target_expressions=expressions,
            recipe_thresholds=thresholds,
            budget_tracker=budget,
            budget_limits=budget_limits,
        )

        conclusion = session.run_to_completion()
        check = next((c for c in session.checks if c.recipe_id == recipe.recipe_id), None)
        records = session.ledger.get_records()

        res = {
            "investigation_id": session.investigation_id,
            "recipe_id": recipe.recipe_id,
            "recipe_name": recipe.name,
            "domain": recipe.domain,
            "category": recipe.problem_category,
            "status": session.state if session.state == STATE_BUDGET_EXHAUSTED else (getattr(check, "status", session.state)),
            "outcome": getattr(check, "outcome", session.state),
            "state": session.state,
            "stop_reason": getattr(conclusion, "stop_reason", None) or (session.state if session.state == STATE_BUDGET_EXHAUSTED else None),
            "confidence": conclusion.confidence if conclusion else "medium",
            "findings": [
                asdict(f) if hasattr(f, "__dataclass_fields__") else f
                for f in (conclusion.findings if conclusion and hasattr(conclusion, "findings") else [])
            ],
            "checks": [c.to_dict() if hasattr(c, "to_dict") else asdict(c) for c in session.checks],
            "evidence_records": [r.to_dict() for r in records],
            "evidence_count": len(records),
            "limitations": conclusion.diagnostic_limitations if conclusion and hasattr(conclusion, "diagnostic_limitations") else [],
            "budget": session.budget_tracker.to_dict() if session.budget_tracker else None,
            "budget_metrics": asdict(session.budget_tracker.metrics) if (session.budget_tracker and hasattr(session.budget_tracker, "metrics")) else None,
            "conclusion": conclusion.to_dict() if hasattr(conclusion, "to_dict") else (asdict(conclusion) if conclusion else None),
        }
        return res
        self.sessions[inv_id] = session
        return session

    def get_session(self, investigation_id: str) -> Optional[AdaptiveInvestigationSession]:
        """Retrieves an existing investigation session by ID from memory or disk."""
        if investigation_id in self.sessions:
            return self.sessions[investigation_id]

        disk_path = os.path.join(self._investigations_dir, f"{investigation_id}.json")
        if os.path.islink(disk_path):
            raise InvestigationPersistenceError(
                f"Refusing to load from symlink: {disk_path}",
                outcome=DurableCommitOutcome.NOT_COMMITTED,
            )
        if os.path.exists(disk_path):
            try:
                with open(disk_path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                sess = AdaptiveInvestigationSession.from_dict(data)
                self.sessions[investigation_id] = sess
                return sess
            except InvestigationPersistenceError:
                raise
            except Exception as e:
                raise InvestigationPersistenceError(
                    f"Corrupted investigation session state on disk for '{investigation_id}': {e}",
                    outcome=DurableCommitOutcome.NOT_COMMITTED,
                    cause=e,
                ) from e
        return None

    def recover_session(self, investigation_id: str) -> Optional[AdaptiveInvestigationSession]:
        """Recovers an investigation session from disk and reconciles durability state."""
        sess = self.get_session(investigation_id)
        if sess:
            sess.reconcile_durability()
        return sess

    def list_sessions(self) -> List[Dict[str, Any]]:
        """Lists metadata for all active and completed sessions."""
        return [sess.get_status() for sess in self.sessions.values()]

    def continue_investigation(
        self,
        investigation_id: str,
        *,
        adapter: Optional[TargetExecutionAdapter] = None,
        collected_only: bool = False,
        additional_wall_clock_s: float = 120.0,
        additional_bytes: int = 64 * 1024 * 1024,
        additional_samples: int = 200,
        disable_default_check_budget: bool = True,
        max_steps: Optional[int] = None,
        focus_selection: Optional[Dict[str, Any]] = None,
    ) -> AdaptiveInvestigationSession:
        """Loads an existing session by ID and continues diagnosing from already-collected data."""
        sess = self.get_session(investigation_id)
        if sess is None:
            raise ValueError(f"Investigation session '{investigation_id}' not found in {self.corpus_dir}")
        if focus_selection is not None:
            from .preflight_focus import normalize_and_validate_focus_selection
            req_focus = normalize_and_validate_focus_selection(focus_selection)
            orig_focus = getattr(sess, "focus_selection", None)
            if orig_focus is not None:
                if req_focus.get("selection_digest") != orig_focus.get("selection_digest"):
                    raise ValueError(
                        f"Resume focus_selection digest mismatch: original={orig_focus.get('selection_digest')}, "
                        f"requested={req_focus.get('selection_digest')}"
                    )
                orig_bid = (orig_focus.get("debug_image") or {}).get("build_id") or ""
                req_bid = (req_focus.get("debug_image") or {}).get("build_id") or ""
                if orig_bid and req_bid and orig_bid != req_bid:
                    raise ValueError(f"Resume Build ID mismatch: original={orig_bid}, requested={req_bid}")
                orig_pi = (orig_focus.get("target") or {}).get("process_identity") or {}
                req_pi = (req_focus.get("target") or {}).get("process_identity") or {}
                if orig_pi.get("process_start_time") and req_pi.get("process_start_time") and orig_pi["process_start_time"] != req_pi["process_start_time"]:
                    raise ValueError("Resume process_identity mismatch: process_start_time changed")
            else:
                raise ValueError(
                    "Cannot attach a new focus_selection when resuming an investigation originally started without focus"
                )
        factory = self.session_listener_factory
        if factory is not None:
            try:
                sess.timeline_listener = factory(sess)
            except Exception:  # noqa: BLE001
                pass
        if adapter is not None:
            from .capture_backend import DurableTrustStore, get_default_trust_store
            eff_ts = getattr(adapter, "trust_store", None) or getattr(sess.adapter, "trust_store", None) or get_default_trust_store()
            if eff_ts is None:
                eff_ts = DurableTrustStore(os.path.join(sess.corpus_dir, "trust_store.json"))
            adapter.trust_store = eff_ts
            if sess.ledger is not None and getattr(sess.ledger, "trust_store", None) is None:
                sess.ledger.trust_store = eff_ts
            sess.adapter = adapter
            sess.evidence_provider.adapter = adapter
            sess.correlator.adapter = adapter
        sess.continue_investigation(
            collected_only=collected_only,
            additional_wall_clock_s=additional_wall_clock_s,
            additional_bytes=additional_bytes,
            additional_samples=additional_samples,
            disable_default_check_budget=disable_default_check_budget,
            max_steps=max_steps,
        )
        return sess


# =============================================================================
# IMP-006 (thin version): single `diagnose` entry point
# =============================================================================
# One call: classify -> assess -> plan -> execute (run_to_completion) -> conclude -> report.
# It composes ExpertDiagnosticEngine.start_investigation / run_to_completion /
# build_diagnostic_report; it adds no engine and no verdict logic.  The verdict is the
# DiagnosticVerdictAggregator's (HEALTHY, INCONCLUSIVE, ...), copied unchanged.
#
# DiagnoseResult schema (all keys always present, JSON-serialisable via ``to_dict``):
#   schema_version   str   "1"
#   verdict          str   aggregator vocabulary: CONFIRMED_FAULT | PROBABLE_FAULT | FAULT | DEGRADED |
#                          HEALTHY | INCONCLUSIVE | ABORTED.  INCONCLUSIVE whenever the diagnosis could
#                          not run to completion (bad PID, missing debug image, stage exception, ...).
#   confidence       float 0..1 (engine's conclusion confidence; 0.0 when nothing ran)
#   confidence_basis str
#   summary          str   one or two plain sentences
#   findings         list  {category, severity, status, description, subjects, subject_details,
#                           recipe_ids, evidence_ids}.  category = the engine's problem identifier
#                          (e.g. DEADLOCK_INDICATORS, MEMORY_LEAK); subjects = flat list of the
#                          concrete names the evidence exposed (lock names, thread ids, function names,
#                          variable names, "file:line"); [] when the evidence exposed none.
#                          subject_details = same names as {kind, name}.
#                          location_candidates = statically derived source-line candidates (never observed, never
#                          in subjects): {basis "static", observed false, status, candidates [{rank, location,
#                          function, statement, action, reason, reason_ko}], ...}; extractor.static_location_candidates.
#   checks_run      list  {check_id, recipe_id, name, status, duration_s, limitations}; executed only
#   not_covered      list  {kind, item, reason}; everything that could not be examined (check statuses
#                          INCONCLUSIVE/ERROR/NOT_APPLICABLE/UNSUPPORTED/NOT_EXECUTED, engine limitations,
#                          features unsupported on the target ABI, budget exhaustion, missing debug image,
#                          pre-flight / stage failures).
#   collection_impact {capture_mode, measured_stop_ms, zero_stop (bool), bytes_read, wall_clock_ms,
#                          samples_collected, budget_exhausted}.  diagnose never requests a stop mode.
#   report_path      str|None  JSON report written to <corpus>/reports/<investigation_id>.report.json
#   report           dict|None only with include_report=True
#   investigation_id str|None
#   target           {pid, process_name, abi (target_abi.TargetABI.to_dict() or None), debug_image}
#   state            str   final session lifecycle state (or "NOT_RUN")
#   stop_reason      str|None
#   duration_s       float wall time of the call
#   healthy_scope    dict  the HEALTHY rule (extractor.healthy_verdict, docs/HEALTHY_VERDICT.md) applied to this run:
#                          {rule, healthy (bool), checked [{recipe_id, what, what_ko, result}],
#                           not_checked [{kind, item, label, label_ko, reason}] (scope limits of a HEALTHY verdict),
#                           blocking [{kind, item, reason}] (why the run is NOT healthy; empty when HEALTHY)}.
#                          verdict == HEALTHY  <=>  healthy_scope.healthy.
#   symptom_interpretation dict  how the symptom was read (extractor.symptom_interpretation): {symptom_class,
#                          source (text|structured|default), understood (False: LOW confidence, the broad plan
#                          was used and the report says so), confidence_level (HIGH|LOW), confidence, reason
#                          (clear|no_match|weak_evidence|conflicting_classes), primary_category, broad_plan,
#                          scores, competing_class, text_class, fields}; {} when the run ended before classification.
#   process_profile  dict  what the diagnosis learned about the process itself, from data it already collected
#                          (extractor.process_profile.build_process_profile; docs/ui-redesign/API_CONTRACT.md):
#                          {version, available, window, summary, runtime, threads, memory, locks, resources, modules,
#                           not_observed}; a section is present only when something was observed for it; {} when the
#                          run ended before any check ran.  The same dict is the report's ``process_profile`` key.
DIAGNOSE_SCHEMA_VERSION = "1"
DIAGNOSE_DEFAULT_SYMPTOM = "general health check"

_SUBJECT_SKIP_KEYS = {"threads", "callstacks_info", "locks", "observation_window", "thread_summary",
                      "thread_sampling", "long_wait_threads",
                      # IMP-008: per-walk totals and growth NOT attributed to an owner carry no subject names
                      "heap_walks", "held_growth", "memory_trend"}
# IMP-010: thread findings of the time-series sampler (rows are dicts of {tid, name, function, ...})
_SUBJECT_THREAD_ROW_KEYS = ("runaway_threads", "zombie_threads", "d_state_threads", "stalled_lock_waits")
_SUBJECT_KEY_KIND = {
    "lock_name": "lock",
    "fd_target": "resource",  # IMP-018: what a leaking file descriptor refers to (socket / pipe / path)
    "tid": "thread", "waiter_tid": "thread", "owner_tid": "thread", "held_by_tid": "thread",
    "waiter_name": "thread_name", "owner_name": "thread_name", "held_by_thread_name": "thread_name",
    "thread_name": "thread_name",
    "function_name": "function",
    "source_location": "source_location",
    "variable": "variable", "variable_name": "variable", "symbol": "variable",
    "expression": "variable", "source_variable": "variable",
    # IMP-008 leak attribution: the owning variable / its normalised growth path; for unreachable growth the
    # thread whose arena holds the blocks (evidence-based, see leak_attribution.arena_threads)
    "variable_path": "variable",
    "allocating_thread_name": "thread_name", "allocating_thread_tid": "thread",
    # use-after-free (recipe_plugins/use_after_free): the freed chunk a dangling pointer refers to / was written
    "freed_chunk": "heap_chunk",
}


@dataclass
class DiagnoseResult:
    """Stable result of :func:`diagnose`; see the schema comment above."""
    verdict: str = "INCONCLUSIVE"
    confidence: float = 0.0
    confidence_basis: str = ""
    summary: str = ""
    findings: List[Dict[str, Any]] = field(default_factory=list)
    checks_run: List[Dict[str, Any]] = field(default_factory=list)
    not_covered: List[Dict[str, Any]] = field(default_factory=list)
    collection_impact: Dict[str, Any] = field(default_factory=dict)
    report_path: Optional[str] = None
    report: Optional[Dict[str, Any]] = None
    investigation_id: Optional[str] = None
    target: Dict[str, Any] = field(default_factory=dict)
    state: str = "NOT_RUN"
    stop_reason: Optional[str] = None
    duration_s: float = 0.0
    schema_version: str = DIAGNOSE_SCHEMA_VERSION
    healthy_scope: Dict[str, Any] = field(default_factory=dict)
    symptom_interpretation: Dict[str, Any] = field(default_factory=dict)
    process_profile: Dict[str, Any] = field(default_factory=dict)
    verdict_qualifier: str = ""
    coverage_summary: Dict[str, Any] = field(default_factory=dict)
    coverage_detail: Dict[str, Any] = field(default_factory=dict)
    notable_observations: List[Dict[str, Any]] = field(default_factory=list)
    liveness: Dict[str, Any] = field(default_factory=dict)
    baseline_diff: Optional[Dict[str, Any]] = None
    suggested_actions: List[Dict[str, Any]] = field(default_factory=list)
    agent_summary: Dict[str, Any] = field(default_factory=dict)

    @property
    def performance_metrics(self) -> Dict[str, Any]:
        """Diagnostic performance baseline and resource metrics (Phase 1)."""
        if not hasattr(self, "_performance_metrics"):
            self._performance_metrics = {}
        return self._performance_metrics

    @performance_metrics.setter
    def performance_metrics(self, value: Dict[str, Any]) -> None:
        self._performance_metrics = dict(value or {})

    def to_dict(self) -> Dict[str, Any]:
        return json.loads(json.dumps(asdict(self), default=str))


def _collect_subjects(obj: Any, out: List[Tuple[str, str]], depth: int = 0) -> None:
    if depth > 8:
        return
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k in _SUBJECT_SKIP_KEYS:
                continue
            if k in _SUBJECT_THREAD_ROW_KEYS and isinstance(v, list):
                for row in v:
                    if not isinstance(row, dict):
                        continue
                    for rk, kind_ in (("tid", "thread"), ("name", "thread_name"), ("function", "function"),
                                      ("top_source_location", "source_location"), ("lock", "lock")):
                        rv = row.get(rk)
                        if isinstance(rv, (str, int)) and not isinstance(rv, bool) and str(rv) != "":
                            out.append((kind_, str(rv)))
                continue
            kind = _SUBJECT_KEY_KIND.get(k)
            if kind and isinstance(v, (str, int)) and not isinstance(v, bool) and str(v) != "":
                out.append((kind, str(v)))
            elif isinstance(v, (dict, list)):
                _collect_subjects(v, out, depth + 1)
    elif isinstance(obj, list):
        for v in obj:
            _collect_subjects(v, out, depth + 1)


def _finding_subjects(session: "AdaptiveInvestigationSession", rule_ids: List[str]) -> List[Dict[str, str]]:
    pairs: List[Tuple[str, str]] = []
    wanted = set(rule_ids or [])
    for chk in session.checks:
        if chk.recipe_id in wanted and chk.status == CheckStatus.FAIL:
            _collect_subjects(chk.actual_observations, pairs)
            for rec in session.collected_evidence_records:
                if rec.evidence_id in chk.supporting_evidence_ids and rec.source_variable:
                    pairs.append(("variable", str(rec.source_variable)))
    seen, details = set(), []
    for kind, name in pairs:
        if (kind, name) not in seen:
            seen.add((kind, name))
            details.append({"kind": kind, "name": name})
    return details


def _preflight_target(pid: Any, adapter: Any) -> Tuple[Optional[str], Optional[str]]:
    """Returns (process_name, failure_reason).  Never raises."""
    try:
        if isinstance(pid, bool) or int(pid) != pid or int(pid) <= 0:
            return None, f"invalid PID {pid!r}"
        pid = int(pid)
    except (TypeError, ValueError):
        return None, f"invalid PID {pid!r}"
    if isinstance(adapter, LocalTargetAdapter):
        if not os.path.isdir(f"/proc/{pid}"):
            return None, f"process {pid} does not exist"
        try:
            with open(f"/proc/{pid}/comm", "r", encoding="utf-8", errors="replace") as fh:
                name = fh.read().strip()
        except OSError as exc:
            return None, f"process {pid} is not readable or has exited: {exc}"
        try:
            with open(f"/proc/{pid}/mem", "rb"):
                pass
        except OSError as exc:
            return name, f"process {pid} memory is not readable by this user: {exc}"
        return name, None
    try:
        raw = adapter.read_target_file(pid, f"/proc/{pid}/comm", 256)
    except Exception as exc:  # noqa: BLE001
        return None, f"cannot reach target process {pid}: {exc}"
    if not raw:
        return None, f"process {pid} does not exist or is not readable on the target host"
    return raw.decode("utf-8", errors="replace").strip(), None


def _diagnose_check_row(c: Any) -> Dict[str, Any]:
    return {
        "check_id": c.check_id, "recipe_id": c.recipe_id, "name": c.name, "status": str(c.status),
        "duration_s": round(float(getattr(c, "duration_seconds", 0.0) or 0.0), 4),
        "limitations": list(c.limitations or []),
    }


@dataclass
class TargetSpec:
    """Where the target process runs.  The field names are those of ``connect`` / the MCP and web remote
    parameters (``remote_host``, ``ssh_user``, ``ssh_port``, ``ssh_key``, ``ssh_proxy_jump``,
    ``auto_deploy_collector``); ``host`` / ``user`` / ``port`` / ``identity`` are accepted as aliases.
    ``command_runner`` / ``stream_opener`` are injection seams (tests run the "remote" side locally) and are
    never part of the serialised description.  Credentials (key material, key path) never appear in a result."""
    remote_host: Optional[str] = None
    ssh_user: Optional[str] = None
    ssh_port: int = 22
    ssh_key: Optional[str] = None
    ssh_proxy_jump: Optional[str] = None
    auto_deploy_collector: bool = False
    collector_path: Optional[str] = None
    use_snapshot_bundle: bool = True
    timeout_s: Optional[float] = None
    command_runner: Any = None
    stream_opener: Any = None
    transport: Optional[str] = None
    target_uri: Optional[str] = None
    transport_params: Dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_value(cls, value: Any) -> "TargetSpec":
        if isinstance(value, cls):
            return value
        if isinstance(value, str) and "://" in value.strip():
            from .adapters import DEFAULT_ADAPTER_REGISTRY
            tid, params = DEFAULT_ADAPTER_REGISTRY.normalize_request(value.strip())
            if tid == "ssh":
                return cls.from_value({**params, "transport": "ssh", "target_uri": value.strip()})
            return cls(transport=tid, target_uri=value.strip(), transport_params=dict(params))
        if not isinstance(value, dict):
            raise ValueError("target must be a TargetSpec, target URI string, or a dict of connection parameters")
        raw = dict(value)
        if isinstance(raw.get("target_uri") or raw.get("uri"), str) and "://" in str(raw.get("target_uri") or raw.get("uri")):
            from .adapters import DEFAULT_ADAPTER_REGISTRY
            uri = str(raw.get("target_uri") or raw.get("uri")).strip()
            tid, params = DEFAULT_ADAPTER_REGISTRY.normalize_request(raw)
            if tid == "ssh":
                raw = {**params, "transport": "ssh", "target_uri": uri}
            else:
                return cls(
                    transport=tid,
                    target_uri=uri,
                    transport_params=dict(params),
                    auto_deploy_collector=bool(raw.get("auto_deploy_collector", False)),
                    use_snapshot_bundle=bool(raw.get("use_snapshot_bundle", True)),
                    timeout_s=raw.get("timeout_s"),
                    command_runner=raw.get("command_runner"),
                    stream_opener=raw.get("stream_opener"),
                )
        explicit_transport = str(raw.get("transport") or "").strip().lower() or None
        if explicit_transport and explicit_transport not in ("ssh", "local"):
            from .adapters import DEFAULT_ADAPTER_REGISTRY
            if DEFAULT_ADAPTER_REGISTRY.get(explicit_transport) is None:
                raise ValueError(f"unknown target transport '{explicit_transport}'")
            tp = dict(raw.get("transport_params") or {}) if isinstance(raw.get("transport_params"), dict) else {}
            for k, v in raw.items():
                if k not in cls.__dataclass_fields__ and v is not None:
                    tp.setdefault(k, v)
            return cls(
                transport=explicit_transport,
                target_uri=raw.get("target_uri"),
                transport_params=tp,
                remote_host=tp.get("remote_host") or tp.get("host") or tp.get("target_name"),
                auto_deploy_collector=bool(raw.get("auto_deploy_collector", False)),
                collector_path=raw.get("collector_path"),
                use_snapshot_bundle=bool(raw.get("use_snapshot_bundle", True)),
                timeout_s=raw.get("timeout_s"),
                command_runner=raw.get("command_runner"),
                stream_opener=raw.get("stream_opener"),
            )
        aliases = {"host": "remote_host", "user": "ssh_user", "port": "ssh_port", "identity": "ssh_key",
                   "ssh_key_file": "ssh_key", "key_file": "ssh_key", "proxy_jump": "ssh_proxy_jump"}
        kw: Dict[str, Any] = {}
        for k, v in raw.items():
            k = aliases.get(k, k)
            if k not in cls.__dataclass_fields__:
                raise ValueError(f"unknown target parameter '{k}'")
            kw[k] = v
        spec = cls(**kw)
        for f in ("remote_host", "ssh_user", "ssh_key", "ssh_proxy_jump", "collector_path", "transport", "target_uri"):
            v = getattr(spec, f)
            setattr(spec, f, v.strip() if isinstance(v, str) and v.strip() else None)
        try:
            spec.ssh_port = int(spec.ssh_port if spec.ssh_port is not None else 22)
        except (TypeError, ValueError):
            raise ValueError("ssh_port must be an integer")
        if not (1 <= spec.ssh_port <= 65535):
            raise ValueError("ssh_port must be in 1..65535")
        spec.auto_deploy_collector = bool(spec.auto_deploy_collector)
        spec.use_snapshot_bundle = bool(spec.use_snapshot_bundle)
        return spec

    def build_adapter(self) -> TargetExecutionAdapter:
        from .adapters import DEFAULT_ADAPTER_REGISTRY
        if self.transport and self.transport != "ssh":
            return DEFAULT_ADAPTER_REGISTRY.dispatch(self)
        if not self.remote_host:
            raise ValueError("target.remote_host is required for a remote target")
        return DEFAULT_ADAPTER_REGISTRY.dispatch(self)

    def describe(self) -> Dict[str, Any]:
        """Transport info for the result: host / user / port / jump host; never a key or a key path."""
        if self.transport and self.transport != "ssh":
            from .adapters import DEFAULT_ADAPTER_REGISTRY
            return DEFAULT_ADAPTER_REGISTRY.describe(self)
        return {"transport": "ssh", "host": self.remote_host, "user": self.ssh_user, "port": self.ssh_port,
                "proxy_jump": self.ssh_proxy_jump, "auto_deploy_collector": self.auto_deploy_collector,
                "use_snapshot_bundle": self.use_snapshot_bundle}


def _new_diagnose_result(pid: Any, debug_image: Optional[str]) -> DiagnoseResult:
    res = DiagnoseResult()
    res.collection_impact = {
        "capture_mode": "NOT_RUN", "measured_stop_ms": 0.0, "zero_stop": True, "bytes_read": 0,
        "wall_clock_ms": 0.0, "samples_collected": 0, "budget_exhausted": False,
    }
    res.target = {"pid": pid, "process_name": None, "abi": None, "debug_image": debug_image}
    return res


def _populate_intelligence(
    r: DiagnoseResult,
    rep: Optional[Dict[str, Any]] = None,
    cdir: Optional[str] = None,
    save_baseline: bool = False,
    compare_baseline: Optional[str] = None,
) -> None:
    try:
        from .state_intelligence import (
            build_agent_summary,
            build_suggested_actions,
            classify_coverage,
            extract_notable_observations,
        )
        from .diagnosis_baseline import (
            compare_diagnosis_baseline,
            extract_baseline_snapshot,
            resolve_diagnosis_baseline,
            save_diagnosis_baseline,
        )
        rd = {
            "verdict": r.verdict,
            "confidence": r.confidence,
            "findings": r.findings,
            "checks_run": r.checks_run,
            "not_covered": r.not_covered,
            "healthy_scope": r.healthy_scope,
            "target": r.target,
            "investigation_id": r.investigation_id,
            "process_profile": r.process_profile,
        }
        prof = r.process_profile if isinstance(r.process_profile, dict) else {}
        r.liveness = dict(prof.get("liveness") or {})
        r.notable_observations = extract_notable_observations(rd, rep, prof)
        cov = classify_coverage(rd, rep)
        r.verdict_qualifier = cov["verdict_qualifier"]
        r.coverage_summary = {
            "verdict_qualifier": cov["verdict_qualifier"],
            "qualifier_label_en": cov["qualifier_label_en"],
            "qualifier_label_ko": cov["qualifier_label_ko"],
            "counts": cov["counts"],
            "one_liner_en": cov["one_liner_en"],
            "one_liner_ko": cov["one_liner_ko"],
        }
        r.coverage_detail = cov["detail"]

        effective_cdir = cdir
        if compare_baseline:
            t_info = r.target if isinstance(r.target, dict) else {}
            abi_info = t_info.get("abi") if isinstance(t_info.get("abi"), dict) else {}
            resolved = resolve_diagnosis_baseline(
                effective_cdir,
                compare_baseline,
                process_name=t_info.get("process_name"),
                binary_path=t_info.get("binary_path") or t_info.get("executable"),
                build_id=t_info.get("build_id"),
                host=t_info.get("host") or t_info.get("remote_host"),
                arch=abi_info.get("architecture") or t_info.get("arch"),
                exclude_investigation_id=r.investigation_id,
            )
            if resolved.get("found") and resolved.get("baseline") is not None:
                curr_snap = extract_baseline_snapshot(rd, prof, r.notable_observations)
                r.baseline_diff = compare_diagnosis_baseline(
                    curr_snap,
                    resolved["baseline"],
                    identity_match=resolved.get("identity_match"),
                    prior_baselines=resolved.get("prior_baselines"),
                )
            else:
                r.baseline_diff = {
                    "available": False,
                    "selector": str(compare_baseline),
                    "reason": str(resolved.get("reason") or "no_matching_baseline"),
                    "identity_match": resolved.get("identity_match"),
                }
        if save_baseline and prof.get("available"):
            save_diagnosis_baseline(effective_cdir, rd, prof, r.notable_observations)

        r.suggested_actions = build_suggested_actions(
            rd, rep, prof, cov, r.notable_observations, r.baseline_diff
        )
        r.agent_summary = build_agent_summary(
            rd, prof, cov, r.notable_observations, r.baseline_diff, r.suggested_actions, lang="en"
        )
        if isinstance(rep, dict):
            rep["verdict_qualifier"] = r.verdict_qualifier
            rep["coverage_summary"] = r.coverage_summary
            rep["coverage_detail"] = r.coverage_detail
            rep["notable_observations"] = r.notable_observations
            rep["liveness"] = r.liveness
            if r.baseline_diff is not None:
                rep["baseline_diff"] = r.baseline_diff
            rep["suggested_actions"] = r.suggested_actions
            rep["agent_summary"] = r.agent_summary
    except Exception:  # noqa: BLE001 - intelligence layer must never fail a diagnosis
        pass


def diagnose(
    pid: int,
    debug_image: Optional[str] = None,
    symptom: Optional[str] = None,
    *,
    adapter: Optional[TargetExecutionAdapter] = None,
    target: Optional[Any] = None,
    corpus_dir: Optional[str] = None,
    time_limit_s: Optional[float] = None,
    max_steps: Optional[int] = None,
    include_report: bool = False,
    engine: Optional["ExpertDiagnosticEngine"] = None,
    symptom_fields: Any = None,
    default_check_budget_s: Optional[float] = None,
    default_check_max_s: Optional[float] = None,
    enable_tracing: Optional[bool] = None,
    resume_investigation_id: Optional[str] = None,
    continue_collected_only: bool = False,
    force_fresh: bool = False,
    compare_baseline: Optional[str] = None,
    broad_fallback: bool = True,
    focus_selection: Optional[Dict[str, Any]] = None,
) -> DiagnoseResult:
    """Diagnose live process ``pid`` end to end in one call and return a :class:`DiagnoseResult`.

    debug_image: ELF with DWARF on THIS host.  Local target: default is the target's own executable
        (/proc/PID/exe).  Remote target: REQUIRED (the matching unstripped ELF); without it the result is
        INCONCLUSIVE with ``missing_debug_image`` in ``not_covered`` (the target's own /proc/PID/exe is
        normally stripped and is not fetched).  A path that does not exist yields an INCONCLUSIVE result.
    symptom: natural-language symptom; default "general health check" (the planner then runs its broad
        recipe set).  adapter: ready target adapter (default local).  time_limit_s: wall-clock observation
        budget (default: 20 s local, 120 s for a remote target, where every read is an SSH round trip).  max_steps: explicit state-machine step cap (default: sized from the plan).
    symptom_fields: optional structured symptom input (``extractor.symptom_interpretation.SymptomFields`` or a dict
        with symptom_kind, symptom_frequency, symptom_duration, affected_area, related_objects).  A given
        symptom_kind decides the investigation plan; the free text ``symptom`` alone behaves as before.  Invalid
        values give an INCONCLUSIVE result with ``invalid_symptom_fields`` in ``not_covered``.
    target: remote target as a :class:`TargetSpec` or dict (``remote_host``, ``ssh_user``, ``ssh_port``,
        ``ssh_key``, ``ssh_proxy_jump``, ``auto_deploy_collector``, ``collector_path``); builds an SSH
        adapter that is closed again when the call ends.  An unreachable host or failed SSH is INCONCLUSIVE
        with ``target_unreachable`` in ``not_covered``.  ``result.target`` carries host/transport, never
        credentials.
    default_check_budget_s / default_check_max_s: time budget of the default checks (baseline checks the symptom
        did not ask for): total seconds and the per-check limit (extractor.check_budget; default from the
        environment DYNAMICSTATE_DEFAULT_CHECK_BUDGET_S / DYNAMICSTATE_DEFAULT_CHECK_MAX_S, else 6 s / 2.5 s; <= 0
        disables a limit).  A default check left out is listed as not run (``not_run_reason`` "time_budget") and the
        diagnosis is then never HEALTHY.

    Target-side problems never raise: they produce verdict INCONCLUSIVE with the cause in
    ``not_covered``.  A result is only produced after the session executed to a terminal state; a
    session that only planned yields INCONCLUSIVE and no report.
    """
    t0 = time.monotonic()
    spec: Optional[TargetSpec] = None
    own_adapter: Optional[TargetExecutionAdapter] = None
    _diag_bg_pool: Optional[Any] = None
    pre_nc: List[Dict[str, Any]] = []
    extra_target: Dict[str, Any] = {}

    def _early(kind: str, item: str, reason: str, summary: str) -> DiagnoseResult:
        r = _new_diagnose_result(pid, debug_image)
        r.target.update(extra_target)
        r.not_covered.extend(pre_nc)
        r.not_covered.append({"kind": kind, "item": item, "reason": reason})
        r.summary = summary
        r.healthy_scope = not_healthy_scope(r.not_covered, summary)
        r.duration_s = round(time.monotonic() - t0, 3)
        _early_tracker = DiagnosticPerformanceTracker()
        _perf_m = _early_tracker.finish(total_wall_clock_s=r.duration_s)
        if adapter and hasattr(adapter, "get_performance_metrics"):
            _perf_m.merge_adapter_metrics(adapter.get_performance_metrics(), adapter_id=f"adapter_{id(adapter)}")
        _perf_m.target_impact = dict(r.collection_impact)
        r.performance_metrics = _perf_m.to_dict()
        r.collection_impact["performance_metrics"] = r.performance_metrics
        _populate_intelligence(r, None, corpus_dir, save_baseline=False, compare_baseline=compare_baseline)
        return r

    try:
        from .symptom_interpretation import SymptomFieldError, parse_symptom_fields
        try:
            symptom_fields = parse_symptom_fields(symptom_fields)
        except SymptomFieldError as exc:
            return _early("invalid_symptom_fields", "symptom fields", str(exc),
                          f"The structured symptom input is invalid: {exc}. No conclusion was reached.")
        if target is not None:
            try:
                spec = TargetSpec.from_value(target)
                extra_target.update(spec.describe())
                if adapter is None:
                    adapter = own_adapter = spec.build_adapter()
            except ValueError as exc:
                return _early("invalid_target", "target", str(exc),
                              f"The remote target description is invalid: {exc}. No conclusion was reached.")
        remote = False
        try:
            remote = bool(adapter is not None and adapter.is_remote())
        except Exception:  # noqa: BLE001
            remote = adapter is not None and not isinstance(adapter, LocalTargetAdapter)
        _diag_bg_pool = None
        if debug_image and os.path.isfile(str(debug_image).split(",")[0].strip()):
            try:
                from concurrent.futures import ThreadPoolExecutor
                from .dwarf_indexer import DwarfIndexer
                from .cfi_unwinder import load_elf_image
                _p_dbg = os.path.abspath(str(debug_image).split(",")[0].strip())
                _diag_bg_pool = ThreadPoolExecutor(max_workers=2)
                _diag_bg_pool.submit(DwarfIndexer.get_index, _p_dbg)
                _diag_bg_pool.submit(load_elf_image, _p_dbg)
            except Exception:
                _diag_bg_pool = None
        if remote:
            if not extra_target:
                try:
                    extra_target.update({"transport": "ssh", "host": adapter.target_host()})
                except Exception:  # noqa: BLE001
                    extra_target.update({"transport": "remote"})
            # Reachability first: an SSH/transport failure is "target_unreachable", not "no such process".
            # When continuing purely from already-collected data (continue_collected_only=True), SSH reachability is not required.
            run_ssh = getattr(adapter, "run_ssh", None) if not continue_collected_only else None
            if callable(run_ssh):
                try:
                    rc, _out, err = run_ssh("true")
                except Exception as exc:  # noqa: BLE001
                    rc, err = -1, f"{type(exc).__name__}: {exc}"
                if rc != 0:
                    why = (err or "").strip().splitlines()[-1:] or [f"ssh exited with {rc}"]
                    return _early("target_unreachable", str(extra_target.get("host") or "remote target"),
                                  f"cannot reach the target over SSH: {why[0]}",
                                  "The remote target could not be reached over SSH, so the process was not diagnosed. "
                                  "No conclusion was reached.")
            if spec is not None and spec.auto_deploy_collector and hasattr(adapter, "ensure_remote_collector"):
                try:
                    info = adapter.ensure_remote_collector()
                except Exception as exc:  # noqa: BLE001
                    info = {"deployed": False, "status": "ERROR", "reason": f"{type(exc).__name__}: {exc}"}
                if isinstance(info, dict):
                    extra_target["collector"] = {k: info.get(k) for k in ("status", "collector_path", "collector_version")}
                if not (isinstance(info, dict) and info.get("collector_path")):
                    pre_nc.append({"kind": "collector_not_deployed", "item": "target collector",
                                   "reason": "the native collector could not be deployed ("
                                             f"{info.get('reason') if isinstance(info, dict) else info}); "
                                             "reads fall back to the slower batched POSIX shell path"})
            elif getattr(adapter, "collector_path", None):
                extra_target["collector"] = {"status": "CONFIGURED", "collector_path": adapter.collector_path}
            if debug_image is None or not str(debug_image).strip():
                return _early("missing_debug_image", "debug_image",
                              "a remote target needs the debug image on this host: provide the matching unstripped "
                              "ELF (with DWARF) of the target program; the target's own /proc/PID/exe is normally "
                              "stripped and is not used as a default",
                              "No debug image was given for the remote target, so it was not diagnosed. Provide the "
                              "matching unstripped ELF. No conclusion was reached.")
        if remote and continue_collected_only:
            pass
        res = _diagnose_run(pid, debug_image, symptom, adapter=adapter, corpus_dir=corpus_dir,
                             time_limit_s=time_limit_s, max_steps=max_steps, include_report=include_report,
                             engine=engine, extra_target=extra_target, pre_nc=pre_nc, t0=t0, remote=remote,
                             symptom_fields=symptom_fields, default_check_budget_s=default_check_budget_s,
                             default_check_max_s=default_check_max_s, enable_tracing=enable_tracing,
                             resume_investigation_id=resume_investigation_id,
                             continue_collected_only=continue_collected_only,
                             force_fresh=force_fresh,
                             focus_selection=focus_selection)
        # If a narrow free-text symptom returned INCONCLUSIVE with no findings and no hard blocker,
        # run a single broad-screening fallback when budget permits so generic phrasing never hides a fault.
        _norm_sym = (symptom or "").strip().lower()
        _blocker_kinds = {"target_unreadable", "target_unreachable", "missing_debug_image", "process_exited", "invalid_target", "invalid_symptom_fields"}
        _has_blocker = any(isinstance(n, dict) and n.get("kind") in _blocker_kinds for n in (res.not_covered or []))
        _eff_budget = float(time_limit_s) if time_limit_s is not None else (120.0 if remote else 20.0)
        if (
            broad_fallback
            and not continue_collected_only
            and symptom_fields is None
            and _norm_sym not in ("", "general health check", "health check", "전반적 상태 점검")
            and str(res.verdict or "").upper() == "INCONCLUSIVE"
            and not res.findings
            and not _has_blocker
            and (time.monotonic() - t0) < (_eff_budget * 0.6)
        ):
            fb = _diagnose_run(
                pid, debug_image, "general health check", adapter=adapter, corpus_dir=corpus_dir,
                time_limit_s=time_limit_s, max_steps=max_steps, include_report=include_report,
                engine=engine, extra_target=extra_target, pre_nc=pre_nc, t0=t0, remote=remote,
                symptom_fields=None, default_check_budget_s=default_check_budget_s,
                default_check_max_s=default_check_max_s, enable_tracing=enable_tracing,
                resume_investigation_id=None, continue_collected_only=False, force_fresh=True,
            )
            if fb.findings or str(fb.verdict or "").upper() in ("CONFIRMED_FAULT", "PROBABLE_FAULT", "FAULT", "DEGRADED"):
                base_summary = (fb.summary or "").strip() or f"Verdict {fb.verdict}"
                fb.summary = f"{base_summary} (discovered via broad-screening fallback after narrow symptom '{symptom}' was inconclusive)"
                return fb
        return res
    finally:
        if _diag_bg_pool is not None:
            try:
                _diag_bg_pool.shutdown(wait=False)
            except Exception:
                pass
        if own_adapter is not None:
            try:
                own_adapter.close()
            except Exception:  # noqa: BLE001
                pass


REMOTE_DEFAULT_TIME_LIMIT_S = 120.0  # default wall-clock budget of a remote diagnosis
# Default wall-clock budget of a LOCAL diagnosis.  The always-run baseline (thread sampling window, memory trend,
# fd probe, heap integrity, lock/deadlock checks) takes ~2 s idle and up to ~8 s on a loaded 4-vCPU machine; the
# tracker's generic 5 s default cut the baseline short there and turned a real deadlock into INCONCLUSIVE.
LOCAL_DEFAULT_TIME_LIMIT_S = 20.0


def _remote_target_gaps(adapter: Any, already: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """What a REMOTE diagnosis cannot examine (never guessed; always listed in ``not_covered``)."""
    gaps = [
        {"kind": "remote_limitation", "item": "thread_local_storage",
         "reason": "remote TLS/TCB discovery is not implemented: thread-local variables and the per-thread "
                   "struct pthread (tcb_address) are not read on a remote target"},
        {"kind": "remote_limitation", "item": "running_thread_stacks",
         "reason": "a thread that is running in user space at collection time exposes no stack pointer in "
                   "/proc/PID/task/TID/syscall, and nothing is stopped to obtain one: such threads have no "
                   "stack unwound (blocked threads do)"},
        {"kind": "remote_limitation", "item": "library_symbolisation",
         "reason": "shared-library frames are symbolised from images fetched from the target "
                   "over the link (size-capped at 32 MiB, cached per session); a library that cannot be fetched or has "
                   "no symbol table stays unsymbolised and the stack beyond it is labelled estimated"},
    ]
    if not getattr(adapter, "collector_path", None) and not any(n.get("kind") == "collector_not_deployed" for n in already):
        gaps.append({"kind": "remote_limitation", "item": "target_collector",
                     "reason": "no native collector is configured on the target: memory and thread reads use the "
                               "slower batched POSIX shell path (pass auto_deploy_collector / collector_path)"})
    return gaps


def _diagnose_run(
    pid: int,
    debug_image: Optional[str],
    symptom: Optional[str],
    *,
    adapter: Optional[TargetExecutionAdapter],
    corpus_dir: Optional[str],
    time_limit_s: Optional[float],
    max_steps: Optional[int],
    include_report: bool,
    engine: Optional["ExpertDiagnosticEngine"],
    extra_target: Dict[str, Any],
    pre_nc: List[Dict[str, Any]],
    t0: float,
    remote: bool,
    symptom_fields: Any = None,
    default_check_budget_s: Optional[float] = None,
    default_check_max_s: Optional[float] = None,
    enable_tracing: Optional[bool] = None,
    resume_investigation_id: Optional[str] = None,
    continue_collected_only: bool = False,
    force_fresh: bool = False,
    compare_baseline: Optional[str] = None,
    focus_selection: Optional[Dict[str, Any]] = None,
) -> DiagnoseResult:
    res = _new_diagnose_result(pid, debug_image)
    res.target.update(extra_target)
    nc = res.not_covered
    nc.extend(pre_nc)
    session = None
    fallback_tracker = DiagnosticPerformanceTracker()

    def _finish(summary: str) -> DiagnoseResult:
        res.summary = summary
        if not res.healthy_scope:
            res.healthy_scope = not_healthy_scope(nc, summary)
        if not res.verdict_qualifier:
            _populate_intelligence(res, None, getattr(engine, "corpus_dir", corpus_dir), save_baseline=False, compare_baseline=compare_baseline)
        res.duration_s = round(time.monotonic() - t0, 3)
        trk = getattr(session, "perf_tracker", None) or fallback_tracker
        perf_m = trk.finish(total_wall_clock_s=res.duration_s)
        if hasattr(adapter, "get_performance_metrics"):
            perf_m.merge_adapter_metrics(adapter.get_performance_metrics(), adapter_id=f"adapter_{id(adapter)}")
        perf_m.target_impact = dict(res.collection_impact)
        res.performance_metrics = perf_m.to_dict()
        res.collection_impact["performance_metrics"] = res.performance_metrics
        # Persist collected remote Wave-1 bundle keyed by (host, pid, start_time, boot_id, build_id)
        if remote and adapter is not None and pid and int(pid) > 0:
            try:
                from .remote_bundle_store import BundleIdentityKey, RemoteCollectedBundleStore
                snap_hit = getattr(adapter, "_snapshot_cache", {}).get(int(pid))
                ident_hit = getattr(adapter, "_last_identity_cache", {}).get(int(pid))
                snap_dict = dict(snap_hit[1]) if (snap_hit and isinstance(snap_hit[1], dict)) else None
                ident_dict = dict(ident_hit[1]) if (ident_hit and isinstance(ident_hit[1], dict)) else {}
                bid = str(ident_dict.get("build_id") or local_build_id or "").strip().lower()
                if snap_dict and not snap_dict.get("terminated"):
                    b_key = BundleIdentityKey(
                        host=str(adapter.target_host()) if hasattr(adapter, "target_host") else "",
                        pid=int(pid),
                        start_time=str(ident_dict.get("start_time") or ""),
                        boot_id=str(ident_dict.get("boot_id") or ""),
                        build_id=bid,
                    )
                    b_store = RemoteCollectedBundleStore(corpus_dir)
                    b_store.save_bundle(
                        b_key,
                        snapshot=snap_dict,
                        identity=ident_dict,
                        investigation_id=res.investigation_id,
                    )
                    res.target["collected_bundle"] = {
                        **b_key.to_dict(),
                        "investigation_id": res.investigation_id,
                        "can_complete_offline": True,
                    }
            except Exception:  # noqa: BLE001 - bundle persistence must never break diagnosis
                pass
        return res

    local_build_id = ""
    if debug_image and os.path.isfile(debug_image):
        try:
            from .debug_image import inspect_elf
            local_build_id = str(getattr(inspect_elf(debug_image), "build_id", "") or "").strip().lower()
        except Exception:  # noqa: BLE001
            local_build_id = ""

    try:
        adapter = adapter or LocalTargetAdapter()
        # Auto-discover matching collected bundle by (host, pid, build_id) for offline completion or reuse
        if remote and pid and int(pid) > 0 and not force_fresh:
            try:
                from .remote_bundle_store import RemoteCollectedBundleStore
                b_store = RemoteCollectedBundleStore(corpus_dir)
                host_str = str(adapter.target_host()) if hasattr(adapter, "target_host") else ""
                saved_bundle = b_store.find_latest(host=host_str, pid=int(pid), build_id=local_build_id)
                if saved_bundle is not None:
                    if continue_collected_only:
                        if hasattr(adapter, "hydrate_from_bundle"):
                            adapter.hydrate_from_bundle(saved_bundle)
                        if not resume_investigation_id and saved_bundle.get("investigation_id"):
                            resume_investigation_id = str(saved_bundle["investigation_id"])
                        res.target["collected_bundle_reused"] = dict(saved_bundle.get("key") or {})
            except Exception:  # noqa: BLE001
                pass
        # Single-exec upfront bundle capture for remote targets (cuts 40+ xssh exec calls to 1 exec + 1 download)
        if (
            remote
            and not continue_collected_only
            and pid
            and int(pid) > 0
            and type(adapter) is RemoteSshTargetAdapter
            and hasattr(adapter, "collect_and_download_bundle")
            and getattr(adapter, "collector_path", None)
            and not getattr(adapter, "_hydrated_bundle_mode", False)
            and not any(k in adapter.__dict__ for k in ("get_proc_maps", "get_process_identity", "check_liveness"))
        ):
            try:
                adapter.collect_and_download_bundle(
                    int(pid),
                    use_snapshot_bundle=getattr(adapter, "use_snapshot_bundle", True),
                )
            except Exception:  # noqa: BLE001 - fall back to normal preflight cleanly
                pass
        if continue_collected_only and (resume_investigation_id or getattr(adapter, "_hydrated_bundle_mode", False)):
            name, bad = f"pid_{pid}", None
        else:
            name, bad = _preflight_target(pid, adapter)
            if bad and resume_investigation_id:
                # Target exited or disconnected, but we have an existing session: fall back to diagnosing collected data!
                continue_collected_only = True
                name, bad = f"pid_{pid}", None
        res.target["process_name"] = name
        if bad:
            nc.append({"kind": "target_unreadable", "item": f"pid {pid}", "reason": bad})
            return _finish(f"The process could not be examined: {bad}. No conclusion was reached.")
        pid = int(pid)
        res.target["pid"] = pid
        if debug_image is None and isinstance(adapter, LocalTargetAdapter):
            debug_image = f"/proc/{pid}/exe"
        res.target["debug_image"] = debug_image
        if (isinstance(adapter, LocalTargetAdapter) or remote) and (not debug_image or not os.path.exists(debug_image)):
            nc.append({"kind": "missing_debug_image", "item": str(debug_image),
                       "reason": "debug image does not exist; symbol-level diagnosis is impossible"})
            return _finish("The debug image was not found, so the process was not diagnosed. No conclusion was reached.")
        try:
            from .target_abi import detect_target_abi, abi_support_summary
            abi = detect_target_abi(adapter, pid, probe_version=False)
            res.target["abi"] = abi.to_dict()
            for feat, dec in abi_support_summary(abi).items():
                if dec.get("status") != "SUPPORTED":
                    nc.append({"kind": "unsupported_on_target", "item": feat,
                               "reason": f"{dec.get('status')}: {dec.get('message')}"})
        except Exception as exc:  # noqa: BLE001
            nc.append({"kind": "abi_detection_failed", "item": "target ABI", "reason": f"{type(exc).__name__}: {exc}"})

        if remote:
            nc.extend(_remote_target_gaps(adapter, pre_nc))

        validated_focus: Optional[Dict[str, Any]] = None
        if focus_selection is not None:
            from .preflight_focus import revalidate_focus_selection_against_target
            if continue_collected_only:
                from .preflight_focus import normalize_and_validate_focus_selection, FocusSelectionError
                try:
                    validated_focus = normalize_and_validate_focus_selection(focus_selection)
                except FocusSelectionError as fexc:
                    nc.append({"kind": "stale_focus_selection", "item": "focus_selection", "reason": f"{fexc.code}: {fexc.message}"})
                    res.target["focus_selection"] = {"status": "rejected", "error_code": fexc.code, "error": fexc.message}
                    return _finish(f"Selected focus rejected: {fexc.message}. No conclusion was reached.")
            else:
                f_ok, f_err, f_detail = revalidate_focus_selection_against_target(
                    focus_selection, adapter=adapter, pid=pid, debug_image=debug_image
                )
                if not f_ok:
                    nc.append({"kind": "stale_focus_selection", "item": "focus_selection", "reason": str(f_err)})
                    res.target["focus_selection"] = {"status": "rejected", "error": str(f_err), **f_detail}
                    return _finish(f"Selected focus rejected: {f_err}. No conclusion was reached.")
                validated_focus = f_detail

        engine = engine or ExpertDiagnosticEngine(corpus_dir=corpus_dir)
        limits = ObservationBudgetLimits(max_wall_clock_ms=float(time_limit_s) * 1000.0) if time_limit_s else None
        if limits is None and remote:
            # every sample costs SSH round trips (about 0.5 s each on the slow QEMU guest): the local 5 s default
            # exhausts before the baseline checks ran.  An explicit time_limit_s is always honoured.
            limits = ObservationBudgetLimits(max_wall_clock_ms=REMOTE_DEFAULT_TIME_LIMIT_S * 1000.0)
        elif limits is None:
            limits = ObservationBudgetLimits(max_wall_clock_ms=LOCAL_DEFAULT_TIME_LIMIT_S * 1000.0)
        # IMP-020: bracket the whole collection with the target-load meter (never raises; unmeasured -> None).
        from .collection_impact import CollectionImpactMeter, impact_summary_for_report
        meter = CollectionImpactMeter(adapter, pid).start()

        # Roadmap stage 3: selective tracing mode configuration
        from .tracing_mode import is_tracing_enabled, check_tracing_support
        from .diagnostic_recipes import CAP_ALLOCATION_TRACING, temporary_capabilities
        from contextlib import nullcontext

        tracing_on = is_tracing_enabled(enable_tracing)
        if tracing_on:
            supported, reason, prereqs = check_tracing_support()
            if supported:
                res.target["tracing_mode"] = "ENABLED_SUPPORTED"
                caps_ctx = temporary_capabilities([CAP_ALLOCATION_TRACING])
            else:
                res.target["tracing_mode"] = "ENABLED_UNSUPPORTED"
                nc.append({
                    "kind": "tracing_limitation",
                    "item": "ebpf_dynamic_tracing",
                    "reason": f"tracing requested but unsupported: {reason}",
                })
                caps_ctx = nullcontext()
        else:
            res.target["tracing_mode"] = "DISABLED"
            caps_ctx = nullcontext()

        session = None
        stage = "start_investigation"
        _overall_deadline_ctx = (
            adapter.collection_deadline(float(limits.max_wall_clock_ms) / 1000.0)
            if (remote and limits is not None and hasattr(adapter, "collection_deadline"))
            else nullcontext()
        )
        with caps_ctx, _overall_deadline_ctx:
            try:
                if resume_investigation_id:
                    stage = "continue_investigation"
                    session = engine.continue_investigation(
                        resume_investigation_id,
                        adapter=adapter,
                        collected_only=continue_collected_only,
                        additional_wall_clock_s=float(time_limit_s or REMOTE_DEFAULT_TIME_LIMIT_S),
                        disable_default_check_budget=(default_check_budget_s is None and default_check_max_s is None),
                        max_steps=max_steps,
                        focus_selection=validated_focus,
                    )
                    res.investigation_id = session.investigation_id
                    conclusion = session.conclusion
                else:
                    session = engine.start_investigation(
                        problem_statement=symptom or ("" if symptom_fields else DIAGNOSE_DEFAULT_SYMPTOM),
                        pid=pid, companion_elf=debug_image, adapter=adapter, budget_limits=limits,
                        symptom_fields=symptom_fields,
                        default_check_budget=DefaultCheckBudget.resolve(default_check_budget_s, default_check_max_s),
                        focus_selection=validated_focus,
                    )
                    res.investigation_id = session.investigation_id
                    if getattr(session, "budget_tracker", None) is not None:
                        session.budget_tracker.attach_target_cpu_probe(meter.attributable_cpu_ms)
                    stage = "run_to_completion"
                    conclusion = session.run_to_completion(max_steps=max_steps)
            except Exception as exc:  # noqa: BLE001
                nc.append({"kind": "stage_failed", "item": stage, "reason": f"{type(exc).__name__}: {exc}"})
                if session is not None:
                    executed_before_err = [
                        c for c in session.checks
                        if c.status not in (CheckStatus.NOT_EXECUTED, CheckStatus.SKIPPED)
                    ]
                    if executed_before_err and session.collected_evidence:
                        # Preserve all evidence & findings already collected before the unexpected exception
                        try:
                            session._synthesize_collected_evidence_before_stop()
                            session.state = STATE_INCONCLUSIVE
                            conclusion = session._finalize_conclusion(
                                stop_reason="PARTIAL_FAILURE",
                                summary=(
                                    f"Diagnosis encountered {type(exc).__name__} during '{stage}' after "
                                    f"{len(executed_before_err)} check(s); partial findings preserved."
                                ),
                            )
                            session._save_to_disk()
                        except Exception:  # noqa: BLE001
                            conclusion = None
                    else:
                        try:
                            session._save_to_disk()
                        except Exception:  # noqa: BLE001
                            pass
                        conclusion = None
                    if conclusion is None:
                        res.state = session.state
                        res.checks_run = [_diagnose_check_row(c) for c in executed_before_err]
                        return _finish(f"The diagnosis failed during '{stage}' ({type(exc).__name__}). No conclusion was reached.")
                else:
                    return _finish(f"The diagnosis failed during '{stage}' ({type(exc).__name__}). No conclusion was reached.")

        if conclusion is not None and getattr(conclusion, "stop_reason", None) == "REMOTE_CONNECTION_LOST":
            nc.append({
                "kind": "remote_connection_lost",
                "item": str(extra_target.get("host") or "remote target"),
                "reason": str(getattr(conclusion, "summary", "") or "Remote SSH connection lost during diagnosis"),
            })

        res.state = session.state
        if getattr(session, "focus_application", None) is not None:
            res.target["focus_selection"] = dict(session.focus_application)
        if session.classification_result is not None and session.classification_result.interpretation:
            res.symptom_interpretation = dict(session.classification_result.interpretation)
        res.stop_reason = conclusion.stop_reason if conclusion else None
        executed = [c for c in session.checks if c.status not in (CheckStatus.NOT_EXECUTED, CheckStatus.SKIPPED)]
        res.checks_run = [_diagnose_check_row(c) for c in executed]
        # Baseline checks that never ran (budget / time limit / step cap) must be visible, with the reason
        ran = {c.recipe_id for c in executed}
        why_stopped = res.stop_reason or session.state
        for st in (session.plan.steps if session.plan else []):
            if st.recipe_id in BASELINE_RECIPE_IDS and st.recipe_id not in ran:
                if st.not_run_reason:
                    # left out by the time budget of the default checks (structured; a coverage gap like any other)
                    b = dict(st.budget or {})
                    nc.append({"kind": "baseline_check_not_run", "item": st.recipe_id,
                               "not_run_reason": st.not_run_reason, "budget": b,
                               "reason": f"baseline check not run: time budget of the default checks (expected "
                                         f"{b.get('expected_cost_s')} s, {b.get('spent_s')} s of {b.get('total_s')} s "
                                         f"spent, per-check limit {b.get('per_check_s')} s)"})
                    continue
                nc.append({"kind": "baseline_check_not_run", "item": st.recipe_id,
                           "reason": f"baseline check not executed: investigation ended with {why_stopped}"
                                     f" (step status {st.status})"})
        if session.state not in TERMINAL_STATES or not executed:
            nc.append({"kind": "not_executed", "item": "investigation",
                       "reason": f"session ended in state {session.state} with {len(executed)} executed check(s); "
                                 "a planned-only investigation produces no report"})
            return _finish("The investigation was planned but no check was executed, so no conclusion was reached.")

        stage = "build_diagnostic_report"
        _t_rep0 = time.monotonic()
        try:
            report = session.build_diagnostic_report().to_dict()
            if hasattr(session, "perf_tracker"):
                session.perf_tracker.metrics.report_generation_s = round(max(0.0, time.monotonic() - _t_rep0), 4)
        except Exception as exc:  # noqa: BLE001
            nc.append({"kind": "stage_failed", "item": stage, "reason": f"{type(exc).__name__}: {exc}"})
            return _finish("The checks ran but the report could not be built. No conclusion was reached.")

        sec_a = report.get("section_a_executive_summary", {})
        sec_b = report.get("section_b_target_context", {})
        res.verdict = str(sec_a.get("overall_result") or "INCONCLUSIVE")
        res.confidence = float(getattr(conclusion, "confidence", 0.0) or 0.0)
        res.confidence_basis = str(getattr(conclusion, "confidence_basis", "") or "")

        sec_e = report.get("section_e_findings_and_root_cause", {})
        for rec in list(sec_e.get("confirmed_root_causes", [])) + list(sec_e.get("probable_causes", [])):
            rules = list(rec.get("applicable_diagnostic_rules") or [])
            details = _finding_subjects(session, rules)
            res.findings.append({
                "category": rec.get("affected_entity"),
                "severity": rec.get("severity"),
                "status": rec.get("classification"),
                "description": rec.get("problem_description"),
                "subjects": [d["name"] for d in details],
                "subject_details": details,
                "recipe_ids": rules,
                "evidence_ids": list(rec.get("supporting_evidence_ids") or []),
                # IMP-018: what the failing checks observed (e.g. the fd-count trend), verbatim
                "observed": [c.technical_interpretation for c in session.checks
                             if c.recipe_id in rules and c.status == CheckStatus.FAIL and c.technical_interpretation],
            })

        # A confirmed finding must name its subject (lock / thread / variable / function); one that names nothing
        # is an unattributed observation and is downgraded.
        for f in res.findings:
            if f["status"] == "CONFIRMED_ROOT_CAUSE" and not f["subjects"]:
                f["status"] = "PROBABLE_CAUSE"
                nc.append({"kind": "unattributed_finding", "item": str(f["category"]),
                           "reason": "the finding named no lock, thread, variable or function, so it was not confirmed"})
        if res.verdict == "CONFIRMED_FAULT" and not any(f["status"] == "CONFIRMED_ROOT_CAUSE" for f in res.findings):
            res.verdict = "PROBABLE_FAULT" if res.findings else "INCONCLUSIVE"
        # Findings that are all INFO (a degradation the rule marked as not a fault, e.g. heap retention) never
        # make a fault verdict: DEGRADED (aggregator vocabulary; never HEALTHY either, since there is a finding).
        if res.findings and res.verdict in ("CONFIRMED_FAULT", "PROBABLE_FAULT", "FAULT") \
                and all(f.get("severity") == "INFO" for f in res.findings):
            res.verdict = "DEGRADED"
            sec_a["overall_result"] = res.verdict
            sec_a["verdict_rationale"] = ("No fault was found; the finding(s) describe a degradation, not a fault: "
                                          + ", ".join(dict.fromkeys(str(f["category"]) for f in res.findings)) + ".")

        # IMP-008: the leak-owner part (heap walks) could not be done / completed on this target
        leak_nc_seen = set()
        for c in session.checks:
            li = (c.actual_observations or {}).get("leak_investigation") if isinstance(c.actual_observations, dict) else None
            if isinstance(li, dict) and li.get("status") in ("UNSUPPORTED", "LIMITED"):
                why = "; ".join(str(x) for x in (li.get("limitations") or [])) or str(li.get("status"))
                if why not in leak_nc_seen:
                    leak_nc_seen.add(why)
                    nc.append({"kind": "unsupported_on_target" if li["status"] == "UNSUPPORTED" else "leak_owner_limited",
                               "item": "leak_owner_attribution",
                               "reason": ("not supported on this target: " if li["status"] == "UNSUPPORTED" else "")
                               + why})
        # IMP-009: what the memory-integrity check could not examine (heap above the baseline cap, unsupported
        # allocator, no DWARF for the global check, ...)
        mi_seen = set()
        for c in session.checks:
            mi = (c.actual_observations or {}).get("memory_integrity") if isinstance(c.actual_observations, dict) else None
            if not isinstance(mi, dict):
                continue
            for why in mi.get("limitations") or []:
                if why in mi_seen:
                    continue
                mi_seen.add(why)
                kind = "unsupported_on_target" if "not supported on this target" in why else (
                    "integrity_not_checked" if "not checked" in why else "integrity_limited")
                nc.append({"kind": kind, "item": "memory_integrity", "reason": str(why)})
        # DEF-ARM-1: a lock check that could not run because mutex owners cannot be decoded on this target
        lock_nc_seen = set()
        lock_unsupported_checks = set()
        for c in session.checks:
            ob = c.actual_observations if isinstance(c.actual_observations, dict) else {}
            if ob.get("lock_owner_unsupported") and recipe_requires_lock_owner(c.recipe_id):
                lock_unsupported_checks.add(c.check_id)
                why = ("not supported on this target: lock-owner decoding (%s) %s" % (
                    ob.get("lock_owner_status"), ob.get("lock_owner_status_reason") or "")).strip()
                if why not in lock_nc_seen:
                    lock_nc_seen.add(why)
                    nc.append({"kind": "unsupported_on_target", "item": "lock_owner_decoding", "reason": why})
        for c in session.checks:
            if c.status in (CheckStatus.PASS, CheckStatus.FAIL):
                continue
            if c.check_id in lock_unsupported_checks:
                nc.append({"kind": "unsupported_on_target", "item": c.recipe_id,
                           "reason": "not checked: lock-owner decoding is not supported on this target"})
                continue
            why = "; ".join(list(c.limitations or []) + list(c.missing_evidence or [])) or (c.error_details or "") \
                or (c.technical_interpretation or "")
            nc.append({"kind": f"check_{str(c.status).lower()}", "item": c.recipe_id, "reason": why or str(c.status)})
        for lim in (list(getattr(conclusion, "diagnostic_limitations", []) or [])
                    + list(getattr(conclusion, "missing_evidence_and_unknowns", []) or [])
                    + list(sec_b.get("environmental_limitations") or [])
                    + list(sec_b.get("collection_failures") or [])
                    + list(report.get("section_h_limitations_and_unverified", {}).get("missing_symbols_or_dwarf") or [])):
            nc.append({"kind": "limitation", "item": "engine", "reason": str(lim)})
        _excl_rows = report.get("section_c_diagnostic_strategy", {}).get("recipes_excluded", [])
        excluded = [e.get("recipe_id") for e in _excl_rows if not e.get("unsupported_capability")]
        # Checks this mode cannot execute (declared capability requirement): "not examined", one row per capability.
        for _cap in dict.fromkeys(e["unsupported_capability"] for e in _excl_rows if e.get("unsupported_capability")):
            _ids = [e.get("recipe_id") for e in _excl_rows if e.get("unsupported_capability") == _cap]
            nc.append({"kind": "unsupported_in_mode", "item": ",".join(map(str, _ids)), "recipe_ids": list(_ids),
                       "capability": _cap,
                       "reason": "not supported in this mode: needs " + CAPABILITY_DESCRIPTIONS.get(_cap, (_cap, _cap))[0]})
        if excluded:
            nc.append({"kind": "recipes_not_planned", "item": ",".join(map(str, excluded)),
                       "reason": "not selected by the planner for this symptom classification"})

        metrics = getattr(session.budget_tracker, "metrics", None)
        exhausted = bool(getattr(metrics, "is_budget_exhausted", False)) or session.state == STATE_BUDGET_EXHAUSTED
        if exhausted:
            nc.append({"kind": "budget_exhausted", "item": "observation budget",
                       "reason": str(getattr(metrics, "exhaustion_reason", None) or res.stop_reason)})

        # HEALTHY rule (extractor.healthy_verdict): every baseline check cleared, nothing blocking -> HEALTHY
        # within the stated scope; otherwise never HEALTHY (an aggregator HEALTHY is re-checked by the same rule).
        nc.extend(long_wait_scope_items(executed))
        # Verification scope (stage 1): the categories a specific symptom asks about must each be answered by a
        # completed check; a vague / general health check is scoped to the baseline.
        _cls = session.classification_result
        _sym_cats = ([str(c) for c, _w in (_cls.candidate_categories or [])]
                     if _cls is not None and not _cls.is_vague and getattr(_cls, "understood", True) else [])
        res.healthy_scope = evaluate_healthy(
            verdict=res.verdict, findings=res.findings, checks=executed, not_covered=nc,
            baseline_ids=BASELINE_RECIPE_IDS,
            recipe_names={r.recipe_id: r.name for r in DiagnosticRecipeRegistry.list_recipes()},
            symptom_categories=_sym_cats)
        if res.healthy_scope["healthy"]:
            res.verdict = VERDICT_HEALTHY
        elif res.verdict == VERDICT_HEALTHY:
            res.verdict = "INCONCLUSIVE"
        if res.verdict in (VERDICT_HEALTHY, "INCONCLUSIVE"):
            sec_a["overall_result"] = res.verdict
            if res.verdict == VERDICT_HEALTHY:
                sec_a["decision_rule_id"] = HEALTHY_RULE_ID
                sec_a["verdict_rationale"] = healthy_summary_sentence(res.healthy_scope, len(BASELINE_RECIPE_IDS))
                sec_a["unresolved_questions"] = []
        report["healthy_scope"] = res.healthy_scope

        stop_ms = float(sec_b.get("target_stop_duration_ms") or 0.0)
        res.collection_impact = {
            "capture_mode": sec_b.get("collection_mode"),
            "measured_stop_ms": stop_ms,
            "zero_stop": stop_ms == 0.0,
            "bytes_read": int(getattr(metrics, "bytes_read", 0) or 0),
            "wall_clock_ms": float(getattr(metrics, "wall_clock_elapsed_ms", 0.0) or 0.0),
            "samples_collected": int(getattr(metrics, "samples_collected", 0) or 0),
            "budget_exhausted": exhausted,
        }
        rec = meter.finish(bytes_read=int(getattr(metrics, "bytes_read", 0) or 0), measured_stop_ms=stop_ms)
        res.collection_impact.update(impact_summary_for_report(
            rec, capture_mode=sec_b.get("collection_mode"), measured_stop_ms=stop_ms,
            bytes_read=int(getattr(metrics, "bytes_read", 0) or 0), budget_exhausted=exhausted,
            exhaustion_reason=getattr(metrics, "exhaustion_reason", None)))

        try:
            from .process_profile import build_process_profile
            res.process_profile = build_process_profile({"target": res.target, "collection_impact": res.collection_impact}, report)
            report["process_profile"] = res.process_profile
        except Exception:  # noqa: BLE001 - the profile is a presentation of data already collected; never a failure
            res.process_profile = {}
        # Roadmap stage 3: statically derived location candidates per finding (findings[].location_candidates).
        # Never subjects, never a status or verdict input; debug image + source text only (no target access).
        from .static_location_candidates import attach_location_candidates
        attach_location_candidates(res.findings, debug_image, report=report, profile=res.process_profile)
        # Roadmap stage 3: selective tracing mode (findings[].traced_locations).
        # When enable_tracing=True and supported, extracts runtime observed call sites.
        try:
            from .tracing_mode import attach_traced_locations
            exe_path = debug_image if debug_image and os.path.exists(debug_image) else f"/proc/{pid}/exe"
            attach_traced_locations(
                res.findings, pid, exe_path, debug_image=debug_image,
                enabled=(res.target.get("tracing_mode") == "ENABLED_SUPPORTED"),
            )
        except Exception:  # noqa: BLE001 - tracing is optional presentation; never breaks diagnosis
            pass
        # Roadmap stage 3: finding -> memory object -> variable -> thread (findings[].object_relations); presentation
        # of the evidence above, never a status or verdict input.
        from .object_relations import attach_object_relations
        attach_object_relations(res.findings, report)

        # Performance baseline metrics (Phase 1)
        if hasattr(session, "perf_tracker"):
            perf_m = session.perf_tracker.finish(total_wall_clock_s=round(time.monotonic() - t0, 3))
            if hasattr(adapter, "get_performance_metrics"):
                perf_m.merge_adapter_metrics(adapter.get_performance_metrics(), adapter_id=f"adapter_{id(adapter)}")
            perf_m.target_impact = dict(res.collection_impact)
            res.performance_metrics = perf_m.to_dict()
            res.collection_impact["performance_metrics"] = res.performance_metrics
            report["performance_metrics"] = res.performance_metrics

        _populate_intelligence(res, report, engine.corpus_dir, save_baseline=True, compare_baseline=compare_baseline)

        # Serialized once (C encoder; json.dump() runs the pure-Python one): the same text is the report file and,
        # when asked for, the returned copy.
        report_text = json.dumps(report, default=str)
        try:
            rep_dir = os.path.join(engine.corpus_dir, "reports")
            os.makedirs(rep_dir, exist_ok=True)
            path = os.path.join(rep_dir, f"{session.investigation_id}.report.json")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(report_text)
            res.report_path = path
        except OSError as exc:
            nc.append({"kind": "report_not_saved", "item": "report", "reason": str(exc)})
        if include_report:
            res.report = json.loads(report_text)

        passed = sum(1 for r in res.checks_run if r["status"] == CheckStatus.PASS)
        if res.verdict == VERDICT_HEALTHY:
            return _finish(f"Verdict HEALTHY: {healthy_summary_sentence(res.healthy_scope, len(BASELINE_RECIPE_IDS))}"
                           f" {passed} of {len(res.checks_run)} executed checks passed (see healthy_scope).")
        if res.findings:
            cats = ", ".join(dict.fromkeys(str(f["category"]) for f in res.findings))
            head = f"Verdict {res.verdict}: found {cats}."
        else:
            head = f"Verdict {res.verdict}: no problem finding was produced."
        return _finish(f"{head} {passed} of {len(res.checks_run)} executed checks passed; "
                       f"{len(nc)} item(s) could not be examined (see not_covered).")
    except Exception as exc:  # noqa: BLE001 - diagnose must not raise for target-side problems
        res.verdict = "INCONCLUSIVE"
        res.healthy_scope = {}  # recomputed by _finish: never healthy
        nc.append({"kind": "unexpected_error", "item": "diagnose", "reason": f"{type(exc).__name__}: {exc}"})
        return _finish(f"The diagnosis failed unexpectedly ({type(exc).__name__}). No conclusion was reached.")
