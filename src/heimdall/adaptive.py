"""AST-first routing with optional, lazy semantic scoring."""

from __future__ import annotations

import ast
import math
from dataclasses import dataclass
from threading import Lock
from typing import Callable, Literal, Optional, Protocol

from .engines.structural import DEFAULT_SINKS, TAINT_SOURCES, StructuralEngine, _dotted_name, _sink_name_matches
from .types import SemanticResult, StructuralResult
from .utils.scoring import hybrid_risk


Gate = Literal["all_negative", "sink_syntax", "sink_and_source"]
Mode = Literal["conditional", "review"]
Decision = Literal["positive", "negative", "review"]
GATES = ("all_negative", "sink_syntax", "sink_and_source")
W_SEMANTIC = 0.55
W_STRUCTURAL = 0.45
_SINKS = frozenset(name for spec in DEFAULT_SINKS for name in spec.names)
_SOURCES = frozenset(TAINT_SOURCES)


class _SemanticScorer(Protocol):
    def score(self, code: str) -> SemanticResult: ...


@dataclass(frozen=True)
class AdaptivePolicy:
    mode: Mode
    gate: Gate
    threshold: float

    def __post_init__(self) -> None:
        if self.mode not in ("conditional", "review") or self.gate not in GATES:
            raise ValueError("Unknown adaptive mode or gate")
        if not math.isfinite(self.threshold) or not 0.0 <= self.threshold <= 1.0:
            raise ValueError("Threshold must be in [0, 1]")


@dataclass(frozen=True)
class SyntaxEvidence:
    sinks: tuple[str, ...] = ()
    sources: tuple[str, ...] = ()


@dataclass(frozen=True)
class AdaptiveResult:
    decision: Decision
    reason: str
    structural: StructuralResult
    semantic: Optional[SemanticResult] = None
    policy_score: Optional[float] = None
    evidence: SyntaxEvidence = SyntaxEvidence()


def collect_evidence(code: str) -> SyntaxEvidence:
    """Collect name-level routing cues. This does not establish data flow."""
    tree = ast.parse(code)
    aliases: dict[str, set[str]] = {}
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.asname:
                    aliases.setdefault(alias.asname, set()).add(alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            for alias in node.names:
                if alias.name != "*":
                    aliases.setdefault(alias.asname or alias.name, set()).add(f"{node.module}.{alias.name}")
        elif isinstance(node, (ast.Name, ast.Attribute)) and isinstance(node.ctx, ast.Load):
            name = _dotted_name(node)
            if name:
                names.add(name)
    for name in tuple(names):
        head, dot, tail = name.partition(".")
        for target in aliases.get(head, ()):
            names.add(target + dot + tail)
    return SyntaxEvidence(
        sinks=tuple(sorted({sink for name in names for sink in _SINKS if _sink_name_matches(name, sink)})),
        sources=tuple(sorted(names & _SOURCES)),
    )


def eligible(gate: Gate, evidence: SyntaxEvidence) -> bool:
    return gate == "all_negative" or bool(evidence.sinks and (gate == "sink_syntax" or evidence.sources))


def score_for(policy: AdaptivePolicy, semantic: float, structural: float) -> float:
    if not math.isfinite(semantic) or not 0.0 <= semantic <= 1.0:
        raise ValueError("Semantic score must be in [0, 1]")
    if policy.mode == "review":
        return semantic
    return hybrid_risk(semantic, structural, w_sem=W_SEMANTIC, w_str=W_STRUCTURAL)


def _default_semantic() -> _SemanticScorer:
    from .engines.semantic import SemanticEngine

    return SemanticEngine()


class AdaptiveAnalyzer:
    def __init__(self, policy: AdaptivePolicy, *, structural: Optional[StructuralEngine] = None,
                 semantic_factory: Optional[Callable[[], _SemanticScorer]] = None) -> None:
        self.policy = policy
        self.structural = structural if structural is not None else StructuralEngine()
        self._factory = semantic_factory if semantic_factory is not None else _default_semantic
        self._semantic: Optional[_SemanticScorer] = None
        self._semantic_lock = Lock()

    def analyze(self, code: str) -> AdaptiveResult:
        structural = self.structural.analyze(code)
        if any(finding.rule_id == "PY000" for finding in structural.findings):
            raise SyntaxError("PY000: structural parse failure")
        if structural.findings:
            return AdaptiveResult("positive", "structural_finding", structural)

        evidence = SyntaxEvidence() if self.policy.gate == "all_negative" else collect_evidence(code)
        if not eligible(self.policy.gate, evidence):
            return AdaptiveResult("negative", "outside_semantic_gate", structural, evidence=evidence)

        # Serialize model creation and first anchor creation on concurrent calls.
        with self._semantic_lock:
            if self._semantic is None:
                self._semantic = self._factory()
            semantic = self._semantic.score(code)
        score = score_for(self.policy, semantic.score, structural.score)
        if score < self.policy.threshold:
            return AdaptiveResult("negative", "below_semantic_threshold", structural, semantic, score, evidence)
        decision = "review" if self.policy.mode == "review" else "positive"
        return AdaptiveResult(decision, "semantic_threshold", structural, semantic, score, evidence)
