"""Static analysis command with AST-only execution by default."""

from __future__ import annotations

import argparse
import ast
import json
import math
import tokenize
from dataclasses import asdict
from pathlib import Path

from .adaptive import AdaptiveAnalyzer, AdaptivePolicy
from .engines.structural import StructuralEngine
from .report import _fmt_finding
from .types import StructuralFinding


MODES = ("ast", "codebert", "hybrid", "conditional")
MODEL = "microsoft/codebert-base"
MODEL_REVISION = "3b0952feddeffad0063f274080e3c23d75e7eb39"
CODEBERT_THRESHOLD = 0.9851563614172996
HYBRID_THRESHOLD = 0.5582186901097004
CONDITIONAL_POLICY = AdaptivePolicy("conditional", "sink_and_source", 0.5587442156938744)


class ModelUnavailable(RuntimeError):
    pass


def load_semantic():
    """Use the exact validated snapshot from the local cache."""
    try:
        from huggingface_hub import snapshot_download

        from .engines.semantic import SemanticEngine

        snapshot = snapshot_download(MODEL, revision=MODEL_REVISION, local_files_only=True)
        engine = SemanticEngine(model_name=snapshot, device="cpu")
    except Exception as exc:
        raise ModelUnavailable(
            f"CodeBERT could not initialize from the validated local snapshot ({type(exc).__name__}). "
            "Check the optional AI dependencies and local cache."
        ) from exc
    engine.model_name = MODEL
    return engine


class Analyzer:
    def __init__(self, mode="ast", *, semantic_factory=None):
        if mode not in MODES:
            raise ValueError(f"Unsupported mode {mode!r}")
        self.mode = mode
        self.structural = StructuralEngine()
        self._factory = semantic_factory if semantic_factory is not None else load_semantic
        self._engine = None

    def analyze(self, code):
        mode = self.mode
        result = dict(mode=mode, status="ok", risk_index=None, semantic=None, structural=None,
                      weights=None, notes=[])
        if mode == "ast":
            st = self.structural.analyze(code)
            if any(f.rule_id == "PY000" for f in st.findings):
                raise SyntaxError(st.findings[0].message)
            result.update(risk_index=st.score, structural=asdict(st),
                          decision="positive" if st.findings else "negative")
        elif mode == "conditional":
            if self._engine is None:
                self._engine = AdaptiveAnalyzer(CONDITIONAL_POLICY, structural=self.structural,
                                                semantic_factory=self._factory)
            adaptive = self._engine.analyze(code)
            result.update(risk_index=adaptive.policy_score, structural=asdict(adaptive.structural),
                          semantic=asdict(adaptive.semantic) if adaptive.semantic is not None else None,
                          decision=adaptive.decision, reason=adaptive.reason, evidence=asdict(adaptive.evidence),
                          weights={"semantic": 0.55, "structural": 0.45})
        else:
            ast.parse(code)
            if mode == "codebert":
                if self._engine is None:
                    self._engine = self._factory()
                sem = self._engine.score(code)
                result.update(risk_index=sem.score, semantic=asdict(sem),
                              decision="positive" if sem.score >= CODEBERT_THRESHOLD else "negative")
            else:
                from .core import HeimdallCore

                if self._engine is None:
                    self._engine = HeimdallCore(semantic=self._factory(), structural=self.structural)
                hybrid = self._engine.analyze_code(code)
                result.update(asdict(hybrid), decision="positive" if hybrid.risk_index >= HYBRID_THRESHOLD else "negative")
        for score in (result["risk_index"], (result["semantic"] or {}).get("score")):
            if score is not None and (not math.isfinite(score) or not 0 <= score <= 1):
                raise ValueError("Analyzer score is outside [0, 1]")
        return result


def render_text(result):
    lines = ["Heimdall Report", f"Mode: {result['mode']}", f"Decision: {result['decision']}"]
    if result.get("reason"):
        lines.append(f"Reason: {result['reason']}")
    score = result["risk_index"]
    if score is not None:
        lines.append(f"Risk Index: {score:.3f}")
    sem = result["semantic"]
    if sem is not None:
        lines.append(f"Semantic: {sem['score']:.3f} (anchor={sem['top_anchor']}, sim={sem['top_similarity']:.3f})")
    st = result["structural"]
    if st is not None:
        lines.append(f"Structural: {st['score']:.3f} (findings={len(st['findings'])})")
        lines.append("Findings (Structural Evidence)")
        findings = sorted(st["findings"], key=lambda f: (-f["severity"], f["lineno"] or 0))
        lines.extend(_fmt_finding(StructuralFinding(**finding)) for finding in findings)
        if not findings:
            lines.append("- No structural findings.")
    if result["notes"]:
        lines.extend(["Notes", *(f"- {note}" for note in result["notes"])])
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Heimdall static security analysis for Python.")
    parser.add_argument("--file", type=Path, required=True, help="Path to a Python source file")
    parser.add_argument("--language", default="python", help="Source language (Python)")
    parser.add_argument("--mode", choices=MODES, default="ast", help="Analysis mode (default: ast)")
    parser.add_argument("--json", action="store_true", help="Emit one JSON document")
    parser.add_argument("--pretty", action="store_true", help="Indent JSON output")
    args = parser.parse_args(argv)
    try:
        if args.language.lower() != "python":
            raise ValueError("Only Python source is supported by this CLI")
        with tokenize.open(args.file) as stream:
            code = stream.read()
    except (OSError, UnicodeError, SyntaxError, ValueError) as exc:
        return error_output(args, "input_error", str(exc), 2)
    try:
        result = Analyzer(args.mode).analyze(code)
    except SyntaxError as exc:
        return error_output(args, "syntax_error", str(exc), 2)
    except ModelUnavailable as exc:
        return error_output(args, "model_unavailable", str(exc), 3)
    except Exception as exc:
        return error_output(args, "analysis_error", f"{type(exc).__name__}: {exc}", 3)
    if args.json:
        print(json.dumps(result, ensure_ascii=True, indent=2 if args.pretty else None))
    else:
        print(render_text(result))
    return 0


def error_output(args, code, message, exit_code):
    if args.json:
        print(json.dumps(dict(mode=args.mode, status="error", decision="error",
                              error=dict(code=code, message=message)), ensure_ascii=True,
                         indent=2 if args.pretty else None))
    else:
        import sys

        print(f"Heimdall {code}: {message}", file=sys.stderr)
    return exit_code
