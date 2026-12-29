from __future__ import annotations

import ast
from dataclasses import dataclass
from typing import Dict, FrozenSet, Iterable, Iterator, List, Optional, Set, Tuple

from ..types import StructuralFinding, StructuralResult
from ..utils.scoring import clamp01
from .sink_roles import Argument, CallArguments, SUBPROCESS_NAMES, sensitive_arguments, subprocess_inputs


@dataclass(frozen=True)
class SinkSpec:
    rule_id: str
    title: str
    severity: float
    names: Tuple[str, ...]  # best-effort dotted call names (resolved via imports/attrs)
    context: Optional[str] = None
    policy: Optional[str] = None


DEFAULT_SINKS: List[SinkSpec] = [
    SinkSpec("PY001", "Dynamic code execution", 0.95, ("eval", "exec", "compile"), policy="code"),
    SinkSpec("PY002", "OS command execution", 0.90, ("os.system", *SUBPROCESS_NAMES), context="shell_command", policy="command"),
    SinkSpec("PY003", "Shell-enabled subprocess", 0.95, SUBPROCESS_NAMES, context="shell_command", policy="shell"),
    SinkSpec("PY004", "Unsafe deserialization", 0.90, ("pickle.loads", "pickle.load", "yaml.load"), policy="deserialize"),
    SinkSpec("PY005", "Potential SSRF", 0.70, ("requests.get", "requests.post", "requests.request", "urllib.request.urlopen"), policy="http"),
    SinkSpec("PY006", "Potential SQL execution", 0.80, ("cursor.execute", "cursor.executemany", "executemany", "execute"),
             context="sql_query", policy="sql"),
]


TAINT_SOURCES: Tuple[str, ...] = (
    "input",
    "sys.argv",
    "os.environ",
    "request.args",
    "request.form",
    "request.values",
    "request.get_json",
    "flask.request",
    "request.POST",    
    "request.GET",     
    "request.FILES",    
    "request.body",
)

HTML_TEXT = "html_text"


def _dotted_name(node: ast.AST) -> Optional[str]:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _dotted_name(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    return None


def _is_constant_str(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) and isinstance(node.value, str)


def _verified_html_escapers(tree: ast.Module) -> Dict[str, int]:
    """Find explicit module-level stdlib bindings without an observed rebind."""
    candidates: Dict[ast.alias, Tuple[str, str, int]] = {}
    for statement in tree.body:
        if isinstance(statement, ast.Import):
            for alias in statement.names:
                if alias.name == "html":
                    local = alias.asname or "html"
                    candidates[alias] = (local, f"{local}.escape", statement.lineno)
        elif isinstance(statement, ast.ImportFrom) and statement.module == "html" and not statement.level:
            for alias in statement.names:
                if alias.name == "escape":
                    local = alias.asname or "escape"
                    candidates[alias] = (local, local, statement.lineno)
    if not candidates:
        return {}

    module_names = {local for local, spelling, _ in candidates.values() if local != spelling}
    direct_reads = set()
    nodes = list(ast.walk(tree))
    for node in nodes:
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name):
                direct_reads.add(node.func)
            elif isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
                if node.func.value.id in module_names:
                    direct_reads.add(node.func.value)

    shadowed: Set[str] = set()
    for node in nodes:
        if isinstance(node, ast.alias) and node not in candidates:
            if node.name == "*":
                return {}
            shadowed.add(node.asname or node.name.split(".", 1)[0])
        elif isinstance(node, ast.Name):
            # Escape of a module or function reference leaves mutations through aliases unproven.
            if node not in direct_reads:
                shadowed.add(node.id)
        elif isinstance(node, ast.Attribute) and isinstance(node.ctx, (ast.Store, ast.Del)):
            name = _dotted_name(node)
            if name:
                shadowed.add(name.split(".", 1)[0])
        elif isinstance(node, ast.arg):
            shadowed.add(node.arg)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.ExceptHandler, ast.MatchAs, ast.MatchStar)):
            if node.name:
                shadowed.add(node.name)
        elif isinstance(node, ast.MatchMapping) and node.rest:
            shadowed.add(node.rest)
    verified: Dict[str, int] = {}
    for local, spelling, line in candidates.values():
        if local not in shadowed:
            verified[spelling] = min(verified.get(spelling, line), line)
    # An alias bound both as a module and as an imported function is ambiguous.
    return {name: line for name, line in verified.items()
            if not (name.endswith(".escape") and name.split(".", 1)[0] in verified)
            and f"{name}.escape" not in verified}


def _eval_const(node: ast.AST) -> Optional[object]:
    # Minimal constant-folder for DCE:
    # - uses ast.literal_eval when possible (safe evaluator)
    # - falls back to a tiny subset of numeric ops / comparisons
    if isinstance(node, ast.Constant):
        return node.value

    # Older compatibility (rare on modern Python)
    name_const = getattr(ast, "NameConstant", None)
    if name_const is not None and isinstance(node, name_const):
        return getattr(node, "value", None)

    # Prefer literal_eval for safe constant expressions.
    try:
        return ast.literal_eval(node)  # type: ignore[attr-defined]
    except Exception:
        pass

    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        v = _eval_const(node.operand)
        if isinstance(v, bool):
            return not v
        return None

    if isinstance(node, ast.BinOp):
        left = _eval_const(node.left)
        right = _eval_const(node.right)
        if isinstance(left, (int, float)) and isinstance(right, (int, float)):
            try:
                if isinstance(node.op, ast.Add):
                    return left + right
                if isinstance(node.op, ast.Sub):
                    return left - right
                if isinstance(node.op, ast.Mult):
                    return left * right
                if isinstance(node.op, ast.Div):
                    return left / right
                if isinstance(node.op, ast.FloorDiv):
                    return left // right
                if isinstance(node.op, ast.Mod):
                    return left % right
                if isinstance(node.op, ast.Pow):
                    return left**right
            except Exception:
                return None
        return None

    if isinstance(node, ast.Compare) and len(node.ops) == 1 and len(node.comparators) == 1:
        left = _eval_const(node.left)
        right = _eval_const(node.comparators[0])
        if left is None or right is None:
            return None
        op = node.ops[0]
        try:
            if isinstance(op, ast.Eq):
                return left == right
            if isinstance(op, ast.NotEq):
                return left != right
            if isinstance(op, ast.Lt):
                return left < right
            if isinstance(op, ast.LtE):
                return left <= right
            if isinstance(op, ast.Gt):
                return left > right
            if isinstance(op, ast.GtE):
                return left >= right
            if isinstance(op, ast.Is):
                return left is right
            if isinstance(op, ast.IsNot):
                return left is not right
        except Exception:
            return None

    return None


def _const_bool(node: ast.AST) -> Optional[bool]:
    v = _eval_const(node)
    return v if isinstance(v, bool) else None


def _sink_name_matches(call_name: str, sink_name: str) -> bool:
    """
    Match sink names conservatively to avoid false positives like 'safe_execute' ending with 'execute'.

    - If sink_name is qualified (contains '.'), allow suffix matching (imports/aliases).
    - If sink_name is unqualified (no '.'), require exact match.
    """
    if not call_name:
        return False
    if "." in sink_name:
        return call_name == sink_name or call_name.endswith(sink_name)
    return call_name == sink_name


@dataclass(frozen=True)
class TraceStep:
    kind: str  # source/param/assign/prop/call/sink
    detail: str
    lineno: Optional[int] = None


@dataclass(frozen=True)
class _Protection:
    contexts: FrozenSet[str] = frozenset()
    preserves_input: bool = True

    def then(self, following: "_Protection") -> "_Protection":
        if not following.preserves_input:
            return following
        return self


_PASS_THROUGH = _Protection()
_UNKNOWN_TRANSFORM = _Protection(preserves_input=False)
_HTML_ESCAPE = _Protection(frozenset({HTML_TEXT}), preserves_input=False)


@dataclass(frozen=True)
class TaintLabel:
    origin: str  # source:<name> or param:<idx>
    steps: Tuple[TraceStep, ...]
    protection: _Protection = _PASS_THROUGH

    def extend(self, kind: str, detail: str, lineno: Optional[int], *,
               effect: _Protection = _PASS_THROUGH, tail: Tuple[TraceStep, ...] = ()) -> "TaintLabel":
        return TaintLabel(self.origin, self.steps + (TraceStep(kind, detail, lineno),) + tail,
                          self.protection.then(effect))

    def is_unprotected(self, context: Optional[str]) -> bool:
        return context not in self.protection.contexts


@dataclass(frozen=True)
class SinkTemplate:
    param_index: int
    key: Optional[str]  # dict key requirement (field-sensitive), if any
    rule_id: str
    title: str
    severity: float
    sink_call: str
    sink_lineno: Optional[int]
    steps_from_param: Tuple[TraceStep, ...]  # begins with param step
    protection: _Protection
    context: Optional[str]


@dataclass(frozen=True)
class FunctionSummary:
    return_params: Set[Tuple[int, _Protection]]
    # If function returns a dict literal with string keys, keep key-specific taint labels.
    return_dict: Dict[str, Set[TaintLabel]]
    sink_templates: Tuple[SinkTemplate, ...]
    parameters: ast.arguments


@dataclass(frozen=True)
class _Binding:
    labels: FrozenSet[TaintLabel]
    # For a mixed branch join, fields override the unknown-key fallback in labels.
    fields: Optional[Dict[str, FrozenSet[TaintLabel]]] = None


class _Env:
    def __init__(self) -> None:
        self.vars: Dict[str, _Binding] = {}
        self.callables: Dict[str, FrozenSet[str]] = {}

    def fork(self) -> "_Env":
        copy = _Env()
        # Field writes replace the binding, so branch snapshots can share it.
        copy.vars = self.vars.copy()
        copy.callables = self.callables.copy()
        return copy

    def join(self, other: "_Env") -> "_Env":
        merged = self.fork()
        for name in self.callables.keys() | other.callables.keys():
            merged.callables[name] = self.callables.get(name, frozenset({""})) | other.callables.get(name, frozenset({""}))
        for name, right in other.vars.items():
            left = self.vars.get(name)
            if left is None:
                merged.vars[name] = right
            elif left is not right:
                labels = left.labels | right.labels
                fields = None
                if left.fields is not None or right.fields is not None:
                    left_fields = left.fields or {}
                    right_fields = right.fields or {}
                    fields = {
                        key: left_fields.get(key, left.labels) | right_fields.get(key, right.labels)
                        for key in left_fields.keys() | right_fields.keys()
                    }
                merged.vars[name] = _Binding(labels, fields)
        return merged

    def set(self, name: str, labels: Set[TaintLabel]) -> None:
        if labels:
            self.vars[name] = _Binding(frozenset(labels))
        else:
            self.vars.pop(name, None)

    def get(self, name: str) -> Set[TaintLabel]:
        v = self.vars.get(name)
        if v is None:
            return set()
        out = set(v.labels)
        if v.fields is not None:
            for labels in v.fields.values():
                out.update(labels)
        return out

    def set_dict_key(self, name: str, key: str, labels: Set[TaintLabel]) -> None:
        v = self.vars.get(name)
        if v is not None and v.fields is not None:
            fallback = v.labels
            fields = v.fields.copy()
        else:
            fallback = frozenset()
            fields = {}
        # An explicit clean write must mask nonempty fallback taint for this key.
        if labels or fallback:
            fields[key] = frozenset(labels)
        else:
            fields.pop(key, None)
        if fields or fallback:
            self.vars[name] = _Binding(fallback, fields)
        else:
            self.vars.pop(name, None)

    def get_dict_key(self, name: str, key: str) -> Set[TaintLabel]:
        v = self.vars.get(name)
        if v is None or v.fields is None:
            return set()
        return set(v.fields.get(key, v.labels))

    def get_scalar(self, name: str) -> Set[TaintLabel]:
        value = self.vars.get(name)
        return set(value.labels) if value is not None and value.fields is None else set()

    def set_dict(self, name: str, mapping: Dict[str, Set[TaintLabel]]) -> None:
        if not mapping:
            self.vars.pop(name, None)
            return
        self.vars[name] = _Binding(frozenset(), {key: frozenset(labels) for key, labels in mapping.items()})

    def clear(self, name: str) -> None:
        self.vars.pop(name, None)


def _pick_best(labels: Set[TaintLabel]) -> Optional[TaintLabel]:
    best: Optional[TaintLabel] = None
    for lbl in labels:
        if best is None or len(lbl.steps) > len(best.steps):
            best = lbl
    return best


def _labels_to_path_strings(lbl: Optional[TaintLabel]) -> List[str]:
    if lbl is None:
        return []
    out: List[str] = []
    for st in lbl.steps:
        loc = f"@L{st.lineno}" if st.lineno else ""
        out.append(f"{st.kind}:{st.detail}{loc}")
    return out


class _Resolver:
    def __init__(self) -> None:
        self.aliases: Dict[str, str] = {}

    def on_import(self, node: ast.Import) -> None:
        for a in node.names:
            if a.asname:
                self.aliases[a.asname] = a.name
            else:
                head = a.name.split(".", 1)[0]
                self.aliases[head] = head

    def on_importfrom(self, node: ast.ImportFrom) -> None:
        mod = node.module or ""
        for a in node.names:
            local = a.asname or a.name
            self.aliases[local] = f"{mod}.{a.name}".strip(".")

    def resolve(self, func: ast.AST) -> str:
        raw = _dotted_name(func) or ""
        if not raw:
            return ""
        head, *rest = raw.split(".")
        if head in self.aliases:
            mapped = self.aliases[head]
            tail = ".".join(rest)
            return f"{mapped}.{tail}".strip(".") if tail else mapped
        return raw


class _FlowVisitor(ast.NodeVisitor):
    env: _Env
    html_escapers: Dict[str, int]
    functions: Dict[str, ast.arguments]
    yaml_loader_mutated: bool
    sink_names: FrozenSet[str]
    sink_roots: FrozenSet[str]

    def _targets(self, node: ast.AST) -> FrozenSet[str]:
        raw = _dotted_name(node)
        if not raw:
            return frozenset({""})
        head, dot, tail = raw.partition(".")
        if head in self.env.callables:
            return frozenset((target + dot + tail) if target else "" for target in self.env.callables[head])
        return frozenset({raw})

    def _call_names(self, node: ast.Call) -> Set[str]:
        names = set(self._targets(node.func))
        if "" in names:
            names.remove("")
            raw = _dotted_name(node.func)
            if raw:
                names.add(raw)
        return names

    def _remember_callable(self, name: str, value: Optional[ast.expr]) -> None:
        targets = self._targets(value) if value is not None else frozenset({""})
        known = any(target in self.functions or target in {"yaml.SafeLoader", "yaml.CSafeLoader"}
                    or target in self.sink_roots or target in self.sink_names
                    for target in targets)
        if known:
            self.env.callables[name] = targets
        elif name in self.env.callables or name in {"yaml", "subprocess", "pickle", "os", "requests", "urllib", "cursor"}:
            self.env.callables[name] = frozenset({""})

    def _visit_unpack(self, targets: List[ast.expr], value: ast.expr, lineno: int) -> None:
        if not isinstance(value, (ast.List, ast.Tuple)) or any(isinstance(item, ast.Starred) for item in value.elts):
            return
        for target in targets:
            if (isinstance(target, (ast.List, ast.Tuple)) and len(target.elts) == len(value.elts)
                    and all(isinstance(item, ast.Name) for item in target.elts)):
                bindings = [(item.id, self._expr_labels(expr)) for item, expr in zip(target.elts, value.elts)]
                for name, labels in bindings:
                    self.env.set(name, {lbl.extend("assign", "unpack", lineno) for lbl in labels})

    def visit_Import(self, node: ast.Import) -> None:
        self.resolver.on_import(node)
        for alias in node.names:
            local = alias.asname or alias.name.split(".", 1)[0]
            self.env.callables[local] = frozenset({self.resolver.aliases[local]})

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        self.resolver.on_importfrom(node)
        for alias in node.names:
            local = alias.asname or alias.name
            qualified = self.resolver.aliases[local] if not node.level else ""
            self.env.callables[local] = frozenset({qualified})

    def _input_labels(self, value: ast.expr) -> Set[TaintLabel]:
        if isinstance(value, (ast.Tuple, ast.List, ast.Set)):
            return {label for item in value.elts for label in self._input_labels(item)}
        if isinstance(value, ast.Dict):
            return {label for item in [*value.keys, *value.values] if item is not None
                    for label in self._input_labels(item)}
        if isinstance(value, ast.Starred):
            return self._input_labels(value.value)
        return self._expr_labels(value)

    def _sink_inputs(self, node: ast.Call) -> Iterator[Tuple[SinkSpec, str, float, Set[TaintLabel]]]:
        """Share role selection between function summaries and actual findings."""
        arguments = None
        for name in sorted(self._call_names(node)):
            subprocess_selection = None
            for spec in self.sinks:
                signature = next((sink for sink in spec.names if _sink_name_matches(name, sink)), None)
                if signature is None:
                    continue
                if arguments is None:
                    arguments = CallArguments(node)
                shell_rule = spec.policy == "shell" or (spec.policy is None and spec.rule_id == "PY003")
                display = name
                severity = spec.severity + (0.05 if shell_rule else 0.10)
                if spec.policy is None:
                    if shell_rule:
                        _, shell_true = subprocess_inputs(arguments)
                        if name not in SUBPROCESS_NAMES or not shell_true:
                            continue
                        display = f"{name}(shell=True)"
                    expressions = arguments.all()
                elif spec.policy in {"command", "shell"} and name in SUBPROCESS_NAMES:
                    if subprocess_selection is None:
                        subprocess_selection = subprocess_inputs(arguments)
                    expressions, shell_true = subprocess_selection
                    if shell_rule and not shell_true:
                        continue
                    if spec.policy == "command" and shell_true and any(
                            candidate.policy == "shell" and name in candidate.names for candidate in self.sinks):
                        continue
                    if shell_rule:
                        display = f"{name}(shell=True)"
                else:
                    if spec.policy == "deserialize" and name == "yaml.load" and not self.yaml_loader_mutated:
                        loader, ambiguous = arguments.possible(Argument(1, ("Loader",)))
                        if (not ambiguous and len(loader) == 1
                                and self._targets(loader[0]) in ({"yaml.SafeLoader"}, {"yaml.CSafeLoader"})):
                            break
                    expressions = [expr for role in sensitive_arguments(spec.policy, signature)
                                   for expr in arguments.possible(role)[0]]
                labels = {lbl for expr in expressions for lbl in self._input_labels(expr) if lbl.is_unprotected(spec.context)}
                if labels:
                    if name in ("os.system", "subprocess.run", "subprocess.call") and node.args and _is_constant_str(node.args[0]):
                        severity = max(0.20, severity - 0.35)
                    yield spec, display, severity, labels
                break

    def _html_escape_labels(self, node: ast.Call) -> Optional[Set[TaintLabel]]:
        if not self.html_escapers:
            return None
        line = self.html_escapers.get(_dotted_name(node.func) or "")
        if line is None or node.lineno <= line:
            return None
        if any(isinstance(arg, ast.Starred) for arg in node.args) or any(kw.arg is None for kw in node.keywords):
            return None
        data = node.args[0] if node.args else next((kw.value for kw in node.keywords if kw.arg == "s"), None)
        if data is None:
            return None
        return {label.extend("sanitize", "html.escape for HTML text", node.lineno, effect=_HTML_ESCAPE)
                for label in self._expr_labels(data)}

    def _unknown_call_labels(self, node: ast.Call, call_name: str) -> Set[TaintLabel]:
        inputs = [arg.value if isinstance(arg, ast.Starred) else arg for arg in node.args]
        inputs.extend(kw.value for kw in node.keywords)
        if isinstance(node.func, ast.Attribute):
            inputs.append(node.func.value)
        return {label.extend("call", call_name or "call", node.lineno, effect=_UNKNOWN_TRANSFORM)
                for arg in inputs for label in self._expr_labels(arg)}

    def _field_labels(self, name: str, key: str, lineno: int) -> Set[TaintLabel]:
        labels = self.env.get_dict_key(name, key)
        if labels:
            return labels
        # Symbolic caller fields still need to be matched to the actual field at instantiation.
        return {TaintLabel(f"paramkey:{label.origin.split(':', 1)[1]}:{key}",
                           label.steps + (TraceStep("prop", f"subscript[{key!r}]", lineno),), label.protection)
                for label in self.env.get(name) if label.origin.startswith("param:")}

    def _argument_labels(self, node: ast.Call, summary: FunctionSummary, index: int, key: Optional[str]) -> Set[TaintLabel]:
        signature = summary.parameters
        positional = signature.posonlyargs + signature.args
        parameters = positional + signature.kwonlyargs
        param = parameters[index]
        position = index if index < len(positional) else None
        role = Argument(position, (param.arg,) if index >= len(signature.posonlyargs) else ())
        arguments, ambiguous = CallArguments(node).possible(role)
        if not arguments or ambiguous:
            default_index = index - (len(positional) - len(signature.defaults))
            if position is None:
                default = signature.kw_defaults[index - len(positional)]
            else:
                default = signature.defaults[default_index] if default_index >= 0 else None
            if default is not None:
                arguments.append(default)
        out: Set[TaintLabel] = set()
        for arg in arguments:
            if key is not None and isinstance(arg, ast.Name):
                out.update(self._field_labels(arg.id, key, arg.lineno) or self.env.get_scalar(arg.id))
            elif key is not None and isinstance(arg, ast.Dict):
                if any(not isinstance(field, ast.Constant) for field in arg.keys):
                    out.update(self._input_labels(arg))
                else:
                    value = next((value for field, value in reversed(list(zip(arg.keys, arg.values))) if field.value == key), None)
                    if value is not None:
                        out.update(self._input_labels(value))
            else:
                out.update(self._input_labels(arg))
        return out

    def _returned_fields(self, node: ast.Call, summary: FunctionSummary) -> Dict[str, Set[TaintLabel]]:
        result: Dict[str, Set[TaintLabel]] = {}
        for key, labels in summary.return_dict.items():
            detail = f"{node.func.id}() return[{key!r}]"
            result[key] = set()
            for label in labels:
                if label.origin.startswith(("param:", "paramkey:")):
                    parts = label.origin.split(":", 2)
                    argument_labels = self._argument_labels(node, summary, int(parts[1]), parts[2] if len(parts) == 3 else None)
                    result[key].update(arg.extend("call", detail, node.lineno, effect=label.protection)
                                       for arg in argument_labels)
                else:
                    result[key].add(label.extend("call", detail, node.lineno))
        return result

    def _returned_params(self, node: ast.Call, summary: FunctionSummary) -> Set[TaintLabel]:
        return {label.extend("call", f"{node.func.id}() return", node.lineno, effect=effect)
                for index, effect in summary.return_params for label in self._argument_labels(node, summary, index, None)}

    def _apply_sink_template(self, node: ast.Call, summary: FunctionSummary, template: SinkTemplate) -> Set[TaintLabel]:
        return {merged for arg in self._argument_labels(node, summary, template.param_index, template.key)
                if (merged := arg.extend("call", f"{node.func.id}()", node.lineno, effect=template.protection,
                                         tail=template.steps_from_param[1:])).is_unprotected(template.context)}

    def visit_block(self, statements: List[ast.stmt]) -> bool:
        """Return whether control can reach the end of this modeled block."""
        for statement in statements:
            falls_through = self.visit(statement)
            if falls_through is False or isinstance(statement, (ast.Return, ast.Raise)):
                return False
        return True

    def visit_If(self, node: ast.If) -> bool:
        const = _const_bool(node.test)
        if const is not None:
            return self.visit_block(node.body if const else node.orelse)

        incoming = self.env
        self.env = incoming.fork()
        body_continues = self.visit_block(node.body)
        body_env = self.env

        self.env = incoming.fork() if node.orelse else incoming
        else_continues = self.visit_block(node.orelse)
        if body_continues:
            self.env = body_env.join(self.env) if else_continues else body_env
        return body_continues or else_continues


class _Summarizer(_FlowVisitor):
    def __init__(self, *, functions: Dict[str, ast.arguments], summaries: Dict[str, FunctionSummary],
                 sinks: List[SinkSpec], html_escapers: Dict[str, int], yaml_loader_mutated: bool) -> None:
        self.functions = functions
        self.sink_names = frozenset(name for spec in sinks for name in spec.names)
        self.sink_roots = frozenset(name.split(".", 1)[0] for name in self.sink_names)
        self.yaml_loader_mutated = yaml_loader_mutated
        self.summaries = summaries
        self.sinks = sinks
        self.html_escapers = html_escapers
        self.resolver = _Resolver()
        self.env = _Env()
        self.return_params: Set[Tuple[int, _Protection]] = set()
        self.return_dict: Dict[str, Set[TaintLabel]] = {}
        self.sink_templates: List[SinkTemplate] = []

    def _expr_labels(self, node: ast.AST) -> Set[TaintLabel]:
        if isinstance(node, (ast.List, ast.Tuple, ast.Set, ast.Dict, ast.Starred)):
            return self._input_labels(node)
        if isinstance(node, ast.Name):
            return self.env.get(node.id)
        if isinstance(node, ast.Subscript):
            # Key-sensitive dict access: data["safe"]
            dotted = _dotted_name(node.value)
            if dotted in TAINT_SOURCES:
                return {TaintLabel(origin=f"source:{dotted}", steps=(TraceStep("source", dotted, getattr(node, "lineno", None)),))}
            if isinstance(node.value, ast.Name) and isinstance(node.slice, ast.Constant) and isinstance(node.slice.value, str):
                return self._field_labels(node.value.id, node.slice.value, node.lineno)
            # Unknown key/index: conservative.
            return {label.extend("prop", "subscript", node.lineno, effect=_UNKNOWN_TRANSFORM)
                    for label in self._expr_labels(node.value) | self._expr_labels(node.slice)}
        if isinstance(node, ast.Attribute):
            dotted = _dotted_name(node)
            if dotted and dotted in TAINT_SOURCES:
                return {TaintLabel(origin=f"source:{dotted}", steps=(TraceStep("source", dotted, getattr(node, "lineno", None)),))}
            return {label.extend("prop", "attribute", node.lineno, effect=_UNKNOWN_TRANSFORM)
                    for label in self._expr_labels(node.value)}
        if isinstance(node, ast.Call):
            call_name = self.resolver.resolve(node.func)
            if call_name in TAINT_SOURCES or any(call_name.endswith(s) for s in TAINT_SOURCES):
                return {TaintLabel(origin=f"source:{call_name}", steps=(TraceStep("source", call_name, getattr(node, "lineno", None)),))}

            escaped = self._html_escape_labels(node)
            if escaped is not None:
                return escaped

            # Local function call: return taint from summary.
            if isinstance(node.func, ast.Name) and node.func.id in self.functions:
                callee = node.func.id
                summ = self.summaries.get(callee)
                if summ:
                    return self._returned_params(node, summ)
            return self._unknown_call_labels(node, call_name)
        if isinstance(node, ast.JoinedStr):
            out: Set[TaintLabel] = set()
            for v in node.values:
                out |= self._expr_labels(v)
            if out:
                return {lbl.extend("prop", "f-string", node.lineno, effect=_UNKNOWN_TRANSFORM) for lbl in out}
            return set()
        if isinstance(node, ast.FormattedValue):
            return self._expr_labels(node.value)
        if isinstance(node, ast.BinOp):
            out = self._expr_labels(node.left) | self._expr_labels(node.right)
            if out:
                return {lbl.extend("prop", "binop", node.lineno, effect=_UNKNOWN_TRANSFORM) for lbl in out}
            return set()
        if isinstance(node, ast.BoolOp):
            out: Set[TaintLabel] = set()
            for v in node.values:
                out |= self._expr_labels(v)
            if out:
                return {lbl.extend("prop", "boolop", getattr(node, "lineno", None)) for lbl in out}
            return set()
        if isinstance(node, ast.Compare):
            out: Set[TaintLabel] = set()
            out |= self._expr_labels(node.left)
            for c in node.comparators:
                out |= self._expr_labels(c)
            if out:
                return {lbl.extend("prop", "compare", node.lineno, effect=_UNKNOWN_TRANSFORM) for lbl in out}
            return set()
        return set()

    def visit_Assign(self, node: ast.Assign) -> None:
        # Special-case: assign from a local function returning a dict literal summary.
        call_return_dict: Optional[Dict[str, Set[TaintLabel]]] = None
        if isinstance(node.value, ast.Call) and isinstance(node.value.func, ast.Name) and node.value.func.id in self.functions:
            callee = node.value.func.id
            summ = self.summaries.get(callee)
            if summ and summ.return_dict:
                call_return_dict = self._returned_fields(node.value, summ)

        labels = self._expr_labels(node.value)
        if labels:
            labels = {lbl.extend("assign", "=", getattr(node, "lineno", None)) for lbl in labels}
        self._visit_unpack(node.targets, node.value, node.lineno)
        for t in node.targets:
            # Dict key assignment: data["poison"] = input()
            if isinstance(t, ast.Subscript) and isinstance(t.value, ast.Name) and isinstance(t.slice, ast.Constant) and isinstance(t.slice.value, str):
                self.env.set_dict_key(t.value.id, t.slice.value, set(labels))
                continue
            if isinstance(t, ast.Name):
                self._remember_callable(t.id, node.value)
                if call_return_dict is not None:
                    self.env.set_dict(t.id, call_return_dict)
                    continue
                # If assigning a dict literal, split taint by keys when possible.
                if isinstance(node.value, ast.Dict):
                    mapping: Dict[str, Set[TaintLabel]] = {}
                    unknown: Set[TaintLabel] = set()
                    for k_node, v_node in zip(node.value.keys, node.value.values):
                        v_labels = self._expr_labels(v_node)
                        if v_labels:
                            v_labels = {lbl.extend("assign", "dict_value", getattr(node, "lineno", None)) for lbl in v_labels}
                        if isinstance(k_node, ast.Constant) and isinstance(k_node.value, str):
                            mapping[k_node.value] = set(v_labels)
                        else:
                            unknown |= set(v_labels)

                    if mapping:
                        self.env.set_dict(t.id, mapping)
                    else:
                        self.env.clear(t.id)

                    # If there are unknown/dynamic keys, fall back to conservative scalar taint.
                    if unknown:
                        self.env.set(t.id, unknown)
                else:
                    self.env.set(t.id, set(labels))
        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        labels = self._expr_labels(node.value) if node.value is not None else set()
        if labels:
            labels = {lbl.extend("assign", "=", getattr(node, "lineno", None)) for lbl in labels}
        if isinstance(node.target, ast.Subscript) and isinstance(node.target.value, ast.Name) and isinstance(node.target.slice, ast.Constant) and isinstance(node.target.slice.value, str):
            self.env.set_dict_key(node.target.value.id, node.target.slice.value, set(labels))
        elif isinstance(node.target, ast.Name) and node.value is not None:
            self._remember_callable(node.target.id, node.value)
            if isinstance(node.value, ast.Call) and isinstance(node.value.func, ast.Name) and node.value.func.id in self.functions:
                callee = node.value.func.id
                summ = self.summaries.get(callee)
                if summ and summ.return_dict:
                    self.env.set_dict(node.target.id, self._returned_fields(node.value, summ))
                    self.generic_visit(node)
                    return
            if isinstance(node.value, ast.Dict):
                mapping: Dict[str, Set[TaintLabel]] = {}
                unknown: Set[TaintLabel] = set()
                for k_node, v_node in zip(node.value.keys, node.value.values):
                    v_labels = self._expr_labels(v_node)
                    if v_labels:
                        v_labels = {lbl.extend("assign", "dict_value", getattr(node, "lineno", None)) for lbl in v_labels}
                    if isinstance(k_node, ast.Constant) and isinstance(k_node.value, str):
                        mapping[k_node.value] = set(v_labels)
                    else:
                        unknown |= set(v_labels)
                if mapping:
                    self.env.set_dict(node.target.id, mapping)
                else:
                    self.env.clear(node.target.id)
                if unknown:
                    self.env.set(node.target.id, unknown)
            else:
                self.env.set(node.target.id, set(labels))
        self.generic_visit(node)

    def visit_Return(self, node: ast.Return) -> None:
        if node.value is None:
            return
        # Dict literal return: keep key-specific labels for interprocedural field-sensitive propagation.
        if isinstance(node.value, ast.Dict):
            mapping: Dict[str, Set[TaintLabel]] = {}
            for k_node, v_node in zip(node.value.keys, node.value.values):
                if isinstance(k_node, ast.Constant) and isinstance(k_node.value, str):
                    v_labels = self._expr_labels(v_node)
                    if v_labels:
                        v_labels = {lbl.extend("prop", f"return[{k_node.value!r}]", getattr(node, "lineno", None)) for lbl in v_labels}
                    mapping[k_node.value] = v_labels
            for key, labels in mapping.items():
                self.return_dict.setdefault(key, set()).update(labels)
            self.generic_visit(node)
            return
        for lbl in self._expr_labels(node.value):
            if lbl.origin.startswith("param:"):
                self.return_params.add((int(lbl.origin.split(":", 1)[1]), lbl.protection))
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        for name in self._call_names(node):
            summary = self.summaries.get(name)
            if summary:
                for template in summary.sink_templates:
                    for label in self._apply_sink_template(node, summary, template):
                        self._record_template(label, template.rule_id, template.title, template.severity,
                                              template.sink_call, template.sink_lineno, template.context)

        for spec, display, severity, labels in self._sink_inputs(node):
            for label in labels:
                traced = label.extend("sink", display, node.lineno)
                self._record_template(traced, spec.rule_id, spec.title, severity, display, node.lineno, spec.context)

        self.generic_visit(node)

    def _record_template(self, label: TaintLabel, rule_id: str, title: str, severity: float,
                         call: str, lineno: Optional[int], context: Optional[str]) -> None:
        parts = label.origin.split(":", 2)
        if parts[0] in {"param", "paramkey"}:
            self.sink_templates.append(SinkTemplate(int(parts[1]), parts[2] if len(parts) == 3 else None,
                                                    rule_id, title, clamp01(severity), call, lineno,
                                                    label.steps, label.protection, context))


class _Instantiator(_FlowVisitor):
    def __init__(self, *, functions: Dict[str, ast.arguments], summaries: Dict[str, FunctionSummary],
                 sinks: List[SinkSpec], html_escapers: Dict[str, int], yaml_loader_mutated: bool) -> None:
        self.functions = functions
        self.sink_names = frozenset(name for spec in sinks for name in spec.names)
        self.sink_roots = frozenset(name.split(".", 1)[0] for name in self.sink_names)
        self.yaml_loader_mutated = yaml_loader_mutated
        self.summaries = summaries
        self.sinks = sinks
        self.html_escapers = html_escapers
        self.resolver = _Resolver()
        self.env = _Env()
        self.findings: List[StructuralFinding] = []

    def _expr_labels(self, node: ast.AST) -> Set[TaintLabel]:
        if isinstance(node, (ast.List, ast.Tuple, ast.Set, ast.Dict, ast.Starred)):
            return self._input_labels(node)
        if isinstance(node, ast.Name):
            return self.env.get(node.id)
        if isinstance(node, ast.Subscript):
            dotted = _dotted_name(node.value)
            if dotted in TAINT_SOURCES:
                return {TaintLabel(origin=f"source:{dotted}", steps=(TraceStep("source", dotted, getattr(node, "lineno", None)),))}
            if isinstance(node.value, ast.Name) and isinstance(node.slice, ast.Constant) and isinstance(node.slice.value, str):
                return self.env.get_dict_key(node.value.id, node.slice.value)
            return {label.extend("prop", "subscript", node.lineno, effect=_UNKNOWN_TRANSFORM)
                    for label in self._expr_labels(node.value) | self._expr_labels(node.slice)}
        if isinstance(node, ast.Attribute):
            dotted = _dotted_name(node)
            if dotted and dotted in TAINT_SOURCES:
                return {TaintLabel(origin=f"source:{dotted}", steps=(TraceStep("source", dotted, getattr(node, "lineno", None)),))}
            return {label.extend("prop", "attribute", node.lineno, effect=_UNKNOWN_TRANSFORM)
                    for label in self._expr_labels(node.value)}
        if isinstance(node, ast.Call):
            call_name = self.resolver.resolve(node.func)
            if call_name in TAINT_SOURCES or any(call_name.endswith(s) for s in TAINT_SOURCES):
                return {TaintLabel(origin=f"source:{call_name}", steps=(TraceStep("source", call_name, getattr(node, "lineno", None)),))}

            escaped = self._html_escape_labels(node)
            if escaped is not None:
                return escaped

            if isinstance(node.func, ast.Name) and node.func.id in self.functions:
                callee = node.func.id
                summ = self.summaries.get(callee)

                if summ:
                    for templ in summ.sink_templates:
                        for lbl in self._apply_sink_template(node, summ, templ):
                            self._emit_template_finding(templ, lbl, callsite_lineno=node.lineno)

                    out = self._returned_params(node, summ)
                    # If callee returns a dict, conservatively union key labels for expression usage.
                    for labels in self._returned_fields(node, summ).values():
                        out.update(labels)
                    return out
            return self._unknown_call_labels(node, call_name)
        if isinstance(node, ast.JoinedStr):
            out: Set[TaintLabel] = set()
            for v in node.values:
                out |= self._expr_labels(v)
            if out:
                return {lbl.extend("prop", "f-string", node.lineno, effect=_UNKNOWN_TRANSFORM) for lbl in out}
            return set()
        if isinstance(node, ast.FormattedValue):
            return self._expr_labels(node.value)
        if isinstance(node, ast.BinOp):
            out = self._expr_labels(node.left) | self._expr_labels(node.right)
            if out:
                return {lbl.extend("prop", "binop", node.lineno, effect=_UNKNOWN_TRANSFORM) for lbl in out}
            return set()
        if isinstance(node, ast.BoolOp):
            out: Set[TaintLabel] = set()
            for v in node.values:
                out |= self._expr_labels(v)
            if out:
                return {lbl.extend("prop", "boolop", getattr(node, "lineno", None)) for lbl in out}
            return set()
        if isinstance(node, ast.Compare):
            out: Set[TaintLabel] = set()
            out |= self._expr_labels(node.left)
            for c in node.comparators:
                out |= self._expr_labels(c)
            if out:
                return {lbl.extend("prop", "compare", node.lineno, effect=_UNKNOWN_TRANSFORM) for lbl in out}
            return set()
        return set()

    def _emit_template_finding(self, templ: SinkTemplate, lbl: TaintLabel, *, callsite_lineno: Optional[int]) -> None:
        path = _labels_to_path_strings(lbl)
        msg = f"Tainted data reaches sink {templ.sink_call} across function boundaries."
        if callsite_lineno and templ.sink_lineno:
            msg += f" Callsite L{callsite_lineno} -> sink L{templ.sink_lineno}."
        if templ.key:
            msg += f" (field={templ.key!r})"
        self.findings.append(
            StructuralFinding(
                rule_id=templ.rule_id,
                title=templ.title,
                severity=clamp01(templ.severity),
                lineno=templ.sink_lineno,
                col_offset=None,
                message=msg,
                extra={"call": templ.sink_call, "tainted_args": True, "field": templ.key, "paths": [path]},
            )
        )

    def _add_direct_finding(self, *, spec: SinkSpec, node: ast.AST, message: str, path: List[str], severity: float) -> None:
        self.findings.append(
            StructuralFinding(
                rule_id=spec.rule_id,
                title=spec.title,
                severity=clamp01(severity),
                lineno=getattr(node, "lineno", None),
                col_offset=getattr(node, "col_offset", None),
                message=message,
                extra={"call": self.resolver.resolve(node.func) if isinstance(node, ast.Call) else "", "tainted_args": True, "paths": [path]},
            )
        )

    def visit_Assign(self, node: ast.Assign) -> None:
        # Special-case: assign from a local function returning a dict literal summary.
        call_return_dict: Optional[Dict[str, Set[TaintLabel]]] = None
        if isinstance(node.value, ast.Call) and isinstance(node.value.func, ast.Name) and node.value.func.id in self.functions:
            callee = node.value.func.id
            summ = self.summaries.get(callee)
            if summ and summ.return_dict:
                call_return_dict = self._returned_fields(node.value, summ)

        labels = self._expr_labels(node.value)
        if labels:
            labels = {lbl.extend("assign", "=", getattr(node, "lineno", None)) for lbl in labels}
        self._visit_unpack(node.targets, node.value, node.lineno)
        for t in node.targets:
            if isinstance(t, ast.Subscript) and isinstance(t.value, ast.Name) and isinstance(t.slice, ast.Constant) and isinstance(t.slice.value, str):
                self.env.set_dict_key(t.value.id, t.slice.value, set(labels))
                continue
            if isinstance(t, ast.Name):
                self._remember_callable(t.id, node.value)
                if call_return_dict is not None:
                    self.env.set_dict(t.id, call_return_dict)
                    continue
                if isinstance(node.value, ast.Dict):
                    mapping: Dict[str, Set[TaintLabel]] = {}
                    unknown: Set[TaintLabel] = set()
                    for k_node, v_node in zip(node.value.keys, node.value.values):
                        v_labels = self._expr_labels(v_node)
                        if v_labels:
                            v_labels = {lbl.extend("assign", "dict_value", getattr(node, "lineno", None)) for lbl in v_labels}
                        if isinstance(k_node, ast.Constant) and isinstance(k_node.value, str):
                            mapping[k_node.value] = set(v_labels)
                        else:
                            unknown |= set(v_labels)

                    if mapping:
                        self.env.set_dict(t.id, mapping)
                    else:
                        self.env.clear(t.id)

                    if unknown:
                        self.env.set(t.id, unknown)
                else:
                    self.env.set(t.id, set(labels))
        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        labels = self._expr_labels(node.value) if node.value is not None else set()
        if labels:
            labels = {lbl.extend("assign", "=", getattr(node, "lineno", None)) for lbl in labels}
        if isinstance(node.target, ast.Subscript) and isinstance(node.target.value, ast.Name) and isinstance(node.target.slice, ast.Constant) and isinstance(node.target.slice.value, str):
            self.env.set_dict_key(node.target.value.id, node.target.slice.value, set(labels))
        elif isinstance(node.target, ast.Name) and node.value is not None:
            self._remember_callable(node.target.id, node.value)
            if isinstance(node.value, ast.Call) and isinstance(node.value.func, ast.Name) and node.value.func.id in self.functions:
                callee = node.value.func.id
                summ = self.summaries.get(callee)
                if summ and summ.return_dict:
                    self.env.set_dict(node.target.id, self._returned_fields(node.value, summ))
                    self.generic_visit(node)
                    return
            if isinstance(node.value, ast.Dict):
                mapping: Dict[str, Set[TaintLabel]] = {}
                unknown: Set[TaintLabel] = set()
                for k_node, v_node in zip(node.value.keys, node.value.values):
                    v_labels = self._expr_labels(v_node)
                    if v_labels:
                        v_labels = {lbl.extend("assign", "dict_value", getattr(node, "lineno", None)) for lbl in v_labels}
                    if isinstance(k_node, ast.Constant) and isinstance(k_node.value, str):
                        mapping[k_node.value] = set(v_labels)
                    else:
                        unknown |= set(v_labels)
                if mapping:
                    self.env.set_dict(node.target.id, mapping)
                else:
                    self.env.clear(node.target.id)
                if unknown:
                    self.env.set(node.target.id, unknown)
            else:
                self.env.set(node.target.id, set(labels))
        self.generic_visit(node)

    def visit_Module(self, node: ast.Module) -> None:
        self.visit_block(node.body)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        # New scope for function locals (we still allow sources inside to taint locals).
        prev_env = self.env
        self.env = _Env()
        self.env.callables = prev_env.callables.copy()
        # Params start untainted in concrete execution, unless a caller passes tainted values.
        for a in node.args.posonlyargs + node.args.args + node.args.kwonlyargs:
            self.env.callables[a.arg] = frozenset({""})
        self.visit_block(node.body)
        self.env = prev_env

    def visit_Call(self, node: ast.Call) -> None:
        for name in self._call_names(node):
            summary = self.summaries.get(name)
            if summary:
                for template in summary.sink_templates:
                    for label in self._apply_sink_template(node, summary, template):
                        self._emit_template_finding(template, label, callsite_lineno=node.lineno)

        for spec, display, severity, labels in self._sink_inputs(node):
            best = _pick_best(labels)
            if spec.policy == "shell":
                message = f"Shell-enabled subprocess call detected: {display}."
            else:
                message = f"Risky call detected: {display}. One or more arguments appear tainted by user-controlled input."
                if display in ("os.system", "subprocess.run", "subprocess.call") and node.args and _is_constant_str(node.args[0]):
                    message += " Argument looks constant; severity reduced."
            self._add_direct_finding(spec=spec, node=node, message=message,
                                     path=_labels_to_path_strings(best) + [f"sink:{display}@L{node.lineno}"], severity=severity)

        self.generic_visit(node)


class StructuralEngine:
    """
    Heimdall Structural Engine (AST + Interprocedural Taint).

    What it does:
    - Identify Sources (input/request/sys.argv/os.environ...)
    - Track propagation across assignments/expressions
    - Summarize local functions (fixpoint) to propagate taint across calls
    - Emit findings with an explicit Source → ... → Sink path

    Intent:
    - Move beyond pattern matching: capture *logic* + *data flow* evidence.
    """

    def __init__(self, *, sinks: Optional[Iterable[SinkSpec]] = None) -> None:
        self.sinks = list(sinks) if sinks is not None else list(DEFAULT_SINKS)

    def analyze(self, code: str) -> StructuralResult:
        code = code or ""
        try:
            tree = ast.parse(code)
        except SyntaxError as e:
            return StructuralResult(
                score=0.10,
                findings=[
                    StructuralFinding(
                        rule_id="PY000",
                        title="Syntax error",
                        severity=0.10,
                        lineno=getattr(e, "lineno", None),
                        col_offset=getattr(e, "offset", None),
                        message=f"Unable to parse code with ast.parse: {e}",
                        extra={},
                    )
                ],
            )

        func_nodes: Dict[str, ast.FunctionDef] = {n.name: n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)}
        functions = {name: node.args for name, node in func_nodes.items()}
        html_escapers = _verified_html_escapers(tree)
        yaml_loader_mutated = any(
            isinstance(node, ast.Attribute) and isinstance(node.ctx, (ast.Store, ast.Del))
            and node.attr in {"SafeLoader", "CSafeLoader"}
            or isinstance(node, ast.Call) and (_dotted_name(node.func) or "").split(".")[-1]
            in {"add_constructor", "add_multi_constructor"}
            for node in ast.walk(tree)
        )
        options = dict(functions=functions, sinks=self.sinks, html_escapers=html_escapers,
                       yaml_loader_mutated=yaml_loader_mutated)
        summaries: Dict[str, FunctionSummary] = {
            name: FunctionSummary(set(), {}, (), parameters) for name, parameters in functions.items()
        }

        # Fixpoint: summarize functions until stable (bounded iterations).
        for _ in range(10):
            changed = False
            for name, fn in func_nodes.items():
                summarizer = _Summarizer(summaries=summaries, **options)
                for statement in tree.body:
                    if isinstance(statement, (ast.Import, ast.ImportFrom)):
                        summarizer.visit(statement)
                for i, a in enumerate(fn.args.posonlyargs + fn.args.args + fn.args.kwonlyargs):
                    summarizer.env.callables[a.arg] = frozenset({""})
                    summarizer.env.set(a.arg, {TaintLabel(origin=f"param:{i}", steps=(TraceStep("param", a.arg, getattr(fn, "lineno", None)),))})
                summarizer.visit_block(fn.body)
                new_sum = FunctionSummary(
                    return_params=set(summarizer.return_params),
                    return_dict=dict(summarizer.return_dict),
                    sink_templates=tuple(summarizer.sink_templates),
                    parameters=fn.args,
                )
                old_sum = summaries.get(name)
                if (
                    old_sum is None
                    or old_sum.return_params != new_sum.return_params
                    or old_sum.return_dict != new_sum.return_dict
                    or old_sum.sink_templates != new_sum.sink_templates
                ):
                    summaries[name] = new_sum
                    changed = True
            if not changed:
                break

        inst = _Instantiator(summaries=summaries, **options)
        inst.visit(tree)
        findings = inst.findings

        if not findings:
            return StructuralResult(score=0.0, findings=[])

        complement = 1.0
        for f in findings:
            complement *= (1.0 - clamp01(f.severity) * 0.85)
        score = clamp01(1.0 - complement)
        return StructuralResult(score=score, findings=findings)

