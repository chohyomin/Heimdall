"""Static call binding and risky argument selection for known sink APIs."""

from __future__ import annotations

import ast
from dataclasses import dataclass
from typing import List, Optional, Tuple


SUBPROCESS_NAMES = tuple(f"subprocess.{name}" for name in ("run", "call", "Popen", "check_call", "check_output"))


@dataclass(frozen=True)
class Argument:
    position: Optional[int]
    keywords: Tuple[str, ...] = ()


class CallArguments:
    """Expand literal packs and retain unknown packs as possible bindings."""

    def __init__(self, call: ast.Call) -> None:
        self.positional: List[ast.expr] = []
        self.unknown_positional: List[ast.expr] = []
        self.keywords: dict[str, List[ast.expr]] = {}
        self.unknown_keywords: List[ast.expr] = []
        for arg in call.args:
            self._positional(arg)
        for kw in call.keywords:
            self._keyword(kw.arg, kw.value)

    def _positional(self, arg: ast.expr) -> None:
        if isinstance(arg, ast.Starred):
            if isinstance(arg.value, (ast.List, ast.Tuple)):
                for item in arg.value.elts:
                    self._positional(item)
            else:
                self.unknown_positional.append(arg.value)
        elif self.unknown_positional:
            self.unknown_positional.append(arg)
        else:
            self.positional.append(arg)

    def _keyword(self, name: Optional[str], value: ast.expr) -> None:
        if name is not None:
            self.keywords.setdefault(name, []).append(value)
        elif isinstance(value, ast.Dict):
            for key, item in zip(value.keys, value.values):
                if key is None:
                    self._keyword(None, item)
                elif isinstance(key, ast.Constant) and isinstance(key.value, str):
                    self._keyword(key.value, item)
                else:
                    self.unknown_keywords.append(item)
        else:
            self.unknown_keywords.append(value)

    def possible(self, role: Argument) -> Tuple[List[ast.expr], bool]:
        by_name = [node for keyword in role.keywords for node in self.keywords.get(keyword, ())]
        if role.position is not None and role.position < len(self.positional):
            return [self.positional[role.position], *by_name], bool(by_name)
        unknown_pos = self.unknown_positional if role.position is not None else []
        if by_name:
            return [*by_name, *unknown_pos], bool(unknown_pos or len(by_name) != 1)
        unknown_kw = self.unknown_keywords if role.keywords else []
        return [*unknown_pos, *unknown_kw], bool(unknown_pos or unknown_kw)

    def all(self) -> List[ast.expr]:
        return [*self.positional, *self.unknown_positional,
                *(node for values in self.keywords.values() for node in values), *self.unknown_keywords]


def sensitive_arguments(policy: str, callee: str) -> Tuple[Argument, ...]:
    if policy == "code":
        return (Argument(0, ("source", "object")),)
    if policy == "sql":
        return (Argument(0, ("sql", "query", "operation", "statement")),)
    if policy == "http":
        return (Argument(1 if callee == "requests.request" else 0, ("url",)),)
    if policy == "deserialize":
        if callee == "pickle.load":
            return (Argument(0, ("file",)),)
        if callee == "pickle.loads":
            return (Argument(0, ("data",)),)
        return (Argument(0, ("stream",)),)
    return (Argument(0, ("command",)),)


def _opaque_program(value: ast.expr) -> bool:
    if not isinstance(value, ast.Constant) or not isinstance(value.value, str) or not value.value:
        return False
    name = value.value.replace("\\", "/").rsplit("/", 1)[-1].lower()
    if not name or name.endswith((".bat", ".cmd")):
        return False
    if name.endswith(".exe"):
        name = name[:-4]
    interpreters = ("sh", "bash", "dash", "zsh", "fish", "ksh", "csh", "tcsh", "cmd", "powershell", "pwsh",
                    "env", "node", "perl", "ruby", "php", "wscript", "cscript", "py")
    return name not in interpreters and not name.startswith(("python", "pypy"))


def subprocess_inputs(arguments: CallArguments) -> Tuple[List[ast.expr], bool]:
    command, uncertain_command = arguments.possible(Argument(0, ("args",)))
    shell, uncertain_shell = arguments.possible(Argument(8, ("shell",)))
    executable, uncertain_executable = arguments.possible(Argument(2, ("executable",)))
    shell_false = not uncertain_shell and (not shell or len(shell) == 1 and isinstance(shell[0], ast.Constant)
                                          and shell[0].value is False)
    shell_true = not uncertain_shell and len(shell) == 1 and isinstance(shell[0], ast.Constant) and shell[0].value is True
    if shell_false and not uncertain_command and len(command) == 1:
        argv = command[0]
        if isinstance(argv, (ast.List, ast.Tuple)) and argv.elts and _opaque_program(argv.elts[0]):
            default_executable = not executable or (len(executable) == 1 and isinstance(executable[0], ast.Constant)
                                                     and executable[0].value is None)
            proven_opaque = len(executable) == 1 and _opaque_program(executable[0])
            if not uncertain_executable and (default_executable or proven_opaque):
                command = [argv.elts[0]]
    if not shell_false:
        command.extend(shell)
    return [*command, *executable], shell_true
