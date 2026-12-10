"""Where request values come from, shared by Feature 6 (IDOR) and Feature 7 (injection): Python (FastAPI).

Moved here from engine/access/py_access.py unchanged (Feature 7 design, step 1).
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field

from scanner.shared.appmodel import KeySource

_CALLER_ANN = re.compile(r"CurrentUser|CurrentActiveUser|get_current_\w*user|current_active_user|AuthUser|"
                         r"get_current_\w*|ActiveUser|LoggedInUser|require_user", re.IGNORECASE)
_CALLER_NAME = re.compile(r"^(?:current_user|user|me|current_active_user|auth_user|caller|viewer|active_user)$")
_NOT_INPUT = re.compile(r"Session|AsyncSession|Request|Response|BackgroundTasks|WebSocket|SessionDep|DbDep|"
                        r"Settings|HTTPAuthorizationCredentials|OAuth2PasswordRequestForm|Security|Depends")


@dataclass
class PyTaint:
    names: dict[str, KeySource] = field(default_factory=dict)
    callers: set[str] = field(default_factory=set)
    models: dict[str, str] = field(default_factory=dict)        # body var -> its pydantic class name

    def source(self, expr: ast.AST | None) -> tuple[KeySource, str | None] | None:
        if expr is None or self.is_caller(expr):
            return None
        for n in ast.walk(expr):
            if isinstance(n, ast.Name) and n.id in self.names:
                key = expr.attr if isinstance(expr, ast.Attribute) else n.id
                return self.names[n.id], key
        return None

    def is_caller(self, expr: ast.AST) -> bool:
        return any(isinstance(n, ast.Name) and n.id in self.callers for n in ast.walk(expr))
