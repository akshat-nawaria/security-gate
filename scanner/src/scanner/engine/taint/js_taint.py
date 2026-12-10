"""Where request values come from, shared by Feature 6 (IDOR) and Feature 7 (injection): JavaScript / TypeScript.

Moved here from engine/access/js_access.py unchanged (Feature 7 design, step 1). `Taint` is Feature 6's per-function
state: request-controlled names and the caller's own identity.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from scanner.engine.appmodel.js_index import Node, text
from scanner.shared.appmodel import KeySource

# The caller's own identity: values the caller can't choose.
CALLER = re.compile(
    r"(?<![\w.$])(?:session|currentUser|current_user|authUser|authedUser|me|viewer|caller|user|token|payload|claims|"
    r"decoded|auth|req\.user|request\.user|req\.session|request\.session|ctx\.user|ctx\.session|locals\.user|"
    r"res\.locals\.user)\b(?:\??\.\w+)*?\??\.(?:id|_id|userId|user_id|sub|uid|bid|email)\b|"
    r"\breq\.session\.userId\b|\bauth\(\)\s*\)?\??\.userId\b")
_CALLER_DECL = re.compile(r"\bauth\s*\(|\bverify\w*\s*\(|jwtVerify|\bjwt\s*\.\s*(?:verify|decode)|getServerSession|"
                          r"getSession|getUser\s*\(|currentUser\s*\(|getToken\s*\(|"
                          r"req\.session|request\.session|req\.user\b|getAuth\s*\(|getCurrentUser|requireUser|"
                          r"validateRequest|verifySession|getClaims|authenticatedUsers|userFromRequest|"
                          r"getUserFromRequest|requireAuth", re.IGNORECASE)
# Request-controlled values, by where they come from.
_PATH = re.compile(r"\bparams\b")
_QUERY = re.compile(r"\bquery\b|searchParams")
_BODY = re.compile(r"\bbody\b|\.json\s*\(\s*\)|formData|\bfields\b")


_KEY_RANK: dict[str, int] = {"path": 0, "action_arg": 1, "body": 2, "query": 3, "unknown": 4}


@dataclass
class Taint:
    names: dict[str, KeySource] = field(default_factory=dict)    # variable -> where its value came from
    callers: set[str] = field(default_factory=set)               # variables holding the caller's identity
    fn_text: str = ""                                            # the function's own text (privileged assignments)
    server_set: set[str] = field(default_factory=set)            # req.body fields a middleware set (appendUserId)

    def source_of(self, expr: str) -> tuple[KeySource, str | None] | None:
        """Where an expression's value comes from, if the caller controls it."""
        if CALLER.search(expr) or self._server_set(expr):
            return None
        for name, src in self.names.items():
            if re.search(r"(?<![\w.$])" + re.escape(name) + r"\b", expr):
                return src, name
        for rx, src in ((_PATH, "path"), (_QUERY, "query"), (_BODY, "body")):
            m = rx.search(expr)
            if m and re.search(r"\b(?:req|request|ctx|context|event|params|searchParams|body|query)\b", expr):
                key = re.search(r"[.\[]\s*['\"]?(\w+)['\"]?\s*\]?\s*$", expr)
                return src, key.group(1) if key else None
        return None

    def _server_set(self, expr: str) -> bool:
        return any(re.search(r"\bbody\s*(?:\.\s*" + re.escape(f) + r"\b|\[\s*['\"]" + re.escape(f) + r"['\"]\s*\])",
                             expr)
                   for f in self.server_set)

    def is_caller(self, expr: str) -> bool:
        """The caller's identity used as a value: `user.id`, `userId` (from auth()); not an object key `user: {...}`."""
        return bool(CALLER.search(expr)) or self._server_set(expr) or any(
            re.search(r"(?<![\w.$])" + re.escape(c) + r"\b(?!\s*:)", expr)
                                                for c in self.callers)


def bound_names(pattern: Node) -> list[tuple[str, str]]:
    """(local name, property name) for `{ id, orderId: oid }`; ("x", "x") for a plain identifier."""
    if pattern.type == "identifier":
        return [(text(pattern), text(pattern))]
    out = []
    for c in pattern.named_children:
        if c.type in ("shorthand_property_identifier_pattern", "identifier"):
            out.append((text(c), text(c)))
        elif c.type == "pair_pattern":
            k, v = c.child_by_field_name("key"), c.child_by_field_name("value")
            if k is not None and v is not None:
                v = v.child_by_field_name("left") or v if v.type == "assignment_pattern" else v
                if v.type == "identifier":
                    out.append((text(v), text(k)))
                elif v.type in ("object_pattern", "array_pattern"):
                    out += bound_names(v)
        elif c.type == "object_assignment_pattern":
            left = c.child_by_field_name("left")
            if left is not None:
                out.append((text(left), text(left)))
        elif c.type in ("object_pattern", "array_pattern", "rest_pattern"):
            out += bound_names(c)
    return out
