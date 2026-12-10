"""Feature 7, question 4 (narrow): browser code that sends the user to a URL taken from the page's own query string.

  "use client"
  const redirect = useSearchParams().get("redirect")
  window.location.href = redirect                         <- open redirect (OopsSec LoginForm.tsx:37)

Only `"use client"` files are read, only the page's own query string counts as a source (`useSearchParams()`,
`new URLSearchParams(location.search)`), and only navigation sinks (`location` / `location.href` assignments,
`location.assign/replace`, `window.open`, `router.push/replace`). Everything else in browser code is left to the XSS
feature. Medium, never blocks on its own.
"""

from __future__ import annotations

import re

from scanner.engine.appmodel.js_index import JsIndex, Node
from scanner.engine.appmodel.nextguards import FUNCS
from scanner.engine.injection.js_flows import JsFlows
from scanner.shared.appmodel import Flow

_CLIENT = re.compile(r"""^\s*(?://[^\n]*\n\s*)*['"]use client['"]""")
_SOURCE = re.compile(r"useSearchParams|URLSearchParams\s*\(\s*(?:window\s*\.\s*)?location\s*\.\s*search")
_SINK = re.compile(r"location(?:\s*\.\s*href)?\s*=(?!=)|location\s*\.\s*(?:assign|replace)\s*\(|"
                   r"window\s*\.\s*open\s*\(|router\s*\.\s*(?:push|replace)\s*\(")


def client_redirects(index: JsIndex, files: list[str]) -> list[Flow]:
    out: list[Flow] = []
    flows = JsFlows(index)
    for path in files:
        src = index.text_of(path)
        if src is None or not _CLIENT.match(src) or not _SOURCE.search(src) or not _SINK.search(src):
            continue
        mod = index.module(path)
        if mod is None:
            continue
        for fn in _top_functions(mod.root):
            out += [f for f in flows.analyse(mod, fn, mode="client") if f.kind == "redirect"]
    seen: set[tuple[str, int | None]] = set()
    uniq = []
    for f in out:
        k = (f.location.path, f.location.line)
        if k not in seen:
            seen.add(k)
            uniq.append(f)
    return uniq


def _top_functions(root: Node) -> list[Node]:
    """Component functions: declared at the top of the file (exported or not), including `const X = () => ...`."""
    out = []
    for st in root.named_children:
        node = st
        if st.type == "export_statement":
            node = st.child_by_field_name("declaration") or (st.named_children[0] if st.named_children else st)
        if node.type in FUNCS:
            out.append(node)
        elif node.type in ("lexical_declaration", "variable_declaration"):
            for d in node.named_children:
                v = d.child_by_field_name("value") if d.type == "variable_declarator" else None
                if v is not None and v.type in FUNCS:
                    out.append(v)
    return out
