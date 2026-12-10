"""Read `linguist-generated` / `linguist-vendored` marks from a repo's root `.gitattributes`.

This is the convention GitHub itself uses to hide generated and vendored code from language stats,
so respecting it means we label files the way the repo's owners already declared them.

Supported (the subset that matters here):
    pattern linguist-generated          -> generated
    pattern linguist-generated=true     -> generated
    pattern linguist-vendored           -> vendored
    pattern -linguist-generated / =false -> explicitly NOT generated (overrides earlier lines)
Later lines win over earlier ones, as in git. Patterns follow gitignore-style globbing:
no slash -> matches the file name at any depth; a slash -> anchored to the repo root; `**` spans folders.
Only the root `.gitattributes` is read (nested ones are rare for linguist marks).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Literal

Mark = Literal["generated", "vendored"]


def glob_to_regex(pattern: str) -> re.Pattern[str]:
    anchored = "/" in pattern.rstrip("/")
    pat = pattern.lstrip("/")
    dir_only = pat.endswith("/")
    pat = pat.rstrip("/")
    i, out = 0, []
    while i < len(pat):
        c = pat[i]
        if pat.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
        elif pat.startswith("/**", i) and i + 3 == len(pat):
            out.append("/.*")
            i += 3
        elif pat.startswith("**", i):
            out.append(".*")
            i += 2
        elif c == "*":
            out.append("[^/]*")
            i += 1
        elif c == "?":
            out.append("[^/]")
            i += 1
        elif c == "[":
            end = pat.find("]", i + 1)
            if end == -1:
                out.append(re.escape(c))
                i += 1
            else:
                body = pat[i + 1 : end].replace("\\", "\\\\")
                if body.startswith("!"):
                    body = "^" + body[1:]
                out.append(f"[{body}]")
                i = end + 1
        else:
            out.append(re.escape(c))
            i += 1
    core = "".join(out)
    prefix = "" if anchored else "(?:.*/)?"
    # A folder pattern ("vendor/") or any pattern naming a folder also covers everything inside it.
    suffix = "/.*" if dir_only else "(?:/.*)?"
    return re.compile(f"^{prefix}{core}{suffix}$")


@dataclass
class AttrRules:
    rules: list[tuple[re.Pattern[str], str, bool]] = field(default_factory=list)  # (regex, attr, value)

    @classmethod
    def parse(cls, text: str) -> AttrRules:
        rules: list[tuple[re.Pattern[str], str, bool]] = []
        for raw in text.splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            pieces = line.split()
            pattern, attrs = pieces[0], pieces[1:]
            if pattern.startswith("!") or pattern.startswith('"'):
                continue  # negative patterns are not allowed in gitattributes; quoted ones are rare
            for attr in attrs:
                value = True
                name = attr
                if attr.startswith(("-", "!")):
                    name, value = attr[1:], False
                elif "=" in attr:
                    name, _, v = attr.partition("=")
                    value = v.lower() not in {"false", "0", "no"}
                if name in ("linguist-generated", "linguist-vendored"):
                    rules.append((glob_to_regex(pattern), name, value))
        return cls(rules)

    def linguist(self, path: str) -> Mark | None:
        generated: bool | None = None
        vendored: bool | None = None
        for regex, name, value in self.rules:
            if regex.match(path):
                if name == "linguist-generated":
                    generated = value
                else:
                    vendored = value
        if generated:
            return "generated"
        if vendored:
            return "vendored"
        return None
