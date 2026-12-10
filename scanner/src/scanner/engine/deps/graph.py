"""Tiny graph helpers for "is this transitive package dev-only?" questions."""

from __future__ import annotations

from collections.abc import Hashable, Iterable, Mapping


def reachable[K: Hashable](roots: Iterable[K], edges: Mapping[K, Iterable[K]]) -> set[K]:
    """Every node reachable from `roots` (iterative: a deep dependency chain can't overflow the stack)."""
    seen: set[K] = set()
    stack = list(roots)
    while stack:
        node = stack.pop()
        if node in seen:
            continue
        seen.add(node)
        stack.extend(n for n in edges.get(node, ()) if n not in seen)
    return seen


def dev_only[K: Hashable](nodes: Iterable[K], prod_roots: Iterable[K], edges: Mapping[K, Iterable[K]]) -> set[K]:
    """Nodes NOT reachable from any production root. Only meaningful when prod roots are known."""
    prod = reachable(prod_roots, edges)
    return {n for n in nodes if n not in prod}
