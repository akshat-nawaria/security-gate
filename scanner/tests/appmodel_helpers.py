"""Build an App Model straight from in-memory files, so each pattern test is a few lines of real-looking code."""

from __future__ import annotations

import textwrap
from collections.abc import Iterable

from scanner.engine.appmodel import paths
from scanner.engine.appmodel.build import build_app_model
from scanner.engine.checks.routes import check_routes
from scanner.engine.inventory.classify import language_of
from scanner.shared.appmodel import AppModel, Route
from scanner.shared.findings import Finding


def model_of(files: dict[str, str], roots: Iterable[str] = (".",)) -> AppModel:
    src = {p: textwrap.dedent(t).lstrip("\n") for p, t in files.items()}
    return build_app_model([(p, language_of(p)) for p in src], src.get, roots)


def route(model: AppModel, method: str, path: str) -> Route:
    want = paths.canonical(path)
    hits = [r for r in model.routes if r.methods[0] == method and paths.canonical(r.path) == want]
    assert hits, f"no {method} {path} in {[(r.methods[0], r.path) for r in model.routes]}"
    assert len(hits) == 1, f"{method} {path} listed {len(hits)} times"
    return hits[0]


def auth(model: AppModel, method: str, path: str) -> str:
    return route(model, method, path).auth


def table(model: AppModel) -> dict[str, str]:
    return {f"{r.methods[0]} {r.path}": r.auth for r in model.routes}


def findings_of(files: dict[str, str]) -> list[Finding]:
    return check_routes(model_of(files))


def rules(findings: list[Finding]) -> list[str]:
    return sorted(f.rule_id for f in findings)


# A login dependency the way most FastAPI apps write it (the official template's shape).
DEPS = '''
from typing import Annotated
import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer

oauth2 = OAuth2PasswordBearer(tokenUrl="/login/access-token")
TokenDep = Annotated[str, Depends(oauth2)]

def get_current_user(token: TokenDep):
    try:
        payload = jwt.decode(token, "k", algorithms=["HS256"])
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="bad token")
    return payload

CurrentUser = Annotated[dict, Depends(get_current_user)]

def get_current_active_superuser(current_user: CurrentUser):
    if not current_user.is_superuser:
        raise HTTPException(status_code=403, detail="not enough privileges")
    return current_user
'''
