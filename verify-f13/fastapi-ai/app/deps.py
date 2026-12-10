from fastapi import Depends, HTTPException, Request


def current_user(request: Request):
    user = request.session.get("user") if hasattr(request, "session") else None
    if not user:
        raise HTTPException(status_code=401)
    return user


def rate_limit(request: Request):
    return None
