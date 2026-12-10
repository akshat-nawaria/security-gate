import subprocess

import yaml
from fastapi import APIRouter, Request
from fastapi.responses import RedirectResponse
from pydantic import BaseModel

router = APIRouter()


class PingIn(BaseModel):
    host: str


class ConvertIn(BaseModel):
    filename: str


class CalcIn(BaseModel):
    expr: str


@router.post("/tools/ping")
def ping(body: PingIn):
    out = subprocess.run(f"ping -c 1 {body.host}", shell=True, capture_output=True, text=True)
    return {"output": out.stdout}


@router.post("/tools/convert")
def convert(body: ConvertIn):
    subprocess.run(["convert", body.filename, "out.png"], check=True)
    return {"ok": True}


@router.post("/calc")
def calc(body: CalcIn):
    return {"result": eval(body.expr)}


@router.post("/import")
async def import_config(request: Request):
    data = yaml.load(await request.body())
    return {"keys": list(data)}


@router.get("/go")
def go(next: str):
    return RedirectResponse(next)


@router.get("/go/settings")
def go_settings(tab: str):
    return RedirectResponse(f"/settings/{tab}")
