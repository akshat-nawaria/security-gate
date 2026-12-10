import os

import httpx
from fastapi import APIRouter
from fastapi.responses import FileResponse

router = APIRouter()
UPLOAD_DIR = "/srv/uploads"


@router.get("/files/{name}")
def get_file(name: str):
    return FileResponse(os.path.join(UPLOAD_DIR, name))


@router.get("/files/safe/{name}")
def get_file_safe(name: str):
    return FileResponse(os.path.join(UPLOAD_DIR, os.path.basename(name)))


@router.get("/preview")
async def preview(url: str):
    r = httpx.get(url, timeout=5)
    return {"status": r.status_code, "body": r.text[:500]}


@router.get("/weather")
async def weather(city: str):
    r = httpx.get(f"https://api.weather.example.com/v1/{city}")
    return r.json()
