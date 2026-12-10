import traceback

from fastapi import APIRouter

router = APIRouter()


@router.get("/report")
def report():
    try:
        return {"total": compute()}
    except Exception:
        return {"detail": traceback.format_exc()}


def compute() -> int:
    return 1
