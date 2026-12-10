from fastapi import APIRouter

router = APIRouter()


@router.get("/health")
def health():
    # public on purpose: the load balancer calls it
    return {"status": "ok"}
