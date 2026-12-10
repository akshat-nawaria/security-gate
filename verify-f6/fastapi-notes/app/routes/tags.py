from fastapi import APIRouter

from app.deps import CurrentUser, SessionDep
from app.models import Tag

router = APIRouter(prefix="/tags", tags=["tags"])


@router.get("/{tag_id}")
def read_tag(tag_id: int, session: SessionDep, current_user: CurrentUser):
    return session.get(Tag, tag_id)
