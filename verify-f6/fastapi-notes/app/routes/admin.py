from fastapi import APIRouter, Depends

from app.deps import SessionDep, get_admin
from app.models import Note

router = APIRouter(prefix="/admin", tags=["admin"], dependencies=[Depends(get_admin)])


@router.get("/notes/{note_id}")
def admin_read_note(note_id: int, session: SessionDep):
    return session.get(Note, note_id)
