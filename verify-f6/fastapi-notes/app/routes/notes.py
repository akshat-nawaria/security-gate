import logging

from fastapi import APIRouter, HTTPException
from sqlmodel import select

from app import crud
from app.deps import CurrentUser, SessionDep
from app.models import Note, NoteCreate

log = logging.getLogger(__name__)
router = APIRouter(tags=["notes"])


@router.get("/notes/")
def list_notes(session: SessionDep, current_user: CurrentUser):
    return session.exec(select(Note).where(Note.owner_id == current_user.id)).all()


@router.get("/notes-export")
def export_notes(session: SessionDep, current_user: CurrentUser):
    return session.exec(select(Note)).all()


@router.get("/notes/{note_id}")
def read_note(note_id: int, session: SessionDep, current_user: CurrentUser):
    note = session.get(Note, note_id)
    if not note:
        raise HTTPException(status_code=404, detail="Note not found")
    return note


@router.put("/notes/{note_id}")
def update_note(note_id: int, note_in: NoteCreate, session: SessionDep, current_user: CurrentUser):
    note = session.get(Note, note_id)
    if not note:
        raise HTTPException(status_code=404, detail="Note not found")
    if note.owner_id != current_user.id:
        raise HTTPException(status_code=403, detail="Not your note")
    note.title, note.body = note_in.title, note_in.body
    session.add(note)
    session.commit()
    return note


@router.delete("/notes/{note_id}")
def delete_note(note_id: int, session: SessionDep, current_user: CurrentUser):
    crud.delete_note(session, note_id)
    return {"ok": True}


@router.get("/notes/{note_id}/history")
def note_history(note_id: int, session: SessionDep, current_user: CurrentUser):
    note = session.get(Note, note_id)
    if note.owner_id != current_user.id:
        log.warning("user %s opened note %s owned by someone else", current_user.id, note_id)
    return {"note": note, "history": []}
