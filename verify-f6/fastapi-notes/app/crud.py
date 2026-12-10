from sqlmodel import Session

from app.models import Note


def delete_note(session: Session, note_id: int) -> None:
    note = session.get(Note, note_id)
    if note:
        session.delete(note)
        session.commit()
