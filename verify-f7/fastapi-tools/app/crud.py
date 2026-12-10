from sqlalchemy import text


def find_notes(session, term: str):
    # "quick" search the AI wrote
    return session.exec(text("SELECT * FROM note WHERE body LIKE '%" + term + "%'")).all()
