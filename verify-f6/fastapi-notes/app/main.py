from fastapi import FastAPI

from app.routes import admin, auth, notes, projects, tags

app = FastAPI(title="Notes")
app.include_router(notes.router)
app.include_router(tags.router)
app.include_router(projects.router)
app.include_router(auth.router)
app.include_router(admin.router)
