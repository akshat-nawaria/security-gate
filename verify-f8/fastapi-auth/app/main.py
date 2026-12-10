from fastapi import FastAPI

from app.routes import admin, auth

app = FastAPI()
app.include_router(auth.router)
app.include_router(admin.router)
