from fastapi import FastAPI

from app.routes import files, items, tools

app = FastAPI(title="Tools")
app.include_router(items.router)
app.include_router(tools.router)
app.include_router(files.router)
