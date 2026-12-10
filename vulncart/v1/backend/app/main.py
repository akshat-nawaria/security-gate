from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.routes import admin, auth, chat, health, orders, products, search

app = FastAPI(title="VulnCart")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(health.router)
app.include_router(products.router)
app.include_router(search.router)
app.include_router(auth.router)
app.include_router(orders.router)
app.include_router(admin.router)
app.include_router(chat.router)
