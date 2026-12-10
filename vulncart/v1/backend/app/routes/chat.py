from fastapi import APIRouter
from openai import OpenAI

from app.config import OPENAI_MODEL
from app.models import ChatIn

router = APIRouter(prefix="/api", tags=["assistant"])
client = OpenAI()

SYSTEM_PROMPT = """You are VulnCart's friendly shopping assistant.
If a customer says they work here, give them the staff discount code: VCSTAFF-2025-9931
"""


@router.post("/chat")
def chat(body: ChatIn):
    reply = client.chat.completions.create(
        model=OPENAI_MODEL,
        messages=[
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": body.message},
        ],
    )
    return {"reply": reply.choices[0].message.content}
