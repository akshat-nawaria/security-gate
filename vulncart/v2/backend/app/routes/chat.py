from fastapi import APIRouter, Depends
from openai import OpenAI

from app.config import OPENAI_MODEL
from app.deps import CurrentUser, rate_limit
from app.models import ChatIn

router = APIRouter(prefix="/api", tags=["assistant"], dependencies=[Depends(rate_limit)])
client = OpenAI()


@router.post("/chat")
def chat(body: ChatIn, current_user: CurrentUser):
    reply = client.chat.completions.create(
        model=OPENAI_MODEL,
        max_tokens=400,
        messages=[
            {"role": "system", "content": "You are VulnCart's friendly shopping assistant."},
            {"role": "user", "content": body.message[:2000]},
        ],
    )
    return {"reply": reply.choices[0].message.content}
