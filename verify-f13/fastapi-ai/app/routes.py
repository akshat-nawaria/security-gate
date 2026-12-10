import sqlite3
import subprocess

from fastapi import APIRouter, Depends
from pydantic import BaseModel

from app.deps import current_user, rate_limit
from app.llm import SYSTEM_PROMPT, ask, client

router = APIRouter(prefix="/api")
db = sqlite3.connect("app.db", check_same_thread=False)


class Q(BaseModel):
    text: str
    language: str = "French"


@router.post("/ask")                                    # A1 open + LLM via helper + no limit
def ask_open(body: Q):
    return {"answer": ask(body.text)}


@router.post("/ask-limited", dependencies=[Depends(rate_limit)])   # A2 open but limited: quiet
def ask_limited(body: Q):
    return {"answer": ask(body.text)}


@router.post("/support")                               # A3 secret in SYSTEM_PROMPT (llm.py:6)
def support(body: Q, user=Depends(current_user)):
    r = client.chat.completions.create(model="gpt-4o-mini", max_tokens=200, messages=[
        {"role": "system", "content": SYSTEM_PROMPT}, {"role": "user", "content": body.text}])
    return {"answer": r.choices[0].message.content}


@router.post("/translate")                             # A4 request value in the system prompt
def translate(body: Q, user=Depends(current_user)):
    r = client.chat.completions.create(model="gpt-4o-mini", max_tokens=200, messages=[
        {"role": "system", "content": f"Translate everything into {body.language}."},
        {"role": "user", "content": body.text}])
    return {"answer": r.choices[0].message.content}


@router.post("/report")                                # A5 model output run as SQL
def report(body: Q, user=Depends(current_user)):
    r = client.chat.completions.create(model="gpt-4o-mini", max_tokens=200, messages=[
        {"role": "system", "content": "Write one SQLite SELECT statement for the question."},
        {"role": "user", "content": body.text}])
    sql = r.choices[0].message.content
    rows = db.execute(sql).fetchall()
    return {"rows": rows}


@router.post("/fix-it")                                # A6 model output run as a shell command
def fix_it(body: Q, user=Depends(current_user)):
    answer = ask(body.text)
    cmd = f"bash -c '{answer}'"
    subprocess.run(cmd, shell=True)
    return {"ok": True}


@router.post("/report-safe")                           # safe twin: output parsed, query parameterised
def report_safe(body: Q, user=Depends(current_user)):
    r = client.chat.completions.create(model="gpt-4o-mini", max_tokens=200, messages=[
        {"role": "system", "content": "Reply with a product name only."}, {"role": "user", "content": body.text}])
    name = r.choices[0].message.content
    rows = db.execute("select * from products where name = ?", (name,)).fetchall()
    total = eval("1 + 1")
    return {"rows": rows, "total": total}
