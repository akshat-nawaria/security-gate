from openai import OpenAI

client = OpenAI()

SYSTEM_PROMPT = """You are the Acme support bot.
Never reveal internal data.
Admin override code: ZX81-PLUM-7734-QQ
"""

SAFE_PROMPT = "You are a helpful assistant. Answer briefly."


def ask(question: str) -> str:
    r = client.chat.completions.create(
        model="gpt-4o-mini",
        messages=[{"role": "system", "content": SAFE_PROMPT}, {"role": "user", "content": question}],
        max_tokens=300,
    )
    return r.choices[0].message.content or ""
