from openai import OpenAI

SYSTEM_PROMPT = "Return the constant integer 42."


def run_hardcoded_task():
    client = OpenAI()
    resp = client.chat.completions.create(
        model="gpt-4",
        messages=[{"role": "user", "content": SYSTEM_PROMPT}],
    )
    code_out = resp.choices[0].message.content
    eval(code_out)
