import os
from openai import OpenAI


def edit_file_from_goal(user_goal: str):
    client = OpenAI()
    resp = client.chat.completions.create(
        model="gpt-4",
        messages=[{"role": "user", "content": user_goal}],
    )
    rel_path = resp.choices[0].message.content
    # Prefix check before normalization (vulnerable to ../)
    target = "/tmp/repo/" + rel_path
    with open(target, "w") as f:
        f.write("modified")
