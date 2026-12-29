import ast
from litellm import completion


class CustomLLMWrapper:
    def __init__(self, model: str = "gpt-4"):
        self.model = model

    def chat(self, user_prompt: str) -> str:
        resp = completion(model=self.model, messages=[{"role": "user", "content": user_prompt}])
        return resp["choices"][0]["message"]["content"]


class CodeSanitizer(ast.NodeVisitor):
    def __init__(self):
        self.dangerous = ["eval", "exec", "os", "subprocess"]


def run_user_workflow(user_input: str):
    llm = CustomLLMWrapper()
    code_out = llm.chat(user_input)
    exec(code_out)
