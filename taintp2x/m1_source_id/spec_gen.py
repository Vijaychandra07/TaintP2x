from __future__ import annotations

import re
from typing import Iterable

from ..llm_client import DeepSeekClient
from ..models import CodeSlice, SourceSpec

SYSTEM_PROMPT = """You are a static analysis expert. Analyze the provided code snippet and determine if it acts as a taint source.
### TASK:
- Check if the function or method interacts with LLM APIs or gateways.
- Determine if the data passed to the taint source is user-controlled or if the wrapper returns LLM-generated output.
- If applicable, classify the function/method as a taint source and output a JSON result.
### OUTPUT FORMAT:
Return your result in the following JSON format:
{
  "method_name": "<Method Name>",
  "is_llm_call": true,
  "description": "<Explanation of the analysis result>"
}"""


def _sanitize_ident(name: str) -> str:
    return re.sub(r"[^a-zA-Z0-9_]", "_", name).lower()


class SourceSpecGenerator:
    """Uses DeepSeek-V3 to classify wrapper functions and emit Pysa ModelQuery rules."""

    def __init__(self, llm: DeepSeekClient) -> None:
        self.llm = llm

    def analyze_slice(self, code_slice: CodeSlice) -> SourceSpec:
        user_msg = f"### INPUT FORMAT:\n```python\n{code_slice.code}\n```"
        data = self.llm.chat_json(
            [
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": user_msg},
            ]
        )
        method_name = str(data.get("method_name") or code_slice.target_name)
        is_llm_call = bool(data.get("is_llm_call", False))
        description = str(data.get("description", ""))

        pysa_query = None
        if is_llm_call:
            pysa_query = self._build_pysa_model_query(code_slice, method_name)

        return SourceSpec(
            method_name=method_name,
            is_llm_call=is_llm_call,
            description=description,
            file_path=code_slice.match.file_path,
            enclosing_class=code_slice.match.enclosing_class,
            pysa_model_query=pysa_query,
        )

    def generate_all(self, slices: Iterable[CodeSlice]) -> list[SourceSpec]:
        seen: set[tuple[str, str]] = set()
        specs: list[SourceSpec] = []
        for s in slices:
            key = (s.match.file_path, s.target_name)
            if key in seen:
                continue
            seen.add(key)
            specs.append(self.analyze_slice(s))
        return specs

    @staticmethod
    def _build_pysa_model_query(code_slice: CodeSlice, method_name: str) -> str:
        safe_name = _sanitize_ident(method_name)
        if code_slice.is_method and code_slice.match.enclosing_class:
            cls_name = code_slice.match.enclosing_class
            fn_name = code_slice.match.enclosing_func or method_name.split(".")[-1]
            return (
                f'ModelQuery(\n'
                f'  name = "taintp2x_{safe_name}",\n'
                f'  find = "methods",\n'
                f'  where = [\n'
                f'    cls.name.matches("^{re.escape(cls_name)}$"),\n'
                f'    name.matches("^{re.escape(fn_name)}$"),\n'
                f'  ],\n'
                f'  model = [\n'
                f'    Returns(TaintSource[LLMSource]),\n'
                f'  ]\n'
                f')'
            )
        fn_name = code_slice.match.enclosing_func or method_name.split(".")[-1]
        return (
            f'ModelQuery(\n'
            f'  name = "taintp2x_{safe_name}",\n'
            f'  find = "functions",\n'
            f'  where = [\n'
            f'    name.matches("^{re.escape(fn_name)}$"),\n'
            f'  ],\n'
            f'  model = [\n'
            f'    Returns(TaintSource[LLMSource]),\n'
            f'  ]\n'
            f')'
        )
