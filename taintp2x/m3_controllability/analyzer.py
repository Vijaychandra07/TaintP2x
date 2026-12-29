from __future__ import annotations

import ast
from pathlib import Path

from ..llm_client import DeepSeekClient
from ..models import ControllabilityResult, SourceMatch, TaintPath

M3_SYSTEM_PROMPT = """You are a security analyst evaluating Prompt-to-Anything Injection (P2Xi) vulnerabilities.
Your task is to determine whether the prompt sent to an LLM API is USER-CONTROLLABLE.

Rules:
- Classify as user-controllable (true) if the prompt incorporates user inputs, HTTP/API parameters, function arguments, external files, database records, or dynamic retrieval results.
- Classify as NOT user-controllable (false) ONLY if the prompt is solely constructed from hardcoded string literals or immutable module constants.

Return JSON:
{
  "is_user_controllable": true/false,
  "confidence": 0.0 to 1.0,
  "reasoning": "<concise explanation>"
}"""


class PromptControllabilityAnalyzer:
    """Reconstructs local & global execution context of LLM calls and classifies controllability."""

    def __init__(self, llm: DeepSeekClient) -> None:
        self.llm = llm

    def reconstruct_context(self, file_path: Path, target_line: int) -> str:
        if not file_path.exists():
            return ""
        text = file_path.read_text(encoding="utf-8", errors="ignore")
        lines = text.splitlines()
        try:
            tree = ast.parse(text)
        except SyntaxError:
            start = max(0, target_line - 25)
            end = min(len(lines), target_line + 15)
            return "\n".join(lines[start:end])

        # Global constants / module-level assignments
        globals_ctx: list[str] = []
        for node in tree.body:
            if isinstance(node, (ast.Assign, ast.AnnAssign)):
                globals_ctx.append(ast.unparse(node))

        # Enclosing function/method context
        func_ctx = ""
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                start = node.lineno
                end = getattr(node, "end_lineno", start)
                if start <= target_line <= end:
                    func_ctx = "\n".join(lines[start - 1 : end])

        if not func_ctx:
            start = max(0, target_line - 25)
            end = min(len(lines), target_line + 15)
            func_ctx = "\n".join(lines[start:end])

        parts = []
        if globals_ctx:
            parts.append("# Module-level globals/constants:\n" + "\n".join(globals_ctx[:30]))
        parts.append("# Local execution context:\n" + func_ctx)
        return "\n\n".join(parts)

    def analyze(self, path: TaintPath, source_matches: list[SourceMatch] | None = None) -> ControllabilityResult:
        # Prefer the LLM source call location if available in the same file
        target_file = Path(path.file_path)
        target_line = path.line
        if source_matches:
            same_file = [m for m in source_matches if m.file_path == path.file_path]
            if same_file:
                target_line = same_file[0].line

        context = self.reconstruct_context(target_file, target_line)
        user_msg = (
            f"Sink: {path.sink_name} ({path.sink_category}) at {path.file_path}:{path.line}\n"
            f"Source: {path.source_name}\n\n"
            f"```python\n{context}\n```"
        )
        res = self.llm.chat_json(
            [
                {"role": "system", "content": M3_SYSTEM_PROMPT},
                {"role": "user", "content": user_msg},
            ]
        )
        return ControllabilityResult(
            path_id=path.path_id,
            is_user_controllable=bool(res.get("is_user_controllable", True)),
            confidence=float(res.get("confidence", 0.5)),
            reasoning=str(res.get("reasoning", "")),
            prompt_context=context[:2000],
        )
