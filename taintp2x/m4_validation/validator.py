from __future__ import annotations

from pathlib import Path

from ..llm_client import DeepSeekClient
from ..models import TaintPath, ValidationResult
from .code_search import StaticCodeSearcher

M4_SYSTEM_PROMPT = """You are a senior application security auditor validating Prompt-to-Anything Injection (P2Xi) taint chains.
Evaluate whether the LLM output reaching the sensitive sink is genuinely exploitable or effectively neutralized by a sanitizer/mitigation.

Consider common evasion patterns & false positives:
1. Blacklist-based code sanitizers (e.g., blocking eval/exec/os) are BYPASSABLE via alternative APIs (e.g., io.FileIO, builtins).
2. Prefix checks before path normalization (e.g., checking '/tmp/repo/' before os.path.normpath/realpath) are BYPASSABLE via '../' traversal.
3. subprocess.Popen / subprocess.run with shell=False and a fixed command list (no user-controlled executable/flags) may NOT be exploitable.
4. Parameterized SQL queries (? or %s placeholders) effectively neutralize SQL injection; string formatting/f-strings do NOT.

If you need to inspect an intermediate helper or sanitizer function before deciding, set "need_lookup": "<function_name>". Otherwise set "need_lookup": null and give your final verdict.

Return JSON:
{
  "need_lookup": null or "<function_name>",
  "is_exploitable": true/false,
  "has_effective_sanitizer": true/false,
  "sanitizers_inspected": ["..."],
  "reasoning": "<detailed security reasoning>"
}"""


class SanitizerValidator:
    """Multi-turn interactive validator with recursive context & static code search (§3.3.2)."""

    def __init__(self, llm: DeepSeekClient, max_turns: int = 3) -> None:
        self.llm = llm
        self.max_turns = max_turns

    def validate(self, path: TaintPath, repo_dir: Path) -> ValidationResult:
        searcher = StaticCodeSearcher(repo_dir)
        sink_file = Path(path.file_path)
        snippet = self._read_window(sink_file, path.line, window=30)

        chain_desc = " -> ".join(
            f"{n.function_name}({Path(n.file_path).name}:{n.line})" for n in path.call_chain
        )
        messages: list[dict[str, str]] = [
            {"role": "system", "content": M4_SYSTEM_PROMPT},
            {
                "role": "user",
                "content": (
                    f"Candidate P2Xi Taint Path:\n"
                    f"- Source: {path.source_name}\n"
                    f"- Sink: {path.sink_name} (Category: {path.sink_category})\n"
                    f"- Location: {path.file_path}:{path.line}\n"
                    f"- Call Chain: {chain_desc}\n\n"
                    f"Code around sink:\n```python\n{snippet}\n```"
                ),
            },
        ]

        inspected: set[str] = set()
        turns = 0
        last_res: dict = {}

        for turn in range(1, self.max_turns + 1):
            turns = turn
            last_res = self.llm.chat_json(messages)
            for s in last_res.get("sanitizers_inspected", []):
                inspected.add(str(s))

            lookup = last_res.get("need_lookup")
            if not lookup or lookup in inspected or turn == self.max_turns:
                break

            inspected.add(str(lookup))
            found_code = searcher.find_symbol(str(lookup))
            messages.append({"role": "assistant", "content": str(last_res)})
            if found_code:
                messages.append(
                    {
                        "role": "user",
                        "content": f"Definition of `{lookup}`:\n```python\n{found_code}\n```\nPlease continue validation.",
                    }
                )
            else:
                messages.append(
                    {
                        "role": "user",
                        "content": f"Symbol `{lookup}` was not found in repository. Provide your final verdict based on available context.",
                    }
                )

        return ValidationResult(
            path_id=path.path_id,
            is_exploitable=bool(last_res.get("is_exploitable", True)),
            has_effective_sanitizer=bool(last_res.get("has_effective_sanitizer", False)),
            reasoning=str(last_res.get("reasoning", "")),
            sanitizers_inspected=sorted(inspected),
            turns_used=turns,
        )

    @staticmethod
    def _read_window(file_path: Path, line: int, window: int = 30) -> str:
        if not file_path.exists():
            return ""
        lines = file_path.read_text(encoding="utf-8", errors="ignore").splitlines()
        start = max(0, line - window)
        end = min(len(lines), line + window)
        return "\n".join(f"{i + 1}: {lines[i]}" for i in range(start, end))
