from __future__ import annotations

import ast
from pathlib import Path
from typing import Iterable


class StaticCodeSearcher:
    """Auxiliary static code search tool for recovering intermediate/sanitizer semantics (§3.3.2)."""

    def __init__(self, repo_dir: Path) -> None:
        self.repo_dir = repo_dir

    def find_symbol(
        self,
        symbol_name: str,
        ignore_dirs: Iterable[str] = (".git", ".venv", "venv", "__pycache__", "node_modules"),
    ) -> str | None:
        """Locate the source code of a function or class definition in the repo."""
        short_name = symbol_name.split(".")[-1]
        ignore_set = set(ignore_dirs)

        for py_file in self.repo_dir.rglob("*.py"):
            if any(part in ignore_set for part in py_file.parts):
                continue
            try:
                text = py_file.read_text(encoding="utf-8", errors="ignore")
                if short_name not in text:
                    continue
                tree = ast.parse(text)
            except SyntaxError:
                continue

            lines = text.splitlines()
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    if node.name == short_name:
                        start = node.lineno - 1
                        end = getattr(node, "end_lineno", start + 1)
                        return f"# File: {py_file}:{node.lineno}\n" + "\n".join(lines[start:end])
        return None
