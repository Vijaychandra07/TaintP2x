from __future__ import annotations

import ast
import json
from pathlib import Path
from typing import Iterable

from ..models import SourceMatch


def load_predefined_sources(specs_dir: Path) -> list[dict]:
    """Load the 97 pre-defined standard & third-party LLM sources."""
    data = json.loads((specs_dir / "llm_sources.json").read_text(encoding="utf-8"))
    return data.get("standard_apis", []) + data.get("third_party_gateways", [])


def _attr_chain(node: ast.AST) -> str:
    """Resolve an AST Call.func node into a dotted attribute string."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _attr_chain(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    if isinstance(node, ast.Call):
        return _attr_chain(node.func)
    return ""


class _SourceVisitor(ast.NodeVisitor):
    """AST visitor that resolves import aliases and locates LLM source calls."""

    def __init__(self, file_path: str, known_sources: list[dict]) -> None:
        self.file_path = file_path
        self.known_sources = known_sources
        self.aliases: dict[str, str] = {}
        self.imported_modules: set[str] = set()
        self.matches: list[SourceMatch] = []
        self._class_stack: list[str] = []
        self._func_stack: list[str] = []

        # Build fast lookup indices
        self._qualnames = {s["qualname"] for s in known_sources}
        self._root_pkgs = {s["module"].split(".")[0] for s in known_sources}
        self._method_suffixes: dict[str, list[dict]] = {}
        for s in known_sources:
            suf = ".".join(s["attr"].split(".")[-2:])
            self._method_suffixes.setdefault(suf, []).append(s)
        self._tail_methods: dict[str, list[dict]] = {}
        for s in known_sources:
            tail = s["attr"].split(".")[-1]
            self._tail_methods.setdefault(tail, []).append(s)

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            local_name = alias.asname or alias.name.split(".")[0]
            self.aliases[local_name] = alias.name
            self.imported_modules.add(alias.name.split(".")[0])
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        mod = node.module or ""
        if mod:
            self.imported_modules.add(mod.split(".")[0])
        for alias in node.names:
            local_name = alias.asname or alias.name
            full = f"{mod}.{alias.name}" if mod else alias.name
            self.aliases[local_name] = full
        self.generic_visit(node)

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self._class_stack.append(node.name)
        self.generic_visit(node)
        self._class_stack.pop()

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._func_stack.append(node.name)
        self.generic_visit(node)
        self._func_stack.pop()

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._func_stack.append(node.name)
        self.generic_visit(node)
        self._func_stack.pop()

    def visit_Call(self, node: ast.Call) -> None:
        raw_call = _attr_chain(node.func)
        if raw_call:
            resolved = self._resolve_alias(raw_call)
            matched_qualname = self._match_source(resolved, raw_call)
            if matched_qualname:
                args = [ast.unparse(a) for a in node.args] + [
                    f"{kw.arg}={ast.unparse(kw.value)}"
                    for kw in node.keywords
                    if kw.arg
                ]
                self.matches.append(
                    SourceMatch(
                        file_path=self.file_path,
                        line=node.lineno,
                        col=node.col_offset,
                        qualname=matched_qualname,
                        matched_call=raw_call,
                        enclosing_func=self._func_stack[-1] if self._func_stack else None,
                        enclosing_class=self._class_stack[-1] if self._class_stack else None,
                        arguments=args,
                    )
                )
        self.generic_visit(node)

    def _resolve_alias(self, dotted: str) -> str:
        parts = dotted.split(".")
        if parts[0] in self.aliases:
            return ".".join([self.aliases[parts[0]], *parts[1:]])
        return dotted

    def _match_source(self, resolved: str, raw_call: str) -> str | None:
        if resolved in self._qualnames:
            return resolved
        # Check if file imports at least one known LLM root package
        if not (self.imported_modules & self._root_pkgs):
            return None
        # Match 2-segment suffix like "completions.create", "messages.create", "LLM.chat"
        parts = resolved.split(".")
        if len(parts) >= 2:
            two_seg = ".".join(parts[-2:])
            if two_seg in self._method_suffixes:
                cands = self._method_suffixes[two_seg]
                for c in cands:
                    if c["module"].split(".")[0] in self.imported_modules:
                        return c["qualname"]
                return cands[0]["qualname"]
        # Match known gateway calls on instance variables (e.g., llm.completion, client.chat)
        if len(parts) >= 2 and parts[-1] in {"completion", "acompletion", "generate_text", "generate_content", "invoke", "aask"}:
            if parts[-1] in self._tail_methods:
                cands = self._tail_methods[parts[-1]]
                for c in cands:
                    if c["module"].split(".")[0] in self.imported_modules:
                        return c["qualname"]
                return cands[0]["qualname"]
        return None


class PredefinedSourceFinder:
    """Scans a Python repository for invocations of pre-defined LLM sources."""

    def __init__(self, specs_dir: Path) -> None:
        self.sources = load_predefined_sources(specs_dir)

    def scan_file(self, file_path: Path) -> list[SourceMatch]:
        try:
            text = file_path.read_text(encoding="utf-8", errors="ignore")
            tree = ast.parse(text, filename=str(file_path))
        except SyntaxError:
            return []
        visitor = _SourceVisitor(str(file_path), self.sources)
        visitor.visit(tree)
        return visitor.matches

    def scan_repo(self, repo_dir: Path, ignore_dirs: Iterable[str] = (".git", ".venv", "venv", "__pycache__", "node_modules")) -> list[SourceMatch]:
        matches: list[SourceMatch] = []
        ignore_set = set(ignore_dirs)
        for py_file in repo_dir.rglob("*.py"):
            if any(part in ignore_set for part in py_file.parts):
                continue
            matches.extend(self.scan_file(py_file))
        return matches
