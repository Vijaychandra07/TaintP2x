from __future__ import annotations

import ast
from pathlib import Path

from ..models import CodeSlice, SourceMatch


class CodeSlicer:
    """Extracts class/function-level code slices around pre-defined source calls (§3.1.2)."""

    def slice_match(self, match: SourceMatch) -> CodeSlice | None:
        path = Path(match.file_path)
        if not path.exists():
            return None
        source = path.read_text(encoding="utf-8", errors="ignore")
        try:
            tree = ast.parse(source)
        except SyntaxError:
            return None

        lines = source.splitlines()

        # If inside a class, slice class header + __init__ + enclosing method
        if match.enclosing_class and match.enclosing_func:
            cls_node = self._find_class(tree, match.enclosing_class)
            if cls_node:
                chunks: list[str] = [f"class {cls_node.name}:"]
                for item in cls_node.body:
                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        if item.name in ("__init__", match.enclosing_func):
                            seg = self._extract_segment(lines, item)
                            chunks.append(seg)
                    elif isinstance(item, ast.Assign):
                        chunks.append("    " + ast.unparse(item))
                return CodeSlice(
                    match=match,
                    target_name=f"{match.enclosing_class}.{match.enclosing_func}",
                    is_method=True,
                    code="\n\n".join(chunks),
                )

        # Otherwise slice the enclosing top-level/nested function
        if match.enclosing_func:
            fn_node = self._find_func(tree, match.enclosing_func, match.line)
            if fn_node:
                return CodeSlice(
                    match=match,
                    target_name=match.enclosing_func,
                    is_method=False,
                    code=self._extract_segment(lines, fn_node),
                )

        # Fallback: +/- 15 lines around the call
        start = max(0, match.line - 15)
        end = min(len(lines), match.line + 15)
        return CodeSlice(
            match=match,
            target_name=f"line_{match.line}",
            is_method=False,
            code="\n".join(lines[start:end]),
        )

    @staticmethod
    def _extract_segment(lines: list[str], node: ast.AST) -> str:
        start = getattr(node, "lineno", 1) - 1
        end = getattr(node, "end_lineno", start + 1)
        return "\n".join(lines[start:end])

    @staticmethod
    def _find_class(tree: ast.Module, name: str) -> ast.ClassDef | None:
        for node in ast.walk(tree):
            if isinstance(node, ast.ClassDef) and node.name == name:
                return node
        return None

    @staticmethod
    def _find_func(tree: ast.Module, name: str, line: int) -> ast.FunctionDef | ast.AsyncFunctionDef | None:
        candidates: list[ast.FunctionDef | ast.AsyncFunctionDef] = []
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == name:
                start = node.lineno
                end = getattr(node, "end_lineno", start)
                if start <= line <= end:
                    candidates.append(node)
        return candidates[-1] if candidates else None
