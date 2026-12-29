from __future__ import annotations

import ast
import hashlib
import json
import subprocess
from pathlib import Path
from typing import Iterable

from ..config import TaintP2XConfig
from ..models import SourceMatch, SourceSpec, TaintNode, TaintPath
from .pysa_config import PysaConfigBuilder

RULE_TO_CATEGORY = {
    5001: "code_execution",
    5002: "file_operation",
    5003: "sql_operation",
    5004: "network_request",
    5005: "data_leakage",
}


def _make_path_id(repo: str, file_path: str, line: int, source: str, sink: str) -> str:
    raw = f"{repo}:{file_path}:{line}:{source}:{sink}"
    return hashlib.sha1(raw.encode("utf-8")).hexdigest()[:12]


class PysaRunner:
    """Executes Pysa inside the Ubuntu 22.04 Docker container and parses taint traces."""

    def __init__(self, config: TaintP2XConfig) -> None:
        self.config = config
        self.builder = PysaConfigBuilder(config.specs_dir)

    def is_docker_available(self) -> bool:
        try:
            res = subprocess.run(
                ["docker", "info", "--format", "{{.ServerVersion}}"],
                capture_output=True,
                text=True,
                timeout=10,
            )
            return res.returncode == 0
        except Exception:
            return False

    def analyze(
        self,
        repo_name: str,
        repo_dir: Path,
        work_dir: Path,
        dynamic_specs: list[SourceSpec],
        predefined_matches: list[SourceMatch] | None = None,
    ) -> list[TaintPath]:
        """Run Pysa via Docker; falls back to LocalTaintAnalyzer if Docker is unavailable."""
        if self.config.use_docker_pysa and self.is_docker_available():
            cfg_dir = self.builder.prepare_workspace(repo_dir, work_dir, dynamic_specs)
            (cfg_dir / "pyrefly_out").mkdir(parents=True, exist_ok=True)
            inner_cmd = (
                "pyrefly check --report-pysa /workspace/cfg/pyrefly_out /workspace/repo >/dev/null 2>&1 || true; "
                "pyre --noninteractive analyze --pyrefly-results /workspace/cfg/pyrefly_out "
                "--no-verify --save-results-to /workspace/cfg/results"
            )
            cmd = [
                "docker",
                "run",
                "--rm",
                "--shm-size=2g",
                "-v",
                f"{repo_dir.resolve()}:/workspace/repo:ro",
                "-v",
                f"{cfg_dir.resolve()}:/workspace/cfg",
                "-w",
                "/workspace/cfg",
                self.config.docker_image,
                "bash",
                "-lc",
                inner_cmd.replace("pyre --noninteractive", "pyre --sequential --noninteractive"),
            ]
            res = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=self.config.pysa_timeout_sec,
            )
            taint_out = cfg_dir / "results" / "taint-output.json"
            if res.returncode == 0 and taint_out.exists():
                return self._parse_pysa_output(repo_name, repo_dir, taint_out)

        # Fallback: local Python intra/inter-procedural taint analyzer
        local = LocalTaintAnalyzer(self.config.specs_dir)
        return local.analyze_repo(repo_name, repo_dir, dynamic_specs, predefined_matches or [])

    def _parse_pysa_output(self, repo_name: str, repo_dir: Path, taint_out: Path) -> list[TaintPath]:
        paths: list[TaintPath] = []
        for line in taint_out.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = line.strip()
            if not line:
                continue
            obj = json.loads(line)
            if obj.get("kind") != "issue":
                continue
            data = obj.get("data", {})
            code = int(data.get("code", 5001))
            category = RULE_TO_CATEGORY.get(code, "code_execution")
            rel_file = data.get("filename", "")
            lineno = int(data.get("line", 0))
            col = int(data.get("column", 0))
            callable_name = data.get("callable", "")

            traces = data.get("traces", [])
            source_name = "LLMSource"
            sink_name = callable_name
            chain: list[TaintNode] = []
            for t in traces:
                if t.get("name") == "forward":
                    for root in t.get("roots", []):
                        source_name = root.get("origin", {}).get("filename", source_name)
                if t.get("name") == "backward":
                    for root in t.get("roots", []):
                        sink_name = root.get("origin", {}).get("filename", sink_name)

            chain.append(
                TaintNode(
                    function_name=callable_name,
                    file_path=str(repo_dir / rel_file),
                    line=lineno,
                    col=col,
                )
            )
            paths.append(
                TaintPath(
                    path_id=_make_path_id(repo_name, rel_file, lineno, source_name, sink_name),
                    repo_name=repo_name,
                    file_path=str(repo_dir / rel_file),
                    line=lineno,
                    col=col,
                    source_name=source_name,
                    sink_name=sink_name,
                    sink_category=category,
                    call_chain=chain,
                    raw_trace=data,
                )
            )
        return paths


class LocalTaintAnalyzer:
    """
    Cross-file intra-procedural + inter-procedural static taint analyzer (§3.2).
    Builds repo-wide forward source summaries (Sf) and backward sink-reachability (Sb),
    then computes their intersection (I = Sf ∩ Sb) with full multi-hop call chains.
    """

    # Common LLM gateway / wrapper method names recognized across frameworks
    BUILTIN_LLM_METHODS = {
        "predict",
        "apredict",
        "predict_and_parse",
        "completion",
        "acompletion",
        "generate_content",
        "generate_text",
        "generate_sql",
        "submit_prompt",
    }

    # Builtin / unambiguous standalone sink names (safe to match by short name)
    UNAMBIGUOUS_SHORT_SINKS = {
        "eval",
        "exec",
        "compile",
        "__import__",
        "open",
        "system",
        "popen",
        "urlopen",
        "urlretrieve",
        "import_module",
        "render_template_string",
    }

    def __init__(self, specs_dir: Path) -> None:
        sinks_data = json.loads((specs_dir / "sinks.json").read_text(encoding="utf-8"))
        self.sink_map: dict[str, str] = {}
        for cat, info in sinks_data["categories"].items():
            for fn in info["functions"]:
                self.sink_map[fn] = cat
                short = fn.split(".")[-1]
                if short in self.UNAMBIGUOUS_SHORT_SINKS:
                    self.sink_map[short] = cat

    def analyze_repo(
        self,
        repo_name: str,
        repo_dir: Path,
        dynamic_specs: list[SourceSpec],
        predefined_matches: list[SourceMatch],
        ignore_dirs: Iterable[str] = (".git", ".venv", "venv", "__pycache__", "node_modules", "tests", "docs"),
    ) -> list[TaintPath]:
        source_funcs = {s.method_name.split(".")[-1] for s in dynamic_specs if s.is_llm_call}
        source_funcs |= self.BUILTIN_LLM_METHODS
        source_calls = {m.matched_call for m in predefined_matches}
        source_lines: dict[str, set[int]] = {}
        for m in predefined_matches:
            source_lines.setdefault(m.file_path, set()).add(m.line)

        ignore_set = set(ignore_dirs)
        parsed_files: list[tuple[Path, ast.Module, list[str]]] = []
        all_funcs: list[tuple[Path, list[str], ast.FunctionDef | ast.AsyncFunctionDef]] = []

        for py_file in repo_dir.rglob("*.py"):
            if any(part in ignore_set for part in py_file.parts):
                continue
            try:
                text = py_file.read_text(encoding="utf-8", errors="ignore")
                tree = ast.parse(text, filename=str(py_file))
            except SyntaxError:
                continue
            lines = text.splitlines()
            parsed_files.append((py_file, tree, lines))
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    all_funcs.append((py_file, lines, node))

        # 1. Forward propagation (Sf): functions that return LLM-tainted data
        tainted_returning_funcs: set[str] = set(source_funcs)
        for _ in range(3):
            changed = False
            for py_file, _, fn in all_funcs:
                if fn.name in tainted_returning_funcs:
                    continue
                tvars = self._intra_tainted_vars(
                    fn, tainted_returning_funcs, source_calls, source_lines.get(str(py_file), set())
                )
                if self._returns_tainted(fn, tvars):
                    tainted_returning_funcs.add(fn.name)
                    changed = True
            if not changed:
                break

        # 2. Backward sink-reachability (Sb): map func_name -> {param_idx: (sink_name, sink_cat, file, line, snippet, chain)}
        sink_reachable: dict[str, dict[int, tuple[str, str, str, int, str, list[TaintNode]]]] = {}
        for _ in range(4):
            changed = False
            for py_file, lines, fn in all_funcs:
                params = [a.arg for a in fn.args.args if a.arg != "self" and a.arg != "cls"]
                if not params:
                    continue
                for idx, pname in enumerate(params):
                    if idx in sink_reachable.get(fn.name, {}):
                        continue
                    tvars = self._propagate_from_seed(fn, {pname})
                    hit = self._find_sink_or_sb_call(fn, py_file, lines, tvars, sink_reachable)
                    if hit is not None:
                        sink_name, sink_cat, fpath, ln, snip, sub_chain = hit
                        node = TaintNode(
                            function_name=fn.name,
                            file_path=str(py_file),
                            line=ln,
                            snippet=snip,
                        )
                        sink_reachable.setdefault(fn.name, {})[idx] = (
                            sink_name, sink_cat, fpath, ln, snip, [node, *sub_chain]
                        )
                        changed = True
            if not changed:
                break

        # 3. Intersection (I = Sf ∩ Sb): find source -> sink or source -> Sb_func flows
        results: list[TaintPath] = []
        seen_keys: set[tuple[str, int, str]] = set()

        for py_file, tree, lines in parsed_files:
            predef_lines = source_lines.get(str(py_file), set())
            scopes: list[tuple[str, ast.AST]] = [("<module>", tree)] + [
                (n.name, n) for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
            ]
            for scope_name, node in scopes:
                tvars = self._intra_tainted_vars(node, tainted_returning_funcs, source_calls, predef_lines)
                if not tvars:
                    continue
                for sub in ast.walk(node):
                    if not isinstance(sub, ast.Call):
                        continue
                    call_name = self._call_name(sub.func)
                    short_call = call_name.split(".")[-1]
                    arg_exprs = list(sub.args) + [kw.value for kw in sub.keywords]

                    # Direct sink hit
                    sink_cat = self.sink_map.get(call_name) or self.sink_map.get(short_call)
                    if sink_cat and any(
                        self._expr_is_tainted(a, tvars, tainted_returning_funcs, source_calls)
                        for a in arg_exprs
                    ):
                        key = (str(py_file), sub.lineno, call_name)
                        if key not in seen_keys:
                            seen_keys.add(key)
                            snip = lines[sub.lineno - 1].strip() if 0 < sub.lineno <= len(lines) else ""
                            src_label = next(iter(tvars), "LLMSource")
                            results.append(
                                TaintPath(
                                    path_id=_make_path_id(repo_name, str(py_file), sub.lineno, src_label, call_name),
                                    repo_name=repo_name,
                                    file_path=str(py_file),
                                    line=sub.lineno,
                                    col=sub.col_offset,
                                    source_name=src_label,
                                    sink_name=call_name,
                                    sink_category=sink_cat,
                                    call_chain=[
                                        TaintNode(
                                            function_name=scope_name,
                                            file_path=str(py_file),
                                            line=sub.lineno,
                                            col=sub.col_offset,
                                            snippet=snip,
                                        )
                                    ],
                                )
                            )
                        continue

                    # Inter-procedural sink-reachable call hit (I = Sf ∩ Sb)
                    if short_call in sink_reachable:
                        for arg_idx, arg in enumerate(sub.args):
                            if arg_idx in sink_reachable[short_call] and self._expr_is_tainted(
                                arg, tvars, tainted_returning_funcs, source_calls
                            ):
                                s_name, s_cat, s_file, s_line, s_snip, sub_chain = sink_reachable[short_call][arg_idx]
                                key = (s_file, s_line, s_name)
                                if key not in seen_keys:
                                    seen_keys.add(key)
                                    caller_snip = lines[sub.lineno - 1].strip() if 0 < sub.lineno <= len(lines) else ""
                                    src_label = next(iter(tvars), "LLMSource")
                                    caller_node = TaintNode(
                                        function_name=scope_name,
                                        file_path=str(py_file),
                                        line=sub.lineno,
                                        col=sub.col_offset,
                                        snippet=caller_snip,
                                    )
                                    results.append(
                                        TaintPath(
                                            path_id=_make_path_id(repo_name, s_file, s_line, src_label, s_name),
                                            repo_name=repo_name,
                                            file_path=s_file,
                                            line=s_line,
                                            col=0,
                                            source_name=src_label,
                                            sink_name=s_name,
                                            sink_category=s_cat,
                                            call_chain=[caller_node, *sub_chain],
                                        )
                                    )
        return results

    def _propagate_from_seed(self, fn: ast.AST, seed_vars: set[str]) -> set[str]:
        tainted = set(seed_vars)
        for _ in range(3):
            for sub in ast.walk(fn):
                if isinstance(sub, ast.Assign):
                    if any(isinstance(n, ast.Name) and n.id in tainted for n in ast.walk(sub.value)):
                        for tgt in sub.targets:
                            for name in self._target_names(tgt):
                                tainted.add(name)
                elif isinstance(sub, ast.AnnAssign) and sub.value is not None:
                    if any(isinstance(n, ast.Name) and n.id in tainted for n in ast.walk(sub.value)):
                        for name in self._target_names(sub.target):
                            tainted.add(name)
        return tainted

    def _find_sink_or_sb_call(
        self,
        fn: ast.AST,
        py_file: Path,
        lines: list[str],
        tainted_vars: set[str],
        sink_reachable: dict[str, dict[int, tuple[str, str, str, int, str, list[TaintNode]]]],
    ) -> tuple[str, str, str, int, str, list[TaintNode]] | None:
        for sub in ast.walk(fn):
            if not isinstance(sub, ast.Call):
                continue
            call_name = self._call_name(sub.func)
            short_call = call_name.split(".")[-1]
            sink_cat = self.sink_map.get(call_name) or self.sink_map.get(short_call)
            if sink_cat:
                arg_exprs = list(sub.args) + [kw.value for kw in sub.keywords]
                if any(
                    any(isinstance(n, ast.Name) and n.id in tainted_vars for n in ast.walk(a))
                    for a in arg_exprs
                ):
                    snip = lines[sub.lineno - 1].strip() if 0 < sub.lineno <= len(lines) else ""
                    return (call_name, sink_cat, str(py_file), sub.lineno, snip, [])
            if short_call in sink_reachable:
                for arg_idx, arg in enumerate(sub.args):
                    if arg_idx in sink_reachable[short_call] and any(
                        isinstance(n, ast.Name) and n.id in tainted_vars for n in ast.walk(arg)
                    ):
                        return sink_reachable[short_call][arg_idx]
        return None

    def _intra_tainted_vars(
        self,
        node: ast.AST,
        tainted_funcs: set[str],
        source_calls: set[str],
        predef_lines: set[int],
    ) -> set[str]:
        tainted: set[str] = set()
        # Propagate across assignments in source order
        for _ in range(3):
            for sub in ast.walk(node):
                if isinstance(sub, ast.Assign):
                    is_src = (
                        sub.lineno in predef_lines
                        or self._expr_is_tainted(sub.value, tainted, tainted_funcs, source_calls)
                    )
                    if is_src:
                        for tgt in sub.targets:
                            for name in self._target_names(tgt):
                                tainted.add(name)
                elif isinstance(sub, ast.AnnAssign) and sub.value is not None:
                    is_src = (
                        sub.lineno in predef_lines
                        or self._expr_is_tainted(sub.value, tainted, tainted_funcs, source_calls)
                    )
                    if is_src:
                        for name in self._target_names(sub.target):
                            tainted.add(name)
                elif isinstance(sub, ast.For):
                    if self._expr_is_tainted(sub.iter, tainted, tainted_funcs, source_calls):
                        for name in self._target_names(sub.target):
                            tainted.add(name)
        return tainted

    def _returns_tainted(self, fn: ast.AST, tainted_vars: set[str]) -> bool:
        for sub in ast.walk(fn):
            if isinstance(sub, ast.Return) and sub.value is not None:
                if any(isinstance(n, ast.Name) and n.id in tainted_vars for n in ast.walk(sub.value)):
                    return True
        return False

    def _expr_is_tainted(
        self,
        expr: ast.AST,
        tainted_vars: set[str],
        tainted_funcs: set[str],
        source_calls: set[str],
    ) -> bool:
        for node in ast.walk(expr):
            if isinstance(node, ast.Name) and node.id in tainted_vars:
                return True
            if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
                if f"{node.value.id}.{node.attr}" in tainted_vars or node.attr in tainted_vars:
                    return True
            if isinstance(node, ast.Call):
                cname = self._call_name(node.func)
                if cname in source_calls or cname.split(".")[-1] in tainted_funcs:
                    return True
        return False

    @staticmethod
    def _target_names(tgt: ast.AST) -> list[str]:
        names: list[str] = []
        if isinstance(tgt, ast.Name):
            names.append(tgt.id)
        elif isinstance(tgt, ast.Attribute) and isinstance(tgt.value, ast.Name):
            names.append(f"{tgt.value.id}.{tgt.attr}")
            names.append(tgt.attr)
        elif isinstance(tgt, (ast.Tuple, ast.List)):
            for elt in tgt.elts:
                names.extend(LocalTaintAnalyzer._target_names(elt))
        return names

    @staticmethod
    def _call_name(func: ast.AST) -> str:
        if isinstance(func, ast.Name):
            return func.id
        if isinstance(func, ast.Attribute):
            base = LocalTaintAnalyzer._call_name(func.value)
            return f"{base}.{func.attr}" if base else func.attr
        return ""
