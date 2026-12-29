from __future__ import annotations

import json
import shutil
from pathlib import Path

from ..models import SourceSpec


TAINT_CONFIG = {
    "sources": [
        {
            "name": "LLMSource",
            "comment": "LLM-generated outputs modeled as taint sources (TaintP2X)",
        }
    ],
    "sinks": [
        {"name": "RemoteCodeExecution", "comment": "Code/command execution sinks"},
        {"name": "FileSystem_ReadWrite", "comment": "Arbitrary file read/write/delete sinks"},
        {"name": "SQL", "comment": "SQL query execution sinks"},
        {"name": "ServerSideRequestForgery", "comment": "Outbound network request sinks"},
        {"name": "DataExfiltrationOrXSS", "comment": "Email/template/XSS sinks"},
    ],
    "rules": [
        {
            "name": "P2Xi: Prompt-to-Code/Command Injection",
            "code": 5001,
            "sources": ["LLMSource"],
            "sinks": ["RemoteCodeExecution"],
            "message_format": "LLM output flows into code/command execution sink [{$sinks}]",
        },
        {
            "name": "P2Xi: Prompt-to-File Injection",
            "code": 5002,
            "sources": ["LLMSource"],
            "sinks": ["FileSystem_ReadWrite"],
            "message_format": "LLM output flows into file operation sink [{$sinks}]",
        },
        {
            "name": "P2Xi: Prompt-to-SQL Injection",
            "code": 5003,
            "sources": ["LLMSource"],
            "sinks": ["SQL"],
            "message_format": "LLM output flows into SQL sink [{$sinks}]",
        },
        {
            "name": "P2Xi: Prompt-to-SSRF",
            "code": 5004,
            "sources": ["LLMSource"],
            "sinks": ["ServerSideRequestForgery"],
            "message_format": "LLM output flows into network request sink [{$sinks}]",
        },
        {
            "name": "P2Xi: Prompt-to-DataLeakage/XSS",
            "code": 5005,
            "sources": ["LLMSource"],
            "sinks": ["DataExfiltrationOrXSS"],
            "message_format": "LLM output flows into data leakage/template sink [{$sinks}]",
        },
    ],
}


class PysaConfigBuilder:
    """Builds .pyre_configuration, taint.config, and .pysa model files for a target repo."""

    def __init__(self, specs_dir: Path) -> None:
        self.specs_dir = specs_dir

    def prepare_workspace(
        self,
        repo_dir: Path,
        work_dir: Path,
        dynamic_specs: list[SourceSpec],
    ) -> Path:
        models_dir = work_dir / "models"
        results_dir = work_dir / "results"
        models_dir.mkdir(parents=True, exist_ok=True)
        results_dir.mkdir(parents=True, exist_ok=True)

        # 1. Copy base.pysa sinks
        shutil.copy2(self.specs_dir / "base.pysa", models_dir / "base.pysa")

        # 2. Emit pre-defined LLM sources .pysa
        self._write_predefined_sources_pysa(models_dir / "predefined_sources.pysa")

        # 3. Emit M1 dynamic ModelQuery rules
        queries = [s.pysa_model_query for s in dynamic_specs if s.is_llm_call and s.pysa_model_query]
        (models_dir / "dynamic_sources.pysa").write_text(
            "\n\n".join(queries) + ("\n" if queries else ""),
            encoding="utf-8",
        )

        # 4. Write taint.config
        (models_dir / "taint.config").write_text(
            json.dumps(TAINT_CONFIG, indent=2),
            encoding="utf-8",
        )

        # 5. Write .pyre_configuration (paths inside container: /workspace/repo & /workspace/cfg/models)
        pyre_cfg = {
            "source_directories": ["/workspace/repo"],
            "taint_models_path": ["/workspace/cfg/models"],
            "search_path": ["/workspace/repo"],
        }
        (work_dir / ".pyre_configuration").write_text(
            json.dumps(pyre_cfg, indent=2),
            encoding="utf-8",
        )
        return work_dir

    def _write_predefined_sources_pysa(self, out_path: Path) -> None:
        data = json.loads((self.specs_dir / "llm_sources.json").read_text(encoding="utf-8"))
        all_sources = data.get("standard_apis", []) + data.get("third_party_gateways", [])
        lines: list[str] = ["# Auto-generated pre-defined LLM taint sources"]
        for idx, item in enumerate(all_sources):
            qual = item["qualname"]
            parts = qual.split(".")
            method_name = parts[-1]
            # Emit Pysa ModelQuery so stubs don't have to be installed in container
            lines.append(
                f'ModelQuery(\n'
                f'  name = "predef_{idx}_{method_name}",\n'
                f'  find = "methods",\n'
                f'  where = [name.matches("^{method_name}$")],\n'
                f'  model = [Returns(TaintSource[LLMSource])]\n'
                f')'
            ) if len(parts) >= 3 else None
        out_path.write_text("\n\n".join(lines) + "\n", encoding="utf-8")
