from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any

from taintp2x.config import TaintP2XConfig
from taintp2x.m1_source_id import CodeSlicer, PredefinedSourceFinder
from taintp2x.pipeline import TaintP2XPipeline


class MockDeepSeekClient:
    """Deterministic mock of DeepSeek-V3 for offline pipeline testing."""

    def chat_json(self, messages: list[dict[str, str]], temperature: float = 0.0) -> dict[str, Any]:
        sys_msg = messages[0]["content"]
        user_msg = messages[-1]["content"]

        # M1: Source Spec Generation
        if "static analysis expert" in sys_msg:
            return {
                "method_name": "CustomLLMWrapper.chat",
                "is_llm_call": True,
                "description": "Wrapper method forwarding user prompt to litellm.completion",
            }

        # M3: Prompt Controllability Analysis
        if "USER-CONTROLLABLE" in sys_msg:
            is_hardcoded = "SYSTEM_PROMPT" in user_msg and "run_hardcoded_task" in user_msg
            return {
                "is_user_controllable": not is_hardcoded,
                "confidence": 0.95,
                "reasoning": "Hardcoded constant prompt" if is_hardcoded else "Prompt derived from function parameter",
            }

        # M4: Sanitizer Validation
        if "application security auditor" in sys_msg:
            return {
                "need_lookup": None,
                "is_exploitable": True,
                "has_effective_sanitizer": False,
                "sanitizers_inspected": [],
                "reasoning": "No effective sanitization before sensitive sink.",
            }

        raise AssertionError(f"Unexpected prompt: {sys_msg[:80]}")


def test_m1_predefined_source_finder():
    specs_dir = Path(__file__).resolve().parent.parent / "specs"
    fixtures_dir = Path(__file__).resolve().parent / "fixtures"
    finder = PredefinedSourceFinder(specs_dir)
    matches = finder.scan_repo(fixtures_dir)
    qualnames = {m.qualname for m in matches}
    assert "litellm.completion" in qualnames
    assert "openai.OpenAI.chat.completions.create" in qualnames


def test_m1_code_slicer():
    specs_dir = Path(__file__).resolve().parent.parent / "specs"
    fixture = Path(__file__).resolve().parent / "fixtures" / "vuln_comfyui_like.py"
    finder = PredefinedSourceFinder(specs_dir)
    matches = finder.scan_file(fixture)
    assert len(matches) == 1
    sl = CodeSlicer().slice_match(matches[0])
    assert sl is not None
    assert sl.is_method is True
    assert "class CustomLLMWrapper:" in sl.code
    assert "def chat" in sl.code


def test_end_to_end_pipeline_prunes_hardcoded_and_detects_vulns(tmp_path: Path):
    fixtures_dir = Path(__file__).resolve().parent / "fixtures"
    repo = tmp_path / "sample_repo"
    shutil.copytree(fixtures_dir, repo)

    cfg = TaintP2XConfig(use_docker_pysa=False, cache_llm=False)
    pipeline = TaintP2XPipeline(config=cfg, llm_client=MockDeepSeekClient())  # type: ignore[arg-type]
    reports = pipeline.analyze_repo(repo)

    verdicts_by_file = {(Path(r.path.file_path).name, r.path.sink_category): r.final_verdict for r in reports}
    assert verdicts_by_file[("vuln_comfyui_like.py", "code_execution")] == "TP_CANDIDATE"
    assert verdicts_by_file[("vuln_gpt_engineer_like.py", "file_operation")] == "TP_CANDIDATE"
    assert verdicts_by_file[("safe_hardcoded_prompt.py", "code_execution")] == "PRUNED_M3"
