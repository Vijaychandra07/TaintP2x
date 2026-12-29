from __future__ import annotations

from typing import Literal, Optional
from pydantic import BaseModel, Field


class SourceMatch(BaseModel):
    """A pre-defined LLM API / gateway call found in the codebase via AST."""

    file_path: str
    line: int
    col: int
    qualname: str
    matched_call: str
    enclosing_func: Optional[str] = None
    enclosing_class: Optional[str] = None
    arguments: list[str] = Field(default_factory=list)


class CodeSlice(BaseModel):
    """Class/function-level code slice surrounding a pre-defined source call."""

    match: SourceMatch
    target_name: str
    is_method: bool = False
    code: str


class SourceSpec(BaseModel):
    """LLM-generated taint source specification (Figure 3)."""

    method_name: str
    is_llm_call: bool
    description: str
    file_path: str = ""
    enclosing_class: Optional[str] = None
    pysa_model_query: Optional[str] = None


class TaintNode(BaseModel):
    """Single hop in a taint propagation path."""

    function_name: str
    file_path: str
    line: int
    col: int = 0
    snippet: str = ""


class TaintPath(BaseModel):
    """A source-to-sink taint propagation path produced by M2."""

    path_id: str
    repo_name: str
    file_path: str
    line: int
    col: int = 0
    source_name: str
    sink_name: str
    sink_category: str
    call_chain: list[TaintNode] = Field(default_factory=list)
    raw_trace: dict = Field(default_factory=dict)


class ControllabilityResult(BaseModel):
    """M3 prompt controllability classification."""

    path_id: str
    is_user_controllable: bool
    confidence: float = 0.0
    reasoning: str = ""
    prompt_context: str = ""


class ValidationResult(BaseModel):
    """M4 multi-turn sanitizer & risk chain validation result."""

    path_id: str
    is_exploitable: bool
    has_effective_sanitizer: bool
    reasoning: str = ""
    sanitizers_inspected: list[str] = Field(default_factory=list)
    turns_used: int = 1


class VulnReport(BaseModel):
    """Final P2Xi vulnerability report for a candidate taint path."""

    path: TaintPath
    controllability: Optional[ControllabilityResult] = None
    validation: Optional[ValidationResult] = None
    final_verdict: Literal["TP_CANDIDATE", "PRUNED_M3", "PRUNED_M4"]
