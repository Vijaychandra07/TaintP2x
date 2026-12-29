from __future__ import annotations

import tempfile
from pathlib import Path
from typing import Optional

from .config import TaintP2XConfig
from .llm_client import DeepSeekClient
from .m1_source_id import CodeSlicer, PredefinedSourceFinder, SourceSpecGenerator
from .m2_taint_prop import PysaRunner
from .m3_controllability import PromptControllabilityAnalyzer
from .m4_validation import SanitizerValidator
from .models import SourceMatch, SourceSpec, TaintPath, VulnReport


class TaintP2XPipeline:
    """End-to-end TaintP2X pipeline supporting ablation configurations (Table 3)."""

    def __init__(
        self,
        config: TaintP2XConfig | None = None,
        llm_client: DeepSeekClient | None = None,
    ) -> None:
        self.config = config or TaintP2XConfig()
        self.llm = llm_client or DeepSeekClient(self.config)
        self.finder = PredefinedSourceFinder(self.config.specs_dir)
        self.slicer = CodeSlicer()
        self.spec_gen = SourceSpecGenerator(self.llm)
        self.pysa_runner = PysaRunner(self.config)
        self.m3_analyzer = PromptControllabilityAnalyzer(self.llm)
        self.m4_validator = SanitizerValidator(self.llm, max_turns=self.config.max_m4_turns)

    def analyze_repo(self, repo_dir: Path, repo_name: Optional[str] = None) -> list[VulnReport]:
        repo_name = repo_name or repo_dir.name

        # M1: Pre-defined Source AST Scan + LLM-assisted Wrapper Source Spec Generation
        predef_matches: list[SourceMatch] = self.finder.scan_repo(repo_dir)
        dynamic_specs: list[SourceSpec] = []
        if self.config.enable_m1_source_id and predef_matches:
            slices = [
                sl for m in predef_matches if (sl := self.slicer.slice_match(m)) is not None
            ]
            dynamic_specs = self.spec_gen.generate_all(slices)

        # M2: Static Taint Propagation (Pysa via Docker or Local Fallback)
        taint_paths: list[TaintPath] = []
        if self.config.enable_m2_taint_prop:
            with tempfile.TemporaryDirectory(prefix="taintp2x_") as tmp:
                taint_paths = self.pysa_runner.analyze(
                    repo_name=repo_name,
                    repo_dir=repo_dir,
                    work_dir=Path(tmp),
                    dynamic_specs=dynamic_specs,
                    predefined_matches=predef_matches,
                )

        # M3 + M4: LLM-Assisted False Positive Pruning
        reports: list[VulnReport] = []
        for path in taint_paths:
            ctrl_res = None
            val_res = None

            if self.config.enable_m3_controllability:
                ctrl_res = self.m3_analyzer.analyze(path, predef_matches)
                if not ctrl_res.is_user_controllable:
                    reports.append(
                        VulnReport(
                            path=path,
                            controllability=ctrl_res,
                            final_verdict="PRUNED_M3",
                        )
                    )
                    continue

            if self.config.enable_m4_validation:
                val_res = self.m4_validator.validate(path, repo_dir)
                if not val_res.is_exploitable or val_res.has_effective_sanitizer:
                    reports.append(
                        VulnReport(
                            path=path,
                            controllability=ctrl_res,
                            validation=val_res,
                            final_verdict="PRUNED_M4",
                        )
                    )
                    continue

            reports.append(
                VulnReport(
                    path=path,
                    controllability=ctrl_res,
                    validation=val_res,
                    final_verdict="TP_CANDIDATE",
                )
            )
        return reports
