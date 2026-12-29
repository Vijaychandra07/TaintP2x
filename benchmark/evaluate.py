from __future__ import annotations

import json
from pathlib import Path
import click
from rich.console import Console
from rich.table import Table

from taintp2x.config import TaintP2XConfig
from taintp2x.pipeline import TaintP2XPipeline

console = Console()
ROOT = Path(__file__).resolve().parent.parent

TYPE_TO_CATEGORY = {
    "Code Injection": "code_execution",
    "SQL Injection": "sql_operation",
    "File Read/Write": "file_operation",
    "SSRF": "network_request",
}


@click.command()
@click.option("--repos-dir", type=click.Path(path_type=Path), default=ROOT / "repos")
@click.option("--mode", type=click.Choice(["full", "m2", "m1_m2", "m2_m4", "m1_m2_m4"]), default="full")
@click.option("--no-docker", is_flag=True)
@click.option("--limit", type=int, default=None)
def evaluate(repos_dir: Path, mode: str, no_docker: bool, limit: int | None) -> None:
    """Evaluate TaintP2X on fetched 35-CVE benchmark repositories."""
    cases = json.loads((ROOT / "benchmark" / "cves_35.json").read_text(encoding="utf-8"))
    if limit:
        cases = cases[:limit]

    cfg = TaintP2XConfig(
        use_docker_pysa=not no_docker,
        enable_m1_source_id=mode in {"full", "m1_m2", "m1_m2_m4"},
        enable_m2_taint_prop=True,
        enable_m3_controllability=mode == "full",
        enable_m4_validation=mode in {"full", "m2_m4", "m1_m2_m4"},
    )
    pipeline = TaintP2XPipeline(cfg)

    tp = 0
    fn = 0
    skipped = 0

    table = Table(title=f"TaintP2X Benchmark Evaluation (mode={mode})")
    table.add_column("CVE ID")
    table.add_column("Type")
    table.add_column("Detected")
    table.add_column("TP Candidates")

    for case in cases:
        repo_path = repos_dir / case["id"]
        if not repo_path.exists():
            skipped += 1
            continue

        reports = pipeline.analyze_repo(repo_path, repo_name=case["id"])
        expected_cat = TYPE_TO_CATEGORY[case["type"]]
        matching_tps = [
            r for r in reports
            if r.final_verdict == "TP_CANDIDATE" and r.path.sink_category == expected_cat
        ]
        detected = len(matching_tps) > 0
        if detected:
            tp += 1
        else:
            fn += 1

        table.add_row(
            case["id"],
            case["type"],
            "[green]Y[/green]" if detected else "[red]N[/red]",
            str(len(matching_tps)),
        )

    console.print(table)
    evaluated = tp + fn
    recall = (tp / evaluated * 100.0) if evaluated else 0.0
    console.print(
        f"\nEvaluated: {evaluated} | Skipped (not fetched): {skipped} | "
        f"TP: {tp} | FN: {fn} | Recall: {recall:.1f}%"
    )


if __name__ == "__main__":
    evaluate()
