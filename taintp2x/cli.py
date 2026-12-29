from __future__ import annotations

import json
from pathlib import Path
import click
from rich.console import Console
from rich.table import Table

from .config import TaintP2XConfig
from .pipeline import TaintP2XPipeline

console = Console()


@click.group()
def main() -> None:
    """TaintP2X: Detect Prompt-to-Anything Injection (P2Xi) vulnerabilities."""


@main.command()
@click.argument("repo_path", type=click.Path(exists=True, file_okay=False, path_type=Path))
@click.option("--mode", type=click.Choice(["full", "m2", "m1_m2", "m2_m4", "m1_m2_m4"]), default="full")
@click.option("--no-docker", is_flag=True, help="Use local Python taint engine instead of Docker Pysa.")
@click.option("--out", type=click.Path(path_type=Path), default=None, help="Write JSON report to file.")
def scan(repo_path: Path, mode: str, no_docker: bool, out: Path | None) -> None:
    """Scan a local Python repository for P2Xi vulnerabilities."""
    cfg = TaintP2XConfig(
        use_docker_pysa=not no_docker,
        enable_m1_source_id=mode in {"full", "m1_m2", "m1_m2_m4"},
        enable_m2_taint_prop=True,
        enable_m3_controllability=mode == "full",
        enable_m4_validation=mode in {"full", "m2_m4", "m1_m2_m4"},
    )
    pipeline = TaintP2XPipeline(cfg)
    reports = pipeline.analyze_repo(repo_path)

    table = Table(title=f"TaintP2X Scan Results ({repo_path.name} | mode={mode})")
    table.add_column("Verdict", style="bold")
    table.add_column("Category")
    table.add_column("Sink")
    table.add_column("Location")

    for r in reports:
        style = "red" if r.final_verdict == "TP_CANDIDATE" else "dim"
        table.add_row(
            f"[{style}]{r.final_verdict}[/{style}]",
            r.path.sink_category,
            r.path.sink_name,
            f"{r.path.file_path}:{r.path.line}",
        )
    console.print(table)

    if out:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(
            json.dumps([r.model_dump() for r in reports], indent=2),
            encoding="utf-8",
        )
        console.print(f"Saved report to {out}")


if __name__ == "__main__":
    main()
