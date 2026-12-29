from __future__ import annotations

import json
import subprocess
from pathlib import Path
import click
from rich.console import Console

console = Console()
ROOT = Path(__file__).resolve().parent.parent


@click.command()
@click.option("--dest", type=click.Path(path_type=Path), default=ROOT / "repos")
@click.option("--limit", type=int, default=None, help="Fetch only first N CVEs.")
@click.option("--cve", type=str, default=None, help="Fetch a specific CVE ID only.")
def fetch(dest: Path, limit: int | None, cve: str | None) -> None:
    """Clone and checkout the 35 ground-truth CVE repositories from Table 2."""
    cases = json.loads((ROOT / "benchmark" / "cves_35.json").read_text(encoding="utf-8"))
    if cve:
        cases = [c for c in cases if c["id"] == cve]
    elif limit:
        cases = cases[:limit]

    dest.mkdir(parents=True, exist_ok=True)
    for case in cases:
        cid = case["id"]
        repo_slug = case["repo"]
        tag = case["version"]
        target_dir = dest / cid
        if target_dir.exists():
            console.print(f"[dim]Skip {cid} (already exists)[/dim]")
            continue

        url = f"https://github.com/{repo_slug}.git"
        console.print(f"Cloning [bold]{cid}[/bold] ({repo_slug} @ {tag})...")
        cmd = ["git", "clone", "--depth", "1", "--branch", tag, url, str(target_dir)]
        res = subprocess.run(cmd, capture_output=True, text=True)
        if res.returncode != 0:
            # Fallback: shallow clone default branch if tag name differs
            console.print(f"[yellow]Tag {tag} not found directly, cloning default branch for {cid}[/yellow]")
            subprocess.run(["git", "clone", "--depth", "1", url, str(target_dir)], check=False)


if __name__ == "__main__":
    fetch()
