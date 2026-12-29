from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from dotenv import load_dotenv

load_dotenv()

ROOT_DIR = Path(__file__).resolve().parent.parent
SPECS_DIR = ROOT_DIR / "specs"
CACHE_DIR = ROOT_DIR / ".cache"
OUTPUT_DIR = ROOT_DIR / "outputs"


@dataclass
class TaintP2XConfig:
    """Configuration for TaintP2X pipeline and ablation modes."""

    deepseek_api_key: str = field(
        default_factory=lambda: os.getenv("DEEPSEEK_API_KEY", "")
    )
    deepseek_base_url: str = field(
        default_factory=lambda: os.getenv("DEEPSEEK_BASE_URL", "https://api.deepseek.com")
    )
    deepseek_model: str = field(
        default_factory=lambda: os.getenv("DEEPSEEK_MODEL", "deepseek-chat")
    )
    docker_image: str = field(
        default_factory=lambda: os.getenv("TAINTP2X_DOCKER_IMAGE", "taintp2x-pysa:latest")
    )
    github_token: str = field(
        default_factory=lambda: os.getenv("GITHUB_TOKEN", "")
    )

    # Ablation module toggles (matching Table 3: M1, M2, M3, M4)
    enable_m1_source_id: bool = True
    enable_m2_taint_prop: bool = True
    enable_m3_controllability: bool = True
    enable_m4_validation: bool = True

    # Execution settings
    use_docker_pysa: bool = True
    pysa_timeout_sec: int = 300
    max_m4_turns: int = 3
    cache_llm: bool = True
    cache_dir: Path = CACHE_DIR
    specs_dir: Path = SPECS_DIR
    output_dir: Path = OUTPUT_DIR
