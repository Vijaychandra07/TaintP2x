# %% [markdown]
# TaintP2X Replication on Kaggle (35-CVE Ground-Truth Benchmark)
# Settings required in Kaggle Notebook:
#   1. Internet: ON (to install packages, clone CVE repos, and call DeepSeek API)
#   2. Kaggle Secrets: Add `DEEPSEEK_API_KEY` (Add-ons -> Secrets)

# %% Cell 1: Setup Environment & Dependencies
import os
import subprocess
from pathlib import Path

WORK_DIR = Path("/kaggle/working/taintp2x")
WORK_DIR.mkdir(parents=True, exist_ok=True)
os.chdir(WORK_DIR)

subprocess.run(
    ["pip", "install", "-q", "openai>=1.30.0", "python-dotenv>=1.0.1", "pydantic>=2.7.0", "rich>=13.7.0", "click>=8.1.7"],
    check=True,
)

# %% Cell 2: Configure DeepSeek API Key from Kaggle Secrets
try:
    from kaggle_secrets import UserSecretsClient
    secrets = UserSecretsClient()
    os.environ["DEEPSEEK_API_KEY"] = secrets.get_secret("DEEPSEEK_API_KEY")
except Exception:
    # Fallback: set manually if not using Kaggle Secrets
    os.environ.setdefault("DEEPSEEK_API_KEY", "YOUR_DEEPSEEK_API_KEY")

os.environ["DEEPSEEK_BASE_URL"] = "https://api.deepseek.com"
os.environ["DEEPSEEK_MODEL"] = "deepseek-chat"

# %% Cell 3: Install local taintp2x package (if uploaded as a Kaggle Dataset or cloned)
# Option A: If you uploaded c:\taint as a Kaggle Dataset named "taintp2x-src":
# !cp -r /kaggle/input/taintp2x-src/* /kaggle/working/taintp2x/
# !pip install -q -e /kaggle/working/taintp2x --no-deps

# %% Cell 4: Fetch 35-CVE Benchmark Repositories (start with --limit 5, or omit --limit for all 35)
# !python benchmark/fetch_repos.py --limit 5
# !python benchmark/fetch_repos.py

# %% Cell 5: Run Evaluation (Kaggle has no Docker daemon, so use --no-docker)
# Ablation modes: m2, m1_m2, m2_m4, m1_m2_m4, full
# !python benchmark/evaluate.py --mode full --no-docker --limit 5
# !python benchmark/evaluate.py --mode full --no-docker

# %% Cell 6: Scan a single repo and export JSON report to /kaggle/working/outputs/
# !mkdir -p /kaggle/working/outputs
# !taintp2x scan repos/CVE-2023-29374 --mode full --no-docker --out /kaggle/working/outputs/CVE-2023-29374.json
