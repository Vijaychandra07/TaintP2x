# TaintP2X

Implementation of **TaintP2X: Detecting Taint-Style Prompt-to-Anything Injection Vulnerabilities in LLM-Integrated Applications** (*ICSE '26*).

## Setup

1. **Install Python dependencies:**
   ```powershell
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   pip install -r requirements.txt
   pip install -e .
   ```

2. **Configure DeepSeek API:**
   Copy `.env.example` to `.env` and set `DEEPSEEK_API_KEY`.

3. **Build the Dockerized Pysa image (start Docker Desktop first):**
   ```powershell
   docker build -t taintp2x-pysa:latest -f docker/Dockerfile .
   ```

## Usage

- **Scan a single repository:**
  ```powershell
  taintp2x scan path\to\repo --mode full --out outputs\report.json
  ```
  Add `--no-docker` to use the built-in pure-Python taint analyzer if Docker is not running.

- **Fetch and evaluate the 35-CVE Ground-Truth Benchmark (Table 2):**
  ```powershell
  python benchmark\fetch_repos.py --limit 5
  python benchmark\evaluate.py --mode full --limit 5
  ```

- **Run unit & pipeline tests:**
  ```powershell
  pytest -v
  ```
