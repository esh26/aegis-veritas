"""Reproduce this repo's results: python replicate.py (no API key needed)."""
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

STEPS = [
    (["core/register_linter.py"], 0),
    (["run_gate.py", "--no-seal"], 0),
    (["-m", "tests.test_verdicts"], 0),
    (["-m", "tests.test_tamper"], 0),
    (["core/hash_chain.py"], 0),
    (["eval/run_live_eval.py"], 1),
]
ok = True
with tempfile.TemporaryDirectory() as tmp:
    work = Path(tmp) / "repo"
    shutil.copytree(Path(__file__).resolve().parent, work, ignore=shutil.ignore_patterns(".git", "__pycache__"))
    for args, expected in STEPS:
        code = subprocess.run([sys.executable, *args], cwd=work).returncode
        print(f"[{'OK' if code == expected else 'FAIL'}] {' '.join(args)} (exit {code}, expected {expected})")
        ok = ok and code == expected
sys.exit(0 if ok else 1)
