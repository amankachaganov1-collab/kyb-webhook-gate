"""Break the gate on purpose, one line at a time, and see whether the tests notice: python break_it.py"""
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

SRC = Path(__file__).parent
MUTANTS = {
    "timestamp skew disabled": ("if abs(now - int(timestamp)) > self._max_skew:", "if False:"),
    "hmac check disabled": ("if not hmac.compare_digest(expected_sig, signature.strip().lower()):", "if False:"),
    "duplicate check disabled": ("if dup is not None:", "if False:"),
    "older attempt allowed": ("if attempt < cur_attempt:", "if False:"),
    "terminal overwritten": ('if cur_status in TERMINAL_NEGATIVE and target_status != cur_status:', "if False:"),
    "expired not terminal": ('TERMINAL_NEGATIVE = frozenset({"REJECTED", "EXPIRED"})', 'TERMINAL_NEGATIVE = frozenset({"REJECTED"})'),
    "out of order allowed": ("elif occurred_dt < cur_dt:", "elif False:"),
    "same ts rank ignored": ("elif occurred_dt == cur_dt and _STATUS_RANK[target_status] < _STATUS_RANK[cur_status]:", "elif False:"),
    "empty required is green": ("if not req:", "if False:"),
    "red masked by gray": ('if rejected:', "if False:"),
    "missing check allowed": ('if st != "APPROVED":', "if False:"),
    "chain link skipped": ('if r["prev_hash"] != prev:', "if False:"),
    "naive timestamp allowed": ("if dt.tzinfo is None:", "if False:"),
}


def run(item):
    name, (old, new) = item
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        for file in SRC.glob("*.py"):
            shutil.copy(file, tmp)
        target = Path(tmp) / "kyb_gate.py"
        text = target.read_text(encoding="utf-8")
        if name != "ORIGINAL":
            assert text.count(old) == 1, f"{name}: {text.count(old)} matches"
            target.write_text(text.replace(old, new), encoding="utf-8")
        done = subprocess.run(
            [sys.executable, "-B", "-m", "pytest", "-q", "-x", "-p", "no:cacheprovider", "test_kyb_gate.py"],
            cwd=tmp, capture_output=True, text=True, timeout=60,
        )
        lines = done.stdout.strip().splitlines()
        return name, done.returncode, lines[-1] if lines else done.stderr.strip()[-80:]


if __name__ == "__main__":
    missed = []
    with ThreadPoolExecutor(5) as pool:
        for name, code, last in pool.map(run, [("ORIGINAL", ("", "")), *MUTANTS.items()]):
            fine = (code == 0) == (name == "ORIGINAL")
            missed += [] if fine else [name]
            print(f"{'ok    ' if fine else 'MISSED'} {name}: {last}")
    sys.exit(1 if missed else 0)
