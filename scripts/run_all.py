#!/usr/bin/env python3
"""Validation driver behind run-all-windows.cmd and run-all-linux.sh.

fast:  layout/LOC/complexity-policy checks, dependency usage, fmt, clippy -D warnings,
       rustdoc -D warnings, all tests (release; TFHE-rs is unusably slow unoptimised).
full:  fast plus cargo deny (licences, bans, sources, advisories) and cargo audit.
bench: criterion benchmarks (separate; results land in target/criterion).
Logs and a report land in target/validation/.
"""
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "target" / "validation"
PY = sys.executable
CARGO = ["cargo"]

FAST = [
    ("layout", [PY, "scripts/check_layout.py"]),
    ("fmt", CARGO + ["fmt", "--all", "--", "--check"]),
    ("clippy", CARGO + ["clippy", "--workspace", "--all-targets", "--all-features", "--", "-D", "warnings"]),
    ("doc", CARGO + ["doc", "--workspace", "--no-deps", "--all-features"]),
    ("test", CARGO + ["test", "--workspace", "--all-targets", "--all-features", "--release"]),
    ("doctest", CARGO + ["test", "--workspace", "--doc", "--release"]),
]
FULL = [
    ("deny", CARGO + ["deny", "check"]),
    ("audit", CARGO + ["audit", "--deny", "warnings"]),
]
BENCH = [
    ("bench", CARGO + ["bench", "-p", "fhe-tfhe"]),
]


def run(name, command) -> bool:
    env = dict(os.environ, RUSTDOCFLAGS="-D warnings")
    command = [shutil.which(command[0]) or command[0], *command[1:]]
    with (OUT / f"{name}.log").open("w", encoding="utf-8") as handle:
        return subprocess.run(command, cwd=ROOT, env=env, stdout=handle, stderr=subprocess.STDOUT).returncode == 0


def main(mode: str) -> int:
    steps = {"fast": FAST, "full": FAST + FULL, "bench": BENCH}.get(mode)
    if steps is None:
        print("usage: run_all.py [fast|full|bench]")
        return 2
    OUT.mkdir(parents=True, exist_ok=True)
    report = []
    for name, command in steps:
        start = time.monotonic()
        ok = run(name, command)
        report.append(f"{'PASS' if ok else 'FAIL'}  {name:<8} {time.monotonic() - start:8.1f}s  log: {OUT / (name + '.log')}")
        print(report[-1], flush=True)
        if not ok:
            print((OUT / f"{name}.log").read_text(encoding="utf-8", errors="replace")[-4000:])
            break
    else:
        report.append(f"PASS: {mode} validation complete (platforms other than this host are NOT VALIDATED)")
        print(report[-1])
    (OUT / "report.txt").write_text("\n".join(report) + "\n", encoding="utf-8")
    return 0 if report[-1].startswith("PASS:") else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "fast"))
