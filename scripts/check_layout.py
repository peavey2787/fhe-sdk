#!/usr/bin/env python3
"""Structural policy checks that rustc/clippy do not cover. Not a security audit.

* required files exist;
* every Rust source file is below 400 lines;
* every declared dependency of every crate is referenced by that crate's code;
* no lint suppressions anywhere; library crates deny unwrap/expect/panic;
* TFHE-rs parameters are only chosen in profile.rs and never via ConfigBuilder::default().
"""
import re
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MAX_LINES = 400
REQUIRED = [
    "Cargo.toml", "README.md", "LICENSE", "deny.toml", "clippy.toml",
    "run-all-windows.cmd", "run-all-linux.sh",
    "docs/ASSESSMENT.md", "docs/ARCHITECTURE.md", "docs/SECURITY.md",
    "docs/BENCHMARKS.md", "docs/COMPATIBILITY.md",
]
LIBRARY_STRICTNESS = "#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used, clippy::panic))]"


def rust_files():
    return [p for p in (ROOT / "crates").rglob("*.rs") if "target" not in p.parts]


def check_required(errors):
    errors += [f"missing {name}" for name in REQUIRED if not (ROOT / name).is_file()]


def check_lengths(errors):
    for path in rust_files():
        lines = len(path.read_text(encoding="utf-8").splitlines())
        if lines >= MAX_LINES:
            errors.append(f"{path.relative_to(ROOT)}: {lines} lines (limit {MAX_LINES})")


def check_dependencies(errors):
    for manifest in (ROOT / "crates").glob("*/Cargo.toml"):
        crate = manifest.parent
        data = tomllib.loads(manifest.read_text(encoding="utf-8"))
        code = "\n".join(p.read_text(encoding="utf-8") for p in crate.rglob("*.rs"))
        for section in ("dependencies", "dev-dependencies"):
            for dep in data.get(section, {}):
                ident = dep.replace("-", "_")
                if not re.search(rf"\b{ident}::|use {ident}\b", code):
                    errors.append(f"{crate.name}: {section} '{dep}' is never used")


def check_suppressions(errors):
    for path in rust_files():
        text = path.read_text(encoding="utf-8")
        if re.search(r"#!?\[(allow|expect)\(|cfg_attr\([^\n]*allow\(", text):
            errors.append(f"{path.relative_to(ROOT)}: lint suppression")
    for lib in (ROOT / "crates").glob("*/src/lib.rs"):
        compact = re.sub(r"\s+", "", lib.read_text(encoding="utf-8"))
        if re.sub(r"\s+", "", LIBRARY_STRICTNESS) not in compact:
            errors.append(f"{lib.relative_to(ROOT)}: missing library strictness attribute")


def check_parameters(errors):
    for path in rust_files():
        text = path.read_text(encoding="utf-8")
        if "ConfigBuilder::default" in text:
            errors.append(f"{path.relative_to(ROOT)}: ConfigBuilder::default() hides the parameter choice")
        if re.search(r"\bPARAM_[A-Z0-9_]+", text) and path.name != "profile.rs":
            errors.append(f"{path.relative_to(ROOT)}: TFHE-rs parameters chosen outside profile.rs")


def main() -> int:
    errors = []
    for check in (check_required, check_lengths, check_dependencies, check_suppressions, check_parameters):
        check(errors)
    for error in errors:
        print(f"FAIL: {error}")
    if not errors:
        print(f"PASS: layout, {len(rust_files())} Rust files < {MAX_LINES} lines, dependencies used, no hidden parameter choice")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
