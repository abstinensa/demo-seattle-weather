#!/usr/bin/env python3
"""Fail when source reintroduces the insecure patterns removed by the security audit.

Exit status is 1 when a finding exists. Messages name the file, the pattern,
and the change that removes the risk.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

SCAN_SUFFIXES = {
    ".py",
    ".toml",
    ".yml",
    ".yaml",
    ".json",
    ".js",
    ".jsx",
    ".ts",
    ".tsx",
    ".html",
    ".md",
    ".sh",
}

SKIP_DIRS = {".git", ".venv", "venv", "__pycache__", "dist", "build"}
# This file quotes the patterns in its messages, so scanning it reports itself.
SKIP_FILES = {Path(__file__).resolve()}

# Each rule is (compiled pattern, explanation of the root cause and the fix).
RULES: list[tuple[re.Pattern[str], str]] = [
    (
        re.compile(r"enableXsrfProtection(?:\s*=\s*|\s+)false", re.IGNORECASE),
        "Streamlit XSRF protection is disabled. Another website can submit "
        "requests to a forwarded or deployed app as the person who has it open. "
        "Remove the flag, or set enableXsrfProtection = true.",
    ),
    (
        re.compile(r"enableCORS(?:\s*=\s*|\s+)false", re.IGNORECASE),
        "Streamlit CORS protection is disabled, so the server does not restrict "
        "which sites may call it. Remove the flag, or set enableCORS = true.",
    ),
    (
        re.compile(r"\beval\s*\("),
        "eval() runs a string as code. Replace it with a direct call.",
    ),
    (
        re.compile(r"\bexec\s*\("),
        "exec() runs a string as code. Replace it with a direct call.",
    ),
    (
        re.compile(r"\binnerHTML\b"),
        "innerHTML writes markup into the page. Use a text API, or escape the "
        "value before inserting it, so data cannot become script.",
    ),
    (
        re.compile(r"\bdangerouslySetInnerHTML\b"),
        "dangerouslySetInnerHTML writes raw markup. Pass escaped text instead.",
    ),
    (
        re.compile(r"\bshell\s*=\s*True\b"),
        "A shell=True subprocess sends the command through a shell. Pass an "
        "argument list and leave the shell off.",
    ),
    (
        re.compile(r"\bpull_request_target\b"),
        "pull_request_target checks out workflow code with this repository's "
        "token while the trigger is an untrusted pull request. Use pull_request.",
    ),
    (
        re.compile(
            r"uses:\s*[^\s@]+@(?:v?\d+(?:\.\d+){0,2}|main|master|latest)\b"
        ),
        "This GitHub Action is pinned to a moving tag or branch. Pin it to a "
        "full 40-character commit SHA so a rewritten tag cannot change what CI runs.",
    ),
]


def iter_files(root: Path):
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        if path.resolve() in SKIP_FILES:
            continue
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if path.suffix.lower() not in SCAN_SUFFIXES:
            continue
        yield path


def rules_match(line: str) -> bool:
    return any(pattern.search(line) for pattern, _explanation in RULES)


def verify_rules() -> None:
    """Fail if a rule no longer matches the case it was added for."""
    bad_samples = [
        '--server.enableXsrfProtection false',
        'enableXsrfProtection = false',
        '--server.enableCORS=false',
        'result = eval(user_code)',
        'exec(payload)',
        'node.innerHTML = data',
        'dangerouslySetInnerHTML: html',
        'subprocess.run(cmd, shell=True)',
        'pull_request_target:',
        'uses: actions/checkout@v4',
        'uses: some/action@main',
    ]
    good_samples = [
        'enableXsrfProtection = true',
        'enableCORS = true',
        'uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0',
        'evaluate_metric(row)',
        'execution_time = 1',
    ]
    missed = [line for line in bad_samples if not rules_match(line)]
    unexpected = [line for line in good_samples if rules_match(line)]
    if missed or unexpected:
        print("Pattern rules drifted:", file=sys.stderr)
        for line in missed:
            print(f"  should match: {line}", file=sys.stderr)
        for line in unexpected:
            print(f"  should not match: {line}", file=sys.stderr)
        raise SystemExit(1)


def main() -> int:
    verify_rules()
    findings: list[str] = []
    for path in iter_files(ROOT):
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        for lineno, line in enumerate(text.splitlines(), start=1):
            for pattern, explanation in RULES:
                if pattern.search(line):
                    relative = path.relative_to(ROOT)
                    findings.append(
                        f"{relative}:{lineno}: {explanation}\n    {line.strip()}"
                    )
    if findings:
        print(f"Insecure patterns found ({len(findings)}):", file=sys.stderr)
        print("\n".join(findings), file=sys.stderr)
        return 1
    print(f"No insecure patterns in {ROOT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
