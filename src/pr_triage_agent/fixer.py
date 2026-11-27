"""Trivial-fix allowlist.

The agent may ONLY apply these three fix types, and ONLY to a PR branch
(never main/master). Anything else is out of scope by design — the fix
types are enumerated here in code, not decided by a model at runtime.

1. trailing-whitespace — strip trailing spaces/tabs on each line.
2. missing-final-newline — ensure the file ends with exactly one newline.
3. duplicate-blank-lines — collapse 3+ consecutive blank lines to 2.
"""
from __future__ import annotations

import re

ALLOWED_FIX_TYPES = ("trailing-whitespace", "missing-final-newline", "duplicate-blank-lines")

_PROTECTED_BRANCHES = {"main", "master", "production", "prod", "release"}


def is_branch_writable(branch: str | None) -> bool:
    """False for protected branches and for empty/unknown branch names.

    Unknown branch => not writable: the agent must never guess where a
    fix would land.
    """
    if not branch:
        return False
    return branch.strip().lower() not in _PROTECTED_BRANCHES


def apply_trivial_fixes(content: str) -> tuple:
    """Apply allowlisted fixes. Returns (new_content, [fix dicts]).

    A fix dict: {"type": str, "line": int|None, "detail": str}.
    Idempotent: running it twice yields no further fixes.
    """
    fixes = []
    lines = content.split("\n")

    # 1. Trailing whitespace (per line).
    for i, line in enumerate(lines):
        stripped = line.rstrip(" \t")
        if stripped != line:
            fixes.append(
                {
                    "type": "trailing-whitespace",
                    "line": i + 1,
                    "detail": f"Removed trailing whitespace on line {i + 1}.",
                }
            )
            lines[i] = stripped

    # 3. Duplicate blank lines: collapse 3+ consecutive blank lines to 2.
    out_lines = []
    blank_run = 0
    for i, line in enumerate(lines):
        if line.strip() == "":
            blank_run += 1
            if blank_run > 2:
                if blank_run == 3:
                    fixes.append(
                        {
                            "type": "duplicate-blank-lines",
                            "line": i + 1,
                            "detail": f"Collapsed {blank_run}+ consecutive blank lines to 2 (starting line {i + 1}).",
                        }
                    )
                continue
        else:
            blank_run = 0
        out_lines.append(line)
    lines = out_lines

    new_content = "\n".join(lines)

    # 2. Missing final newline.
    if new_content and not new_content.endswith("\n"):
        new_content += "\n"
        fixes.append(
            {
                "type": "missing-final-newline",
                "line": None,
                "detail": "Added missing newline at end of file.",
            }
        )

    return new_content, fixes


def fixable_files(files: list) -> list:
    """Return parsed DiffFile records that are candidates for trivial fixes.

    Only modified (not new/deleted/binary) text files.
    """
    return [
        f
        for f in files
        if not f.is_binary and not f.is_new and not f.is_deleted and f.path
    ]
