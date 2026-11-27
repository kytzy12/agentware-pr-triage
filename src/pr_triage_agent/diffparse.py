"""Parse unified diffs into structured records.

Pure stdlib. No network, no side effects.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

_HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
_FILE_RE = re.compile(r"^diff --git a/(.*) b/(.*)$")


@dataclass
class DiffLine:
    kind: str  # 'add' | 'del' | 'ctx'
    content: str
    new_lineno: int | None = None
    old_lineno: int | None = None


@dataclass
class Hunk:
    old_start: int
    new_start: int
    lines: list = field(default_factory=list)  # list[DiffLine]


@dataclass
class DiffFile:
    old_path: str | None
    new_path: str | None
    hunks: list = field(default_factory=list)  # list[Hunk]
    is_binary: bool = False
    is_new: bool = False
    is_deleted: bool = False

    @property
    def path(self) -> str | None:
        return self.new_path or self.old_path

    @property
    def added_lines(self) -> list:
        out = []
        for hunk in self.hunks:
            out.extend(line for line in hunk.lines if line.kind == "add")
        return out

    @property
    def removed_lines(self) -> list:
        out = []
        for hunk in self.hunks:
            out.extend(line for line in hunk.lines if line.kind == "del")
        return out

    @property
    def added_count(self) -> int:
        return len(self.added_lines)

    @property
    def removed_count(self) -> int:
        return len(self.removed_lines)


def parse_diff(text: str) -> list:
    """Parse a unified diff string into a list of DiffFile records.

    Tolerates malformed input: unparseable hunks are skipped, and a diff
    with no recognisable file headers yields an empty list rather than
    raising. Callers must treat an empty result on non-empty input as
    "broken data" (see risk.heuristics for the flag).
    """
    files: list = []
    current: DiffFile | None = None
    hunk: Hunk | None = None
    old_lineno = new_lineno = 0

    for raw in text.splitlines():
        line = raw.rstrip("\n")
        m = _FILE_RE.match(line)
        if m:
            current = DiffFile(old_path=m.group(1), new_path=m.group(2))
            files.append(current)
            hunk = None
            continue
        if line.startswith("--- "):
            if current is None:
                current = DiffFile(old_path=None, new_path=None)
                files.append(current)
            if line == "--- /dev/null":
                current.is_new = True
            else:
                current.old_path = line[4:].strip().removeprefix("a/")
            continue
        if line.startswith("+++ "):
            if current is None:
                current = DiffFile(old_path=None, new_path=None)
                files.append(current)
            if line == "+++ /dev/null":
                current.is_deleted = True
            else:
                current.new_path = line[4:].strip().removeprefix("b/")
            continue
        if line.startswith("Binary files "):
            if current is not None:
                current.is_binary = True
            continue
        hm = _HUNK_RE.match(line)
        if hm:
            if current is None:
                current = DiffFile(old_path=None, new_path=None)
                files.append(current)
            old_lineno = int(hm.group(1))
            new_lineno = int(hm.group(3))
            hunk = Hunk(old_start=old_lineno, new_start=new_lineno)
            current.hunks.append(hunk)
            continue
        if hunk is not None and current is not None:
            if line.startswith("+") and not line.startswith("+++"):
                hunk.lines.append(DiffLine("add", line[1:], new_lineno=new_lineno))
                new_lineno += 1
            elif line.startswith("-") and not line.startswith("---"):
                hunk.lines.append(DiffLine("del", line[1:], old_lineno=old_lineno))
                old_lineno += 1
            elif line.startswith(" "):
                hunk.lines.append(
                    DiffLine("ctx", line[1:], new_lineno=new_lineno, old_lineno=old_lineno)
                )
                old_lineno += 1
                new_lineno += 1
            elif line.startswith("\\"):
                # "\ No newline at end of file" — informational only.
                continue
            else:
                # Unknown line inside a hunk: ignore, do not crash.
                continue
    return files


def total_changed_lines(files: list) -> int:
    return sum(f.added_count + f.removed_count for f in files)
