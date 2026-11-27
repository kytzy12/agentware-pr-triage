"""Risk heuristics over a parsed diff.

Deterministic, keyword/regex based. A finding is a dict:
{"severity": "high|medium|low", "category": str, "message": str,
 "file": str|None, "line": int|None}
"""
from __future__ import annotations

import re

_SECRET_PATTERNS = [
    (re.compile(r"AKIA[0-9A-Z]{16}"), "AWS access key ID"),
    (re.compile(r"ghp_[A-Za-z0-9]{20,}"), "GitHub personal access token"),
    (re.compile(r"github_pat_[A-Za-z0-9_]{20,}"), "GitHub fine-grained token"),
    (re.compile(r"sk-[A-Za-z0-9]{16,}"), "API secret key (sk-...)"),
    (re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"), "Slack token"),
    (
        re.compile(
            r"(?i)(api[_-]?key|password|passwd|secret|private[_-]?key|access[_-]?token)"
            r"\s*[:=]\s*['\"][^'\"]{8,}['\"]"
        ),
        "Hardcoded credential assignment",
    ),
    (re.compile(r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----"), "Private key material"),
]

_SENSITIVE_PATHS = [
    (re.compile(r"(?i)(auth|login|session|password|credential|token|oauth)"), "auth"),
    (re.compile(r"(?i)(crypto|encrypt|decrypt|sign|hash|ssl|tls|cert)"), "crypto"),
    (re.compile(r"(?i)(payment|billing|checkout|stripe|charge|refund|wallet)"), "payment"),
    (re.compile(r"(?i)(migrat|schema|\.sql$|alembic)"), "migration/schema"),
]

_DEPENDENCY_FILES = {
    "requirements.txt",
    "requirements-dev.txt",
    "Pipfile",
    "Pipfile.lock",
    "pyproject.toml",
    "setup.py",
    "package.json",
    "package-lock.json",
    "yarn.lock",
    "Gemfile",
    "Gemfile.lock",
    "go.mod",
    "go.sum",
    "Cargo.toml",
    "Cargo.lock",
    "composer.json",
    "composer.lock",
}

_HUGE_DIFF_LINES = 500
_LARGE_FILE_LINES = 300

_PLACEHOLDER_RE = re.compile(r"(?i)(your_|example|placeholder|xxx+|todo:? ?insert|changeme)")


def _is_placeholder(value: str) -> bool:
    return bool(_PLACEHOLDER_RE.search(value))


def analyze(files: list, raw_diff: str = "") -> list:
    """Return risk findings for a parsed diff."""
    findings = []

    if raw_diff and not files:
        findings.append(
            {
                "severity": "medium",
                "category": "broken-data",
                "message": "Diff text was supplied but could not be parsed into any file hunks; treated as broken data, not reviewed as code.",
                "file": None,
                "line": None,
            }
        )
        return findings

    if not files:
        findings.append(
            {
                "severity": "low",
                "category": "empty-diff",
                "message": "PR contains no file changes.",
                "file": None,
                "line": None,
            }
        )
        return findings

    total = sum(f.added_count + f.removed_count for f in files)
    if total > _HUGE_DIFF_LINES:
        findings.append(
            {
                "severity": "medium",
                "category": "huge-diff",
                "message": f"Very large diff ({total} changed lines across {len(files)} files); review may miss context — consider splitting the PR.",
                "file": None,
                "line": None,
            }
        )

    for f in files:
        path = f.path or "(unknown path)"

        if f.is_binary:
            findings.append(
                {
                    "severity": "low",
                    "category": "binary-file",
                    "message": f"Binary file changed: {path}; content not reviewed.",
                    "file": path,
                    "line": None,
                }
            )
            continue

        # Secrets in added lines.
        for line in f.added_lines:
            for pattern, label in _SECRET_PATTERNS:
                match = pattern.search(line.content)
                if match and not _is_placeholder(match.group(0)):
                    findings.append(
                        {
                            "severity": "high",
                            "category": "secret",
                            "message": f"Possible {label} committed in added line: {match.group(0)[:40]}... — rotate it and remove from history.",
                            "file": path,
                            "line": line.new_lineno,
                        }
                    )

        # Sensitive areas touched.
        for pattern, area in _SENSITIVE_PATHS:
            if pattern.search(path):
                findings.append(
                    {
                        "severity": "medium",
                        "category": f"sensitive-{area}",
                        "message": f"Change touches {area} code ({path}); needs a careful human review of the security impact.",
                        "file": path,
                        "line": None,
                    }
                )
                break

        # Deleted tests.
        if f.is_deleted and re.search(r"(?i)test", path):
            findings.append(
                {
                    "severity": "high",
                    "category": "deleted-test",
                    "message": f"Test file deleted: {path}. Deleting tests hides regressions.",
                    "file": path,
                    "line": None,
                }
            )
        removed_test_lines = sum(
            1
            for line in f.removed_lines
            if re.search(r"(?i)\b(assert|test_|def test)", line.content)
        )
        if removed_test_lines >= 3 and not f.is_deleted:
            findings.append(
                {
                    "severity": "medium",
                    "category": "removed-assertions",
                    "message": f"{removed_test_lines} test/assertion lines removed from {path}.",
                    "file": path,
                    "line": None,
                }
            )

        # Dependency changes.
        basename = path.rsplit("/", 1)[-1]
        if basename in _DEPENDENCY_FILES:
            findings.append(
                {
                    "severity": "medium",
                    "category": "dependency-change",
                    "message": f"Dependency manifest changed: {path}. Check for version pins, new packages, and supply-chain risk.",
                    "file": path,
                    "line": None,
                }
            )

        # TODO / FIXME introduced.
        for line in f.added_lines:
            if re.search(r"\b(TODO|FIXME|XXX|HACK)\b", line.content):
                findings.append(
                    {
                        "severity": "low",
                        "category": "todo-left",
                        "message": f"TODO/FIXME left in added code ({path}:{line.new_lineno}): {line.content.strip()[:80]}",
                        "file": path,
                        "line": line.new_lineno,
                    }
                )

        # Very large single file.
        if f.added_count > _LARGE_FILE_LINES:
            findings.append(
                {
                    "severity": "low",
                    "category": "large-file",
                    "message": f"{path} adds {f.added_count} lines in one PR; consider splitting.",
                    "file": path,
                    "line": None,
                }
            )

        # Hardcoded localhost / debug flags in added code.
        for line in f.added_lines:
            if re.search(r"(?i)\bdebug\s*=\s*True\b", line.content):
                findings.append(
                    {
                        "severity": "medium",
                        "category": "debug-flag",
                        "message": f"Debug mode enabled in added code ({path}:{line.new_lineno}).",
                        "file": path,
                        "line": line.new_lineno,
                    }
                )

    return findings


def verdict(findings: list) -> str:
    """Overall verdict from findings: 'block', 'review', or 'ok'."""
    if any(f["severity"] == "high" for f in findings):
        return "block"
    if findings:
        return "review"
    return "ok"
