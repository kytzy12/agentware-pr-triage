"""Sandboxed test runs.

The repo under review is copied to a temp directory, the PR diff is
applied to that copy, and its test suite is run there with a hard
timeout and a scrubbed environment (no network credentials inherited).
The agent never runs tests in the live checkout, and never runs
arbitrary code from a PR outside this sandbox.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import tempfile

DEFAULT_TIMEOUT_S = 120


def apply_diff(workdir: str, files: list) -> str | None:
    """Apply parsed diff files to the working copy.

    Returns None on success, or an error string if the diff cannot be
    applied cleanly (context mismatch, missing file). On failure the
    caller keeps the base copy and the failure is logged — the agent
    never silently tests the wrong code without saying so.
    """
    for f in files:
        path = f.path
        if not path:
            continue
        target = os.path.join(workdir, path)
        if f.is_new:
            os.makedirs(os.path.dirname(target) or workdir, exist_ok=True)
            added = [line.content for hunk in f.hunks for line in hunk.lines if line.kind == "add"]
            with open(target, "w", encoding="utf-8") as fh:
                fh.write("\n".join(added) + ("\n" if added else ""))
            continue
        if f.is_deleted:
            try:
                os.remove(target)
            except OSError as exc:
                return f"cannot delete {path}: {exc}"
            continue
        if f.is_binary:
            continue
        if not os.path.isfile(target):
            return f"diff touches missing file: {path}"
        with open(target, encoding="utf-8", errors="replace") as fh:
            original = fh.read()
        ends_with_newline = original.endswith("\n")
        old_lines = original.split("\n")
        if ends_with_newline:
            old_lines = old_lines[:-1]

        new_lines: list = []
        pos = 0
        try:
            for hunk in f.hunks:
                start = hunk.old_start - 1
                if start < pos or start > len(old_lines):
                    return f"hunk out of range in {path} (old_start={hunk.old_start})"
                new_lines.extend(old_lines[pos:start])
                pos = start
                for line in hunk.lines:
                    if line.kind == "ctx":
                        if pos >= len(old_lines) or old_lines[pos] != line.content:
                            return f"context mismatch in {path} near line {pos + 1}"
                        new_lines.append(line.content)
                        pos += 1
                    elif line.kind == "del":
                        if pos >= len(old_lines) or old_lines[pos] != line.content:
                            return f"context mismatch in {path} near line {pos + 1}"
                        pos += 1
                    else:  # add
                        new_lines.append(line.content)
            new_lines.extend(old_lines[pos:])
        except IndexError:
            return f"hunk out of range in {path}"
        with open(target, "w", encoding="utf-8") as fh:
            fh.write("\n".join(new_lines) + ("\n" if ends_with_newline or new_lines else ""))
    return None


def prepare_working_copy(repo_path: str, files: list | None = None) -> tuple:
    """Copy repo_path to a temp dir and apply the diff. Returns (workdir, apply_error)."""
    tmp = tempfile.mkdtemp(prefix="pr-triage-sandbox-")
    dest = os.path.join(tmp, "repo")
    shutil.copytree(
        repo_path,
        dest,
        ignore=shutil.ignore_patterns(".git", "__pycache__", ".venv", "node_modules"),
    )
    error = apply_diff(dest, files or []) if files else None
    return dest, error


def run_tests_in(workdir: str, timeout: int = DEFAULT_TIMEOUT_S) -> dict:
    """Run the unittest suite in an already-prepared working copy."""
    result = {
        "ran": False,
        "passed": None,
        "returncode": None,
        "timed_out": False,
        "output": "",
        "error": None,
    }
    env = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": os.path.dirname(workdir),
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONUNBUFFERED": "1",
    }
    try:
        proc = subprocess.run(
            ["python3", "-m", "unittest", "discover", "-s", "tests", "-q"],
            cwd=workdir,
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        result["ran"] = True
        result["returncode"] = proc.returncode
        result["passed"] = proc.returncode == 0
        result["output"] = (proc.stdout + proc.stderr)[-4000:]
    except subprocess.TimeoutExpired as exc:
        result["ran"] = True
        result["timed_out"] = True
        result["passed"] = False
        out = (exc.stdout or b"").decode("utf-8", "replace")
        err = (exc.stderr or b"").decode("utf-8", "replace")
        result["output"] = (out + err)[-4000:]
        result["error"] = f"test run timed out after {timeout}s"
    except FileNotFoundError:
        result["error"] = "python3 not found in PATH"
    return result


def run_tests(repo_path: str, files: list | None = None, timeout: int = DEFAULT_TIMEOUT_S) -> dict:
    """Copy repo, apply diff, run tests, clean up. Returns a result dict."""
    result = {
        "ran": False,
        "passed": None,
        "returncode": None,
        "timed_out": False,
        "output": "",
        "error": None,
        "diff_applied": None,
    }
    if not os.path.isdir(repo_path):
        result["error"] = f"repo path does not exist: {repo_path}"
        return result
    workdir, apply_error = prepare_working_copy(repo_path, files)
    result["diff_applied"] = apply_error is None
    if apply_error:
        result["error"] = f"diff could not be applied: {apply_error}; tests ran on base code"
    try:
        result.update(run_tests_in(workdir, timeout))
        if apply_error:
            # Preserve the apply error alongside the test outcome.
            result["error"] = f"diff could not be applied: {apply_error}; tests ran on base code"
    finally:
        shutil.rmtree(os.path.dirname(workdir), ignore_errors=True)
    return result
