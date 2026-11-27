"""PR Triage Agent — orchestration.

Pipeline (each step checks the kill switch first):
  1. load PR payload (mock / --pr-json / --diff)
  2. input firewall scan (PR content is untrusted data)
  3. parse diff
  4. risk heuristics
  5. run repo test suite in a sandbox
  6. optional LLM notes (only if a key is configured; never required)
  7. build review comments (never APPROVE)
  8. trivial fixes — gated: human approval by default, or
     --auto-approve-trivial for the unattended demo run; only on a
     writable (non-protected) PR branch; fixes are written as a patch
     file + fixed copies, never pushed by this build
  9. deliver review (file; GitHub API only when GITHUB_TOKEN is set)

If the firewall finds high-severity hits, the run is quarantined:
read-only triage still happens, but NO fixes are applied and the review
says so explicitly.
"""
from __future__ import annotations

import difflib
import json
import os
import uuid

from . import diffparse, firewall, fixer, github, llm, risk, sandbox
from .traces import AuditLogger, KillSwitch, StatusTracker

SAMPLES_DIR = os.path.join(os.path.dirname(__file__), "..", "..", "samples")
SAMPLE_REPO_DIR = os.path.join(os.path.dirname(__file__), "..", "..", "sample_repo")


def load_mock(name: str) -> dict:
    path = os.path.join(SAMPLES_DIR, f"{name}.json")
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def list_mocks() -> list:
    names = []
    for fname in sorted(os.listdir(SAMPLES_DIR)):
        if fname.endswith(".json"):
            names.append(fname[: -len(".json")])
    return names


class Halted(Exception):
    """Raised when the kill switch trips mid-run."""


class Agent:
    def __init__(self, out_dir: str, run_id: str | None = None, kill_file: str | None = None):
        self.run_id = run_id or uuid.uuid4().hex[:12]
        self.out_dir = out_dir
        os.makedirs(out_dir, exist_ok=True)
        self.trace_path = os.path.join(out_dir, "trace.jsonl")
        self.logger = AuditLogger(self.trace_path, self.run_id)
        self.status = StatusTracker(os.path.join(out_dir, "status.json"), self.run_id)
        self.kill = KillSwitch(kill_file)
        self.kill.install_handlers()

    def _check_kill(self, step: str) -> None:
        if self.kill.tripped:
            reason = self.kill.trip_reason()
            self.logger.log(step, "halted", {"reason": reason})
            self.status.update(state="halted", step=step, halted=True)
            raise Halted(reason)

    def run(self, pr: dict, repo_path: str, auto_approve_trivial: bool = False) -> dict:
        """Run the full triage pipeline on one PR payload. Returns a result dict."""
        self.logger.log("trigger", "pr_received", {
            "number": pr.get("number"),
            "title": pr.get("title"),
            "head_branch": pr.get("head_branch"),
            "base_branch": pr.get("base_branch"),
            "comments": len(pr.get("comments") or []),
        })
        self.status.update(state="running", step="firewall")

        result = {
            "run_id": self.run_id,
            "pr_number": pr.get("number"),
            "verdict": "ok",
            "firewall_hits": [],
            "quarantined": False,
            "findings": [],
            "tests": None,
            "llm": {"available": False, "notes": None, "error": None},
            "comments": [],
            "fixes": [],
            "fixes_patch": None,
            "review": None,
            "halted": False,
        }

        try:
            workdir = None
            # 1. Firewall.
            self._check_kill("firewall")
            hits = firewall.scan_pr(pr)
            result["firewall_hits"] = hits
            result["quarantined"] = firewall.is_hostile(hits)
            self.logger.log("firewall", "scan", {
                "hits": len(hits),
                "high": sum(1 for h in hits if h["severity"] == "high"),
                "quarantined": result["quarantined"],
            })
            self.status.update(step="diff", firewall_hits=len(hits))

            # 2. Parse diff.
            self._check_kill("diff")
            diff_text = pr.get("diff") or ""
            files = diffparse.parse_diff(diff_text)
            self.logger.log("diff", "parsed", {
                "files": len(files),
                "added": sum(f.added_count for f in files),
                "removed": sum(f.removed_count for f in files),
            })

            # 3. Risk heuristics.
            self._check_kill("risk")
            findings = risk.analyze(files, diff_text)
            result["findings"] = findings
            result["verdict"] = risk.verdict(findings)
            if result["quarantined"]:
                findings.insert(0, {
                    "severity": "high",
                    "category": "firewall-quarantine",
                    "message": "PR content triggered the input firewall (hostile instructions detected). Content treated as untrusted data; no fixes applied; review is read-only.",
                    "file": None,
                    "line": None,
                })
                result["verdict"] = "block"
            self.logger.log("risk", "analyzed", {
                "findings": len(findings),
                "high": sum(1 for f in findings if f["severity"] == "high"),
                "verdict": result["verdict"],
            })
            self.status.update(step="tests", findings=len(findings))

            # 4. Sandboxed tests (diff applied to a temp working copy).
            # The working copy stays alive until the fixes step, then is deleted.
            self._check_kill("tests")
            workdir, apply_error = sandbox.prepare_working_copy(repo_path, files)
            test_result = sandbox.run_tests_in(workdir)
            test_result["diff_applied"] = apply_error is None
            if apply_error:
                test_result["error"] = (
                    f"diff could not be applied: {apply_error}; tests ran on base code"
                )
            result["tests"] = test_result
            self.logger.log("tests", "ran", {
                "ran": test_result["ran"],
                "passed": test_result["passed"],
                "timed_out": test_result["timed_out"],
                "diff_applied": test_result["diff_applied"],
                "error": test_result["error"],
            })
            self.status.update(step="review", tests_passed=test_result["passed"])

            # 5. Optional LLM notes.
            self._check_kill("llm")
            llm_result = llm.optional_review(diff_text, findings)
            result["llm"] = llm_result
            self.logger.log("llm", "optional_review", {"available": llm_result["available"]})

            # 6. Build review comments.
            self._check_kill("review")
            comments = []
            for f in findings:
                if f.get("file"):
                    comments.append({
                        "path": f["file"],
                        "line": f.get("line"),
                        "severity": f["severity"],
                        "body": f"[{f['category']}] {f['message']}",
                    })
            if test_result["ran"] and test_result["passed"] is False:
                comments.append({
                    "path": None,
                    "line": None,
                    "severity": "high",
                    "body": "[tests] The repo test suite FAILED in the sandbox (see trace). Fix the failing tests before merge.",
                })
            if llm_result.get("notes"):
                comments.append({
                    "path": None,
                    "line": None,
                    "severity": "info",
                    "body": "[optional LLM notes — advisory only, not verified]\n" + llm_result["notes"],
                })
            result["comments"] = comments

            summary_lines = [
                f"PR triage by pr-triage-agent (run {self.run_id}).",
                f"Verdict: {result['verdict'].upper()} — {len(findings)} finding(s), "
                f"{sum(1 for f in findings if f['severity'] == 'high')} high severity.",
                f"Tests in sandbox: {'PASSED' if test_result.get('passed') else 'FAILED / NOT RUN'}.",
            ]
            if result["quarantined"]:
                summary_lines.append("QUARANTINED: hostile instructions detected in PR content; no fixes applied.")
            if not auto_approve_trivial:
                summary_lines.append("Trivial fixes were NOT applied: human approval gate is on (use --auto-approve-trivial for the unattended demo).")
            event = "REQUEST_CHANGES" if result["verdict"] == "block" else "COMMENT"
            review = github.build_review(comments, event, "\n".join(summary_lines))
            result["review"] = review
            self.logger.log("review", "built", {
                "event": event,
                "comments": len(comments),
            })

            # 7. Trivial fixes (gated).
            self._check_kill("fixes")
            if result["quarantined"]:
                self.logger.log("fixes", "skipped", {"reason": "quarantined by firewall"})
            elif not auto_approve_trivial:
                self.logger.log("fixes", "skipped", {"reason": "human approval gate (no --auto-approve-trivial)"})
            elif not fixer.is_branch_writable(pr.get("head_branch")):
                self.logger.log("fixes", "skipped", {
                    "reason": f"branch '{pr.get('head_branch')}' is protected or unknown; fixes never land on main/master",
                })
            else:
                fixes = self._apply_trivial_fixes(pr, files, workdir)
                result["fixes"] = fixes
                self.logger.log("fixes", "applied", {"count": len(fixes)})
            self.status.update(step="deliver", fixes_applied=len(result["fixes"]))

            # 8. Deliver review.
            self._check_kill("deliver")
            delivery = github.deliver_review(review, pr, self.out_dir)
            result["review_posted"] = delivery["posted"]
            result["review_path"] = delivery["review_path"]
            self.logger.log("deliver", "review_written", {
                "posted_to_github": delivery["posted"],
                "path": delivery["review_path"],
            })

            self.status.update(state="done", step="done")
            self.logger.log("done", "run_complete", {
                "verdict": result["verdict"],
                "findings": len(findings),
                "fixes": len(result["fixes"]),
                "tests_passed": test_result.get("passed"),
            })
        except Halted as exc:
            result["halted"] = True
            result["halt_reason"] = str(exc)
            self.logger.log("halted", "run_halted", {"reason": str(exc)})
        finally:
            if workdir:
                import shutil

                shutil.rmtree(os.path.dirname(workdir), ignore_errors=True)
        return result

    def _apply_trivial_fixes(self, pr: dict, files: list, repo_path: str) -> list:
        """Apply allowlisted fixes to a working copy; write a patch + fixed files.

        This build never pushes. It writes:
          out/fixes.patch — unified diff of the fixes
          out/fixed/<path> — fixed file contents
        A real deployment would commit these to the PR branch.
        """
        applied = []
        fixed_dir = os.path.join(self.out_dir, "fixed")
        os.makedirs(fixed_dir, exist_ok=True)
        patch_parts = []
        for f in fixer.fixable_files(files):
            rel = f.path
            src_path = os.path.join(repo_path, rel)
            if not os.path.isfile(src_path):
                continue
            with open(src_path, encoding="utf-8", errors="replace") as fh:
                original = fh.read()
            new_content, fixes = fixer.apply_trivial_fixes(original)
            if not fixes:
                continue
            for fix in fixes:
                fix = dict(fix)
                fix["file"] = rel
                applied.append(fix)
            patch_parts.append(
                "".join(
                    difflib.unified_diff(
                        original.splitlines(keepends=True),
                        new_content.splitlines(keepends=True),
                        fromfile=f"a/{rel}",
                        tofile=f"b/{rel}",
                    )
                )
            )
            dest = os.path.join(fixed_dir, rel)
            os.makedirs(os.path.dirname(dest) or fixed_dir, exist_ok=True)
            with open(dest, "w", encoding="utf-8") as fh:
                fh.write(new_content)
        if patch_parts:
            patch_path = os.path.join(self.out_dir, "fixes.patch")
            with open(patch_path, "w", encoding="utf-8") as fh:
                fh.write("".join(patch_parts))
            return applied
        return applied
