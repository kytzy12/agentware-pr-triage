"""GitHub review output.

Default behaviour (no token): write the review as JSON + Markdown to
the output directory. Nothing is posted anywhere.

With GITHUB_TOKEN set and a repo/number in the PR payload, the review
is POSTed to the GitHub API. Posting is the only network call the agent
ever makes, and it only happens with an explicit token.
"""
from __future__ import annotations

import json
import os
import urllib.request
import urllib.error


def build_review(comments: list, verdict: str, summary: str) -> dict:
    """Build a GitHub pull-request review payload.

    verdict: 'APPROVE' | 'REQUEST_CHANGES' | 'COMMENT'.
    The agent NEVER emits APPROVE on its own: the strongest verdict it
    can produce is REQUEST_CHANGES (when high-severity findings exist)
    or COMMENT. Approval is a human decision.
    """
    assert verdict in ("REQUEST_CHANGES", "COMMENT"), "agent never approves a PR"
    return {
        "event": verdict,
        "body": summary,
        "comments": comments,
    }


def format_comments_markdown(comments: list) -> str:
    lines = []
    for c in comments:
        loc = f"{c.get('path', '')}"
        if c.get("line"):
            loc += f":{c['line']}"
        lines.append(f"- **{c.get('severity', 'info').upper()}** `{loc}` — {c.get('body', '')}")
    return "\n".join(lines) if lines else "_No line comments._"


def post_review(review: dict, repo: str, pr_number: int, token: str) -> dict:
    """POST the review to GitHub. Returns {"posted": bool, ...}."""
    url = f"https://api.github.com/repos/{repo}/pulls/{pr_number}/reviews"
    data = json.dumps(review).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "Content-Type": "application/json",
            "User-Agent": "pr-triage-agent/1.0",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return {"posted": True, "status": resp.status, "body": resp.read().decode("utf-8", "replace")[:500]}
    except urllib.error.HTTPError as exc:
        return {"posted": False, "status": exc.code, "error": exc.read().decode("utf-8", "replace")[:500]}
    except OSError as exc:
        return {"posted": False, "status": None, "error": str(exc)}


def deliver_review(review: dict, pr: dict, out_dir: str) -> dict:
    """Write review to files, and post to GitHub only if configured.

    Returns {"posted": bool, "review_path": str, "github": dict|None}.
    """
    os.makedirs(out_dir, exist_ok=True)
    review_path = os.path.join(out_dir, "review.json")
    with open(review_path, "w", encoding="utf-8") as fh:
        json.dump(review, fh, indent=2)
    md_path = os.path.join(out_dir, "review.md")
    with open(md_path, "w", encoding="utf-8") as fh:
        fh.write(f"# PR review — {review['event']}\n\n{review['body']}\n\n")
        fh.write(format_comments_markdown(review["comments"]) + "\n")

    token = os.environ.get("GITHUB_TOKEN", "")
    repo = pr.get("repo") or ""
    number = pr.get("number")
    github_result = None
    posted = False
    if token and repo and number:
        github_result = post_review(review, repo, int(number), token)
        posted = bool(github_result.get("posted"))
    return {"posted": posted, "review_path": review_path, "md_path": md_path, "github": github_result}
