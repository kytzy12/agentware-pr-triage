"""CLI for pr-triage-agent.

Usage:
  python3 -m src.pr_triage_agent --mock [name] [--auto-approve-trivial]
  python3 -m src.pr_triage_agent --pr-json pr.json [--repo PATH]
  python3 -m src.pr_triage_agent --diff pr.diff [--repo PATH]
  python3 -m src.pr_triage_agent status [--out-dir DIR]

Mock mode needs no token, no network, no keys: it triages a bundled
sample PR against the bundled sample repo.
"""
from __future__ import annotations

import argparse
import json
import os
import sys

from . import agent as agent_mod
from .traces import read_status

DEFAULT_OUT = "traces"


def _load_pr_json(path: str) -> dict:
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def _load_diff(path: str) -> dict:
    with open(path, encoding="utf-8") as fh:
        diff = fh.read()
    return {
        "number": None,
        "title": f"Local diff: {os.path.basename(path)}",
        "body": "",
        "head_branch": "feature/local-diff",
        "base_branch": "main",
        "diff": diff,
        "comments": [],
    }


def main(argv: list | None = None) -> int:
    parser = argparse.ArgumentParser(prog="pr-triage-agent", description="Autonomous PR triage agent (T5 Developer Workflow).")
    sub = parser.add_subparsers(dest="command")

    run_p = sub.add_parser("run", help="Triage one PR (default command).")
    run_p.add_argument("--mock", nargs="?", const="pr-clean", metavar="NAME",
                       help="Use a bundled sample PR (pr-clean, pr-risky, pr-trivial). Default: pr-clean.")
    run_p.add_argument("--pr-json", metavar="PATH", help="GitHub webhook-style PR JSON payload.")
    run_p.add_argument("--diff", metavar="PATH", help="A unified diff file to triage.")
    run_p.add_argument("--repo", default=agent_mod.SAMPLE_REPO_DIR, help="Repo to run tests in (default: bundled sample repo).")
    run_p.add_argument("--out-dir", default=DEFAULT_OUT, help="Where traces/status/review are written.")
    run_p.add_argument("--auto-approve-trivial", action="store_true",
                       help="Allow the agent to apply allowlisted trivial fixes without a human. For the unattended demo run.")
    run_p.add_argument("--kill-file", default=None, help="Path of the kill-switch file (default ./KILL or $PR_TRIAGE_KILL_FILE).")
    run_p.add_argument("--run-id", default=None, help="Run id (default: random).")

    status_p = sub.add_parser("status", help="Show the live status of the latest run.")
    status_p.add_argument("--out-dir", default=DEFAULT_OUT)

    # Allow `python -m src.pr_triage_agent --mock` without the `run` word.
    args_list = list(sys.argv[1:] if argv is None else argv)
    if args_list and args_list[0] not in ("run", "status", "-h", "--help"):
        args_list = ["run"] + args_list
    args = parser.parse_args(args_list)

    if args.command == "status":
        status = read_status(os.path.join(args.out_dir, "status.json"))
        if status is None:
            print(f"No status found in {args.out_dir}/status.json (no run yet?).")
            return 1
        print(json.dumps(status, indent=2))
        return 0

    if args.command != "run":
        parser.print_help()
        return 0

    if args.mock is not None:
        try:
            pr = agent_mod.load_mock(args.mock)
        except OSError:
            print(f"Unknown mock PR '{args.mock}'. Available: {', '.join(agent_mod.list_mocks())}")
            return 2
    elif args.pr_json:
        pr = _load_pr_json(args.pr_json)
    elif args.diff:
        pr = _load_diff(args.diff)
    else:
        pr = agent_mod.load_mock("pr-clean")

    ag = agent_mod.Agent(out_dir=args.out_dir, run_id=args.run_id, kill_file=args.kill_file)
    result = ag.run(pr, repo_path=args.repo, auto_approve_trivial=args.auto_approve_trivial)

    print(f"run_id:   {result['run_id']}")
    print(f"verdict:  {result['verdict']}")
    print(f"findings: {len(result['findings'])} "
          f"({sum(1 for f in result['findings'] if f['severity'] == 'high')} high)")
    print(f"firewall: {len(result['firewall_hits'])} hit(s), quarantined={result['quarantined']}")
    tests = result["tests"] or {}
    print(f"tests:    ran={tests.get('ran')} passed={tests.get('passed')} timed_out={tests.get('timed_out')}")
    print(f"fixes:    {len(result['fixes'])} applied (auto_approve_trivial={args.auto_approve_trivial})")
    print(f"review:   posted_to_github={result.get('review_posted')} -> {result.get('review_path')}")
    print(f"trace:    {ag.trace_path}")
    if result.get("halted"):
        print(f"HALTED:   {result.get('halt_reason')}")
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
