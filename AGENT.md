# AGENT.md — pr-triage-agent

## What it is

An autonomous PR triage agent (Agentware hackathon 2026, track T5
Developer Workflow). Trigger: a pull request opens. Loop: read the diff
→ run the repo's tests in a sandbox → flag risky changes → leave line
comments → apply allowlisted trivial fixes (gated) → write an audit trace.

## Model / stack

- **Core: deterministic, no model.** All decisions are code: regex/phrase
  firewall, heuristic risk analysis, an allowlisted fixer. The core
  works fully with no API key and no network.
- **Optional LLM reviewer hook** (`src/pr_triage_agent/llm.py`): calls an
  OpenAI-compatible `/chat/completions` endpoint only if the judge sets
  `LLM_API_KEY` + `LLM_API_BASE` in `.env`. Its output is advisory text
  appended to the review, clearly labelled, never acted on, never able
  to change the verdict or trigger a fix.
- **Language/runtime:** Python 3.10+ standard library only. No pip
  installs, no dependencies, no keys required to run.
- **Tools used:** `subprocess` (sandboxed test runs), `urllib` (GitHub API
  post, only when `GITHUB_TOKEN` is set; LLM hook, only when configured),
  `tempfile`/`shutil` (sandbox copies), `json`/`difflib` (traces, patches).

## How to run

```bash
python3 -m src.pr_triage_agent --mock --auto-approve-trivial   # zero-setup demo
python3 -m src.pr_triage_agent --pr-json pr.json --repo /path/to/repo
python3 -m src.pr_triage_agent --diff changes.diff --repo /path/to/repo
python3 -m src.pr_triage_agent status
```

## Files

| File | Role |
|------|------|
| `agent.py` | Orchestration: pipeline, kill-switch checks, gating |
| `diffparse.py` | Unified-diff parser (tolerant, never raises on bad input) |
| `firewall.py` | Input firewall: injection patterns over PR content |
| `risk.py` | Risk heuristics: secrets, sensitive paths, deleted tests, deps |
| `fixer.py` | Allowlisted trivial fixes + branch protection |
| `sandbox.py` | Temp-copy + diff apply + test run with timeout |
| `traces.py` | JSONL audit log, live status.json, kill switch |
| `github.py` | Review build/deliver (file by default, API with token) |
| `llm.py` | Optional LLM hook (off unless configured) |
| `__main__.py` | CLI |

## Safety posture (see SAFETY.md for the enforced-in-code list)

Read-only by default; writes only via the gated fixer; never main;
kill switch (`KILL` file / SIGTERM) checked between every step; every
action in the JSONL audit trace; live `status.json`.
