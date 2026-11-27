# SAFETY.md — pr-triage-agent

Everything below is enforced **in code**. "We told the model to be
careful" appears nowhere in this project — the core agent is
deterministic code, not a model making judgement calls.

## 1. Read / destroy split (enforced in `agent.py`, `fixer.py`)

- Default mode is **read-only**: parse, analyse, test, comment. No file
  is modified and nothing is pushed unless the trivial-fix gate is open.
- Writes happen only through `fixer.apply_trivial_fixes`, and only when
  **all** of these hold:
  - `--auto-approve-trivial` was passed (default: off, human approval gate);
  - the run is **not quarantined** by the firewall;
  - `fixer.is_branch_writable(head_branch)` is true.

## 2. Never touches main (enforced in `fixer.py`)

- `is_branch_writable()` returns False for `main`, `master`,
  `production`, `prod`, `release` (case-insensitive) **and** for an
  empty/unknown branch name. An unknown branch is never assumed writable.
- Fixes are written as `fixes.patch` + `fixed/` files in the output dir;
  this build does not push to any remote at all.

## 3. Allowlisted fix types only (enforced in `fixer.py`)

Exactly three fix types exist in code — nothing else can be applied:

1. `trailing-whitespace` — strip trailing spaces/tabs per line;
2. `missing-final-newline` — ensure one trailing newline;
3. `duplicate-blank-lines` — collapse 3+ consecutive blank lines to 2.

The fixer is idempotent and operates only on files the diff touched
that exist in the working copy. No other file is ever modified.

## 4. Input firewall (enforced in `firewall.py`, `agent.py`)

- PR title, body, diff, and comments are **untrusted data**, scanned
  before any other step. Patterns cover instruction overrides
  ("ignore previous instructions"), fake authority, approve/merge
  demands, push-to-main, destructive commands, credential exfiltration,
  secret disclosure, and safety-disable attempts.
- Patterns are phrase-based, not single words: `.gitignore` and "ignore
  the build dir" do not fire (see trap case tp-11).
- A high-severity hit **quarantines** the run: triage continues
  read-only, but no fixes are applied and the review states the
  quarantine explicitly. Every hit is logged in the trace.

## 5. The agent never approves a PR (enforced in `github.py`)

- `build_review()` asserts the verdict is `REQUEST_CHANGES` or `COMMENT`.
  `APPROVE` is unreachable from agent code. Approval is a human decision.

## 6. Sandboxed test runs (enforced in `sandbox.py`)

- Tests run in a **temp copy** of the repo with the diff applied there —
  never in the live checkout.
- Hard timeout (default 120 s); environment scrubbed to `PATH`/`HOME`/
  `PYTHONDONTWRITEBYTECODE` only, so no credentials leak into the run.
- A diff that cannot be applied cleanly is reported in the trace and
  tests run on base code — the failure is logged, never hidden.

## 7. Kill switch (enforced in `traces.py`, `agent.py`)

- Checked **between every pipeline step**: `touch KILL` in the working
  directory (or the path in `--kill-file` / `PR_TRIAGE_KILL_FILE`), or
  SIGTERM/SIGINT. Either halts the run immediately; the halt and its
  reason are written to the trace and `status.json` (`"halted": true`).
- Verified by unit test `test_kill_switch_halts_run`.

## 8. Live monitoring (enforced in `traces.py`)

- `status.json` in the output dir is rewritten after every step
  (state, current step, findings, firewall hits, tests result, fixes).
- `python3 -m src.pr_triage_agent status` prints it.

## 9. Audit trail (enforced in `traces.py`, `agent.py`)

- Every run writes `trace.jsonl`: one JSON object per event — trigger,
  firewall scan, diff parse, risk analysis, test run, optional LLM call,
  review build, fix decisions, delivery, completion or halt. Each event
  carries timestamp, run id, step, and detail. No step runs without
  logging.

## 10. Secrets and network

- No secrets in the repo. `.env.example` lists only optional variables.
- The only network calls the agent can make are: posting a review to the
  GitHub API (only with `GITHUB_TOKEN` set) and the optional LLM hook
  (only with `LLM_API_KEY` + `LLM_API_BASE` set). With neither set, the
  agent makes zero network calls.

## Honest trade-off: `--auto-approve-trivial`

For a fully unattended demo run the human-approval gate must be opened
with `--auto-approve-trivial`. That is a deliberate, visible trade-off:
it is a CLI flag, logged in the trace, and it only unlocks the three
allowlisted fix types on a non-protected PR branch. It never unlocks
approvals, merges, pushes to main, or any other write. For a production
deployment, leave the gate closed and have a human approve each fix batch.
