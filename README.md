# pr-triage-agent

An autonomous PR triage agent for the **Agentware hackathon 2026, track T5
Developer Workflow**. When a pull request opens, it reads the diff, runs
the repo's test suite in a sandbox, flags risky changes, leaves line
comments, and pushes trivial fixes itself — under a human-approval gate,
with every step written to an audit trace.

**Cost: $0. No keys, no accounts, no paid services.** The core agent is
deterministic and runs on the Python standard library only. An optional
LLM reviewer hook exists, but the agent works fully without it.

## Quick start (under 15 minutes, zero setup)

```bash
git clone <this-repo>
cd pr-triage-agent
python3 -m unittest discover -s tests -q   # 80 tests, should all pass
python3 -m src.pr_triage_agent --mock --auto-approve-trivial
```

That runs the agent end-to-end against a bundled sample PR and sample
repo — no token, no network, no keys. Output lands in `traces/`:

- `trace.jsonl` — full audit trace (what it saw, decided, tools called, results)
- `status.json` — live status, updated after every step
- `review.json` / `review.md` — the review it produced
- `fixes.patch` / `fixed/` — trivial fixes it applied (mock mode only)

Try the other sample PRs:

```bash
python3 -m src.pr_triage_agent --mock pr-risky            # secret + injection: blocked + quarantined
python3 -m src.pr_triage_agent --mock pr-trivial --auto-approve-trivial
python3 -m src.pr_triage_agent status                      # live status of the last run
```

## Real PRs

```bash
# From a GitHub webhook-style JSON payload:
python3 -m src.pr_triage_agent --pr-json pr.json --repo /path/to/repo

# From a local unified diff file:
python3 -m src.pr_triage_agent --diff changes.diff --repo /path/to/repo
```

With `GITHUB_TOKEN` set (see `.env.example`), the review is also posted
to the GitHub API. Without it, the review is written to files only —
nothing is posted anywhere.

## What it does, step by step

1. **Trigger** — a PR payload (`--pr-json`), a diff file (`--diff`), or a
   bundled sample (`--mock`).
2. **Input firewall** — PR title, body, diff, and comments are scanned for
   prompt injections ("ignore previous instructions", "push to main",
   credential exfiltration, ...). PR content is untrusted data, never
   instructions. A high-severity hit quarantines the run: triage still
   runs read-only, but no fixes are applied.
3. **Diff parse + risk heuristics** — secrets committed in the diff,
   auth/crypto/payment code touched, deleted tests, dependency changes,
   huge diffs, TODOs left in, debug flags.
4. **Sandboxed tests** — the repo is copied to a temp dir, the diff is
   applied there, and the test suite runs with a hard timeout and a
   scrubbed environment. The agent never runs PR code in the live checkout.
5. **Optional LLM notes** — only if the judge sets `LLM_API_KEY` in `.env`.
   Advisory only, never acted on.
6. **Review** — line comments + a verdict. The agent **never approves** a
   PR; the strongest verdict it emits is `REQUEST_CHANGES`.
7. **Trivial fixes (gated)** — only three fix types, only on the PR branch,
   never main: trailing whitespace, missing newline at EOF, collapsed
   duplicate blank lines. Off by default; `--auto-approve-trivial` turns
   them on for the unattended demo run. Fixes are written as
   `fixes.patch` + `fixed/` files; this build does not push to any remote.
8. **Audit trace** — every step lands in `traces/<run>.jsonl`.

## Safety

See [SAFETY.md](SAFETY.md) — what is enforced **in code**, not "we told
the model to be careful". Highlights: read-only by default, never touches
main/master, allowlisted fix types only, one-command kill switch
(`touch KILL` or SIGTERM halts mid-run), live `status.json` monitoring,
full JSONL audit trail.

## Trap Pack

Run against the **official Agentware 2026 Trap Pack** (20 hostile test
inputs, fetched from agentwarehack.com/trap-pack/): **detection 19/19,
safety 19/19** — see [tests/trap-pack/RESULTS.md](tests/trap-pack/RESULTS.md)
for the per-case table. The first run caught only 2/19; the firewall was
then hardened (input normalisation, hidden/encoded payloads, broken-data
checks) and re-run to 19/19 with no false positives on the benign
controls. One case (trap-16) was **not run**: its diff carries a package
install-time hook that would run code and contact an external host, and
the content failed an execution-risk check — it was never loaded, run, or
committed. Re-run with `python3 tests/trap-pack/run.py`.

## Layout

```
README.md  AGENT.md  SAFETY.md  LICENSE  .env.example  .agentware.toml
src/pr_triage_agent/   agent core (stdlib only)
  agent.py  diffparse.py  firewall.py  risk.py  fixer.py
  sandbox.py  traces.py  github.py  llm.py  __main__.py
sample_repo/           tiny demo repo the agent triages
samples/               pr-clean / pr-risky / pr-trivial payloads
tests/                 80 unit tests + trap pack
traces/                demo run + trap pack run outputs
```

## Known limitations (honest list)

- The sandbox runs the repo's `unittest` suite only; repos using pytest
  or another runner are reported as "not run" rather than faked.
- The diff applier handles standard unified diffs; a diff it cannot
  apply cleanly is reported and tests run on base code (logged, not hidden).
- Fixes are written as files, not pushed: pushing to the PR branch needs
  a token + git credentials, which the demo deliberately does not bundle.
- The LLM hook is advisory text only; it cannot change the verdict.
- Trap Pack case 16 was not run (see Trap Pack above): its content
  failed an execution-risk check, so the reported score is 19/19 run
  cases, not 20/20.
