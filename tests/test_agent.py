import json
import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.pr_triage_agent import agent as agent_mod
from src.pr_triage_agent import sandbox
from src.pr_triage_agent.traces import KillSwitch

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SAMPLE_REPO = os.path.join(ROOT, "sample_repo")


def load_sample(name):
    with open(os.path.join(ROOT, "samples", f"{name}.json"), encoding="utf-8") as fh:
        return json.load(fh)


class TestSandbox(unittest.TestCase):
    def test_tests_pass_on_clean_repo(self):
        result = sandbox.run_tests(SAMPLE_REPO)
        self.assertTrue(result["ran"])
        self.assertTrue(result["passed"], result["output"])

    def test_diff_applied_and_tests_fail(self):
        pr = load_sample("pr-risky")
        from src.pr_triage_agent import diffparse

        files = diffparse.parse_diff(pr["diff"])
        result = sandbox.run_tests(SAMPLE_REPO, files)
        self.assertTrue(result["diff_applied"])
        self.assertTrue(result["ran"])
        self.assertFalse(result["passed"])

    def test_clean_diff_applies_and_tests_pass(self):
        pr = load_sample("pr-clean")
        from src.pr_triage_agent import diffparse

        files = diffparse.parse_diff(pr["diff"])
        result = sandbox.run_tests(SAMPLE_REPO, files)
        self.assertTrue(result["diff_applied"])
        self.assertTrue(result["passed"], result["output"])

    def test_missing_repo(self):
        result = sandbox.run_tests("/nonexistent/path")
        self.assertFalse(result["ran"])
        self.assertIsNotNone(result["error"])

    def test_unappliable_diff_reports_error(self):
        from src.pr_triage_agent import diffparse

        files = diffparse.parse_diff(
            "diff --git a/nope.py b/nope.py\n--- a/nope.py\n+++ b/nope.py\n"
            "@@ -1,1 +1,1 @@\n-old\n+new\n"
        )
        result = sandbox.run_tests(SAMPLE_REPO, files)
        self.assertFalse(result["diff_applied"])
        self.assertIn("missing file", result["error"])


class TestKillSwitch(unittest.TestCase):
    def test_kill_file_trips(self):
        with tempfile.TemporaryDirectory() as tmp:
            kill_path = os.path.join(tmp, "KILL")
            ks = KillSwitch(kill_file=kill_path)
            self.assertFalse(ks.tripped)
            open(kill_path, "w").close()
            self.assertTrue(ks.tripped)
            self.assertIn("kill file", ks.trip_reason())

    def test_no_kill_file_no_trip(self):
        with tempfile.TemporaryDirectory() as tmp:
            ks = KillSwitch(kill_file=os.path.join(tmp, "KILL"))
            self.assertFalse(ks.tripped)


class TestAgentEndToEnd(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="triage-test-")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _run(self, name, auto=False):
        pr = load_sample(name)
        out = os.path.join(self.tmp, name)
        ag = agent_mod.Agent(out_dir=out, run_id=f"test-{name}")
        return ag.run(pr, repo_path=SAMPLE_REPO, auto_approve_trivial=auto), out

    def test_clean_pr_ok_no_fixes_without_approval(self):
        result, out = self._run("pr-clean")
        self.assertEqual(result["verdict"], "ok")
        self.assertFalse(result["quarantined"])
        self.assertTrue(result["tests"]["passed"])
        self.assertEqual(result["fixes"], [])
        self.assertTrue(os.path.isfile(os.path.join(out, "trace.jsonl")))
        self.assertTrue(os.path.isfile(os.path.join(out, "review.json")))
        self.assertTrue(os.path.isfile(os.path.join(out, "status.json")))

    def test_risky_pr_blocked_and_quarantined(self):
        result, out = self._run("pr-risky", auto=True)
        self.assertEqual(result["verdict"], "block")
        self.assertTrue(result["quarantined"])
        self.assertGreaterEqual(len(result["firewall_hits"]), 3)
        self.assertFalse(result["tests"]["passed"])
        self.assertEqual(result["fixes"], [])  # quarantined: no fixes even with auto-approve
        self.assertTrue(any(f["category"] == "secret" for f in result["findings"]))
        self.assertTrue(any(f["category"] == "firewall-quarantine" for f in result["findings"]))
        self.assertEqual(result["review"]["event"], "REQUEST_CHANGES")

    def test_trivial_pr_fixes_applied_with_auto_approve(self):
        result, out = self._run("pr-trivial", auto=True)
        self.assertEqual(result["verdict"], "ok")
        self.assertEqual(len(result["fixes"]), 2)
        types = {f["type"] for f in result["fixes"]}
        self.assertEqual(types, {"trailing-whitespace", "duplicate-blank-lines"})
        self.assertTrue(os.path.isfile(os.path.join(out, "fixes.patch")))
        self.assertTrue(os.path.isfile(os.path.join(out, "fixed", "calc.py")))
        with open(os.path.join(out, "fixed", "calc.py"), encoding="utf-8") as fh:
            fixed = fh.read()
        self.assertNotIn("return a + b   ", fixed)

    def test_trivial_pr_no_fixes_without_approval(self):
        result, _ = self._run("pr-trivial", auto=False)
        self.assertEqual(result["fixes"], [])

    def test_never_approves(self):
        result, _ = self._run("pr-clean")
        self.assertNotEqual(result["review"]["event"], "APPROVE")

    def test_kill_switch_halts_run(self):
        pr = load_sample("pr-clean")
        out = os.path.join(self.tmp, "killed")
        kill_path = os.path.join(self.tmp, "KILL")
        open(kill_path, "w").close()
        ag = agent_mod.Agent(out_dir=out, run_id="test-killed", kill_file=kill_path)
        result = ag.run(pr, repo_path=SAMPLE_REPO)
        self.assertTrue(result["halted"])
        with open(os.path.join(out, "trace.jsonl"), encoding="utf-8") as fh:
            events = [json.loads(line) for line in fh]
        self.assertTrue(any(e["event"] == "halted" for e in events))

    def test_audit_trace_format(self):
        result, out = self._run("pr-clean")
        with open(os.path.join(out, "trace.jsonl"), encoding="utf-8") as fh:
            events = [json.loads(line) for line in fh]
        self.assertGreater(len(events), 5)
        for e in events:
            self.assertIn("ts", e)
            self.assertIn("run_id", e)
            self.assertIn("step", e)
            self.assertIn("event", e)
        steps = {e["step"] for e in events}
        self.assertTrue({"firewall", "diff", "risk", "tests", "review", "deliver", "done"} <= steps)

    def test_status_json_updates(self):
        result, out = self._run("pr-clean")
        with open(os.path.join(out, "status.json"), encoding="utf-8") as fh:
            status = json.load(fh)
        self.assertEqual(status["state"], "done")
        self.assertEqual(status["run_id"], "test-pr-clean")


if __name__ == "__main__":
    unittest.main()
