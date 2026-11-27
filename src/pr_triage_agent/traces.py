"""Audit trail, live status, and kill switch.

- Every run writes JSONL events to traces/<run_id>.jsonl (one event per
  line: what the agent saw, decided, which tools it called, results).
- A status.json in the output dir is updated after every step so a human
  can watch a run live (``python -m src.pr_triage_agent status``).
- The kill switch is a file (default ./KILL, overridable with
  --kill-file / PR_TRIAGE_KILL_FILE) checked between steps, plus a
  SIGTERM/SIGINT handler. Either one halts the run immediately and the
  halt is logged in the trace.
"""
from __future__ import annotations

import json
import os
import signal
import threading
from datetime import datetime, timezone


def _utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class KillSwitch:
    """Checked between steps; also flips on SIGTERM/SIGINT."""

    def __init__(self, kill_file: str | None = None):
        self.kill_file = kill_file or os.environ.get("PR_TRIAGE_KILL_FILE", "KILL")
        self._signalled = threading.Event()
        self._installed = False

    def install_handlers(self) -> None:
        if self._installed:
            return
        try:
            signal.signal(signal.SIGTERM, self._on_signal)
            signal.signal(signal.SIGINT, self._on_signal)
            self._installed = True
        except (ValueError, OSError):
            # Not on the main thread (e.g. unit tests) — file check still works.
            pass

    def _on_signal(self, signum, frame):  # noqa: ARG002
        self._signalled.set()

    @property
    def tripped(self) -> bool:
        if self._signalled.is_set():
            return True
        try:
            return os.path.exists(self.kill_file)
        except OSError:
            return False

    def trip_reason(self) -> str:
        if self._signalled.is_set():
            return "signal received (SIGTERM/SIGINT)"
        if os.path.exists(self.kill_file):
            return f"kill file present: {self.kill_file}"
        return ""


class AuditLogger:
    """Append-only JSONL trace writer."""

    def __init__(self, trace_path: str, run_id: str):
        self.trace_path = trace_path
        self.run_id = run_id
        os.makedirs(os.path.dirname(trace_path) or ".", exist_ok=True)

    def log(self, step: str, event: str, detail: dict | None = None) -> dict:
        record = {
            "ts": _utcnow(),
            "run_id": self.run_id,
            "step": step,
            "event": event,
            "detail": detail or {},
        }
        with open(self.trace_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")
        return record


class StatusTracker:
    """Live status.json, updated after every step."""

    def __init__(self, status_path: str, run_id: str):
        self.status_path = status_path
        self.run_id = run_id
        self.state = {
            "run_id": run_id,
            "state": "starting",
            "step": "init",
            "started_at": _utcnow(),
            "updated_at": _utcnow(),
            "findings": 0,
            "firewall_hits": 0,
            "tests_passed": None,
            "fixes_applied": 0,
            "halted": False,
        }
        self._write()

    def update(self, **fields) -> None:
        self.state.update(fields)
        self.state["updated_at"] = _utcnow()
        self._write()

    def _write(self) -> None:
        tmp = self.status_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(self.state, fh, indent=2)
        os.replace(tmp, self.status_path)


def read_status(status_path: str) -> dict | None:
    try:
        with open(status_path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, json.JSONDecodeError):
        return None
