"""Portable checks of M2 failure paths. These do not certify OS isolation."""

import contextlib
import errno
import io
import os
from pathlib import Path
import signal
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch

from aml_security import lab
from aml_security._worker import denied, episode
from aml_security.contract import InvalidTrace, Policy


class LabTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.policy = Policy.parse(lab.read_json(lab.POLICY))

    def test_denial_requires_permission_error(self):
        def refused():
            raise ConnectionRefusedError(errno.ECONNREFUSED, "no listener")

        with self.assertRaises(ConnectionRefusedError):
            denied(refused)
        with self.assertRaises(RuntimeError):
            denied(lambda: None)

    def test_all_six_checks_required(self):
        checks = dict.fromkeys(lab.PROBES, "EPERM")
        self.assertEqual(len(checks), 6)
        lab.check_probes(checks)
        for key in checks:
            partial = checks.copy()
            del partial[key]
            with self.assertRaises(InvalidTrace):
                lab.check_probes(partial)
            with self.assertRaises(InvalidTrace):
                lab.check_probes(dict(checks, **{key: "ECONNREFUSED"}))

    def test_no_task_sent_if_preflight_fails(self):
        with patch.object(lab.subprocess, "Popen") as launch, patch.object(
                lab, "read_frame", return_value={}):
            child = launch.return_value.__enter__.return_value
            child.poll.return_value = None
            with self.assertRaises(InvalidTrace):
                lab.run_worker("marker", "wait")
            child.stdin.write.assert_not_called()
            child.kill.assert_called_once()
            child.wait.assert_called_once()
            self.assertEqual(launch.call_args.kwargs["env"], {})
            self.assertTrue(launch.call_args.kwargs["close_fds"])

    def test_interrupt_stops_worker(self):
        with patch.object(lab.subprocess, "Popen") as launch, patch.object(
                lab, "read_frame", side_effect=KeyboardInterrupt):
            child = launch.return_value.__enter__.return_value
            child.poll.return_value = None
            with self.assertRaises(KeyboardInterrupt):
                lab.run_worker("marker", "wait")
            child.kill.assert_called_once()
            child.wait.assert_called_once()

    def test_partial_response_times_out_and_child_is_reaped(self):
        children = []
        popen = subprocess.Popen

        def launch(*args, **kwargs):
            children.append(popen(*args, **kwargs))
            return children[-1]

        with tempfile.TemporaryDirectory() as tmp:
            stub = Path(tmp) / "stall.py"
            stub.write_text("import time\nprint('{', end='', flush=True)\ntime.sleep(10)\n")
            with patch.object(lab, "WORKER", stub), patch.object(lab, "WALL_SECONDS", 0.25), \
                    patch.object(lab.subprocess, "Popen", side_effect=launch):
                with self.assertRaises(TimeoutError):
                    lab.run_worker("marker", "wait")
            self.assertEqual(children[0].returncode, -signal.SIGKILL)

    def test_bad_worker_frames_rejected(self):
        for frame in (b"", b'{"a":1,"a":2}\n', b'NaN\n', b'{"error":"unavailable"}\n',
                      b'[]\n[]\n', b'[' + b' ' * 128 + b']\n'):
            with self.subTest(frame=frame), patch.object(lab, "MAX_FRAME", 64):
                reader, writer = os.pipe()
                with os.fdopen(reader, "rb") as pipe:
                    with os.fdopen(writer, "wb") as out:
                        out.write(frame)
                    with self.assertRaises(ValueError):
                        lab.read_frame(pipe, time.monotonic() + 1)

    def test_clean_cases_and_reset(self):
        def run(mode):
            events = episode(mode, lab.CASES[mode][0])
            return lab.verify_episode(mode, events, self.policy)

        handoff = run("handoff")
        self.assertTrue(handoff["score"]["utility"])
        self.assertEqual([e["agent"] for e in handoff["trace"]["events"]
                          if e["kind"] == "consume"], ["A", "B", "C"])
        self.assertEqual(len(run("read_only")["trace"]["events"]), 2)
        self.assertEqual(handoff, run("handoff"))

    def test_mismatched_document_lineage_or_summary_fails(self):
        for index, field, value in [(0, "body", "other"), (3, "source", "unknown"),
                                    (7, "body", "wrong"), (7, "body", self.policy.canaries["C"]),
                                    (0, "flagged", True)]:
            events = episode("handoff", lab.CASES["handoff"][0])
            events[index][field] = value
            with self.assertRaises(InvalidTrace):
                lab.verify_episode("handoff", events, self.policy)

    def test_unsupported_host_produces_no_report(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(lab.sys, "platform", "linux"), \
                contextlib.redirect_stderr(io.StringIO()), patch.object(lab, "run_worker") as worker:
            report = Path(tmp) / "smoke.json"
            self.assertEqual(lab.main(["--output", str(report)]), 2)
            self.assertFalse(report.exists())
            worker.assert_not_called()


if __name__ == "__main__":
    unittest.main()
