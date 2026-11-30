#!/usr/bin/env python3
"""Regression tests for the supervisor; no GPU, GPUI or Cargo required."""
import contextlib
import importlib.util
import io
from pathlib import Path
import sys
import unittest

spec = importlib.util.spec_from_file_location(
    "supervisor", Path(__file__).with_name("gpui-supervisor.py")
)
supervisor = importlib.util.module_from_spec(spec)
spec.loader.exec_module(supervisor)


class SupervisorTests(unittest.TestCase):
    def run_child(self, code, timeout=5):
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return supervisor.run_supervised_command(
                [sys.executable, "-u", "-c", code], timeout, "HARNESS_PASS name=example"
            )

    def test_drains_both_pipes_and_preserves_marker(self):
        code = (
            "import sys; "
            "print('x' * 200000); print('y' * 200000, file=sys.stderr); "
            "print('HARNESS_PASS name=example', file=sys.stderr)"
        )
        exit_code, timed_out, _, marker, passed = self.run_child(code)
        self.assertEqual(exit_code, 0)
        self.assertFalse(timed_out)
        self.assertTrue(passed)
        self.assertEqual(marker, "HARNESS_PASS name=example")

    def test_timeout_keeps_last_progress(self):
        code = "import time; print('CASE_START hanging', flush=True); time.sleep(60)"
        _, timed_out, elapsed, marker, passed = self.run_child(code, timeout=1)
        self.assertTrue(timed_out)
        self.assertFalse(passed)
        self.assertEqual(marker, "CASE_START hanging")
        self.assertLess(elapsed, 15)

    def test_nonzero_exit_is_retained(self):
        exit_code, timed_out, _, _, passed = self.run_child("raise SystemExit(7)")
        self.assertEqual(exit_code, 7)
        self.assertFalse(timed_out)
        self.assertFalse(passed)


if __name__ == "__main__":
    unittest.main()
