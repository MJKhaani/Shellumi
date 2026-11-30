#!/usr/bin/env python3
"""
GPUI Test Harness Supervisor for Shellumi.

Enforces execution deadlines strictly AFTER compilation, manages process groups,
verifies normal shutdown via diagnostic markers (HARNESS_PASS), and prevents
orphaned processes on timeout.
"""

import argparse
import json
import os
import signal
import subprocess
import sys
import time

def find_test_binary(test_name: str, features: str | None) -> str:
    """Compiles the test with --no-run and extracts the exact binary path from Cargo's JSON output."""
    cmd = [
        "cargo", "test", "--locked", "-p", "shellumi-app",
        "--test", test_name, "--no-run", "--message-format=json"
    ]
    if features:
        cmd.extend(["--features", features])
    eprint(f"[supervisor] Compiling test binary '{test_name}'...")
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    executable = None
    for line in p.stdout:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
            if msg.get("reason") == "compiler-artifact":
                target = msg.get("target", {})
                if target.get("name") == test_name and "test" in target.get("kind", []):
                    executable = msg.get("executable")
        except json.JSONDecodeError:
            pass
    _, stderr = p.communicate()
    if p.returncode != 0:
        eprint(f"[supervisor] Compilation failed with code {p.returncode}:\n{stderr}")
        sys.exit(p.returncode)
    if not executable or not os.path.exists(executable):
        eprint(f"[supervisor] Could not locate compiled executable for test '{test_name}'")
        sys.exit(1)
    eprint(f"[supervisor] Located executable: {executable}")
    return executable

def eprint(*args, **kwargs):
    print(*args, file=sys.stderr, flush=True, **kwargs)

def kill_process_tree(p: subprocess.Popen):
    """Kills the process and its descendants."""
    try:
        if sys.platform == "win32":
            subprocess.run(["taskkill", "/F", "/T", "/PID", str(p.pid)], capture_output=True)
        else:
            pgid = os.getpgid(p.pid)
            os.killpg(pgid, signal.SIGKILL)
    except Exception as e:
        eprint(f"[supervisor] Error killing process group: {e}")
        try:
            p.kill()
        except Exception:
            pass

def main():
    parser = argparse.ArgumentParser(description="Shellumi GPUI Test Supervisor")
    parser.add_argument("--test", required=True, help="Name of the test target (e.g. gpui_onboarding_harness)")
    parser.add_argument("--mode", default="headless", choices=["headless", "graphical"], help="Harness mode")
    parser.add_argument("--timeout", type=int, default=60, help="Wall-clock deadline in seconds after compilation")
    parser.add_argument("--expect-timeout", action="store_true", help="Expect the harness to hang and timeout (negative test)")
    parser.add_argument("--expect-fail", action="store_true", help="Expect the harness to fail with nonzero exit code (negative test)")
    parser.add_argument("--extra-arg", action="append", default=[], help="Extra arguments to pass to the test executable")
    parser.add_argument("--features", help="Cargo features required by the test target")
    args = parser.parse_args()

    binary = find_test_binary(args.test, args.features)

    cmd = [binary, f"--mode={args.mode}"] + args.extra_arg
    eprint(f"[supervisor] Launching: {' '.join(cmd)}")
    eprint(f"[supervisor] Wall-clock execution deadline: {args.timeout}s")

    t0 = time.time()
    kwargs = {}
    if sys.platform != "win32":
        kwargs["start_new_session"] = True

    p = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        **kwargs
    )

    timed_out = False
    stdout_lines = []
    stderr_lines = []
    last_marker = "NONE"

    try:
        # Wait with timeout
        out, err = p.communicate(timeout=args.timeout)
        duration = time.time() - t0
        stdout_lines = out.splitlines()
        stderr_lines = err.splitlines()
    except subprocess.TimeoutExpired:
        timed_out = True
        duration = time.time() - t0
        eprint(f"[supervisor] DEADLINE EXCEEDED ({args.timeout}s). Terminating process group {p.pid}...")
        kill_process_tree(p)
        out, err = p.communicate()
        stdout_lines = out.splitlines() if out else []
        stderr_lines = err.splitlines() if err else []

    # Stream collected logs to stdout/stderr
    for line in stdout_lines:
        print(line, flush=True)
    for line in stderr_lines:
        eprint(line)
        if line.startswith(("CASE_", "ASSERTIONS_", "CLEANUP_", "QUIT_", "EVENT_LOOP_", "HARNESS_")):
            last_marker = line.strip()

    eprint(f"[supervisor] Execution completed in {duration:.2f}s, exit code: {p.returncode}, last marker: {last_marker}")

    if args.expect_timeout:
        if timed_out:
            eprint(f"[supervisor] EXPECTED TIMEOUT DETECTED: test timed out as expected after {duration:.2f}s")
            sys.exit(0)
        else:
            eprint(f"[supervisor] FAILED: expected test to timeout, but it exited with code {p.returncode}")
            sys.exit(1)

    if timed_out:
        eprint(f"[supervisor] FAILURE: Test '{args.test}' hung and exceeded execution deadline of {args.timeout}s. Last progress marker: {last_marker}")
        sys.exit(124) # Standard timeout exit code

    if args.expect_fail:
        if p.returncode != 0:
            eprint(f"[supervisor] EXPECTED FAILURE DETECTED: test failed with code {p.returncode}")
            sys.exit(0)
        else:
            eprint(f"[supervisor] FAILED: expected test to fail, but it exited with code 0")
            sys.exit(1)

    # Normal success path
    if p.returncode != 0:
        eprint(f"[supervisor] FAILURE: Test '{args.test}' exited with code {p.returncode}")
        sys.exit(p.returncode)

    pass_marker = f"HARNESS_PASS name={args.test}"
    has_pass = any(pass_marker in line for line in stderr_lines) or any(pass_marker in line for line in stdout_lines)

    if not has_pass:
        eprint(f"[supervisor] FAILURE: Test exited 0 but missing mandatory pass marker '{pass_marker}'")
        sys.exit(1)

    eprint(f"[supervisor] SUCCESS: '{args.test}' passed in {args.mode} mode ({duration:.2f}s)")
    sys.exit(0)

if __name__ == "__main__":
    main()
