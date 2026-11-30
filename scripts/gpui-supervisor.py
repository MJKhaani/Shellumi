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
import threading

def find_test_binary(test_name: str, features: str | None) -> str:
    """Compiles the test with --no-run and extracts the exact binary path from Cargo's JSON output."""
    cmd = [
        "cargo", "test", "--locked", "-p", "shellumi-app",
        "--test", test_name, "--no-run", "--message-format=json"
    ]
    if features:
        cmd.extend(["--features", features])
    eprint(f"[supervisor] Compiling test binary '{test_name}'...")
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True)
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
    p.wait()
    if p.returncode != 0:
        eprint(f"[supervisor] Compilation failed with code {p.returncode}")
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
            os.killpg(p.pid, signal.SIGKILL)
    except Exception as e:
        eprint(f"[supervisor] Error killing process group: {e}")
        try:
            p.kill()
        except Exception:
            pass

def run_supervised_command(cmd, timeout, pass_marker):
    """Stream both pipes while enforcing a deadline and retaining only progress state."""
    started = time.monotonic()
    kwargs = {"start_new_session": True} if sys.platform != "win32" else {}
    p = subprocess.Popen(
        cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True, errors="replace", bufsize=1, **kwargs
    )
    state = {"last_marker": "NONE", "has_pass": False}
    lock = threading.Lock()

    def drain(pipe, destination):
        with pipe:
            for line in pipe:
                print(line, end="", file=destination, flush=True)
                with lock:
                    if pass_marker in line:
                        state["has_pass"] = True
                    if line.startswith(("CASE_", "ASSERTIONS_", "CLEANUP_", "QUIT_", "EVENT_LOOP_", "HARNESS_")):
                        state["last_marker"] = line.strip()

    readers = [
        threading.Thread(target=drain, args=(p.stdout, sys.stdout), daemon=True),
        threading.Thread(target=drain, args=(p.stderr, sys.stderr), daemon=True),
    ]
    for reader in readers:
        reader.start()
    timed_out = False
    try:
        p.wait(timeout=max(0.0, timeout - (time.monotonic() - started)))
    except subprocess.TimeoutExpired:
        timed_out = True
        eprint(f"[supervisor] DEADLINE EXCEEDED ({timeout}s). Terminating process group {p.pid}...")
        kill_process_tree(p)
        try:
            p.wait(timeout=5)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait(timeout=5)

    # A descendant retaining a pipe must not hold the supervisor indefinitely.
    for reader in readers:
        reader.join(timeout=2)
    if any(reader.is_alive() for reader in readers):
        kill_process_tree(p)
        eprint("[supervisor] FAILURE: output pipes remained open after process exit")
        timed_out = True

    with lock:
        return p.returncode, timed_out, time.monotonic() - started, state["last_marker"], state["has_pass"]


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

    pass_marker = f"HARNESS_PASS name={args.test}"
    returncode, timed_out, duration, last_marker, has_pass = run_supervised_command(
        cmd, args.timeout, pass_marker
    )
    eprint(f"[supervisor] Execution completed in {duration:.2f}s, exit code: {returncode}, last marker: {last_marker}")

    if args.expect_timeout:
        if timed_out:
            eprint(f"[supervisor] EXPECTED TIMEOUT DETECTED: test timed out as expected after {duration:.2f}s")
            sys.exit(0)
        else:
            eprint(f"[supervisor] FAILED: expected test to timeout, but it exited with code {returncode}")
            sys.exit(1)

    if timed_out:
        eprint(f"[supervisor] FAILURE: Test '{args.test}' hung and exceeded execution deadline of {args.timeout}s. Last progress marker: {last_marker}")
        sys.exit(124) # Standard timeout exit code

    if args.expect_fail:
        if returncode != 0:
            eprint(f"[supervisor] EXPECTED FAILURE DETECTED: test failed with code {returncode}")
            sys.exit(0)
        else:
            eprint(f"[supervisor] FAILED: expected test to fail, but it exited with code 0")
            sys.exit(1)

    # Normal success path
    if returncode != 0:
        eprint(f"[supervisor] FAILURE: Test '{args.test}' exited with code {returncode}")
        sys.exit(returncode)

    if not has_pass:
        eprint(f"[supervisor] FAILURE: Test exited 0 but missing mandatory pass marker '{pass_marker}'")
        sys.exit(1)

    eprint(f"[supervisor] SUCCESS: '{args.test}' passed in {args.mode} mode ({duration:.2f}s)")
    sys.exit(0)

if __name__ == "__main__":
    main()
