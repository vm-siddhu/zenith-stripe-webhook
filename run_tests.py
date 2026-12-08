"""Reproducible end-to-end test runner for the Zenith SaaS webhook listener.

Starts logger.py (port 8001) and webhook.py (port 8000) with a generated local
signing secret (never written to disk), verifies /health endpoints, executes all
nine cases from TEST_CASES.txt via send_fixture.py, and runs additional
security/contract edge checks (multi-v1 header, malformed Stripe-Signature,
404 route, oversized payload, bool amount_total, uppercase currency).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent
FIXTURES = ROOT / "fixtures"
LOG_FILE = ROOT / "received.jsonl"
WEBHOOK_URL = "http://127.0.0.1:8000/webhook"
WEBHOOK_HEALTH = "http://127.0.0.1:8000/health"
LOGGER_ENDPOINT = "http://127.0.0.1:8001/internal/payment-log"
LOGGER_HEALTH = "http://127.0.0.1:8001/health"


def count_log_lines() -> int:
    """Return the current number of lines in received.jsonl."""
    if not LOG_FILE.exists():
        return 0
    text = LOG_FILE.read_text(encoding="utf-8")
    if not text:
        return 0
    return len(text.splitlines())


def wait_for_health(url: str, timeout: float = 5.0) -> tuple[int, str]:
    """Poll a /health endpoint until HTTP 200 is returned or timeout expires."""
    deadline = time.time() + timeout
    last_err: Exception | None = None
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=1.0) as resp:
                return resp.status, resp.read().decode("utf-8")
        except Exception as exc:
            last_err = exc
            time.sleep(0.1)
    raise RuntimeError(f"Health check failed for {url}: {last_err}")


def wait_for_port_closed(url: str, timeout: float = 5.0) -> None:
    """Wait until a server stops accepting connections."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            urllib.request.urlopen(url, timeout=0.5).close()
            time.sleep(0.1)
        except Exception:
            return
    raise RuntimeError(f"Server at {url} did not stop within {timeout}s")


def start_process(script: str, env: dict[str, str]) -> subprocess.Popen[str]:
    """Start a Python server script in ROOT with stdout/stderr piped."""
    return subprocess.Popen(
        [sys.executable, str(ROOT / script)],
        cwd=str(ROOT),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )


def stop_process(proc: subprocess.Popen[str] | None) -> None:
    """Gracefully terminate a subprocess if still running."""
    if proc is None or proc.poll() is not None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=3)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=3)


def run_send_fixture(fixture_name: str, mode: str, env: dict[str, str]) -> tuple[str, int, str]:
    """Execute send_fixture.py and parse (command, status_code, body)."""
    cmd = [
        sys.executable,
        "send_fixture.py",
        f"fixtures/{fixture_name}",
        "--mode",
        mode,
    ]
    display_cmd = f"python send_fixture.py fixtures/{fixture_name} --mode {mode}"
    proc = subprocess.run(
        cmd,
        cwd=str(ROOT),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    output = (proc.stdout or "").strip()
    if proc.returncode != 0 or not output:
        raise RuntimeError(
            f"send_fixture.py failed (rc={proc.returncode}): stdout={proc.stdout!r} stderr={proc.stderr!r}"
        )
    parts = output.split(" ", 1)
    status = int(parts[0])
    body = parts[1] if len(parts) > 1 else ""
    return display_cmd, status, body


def send_raw_request(
    url: str,
    raw_body: bytes,
    headers: dict[str, str],
    method: str = "POST",
) -> tuple[int, str]:
    """Send a raw HTTP request and return (status_code, response_body)."""
    req = urllib.request.Request(url, data=raw_body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, resp.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8")


def sign_payload(raw_body: bytes, secret: str, ts: int | None = None) -> tuple[int, str]:
    """Compute a Stripe-compatible v1 HMAC-SHA256 hex digest."""
    t = int(time.time()) if ts is None else ts
    signed = f"{t}.".encode("utf-8") + raw_body
    mac = hmac.new(secret.encode("utf-8"), signed, hashlib.sha256).hexdigest()
    return t, mac


def main() -> int:
    if LOG_FILE.exists():
        LOG_FILE.unlink()

    secret = os.environ.get("STRIPE_WEBHOOK_SECRET") or secrets.token_hex(32)
    env = os.environ.copy()
    env["STRIPE_WEBHOOK_SECRET"] = secret
    env["LOG_ENDPOINT"] = LOGGER_ENDPOINT

    logger_proc: subprocess.Popen[str] | None = None
    webhook_proc: subprocess.Popen[str] | None = None
    failures: list[str] = []

    try:
        logger_proc = start_process("logger.py", env)
        webhook_proc = start_process("webhook.py", env)

        lh_status, lh_body = wait_for_health(LOGGER_HEALTH)
        wh_status, wh_body = wait_for_health(WEBHOOK_HEALTH)
        print(f"Health logger (8001): {lh_status} {lh_body}")
        print(f"Health webhook (8000): {wh_status} {wh_body}")
        print()

        cases = [
            ("01", "checkout_completed.json", "valid", {200}, 1),
            ("02", "checkout_completed.json", "invalid", {400}, 0),
            ("03", "checkout_completed.json", "stale", {400}, 0),
            ("04", "checkout_completed.json", "missing", {400}, 0),
            ("05", "malformed.json", "valid", {400}, 0),
            ("06", "ignored_event.json", "valid", {200}, 0),
            ("07", "checkout_unpaid.json", "valid", {200}, 0),
            ("08", "checkout_completed.json", "valid", {502, 503}, 0),
            ("09", "checkout_missing_amount.json", "valid", {400}, 0),
        ]

        print("=== Nine Contract Test Cases ===")
        for case_id, fixture, mode, expected_statuses, expected_delta in cases:
            if case_id == "08":
                stop_process(logger_proc)
                wait_for_port_closed(LOGGER_HEALTH)

            before = count_log_lines()
            cmd_str, status, body = run_send_fixture(fixture, mode, env)
            after = count_log_lines()
            delta = after - before

            if case_id == "08":
                logger_proc = start_process("logger.py", env)
                rh_status, rh_body = wait_for_health(LOGGER_HEALTH)
                print(f"  [Case 08 logger restarted: {rh_status} {rh_body}]")

            ok = status in expected_statuses and delta == expected_delta
            verdict = "PASS" if ok else "FAIL"
            if not ok:
                failures.append(
                    f"Case {case_id}: expected status in {sorted(expected_statuses)} & delta={expected_delta}, "
                    f"got status={status} & delta={delta}"
                )
            print(
                f"Case {case_id} [{verdict}]: cmd=`{cmd_str}` | "
                f"status={status} body={body} | log_before={before} log_after={after} delta={delta}"
            )

        # Verify Case 01 line in received.jsonl has exact 7 contract fields.
        log_lines = LOG_FILE.read_text(encoding="utf-8").splitlines()
        if len(log_lines) != 1:
            failures.append(f"Expected 1 line in received.jsonl after 9 cases, found {len(log_lines)}")
        else:
            mapped = json.loads(log_lines[0])
            expected_keys = {
                "event_id",
                "session_id",
                "amount_total",
                "currency",
                "payment_status",
                "customer_email",
                "plan",
            }
            if set(mapped.keys()) != expected_keys:
                failures.append(f"Mapped keys mismatch: {set(mapped.keys())}")
            print(f"\nCase 01 logged line: {log_lines[0]}")

        print("\n=== Extra Security & Edge Checks ===")
        valid_raw = (FIXTURES / "checkout_completed.json").read_bytes()

        # Extra 1: Two v1 values (one wrong, one right) -> 200 and +1 log line.
        t, valid_mac = sign_payload(valid_raw, secret)
        before = count_log_lines()
        st, bd = send_raw_request(
            WEBHOOK_URL,
            valid_raw,
            {
                "Content-Type": "application/json",
                "Stripe-Signature": f"t={t},v1={'0'*64},v1={valid_mac}",
            },
        )
        after = count_log_lines()
        ok = st == 200 and (after - before) == 1
        if not ok:
            failures.append(f"Extra multi-v1 check failed: status={st} delta={after-before}")
        print(f"Extra multi-v1 [{'PASS' if ok else 'FAIL'}]: status={st} body={bd} delta={after-before}")

        # Extra 2: Malformed Stripe-Signature headers -> 400 and +0 log lines.
        for bad_sig in ["garbage_header", "t=not_an_int,v1=abcd", "t=123456", "t=123,v1=zzzz"]:
            before = count_log_lines()
            st, bd = send_raw_request(
                WEBHOOK_URL,
                valid_raw,
                {"Content-Type": "application/json", "Stripe-Signature": bad_sig},
            )
            after = count_log_lines()
            ok = st == 400 and (after - before) == 0
            if not ok:
                failures.append(f"Extra malformed header ({bad_sig}) failed: status={st} delta={after-before}")
            print(f"Extra malformed sig ({bad_sig}) [{'PASS' if ok else 'FAIL'}]: status={st} body={bd} delta={after-before}")

        # Extra 3: Wrong route -> 404 JSON.
        st, bd = send_raw_request("http://127.0.0.1:8000/wrong", valid_raw, {"Content-Type": "application/json"})
        ok = st == 404
        if not ok:
            failures.append(f"Extra 404 route failed: status={st}")
        print(f"Extra 404 route [{'PASS' if ok else 'FAIL'}]: status={st} body={bd}")

        # Extra 4: Oversized body (> 65536 bytes) -> 400 or 413.
        oversized = b"{" + b" " * 70000 + b"}"
        t_over, mac_over = sign_payload(oversized, secret)
        st, bd = send_raw_request(
            WEBHOOK_URL,
            oversized,
            {"Content-Type": "application/json", "Stripe-Signature": f"t={t_over},v1={mac_over}"},
        )
        ok = st in {400, 413}
        if not ok:
            failures.append(f"Extra oversized body failed: status={st}")
        print(f"Extra oversized body [{'PASS' if ok else 'FAIL'}]: status={st} body={bd}")

        # Extra 5: Bool amount_total & uppercase currency rejected with 400.
        base_event = json.loads(valid_raw.decode("utf-8"))
        bool_event = json.loads(json.dumps(base_event))
        bool_event["data"]["object"]["amount_total"] = True
        bool_raw = json.dumps(bool_event).encode("utf-8")
        t_b, mac_b = sign_payload(bool_raw, secret)
        st, bd = send_raw_request(
            WEBHOOK_URL,
            bool_raw,
            {"Content-Type": "application/json", "Stripe-Signature": f"t={t_b},v1={mac_b}"},
        )
        ok = st == 400
        if not ok:
            failures.append(f"Extra bool amount_total failed: status={st}")
        print(f"Extra bool amount_total [{'PASS' if ok else 'FAIL'}]: status={st} body={bd}")

        upper_event = json.loads(json.dumps(base_event))
        upper_event["data"]["object"]["currency"] = "USD"
        upper_raw = json.dumps(upper_event).encode("utf-8")
        t_u, mac_u = sign_payload(upper_raw, secret)
        st, bd = send_raw_request(
            WEBHOOK_URL,
            upper_raw,
            {"Content-Type": "application/json", "Stripe-Signature": f"t={t_u},v1={mac_u}"},
        )
        ok = st == 400
        if not ok:
            failures.append(f"Extra uppercase currency failed: status={st}")
        print(f"Extra uppercase currency [{'PASS' if ok else 'FAIL'}]: status={st} body={bd}")

        if failures:
            print("\nFAILURES:")
            for f in failures:
                print(f" - {f}")
            return 1

        print("\nALL CHECKS PASSED.")
        return 0
    finally:
        stop_process(webhook_proc)
        stop_process(logger_proc)


if __name__ == "__main__":
    raise SystemExit(main())
