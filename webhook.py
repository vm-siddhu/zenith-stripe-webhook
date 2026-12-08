"""Secure Stripe-compatible webhook listener for Zenith SaaS.

Receives POST /webhook events, verifies Stripe-compatible HMAC-SHA256 signatures
over the raw request bytes before JSON parsing, filters paid checkout
completions, maps the seven contract fields, and forwards them to LOG_ENDPOINT.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

MAX_BODY_BYTES = 65536
SIGNATURE_TOLERANCE_SECONDS = 300
FORWARD_TIMEOUT_SECONDS = 5


class PayloadValidationError(ValueError):
    """Raised when a request payload or paid event violates the contract."""


class ForwardingError(Exception):
    """Raised when forwarding to the internal payment logger fails."""

    def __init__(self, status_code: int, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code


def _parse_stripe_signature(signature_header: str) -> tuple[int, list[str]] | None:
    """Parse a Stripe-Signature header into (timestamp, list_of_v1_hex_digests).

    Returns None if the header is missing, malformed, has an invalid/missing
    timestamp, or contains no v1 signatures.
    """
    if not isinstance(signature_header, str) or not signature_header.strip():
        return None

    timestamp: int | None = None
    v1_signatures: list[str] = []

    for segment in signature_header.split(","):
        part = segment.strip()
        if not part or "=" not in part:
            return None
        key, value = part.split("=", 1)
        key = key.strip()
        value = value.strip()
        if not key or not value:
            return None

        if key == "t":
            if timestamp is not None or not value.isdigit():
                return None
            timestamp = int(value)
        elif key == "v1":
            if not all(ch in "0123456789abcdefABCDEF" for ch in value):
                return None
            v1_signatures.append(value.lower())
        # Other Stripe version tags (e.g., v0) are ignored per Stripe spec.

    if timestamp is None or not v1_signatures:
        return None
    return timestamp, v1_signatures


def verify_signature(
    raw_body: bytes,
    signature_header: str | None,
    secret: str | bytes,
    *,
    now: float | None = None,
) -> bool:
    """Verify a Stripe-compatible signature on raw request bytes.

    Checks header syntax, timestamp tolerance (<= 300 s), and constant-time
    HMAC-SHA256 equality against any provided v1 signature. Never raises.
    """
    try:
        if not isinstance(raw_body, (bytes, bytearray)) or not signature_header:
            return False

        parsed = _parse_stripe_signature(signature_header)
        if parsed is None:
            return False
        timestamp, v1_signatures = parsed

        current_time = time.time() if now is None else now
        if abs(current_time - timestamp) > SIGNATURE_TOLERANCE_SECONDS:
            return False

        secret_bytes = secret.encode("utf-8") if isinstance(secret, str) else secret
        if not secret_bytes:
            return False

        signed_payload = f"{timestamp}.".encode("utf-8") + bytes(raw_body)
        expected_sig = hmac.new(secret_bytes, signed_payload, hashlib.sha256).hexdigest()

        return any(hmac.compare_digest(expected_sig, candidate) for candidate in v1_signatures)
    except Exception:
        return False


def _require_nonempty_str(value: Any, field_name: str) -> str:
    """Return value if it is a non-empty string, else raise PayloadValidationError."""
    if not isinstance(value, str) or not value.strip():
        raise PayloadValidationError(f"missing or invalid {field_name}")
    return value


def _require_nonnegative_int(value: Any, field_name: str) -> int:
    """Return value if it is an exact non-negative int (rejecting bool), else raise."""
    if type(value) is not int or value < 0:
        raise PayloadValidationError(f"missing or invalid {field_name}")
    return value


def _require_lowercase_currency(value: Any) -> str:
    """Return value if it is a lowercase 3-letter currency code, else raise."""
    if (
        not isinstance(value, str)
        or len(value) != 3
        or not value.isalpha()
        or value != value.lower()
    ):
        raise PayloadValidationError("missing or invalid currency")
    return value


def map_payment(event: Any) -> dict[str, Any] | None:
    """Filter paid checkout completions and map the seven contract fields.

    Returns:
        A dict with exactly the seven contracted fields for a paid
        ``checkout.session.completed`` event, or ``None`` if the event should be
        acknowledged with 200 without forwarding (non-matching type or unpaid).

    Raises:
        PayloadValidationError: If the event structure is invalid or a paid
            completion is missing required fields or has wrong field types.
    """
    if not isinstance(event, dict):
        raise PayloadValidationError("event must be a JSON object")

    if event.get("type") != "checkout.session.completed":
        return None

    data = event.get("data")
    if not isinstance(data, dict):
        raise PayloadValidationError("missing event data object")

    session = data.get("object")
    if not isinstance(session, dict):
        raise PayloadValidationError("missing checkout session object")

    if session.get("payment_status") != "paid":
        return None

    customer_details = session.get("customer_details")
    if not isinstance(customer_details, dict):
        raise PayloadValidationError("missing customer_details")

    metadata = session.get("metadata")
    if not isinstance(metadata, dict):
        raise PayloadValidationError("missing metadata")

    return {
        "event_id": _require_nonempty_str(event.get("id"), "event_id"),
        "session_id": _require_nonempty_str(session.get("id"), "session_id"),
        "amount_total": _require_nonnegative_int(session.get("amount_total"), "amount_total"),
        "currency": _require_lowercase_currency(session.get("currency")),
        "payment_status": "paid",
        "customer_email": _require_nonempty_str(customer_details.get("email"), "customer_email"),
        "plan": _require_nonempty_str(metadata.get("plan"), "plan"),
    }


def forward_payment(payload: dict[str, Any], url: str) -> dict[str, Any]:
    """POST the mapped seven-field JSON payload to LOG_ENDPOINT.

    Raises:
        ForwardingError: With status 503 if the logger is unreachable or times
            out, or 502 if the logger returns a non-200 HTTP response.
    """
    encoded = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=encoded,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=FORWARD_TIMEOUT_SECONDS) as resp:
            if resp.status != 200:
                raise ForwardingError(502, "upstream logger returned non-200 status")
            body = resp.read().decode("utf-8", errors="replace")
            try:
                return json.loads(body) if body else {"accepted": True}
            except json.JSONDecodeError:
                return {"accepted": True}
    except urllib.error.HTTPError as exc:
        raise ForwardingError(502, f"upstream logger error: HTTP {exc.code}") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise ForwardingError(503, "upstream logger unreachable") from exc


class Handler(BaseHTTPRequestHandler):
    """HTTP request handler for health checks and Stripe-compatible webhooks."""

    def reply(self, status: int, data: dict[str, Any]) -> None:
        """Send a JSON HTTP response with Content-Type and Content-Length."""
        body = json.dumps(data).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_bounded_body(self) -> tuple[bytes | None, tuple[int, str] | None]:
        """Read raw request body bounded by MAX_BODY_BYTES using Content-Length."""
        raw_len = self.headers.get("Content-Length")
        if raw_len is None:
            return None, (400, "missing Content-Length header")
        try:
            content_length = int(raw_len.strip())
        except ValueError:
            return None, (400, "invalid Content-Length header")

        if content_length <= 0:
            return None, (400, "invalid Content-Length value")
        if content_length > MAX_BODY_BYTES:
            return None, (413, "request body exceeds maximum allowed size")

        raw_body = self.rfile.read(content_length)
        if len(raw_body) != content_length:
            return None, (400, "incomplete request body")
        return raw_body, None

    def do_GET(self) -> None:
        """Serve /health readiness probe; return 404 JSON for other paths."""
        if self.path == "/health":
            self.reply(200, {"status": "ok"})
        else:
            self.reply(404, {"error": "not found"})

    def do_POST(self) -> None:
        """Authenticate, parse, filter, map, and forward Stripe webhook events."""
        try:
            # 1. Serve only POST /webhook.
            if self.path != "/webhook":
                self.reply(404, {"error": "not found"})
                return

            # 2. Read bounded raw bytes using Content-Length.
            raw_body, read_err = self._read_bounded_body()
            if read_err is not None or raw_body is None:
                status, message = read_err or (400, "invalid request body")
                self.reply(status, {"error": message})
                return

            # 3. Verify signature on raw bytes BEFORE any JSON parsing.
            secret = os.environ.get("STRIPE_WEBHOOK_SECRET", "")
            sig_header = self.headers.get("Stripe-Signature")
            if not verify_signature(raw_body, sig_header, secret):
                self.reply(400, {"error": "invalid webhook signature"})
                return

            # 4. Parse JSON only after signature verification succeeds.
            try:
                event = json.loads(raw_body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                self.reply(400, {"error": "malformed json payload"})
                return

            # 5 & 6. Filter non-paid/other events (200) or map 7 contract fields (400 on invalid).
            try:
                mapped = map_payment(event)
            except PayloadValidationError:
                self.reply(400, {"error": "invalid payment event payload"})
                return

            if mapped is None:
                self.reply(200, {"status": "ignored"})
                return

            # 7. Forward mapped payload to LOG_ENDPOINT.
            log_endpoint = os.environ.get("LOG_ENDPOINT", "")
            if not log_endpoint:
                self.reply(500, {"error": "internal server error"})
                return

            try:
                forward_payment(mapped, log_endpoint)
            except ForwardingError as exc:
                self.reply(exc.status_code, {"error": "payment forwarding failed"})
                return

            self.reply(200, {"status": "forwarded", "event_id": mapped["event_id"]})
        except Exception:
            # 8. Generic 500 without stack traces, raw bodies, or secrets.
            self.reply(500, {"error": "internal server error"})


if __name__ == "__main__":
    if not os.environ.get("STRIPE_WEBHOOK_SECRET") or not os.environ.get("LOG_ENDPOINT"):
        raise SystemExit("Set STRIPE_WEBHOOK_SECRET and LOG_ENDPOINT before startup")
    ThreadingHTTPServer(("127.0.0.1", int(os.getenv("WEBHOOK_PORT", "8000"))), Handler).serve_forever()
