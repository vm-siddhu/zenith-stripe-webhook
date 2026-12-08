# Zenith SaaS — Stripe-Compatible Webhook Listener

Secure Python 3.10+ (standard library only) Stripe-compatible webhook listener that authenticates raw request bytes via HMAC-SHA256, filters paid `checkout.session.completed` events, maps seven contracted payment fields, and forwards them to the internal payment logging service.

## Repository Contents

- `webhook.py` — Webhook HTTP server (`127.0.0.1:8000`) implementing `GET /health` and `POST /webhook`.
- `logger.py` — Supplied internal payment logger (`127.0.0.1:8001`) implementing `GET /health` and `POST /internal/payment-log`.
- `send_fixture.py` — Supplied local signed event sender for testing modes (`valid`, `invalid`, `stale`, `missing`).
- `fixtures/` — Test payloads (`checkout_completed.json`, `checkout_unpaid.json`, `ignored_event.json`, `malformed.json`, and `checkout_missing_amount.json` for test case 09).
- `run_tests.py` — Automated test runner reproducing all nine contract test cases plus extra signature/contract checks.
- `.env.example` — Safe environment variable template with placeholders only.
- `.gitignore` — Excludes `.env`, `received.jsonl`, `__pycache__/`, `*.pyc`, and `.venv/`.

## Environment Variables

| Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `STRIPE_WEBHOOK_SECRET` | Yes | — | Local HMAC-SHA256 signing secret (generate randomly; never commit). |
| `LOG_ENDPOINT` | Yes (`webhook.py`) | — | Internal logger URL: `http://127.0.0.1:8001/internal/payment-log`. |
| `WEBHOOK_PORT` | No | `8000` | Port for `webhook.py`. |
| `LOGGER_PORT` | No | `8001` | Port for `logger.py`. |

## Setup & Running Locally

Generate one random local signing secret and export the **same value** in every terminal session:

```bash
python -c "import secrets; print(secrets.token_hex(32))"
```

### Bash (Linux / macOS / Git Bash)

Terminal 1 (Logger):
```bash
python logger.py
```

Terminal 2 (Webhook):
```bash
export STRIPE_WEBHOOK_SECRET="<paste-generated-secret>"
export LOG_ENDPOINT="http://127.0.0.1:8001/internal/payment-log"
python webhook.py
```

Terminal 3 (Health check & fixture sender):
```bash
export STRIPE_WEBHOOK_SECRET="<paste-same-generated-secret>"
curl -s http://127.0.0.1:8001/health
curl -s http://127.0.0.1:8000/health
python send_fixture.py fixtures/checkout_completed.json --mode valid
```

### PowerShell (Windows)

Terminal 1 (Logger):
```powershell
python logger.py
```

Terminal 2 (Webhook):
```powershell
$env:STRIPE_WEBHOOK_SECRET = "<paste-generated-secret>"
$env:LOG_ENDPOINT = "http://127.0.0.1:8001/internal/payment-log"
python webhook.py
```

Terminal 3 (Health check & fixture sender):
```powershell
$env:STRIPE_WEBHOOK_SECRET = "<paste-same-generated-secret>"
Invoke-RestMethod http://127.0.0.1:8001/health
Invoke-RestMethod http://127.0.0.1:8000/health
python send_fixture.py fixtures/checkout_completed.json --mode valid
```

## Running the Automated Test Suite

`run_tests.py` starts `logger.py` and `webhook.py` with an ephemeral random secret in memory, verifies both `/health` endpoints, runs all nine test cases (including stopping and restarting `logger.py` for case 08), and executes extra edge checks:

```bash
python run_tests.py
```

## Security Notes

- Never commit `.env`, `received.jsonl`, or real Stripe/customer/payment data.
- Signature verification runs on raw request bytes before JSON parsing, enforces a 300-second timestamp tolerance, and compares digests using `hmac.compare_digest`.
- Raw request bodies, signing secrets, and signature headers are never written to logs or HTTP responses.
