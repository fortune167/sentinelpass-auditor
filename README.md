# SentinelPass — Password Security & Breach Auditor

A small FastAPI application for password strength and pattern analysis, HIBP Pwned Passwords range checks, and secure password/passphrase generation. The dashboard uses server-rendered Jinja2 and Tailwind CSS from its CDN; its interactions use browser-native JavaScript only.

## Requirements and setup

Python 3.10 or newer is recommended.

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload
```

Open <http://127.0.0.1:8000>. Interactive API documentation is available at `/docs`.

## Architecture

- `app/main.py` wires the dashboard and typed API routes.
- `app/models.py` defines strict Pydantic v2 input and output models.
- `app/security.py` contains entropy estimates, pattern checks, recommendations, the HIBP adapter, and cryptographically secure generators.
- `templates/index.html` is the responsive dark dashboard.
- `tests/test_security.py` covers the analysis and routes.

`POST /api/audit` accepts a password up to 128 characters. Strength and crack-time values are heuristic estimates. Entropy is capped by the observed character set to avoid claiming more than the input supports; predictable patterns and breached results reduce the displayed score. Offline estimates assume 100 billion guesses per second; online estimates assume 100 guesses per second. Real attacker rates vary widely.

`GET /api/generate?kind=passphrase&words=4` returns a generated passphrase. `kind=password` returns a mixed-character random password; `length` accepts 12 through 128.

## HIBP privacy model

The application computes SHA-1 of the entered password on the server. It sends only the first five hexadecimal characters of that hash to the HIBP Pwned Passwords range endpoint. HIBP returns many hash suffixes, which SentinelPass compares locally. The password and full hash are never sent to HIBP. SHA-1 here is used solely because it is the protocol HIBP specifies; it is not used to store or secure passwords. SentinelPass does not persist or log submitted passwords. The dashboard sends the typed value to this app's `/api/audit` endpoint, so deploy behind HTTPS and review infrastructure-level request logging before handling real credentials.

The HIBP call is bounded by a short timeout. If it fails, the API reports `breach_status: "unavailable"` and does not represent that as a clean result.

## Sample API usage

```bash
curl -X POST http://127.0.0.1:8000/api/audit \
  -H 'Content-Type: application/json' \
  -d '{"password":"correct horse battery staple"}'

curl 'http://127.0.0.1:8000/api/generate?kind=password&length=24'
curl 'http://127.0.0.1:8000/api/generate?kind=passphrase&words=5'
```

Run the test suite with `pytest`.
