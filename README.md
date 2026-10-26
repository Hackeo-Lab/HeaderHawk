# ShaifSec Security Headers Analyzer

ShaifSec is a FastAPI-based security header scanner inspired by the report layout and workflow of public security header analyzers, but built as an original application with a clean Bootstrap UI and modular backend.

## Features

- Domain or URL scanning against protected public destinations only.
- Header analysis for HSTS, CSP, X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Permissions-Policy, COOP, CORP, and COEP.
- Configurable score and grade engine from 0 to 100.
- Structured API responses with validation and descriptive errors.
- SSRF protections for local, private, link-local, multicast, loopback, and reserved destinations.
- Redirect validation and public-IP resolution checks.
- Frontend rendering with safe string escaping and copy-to-clipboard support.

## Project structure

```text
shaifsec-headers/
├── app/
│   ├── api/
│   │   └── routes.py
│   ├── core/
│   │   ├── config.py
│   │   └── __init__.py
│   ├── models/
│   │   └── schemas.py
│   ├── scanner/
│   │   ├── header_analyzers.py
│   │   ├── http_client.py
│   │   ├── scoring.py
│   │   ├── url_validation.py
│   │   └── __init__.py
│   ├── static/
│   │   ├── css/style.css
│   │   └── js/app.js
│   ├── templates/
│   │   └── index.html
│   ├── __init__.py
│   └── main.py
├── tests/
│   ├── test_api.py
│   ├── test_headers.py
│   ├── test_scoring.py
│   └── test_ssrf_protection.py
├── .env.example
├── .gitignore
├── Dockerfile
├── compose.yaml
├── pytest.ini
├── requirements.txt
└── README.md
```

## Installation

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

## Run locally

```bash
source .venv/bin/activate
uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload
```

Then open `http://localhost:8000`.

## Run tests

```bash
source .venv/bin/activate
python -m pytest -q
```

## Docker

```bash
docker build -t shaifsec .
docker run --rm -p 8000:8000 shaifsec
```

or with Docker Compose:

```bash
docker compose up --build
```

## Security notes

- The application limits scans to non-private destinations and resolves DNS before connection.
- Redirects are revalidated before following them.
- The tool intentionally does not execute target content and is designed for authorized testing only.
- This is not a substitute for a full application security assessment.
