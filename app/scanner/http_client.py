import time
from datetime import datetime, timezone

import httpx

from app.core.config import settings
from app.scanner.header_analyzers import analyze_security_headers
from app.scanner.scoring import score_findings
from app.scanner.url_validation import resolve_public_addresses, validate_redirect_target, validate_url


def scan_target(raw_url: str, *, follow_redirects: bool = True) -> dict:
    requested_url = validate_url(raw_url)
    resolve_public_addresses(requested_url)

    timer_start = time.perf_counter()
    current_url = requested_url
    redirects_followed = 0
    final_status_code = 0
    final_url = requested_url
    raw_headers: dict[str, str] = {}

    with httpx.Client(
        follow_redirects=False,
        trust_env=False,
        timeout=settings.request_timeout_seconds,
        headers={"User-Agent": "ShaifSec/1.0"},
    ) as client:
        while True:
            response = client.get(current_url, timeout=settings.request_timeout_seconds)
            final_url = str(response.url)
            final_status_code = response.status_code
            raw_headers = {k: v for k, v in response.headers.items()}

            content_length = response.headers.get("Content-Length")
            if content_length is not None:
                try:
                    if int(content_length) > settings.max_response_bytes:
                        raise ValueError("The target response exceeded the configured size limit.")
                except ValueError as exc:
                    raise ValueError("The target response headers were malformed.") from exc

            if response.is_redirect and follow_redirects:
                if redirects_followed >= settings.max_redirects:
                    raise ValueError("The scan reached the redirect limit before a safe destination was reached.")
                location = response.headers.get("Location")
                if not location:
                    break
                current_url = validate_redirect_target(current_url, location)
                redirects_followed += 1
                continue

            break

    response_time_ms = int((time.perf_counter() - timer_start) * 1000)
    scheme = final_url.split(":", 1)[0].lower()
    findings = analyze_security_headers(raw_headers, scheme=scheme)
    score = score_findings(findings)
    scanned_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    return {
        "scan_id": "",
        "requested_url": requested_url,
        "final_url": final_url,
        "status_code": final_status_code,
        "response_time_ms": response_time_ms,
        "score": score["score"],
        "grade": score["grade"],
        "findings": findings,
        "raw_headers": raw_headers,
        "scanned_at": scanned_at,
        "redirected": redirects_followed > 0 or final_url != requested_url,
    }
