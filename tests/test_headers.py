from app.scanner.header_analyzers import analyze_security_headers


def test_analyzer_flags_weak_and_missing_policy_values() -> None:
    headers = {
        "strict-transport-security": "max-age=60",
        "content-security-policy": "default-src 'self'; script-src 'self' 'unsafe-inline'; object-src 'none'",
        "x-content-type-options": "nosniff",
        "x-frame-options": "SAMEORIGIN",
        "referrer-policy": "origin",
        "permissions-policy": "geolocation=(self), camera=()",
        "cross-origin-opener-policy": "unsafe-none",
        "cross-origin-resource-policy": "same-origin",
        "cross-origin-embedder-policy": "require-corp",
    }

    findings = analyze_security_headers(headers, scheme="https")
    findings_map = {item.header: item for item in findings}

    assert findings_map["Strict-Transport-Security"].status == "misconfigured"
    assert findings_map["Content-Security-Policy"].status == "misconfigured"
    assert findings_map["X-Frame-Options"].status == "present"
    assert findings_map["Referrer-Policy"].status == "misconfigured"
    assert findings_map["Cross-Origin-Opener-Policy"].status == "misconfigured"
