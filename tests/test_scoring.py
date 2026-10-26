from app.models.schemas import Finding
from app.scanner.scoring import score_findings


def _make_finding(header: str, status: str) -> Finding:
    return Finding(
        header=header,
        status=status,
        severity="informational",
        message="test",
        recommendation="test",
        example="example",
    )


def test_score_findings_all_present() -> None:
    findings = [
        _make_finding(header, "present")
        for header in [
            "Strict-Transport-Security",
            "Content-Security-Policy",
            "X-Content-Type-Options",
            "X-Frame-Options",
            "Referrer-Policy",
            "Permissions-Policy",
            "Cross-Origin-Opener-Policy",
            "Cross-Origin-Resource-Policy",
            "Cross-Origin-Embedder-Policy",
        ]
    ]
    result = score_findings(findings)
    assert result["score"] == 100
    assert result["grade"] == "A+"


def test_score_findings_missing_headers() -> None:
    findings = [
        _make_finding(header, "missing")
        for header in [
            "Strict-Transport-Security",
            "Content-Security-Policy",
            "X-Content-Type-Options",
            "X-Frame-Options",
            "Referrer-Policy",
            "Permissions-Policy",
            "Cross-Origin-Opener-Policy",
            "Cross-Origin-Resource-Policy",
            "Cross-Origin-Embedder-Policy",
        ]
    ]
    result = score_findings(findings)
    assert result["score"] == 0
    assert result["grade"] == "F"
