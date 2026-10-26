from app.models.schemas import Finding

HEADER_WEIGHTS = {
    "Strict-Transport-Security": 16,
    "Content-Security-Policy": 18,
    "X-Content-Type-Options": 10,
    "X-Frame-Options": 12,
    "Referrer-Policy": 8,
    "Permissions-Policy": 9,
    "Cross-Origin-Opener-Policy": 9,
    "Cross-Origin-Resource-Policy": 8,
    "Cross-Origin-Embedder-Policy": 10,
}


def score_findings(findings: list[Finding]) -> dict[str, int | str]:
    total = 0
    earned = 0.0
    for finding in findings:
        weight = HEADER_WEIGHTS.get(finding.header, 0)
        if weight == 0:
            continue
        total += weight
        if finding.status == "present":
            earned += weight
        elif finding.status == "misconfigured":
            earned += weight * 0.5

    if total == 0:
        score = 0
    else:
        score = round((earned / total) * 100)

    if score >= 95:
        grade = "A+"
    elif score >= 90:
        grade = "A"
    elif score >= 80:
        grade = "B"
    elif score >= 70:
        grade = "C"
    elif score >= 60:
        grade = "D"
    else:
        grade = "F"

    return {"score": max(0, min(score, 100)), "grade": grade}
