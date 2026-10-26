import re
from typing import Iterable

from app.models.schemas import Finding


def _finding(
    *,
    header: str,
    status: str,
    severity: str,
    message: str,
    recommendation: str,
    example: str | None = None,
) -> Finding:
    return Finding(
        header=header,
        status=status,
        severity=severity,
        message=message,
        recommendation=recommendation,
        example=example,
    )


def _normalize_headers(raw_headers: Iterable[tuple[str, str]]) -> dict[str, str]:
    mapped: dict[str, str] = {}
    for key, value in raw_headers:
        mapped[str(key).lower()] = str(value)
    return mapped


def analyze_security_headers(headers: dict[str, str], *, scheme: str | None = None) -> list[Finding]:
    normalized = _normalize_headers(headers.items())
    findings: list[Finding] = []

    csp_value = normalized.get("content-security-policy", "")
    xfo_value = normalized.get("x-frame-options", "")
    hsts_value = normalized.get("strict-transport-security", "")

    # HSTS
    if not hsts_value:
        findings.append(
            _finding(
                header="Strict-Transport-Security",
                status="missing",
                severity="high",
                message="No HSTS header was observed.",
                recommendation="Serve the site over HTTPS and set a long max-age policy such as 'max-age=31536000; includeSubDomains; preload'.",
                example="Strict-Transport-Security: max-age=31536000; includeSubDomains; preload",
            )
        )
    elif scheme and scheme.lower() != "https":
        findings.append(
            _finding(
                header="Strict-Transport-Security",
                status="misconfigured",
                severity="medium",
                message="HSTS is only useful and valid on HTTPS responses.",
                recommendation="Do not emit HSTS on non-HTTPS endpoints; if this is an HTTPS-only site, ensure the policy is sent over TLS.",
                example="Strict-Transport-Security: max-age=31536000; includeSubDomains",
            )
        )
    else:
        match = re.search(r"max-age\s*=\s*(\d+)", hsts_value, flags=re.IGNORECASE)
        max_age = int(match.group(1)) if match else 0
        if "max-age" not in hsts_value.lower() or max_age < 31536000:
            findings.append(
                _finding(
                    header="Strict-Transport-Security",
                    status="misconfigured",
                    severity="high",
                    message="The HSTS policy is present but does not use a sufficiently long max-age value.",
                    recommendation="Set a strong policy such as 'max-age=31536000; includeSubDomains; preload' after confirming the site is fully HTTPS-enabled.",
                    example="Strict-Transport-Security: max-age=31536000; includeSubDomains; preload",
                )
            )
        else:
            findings.append(
                _finding(
                    header="Strict-Transport-Security",
                    status="present",
                    severity="informational",
                    message="HSTS is configured with a long max-age, which helps prevent downgrade attacks on HTTPS.",
                    recommendation="Keep the policy aligned with the site's TLS rollout and review it during certificate or domain changes.",
                    example="Strict-Transport-Security: max-age=31536000; includeSubDomains; preload",
                )
            )

    # Content-Security-Policy
    if not csp_value:
        findings.append(
            _finding(
                header="Content-Security-Policy",
                status="missing",
                severity="medium",
                message="No Content-Security-Policy header was observed.",
                recommendation="Define a policy that restricts script sources, frames, and other active content to the application's legitimate origins.",
                example="Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'",
            )
        )
    else:
        lowered = csp_value.lower()
        weak_tokens = [token for token in ("unsafe-inline", "unsafe-eval", "unsafe-hashes") if token in lowered]
        if weak_tokens:
            findings.append(
                _finding(
                    header="Content-Security-Policy",
                    status="misconfigured",
                    severity="medium",
                    message="The policy contains weak directives such as 'unsafe-inline' or 'unsafe-eval', which degrade browser-side protections.",
                    recommendation="Remove or reduce unsafe directives and prefer nonces or explicit source allowlists for scripts and workers.",
                    example="Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'",
                )
            )
        else:
            findings.append(
                _finding(
                    header="Content-Security-Policy",
                    status="present",
                    severity="informational",
                    message="A policy was observed that appears to constrain active content and reduce XSS risk.",
                    recommendation="Review the policy regularly as new features or third-party integrations are added.",
                    example="Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'",
                )
            )

    # X-Content-Type-Options
    x_content = normalized.get("x-content-type-options", "")
    if not x_content:
        findings.append(
            _finding(
                header="X-Content-Type-Options",
                status="missing",
                severity="medium",
                message="No X-Content-Type-Options header was observed.",
                recommendation="Set the header to 'nosniff' to prevent browsers from MIME-sniffing unexpected content types.",
                example="X-Content-Type-Options: nosniff",
            )
        )
    elif x_content.lower().strip() == "nosniff":
        findings.append(
            _finding(
                header="X-Content-Type-Options",
                status="present",
                severity="informational",
                message="The browser is instructed not to sniff content types.",
                recommendation="Keep this value as 'nosniff' for all content served by the application.",
                example="X-Content-Type-Options: nosniff",
            )
        )
    else:
        findings.append(
            _finding(
                header="X-Content-Type-Options",
                status="misconfigured",
                severity="medium",
                message="The header is present but does not use the recommended 'nosniff' value.",
                recommendation="Set the value to 'nosniff' and avoid custom content-type handling that undermines browser MIME protections.",
                example="X-Content-Type-Options: nosniff",
            )
        )

    # X-Frame-Options + CSP frame-ancestors
    if not xfo_value and "frame-ancestors" not in csp_value.lower():
        findings.append(
            _finding(
                header="X-Frame-Options",
                status="missing",
                severity="high",
                message="No frame protection header was found.",
                recommendation="Block embedding by using either X-Frame-Options: DENY/SAMEORIGIN or a CSP frame-ancestors directive appropriate to the application's architecture.",
                example="X-Frame-Options: DENY",
            )
        )
    elif xfo_value.lower().strip() in {"deny", "sameorigin"} or "frame-ancestors" in csp_value.lower():
        findings.append(
            _finding(
                header="X-Frame-Options",
                status="present",
                severity="informational",
                message="Framing protections are configured to limit embedding by untrusted origins.",
                recommendation="Continue to review whether the application intentionally embeds or is embedded by other sites.",
                example="X-Frame-Options: SAMEORIGIN",
            )
        )
    else:
        findings.append(
            _finding(
                header="X-Frame-Options",
                status="misconfigured",
                severity="high",
                message="The frame protection appears set to an insecure or deprecated value, or it is inconsistent with the CSP frame-ancestors directive.",
                recommendation="Use DENY or SAMEORIGIN for X-Frame-Options and keep the CSP frame-ancestors directive aligned with intended embedding behavior.",
                example="X-Frame-Options: DENY",
            )
        )

    # Referrer-Policy
    referrer_value = normalized.get("referrer-policy", "")
    if not referrer_value:
        findings.append(
            _finding(
                header="Referrer-Policy",
                status="missing",
                severity="low",
                message="No Referrer-Policy header was observed.",
                recommendation="Prefer a privacy-preserving policy such as 'strict-origin' or 'no-referrer' depending on the product's cross-site needs.",
                example="Referrer-Policy: strict-origin",
            )
        )
    elif referrer_value.lower().strip() in {"no-referrer", "strict-origin", "same-origin", "strict-origin-when-cross-origin"}:
        findings.append(
            _finding(
                header="Referrer-Policy",
                status="present",
                severity="informational",
                message="A privacy-preserving referrer policy is configured.",
                recommendation="Keep the policy aligned with any legitimate cross-origin analytics, login flows, or third-party integrations.",
                example="Referrer-Policy: strict-origin",
            )
        )
    else:
        findings.append(
            _finding(
                header="Referrer-Policy",
                status="misconfigured",
                severity="low",
                message="The current referrer policy is weaker than the recommended privacy-preserving baseline.",
                recommendation="Use a more restrictive value such as 'strict-origin' or 'no-referrer' unless the application requires broader referrer leakage for a documented reason.",
                example="Referrer-Policy: strict-origin",
            )
        )

    # Permissions-Policy
    permissions_value = normalized.get("permissions-policy", "")
    if not permissions_value:
        findings.append(
            _finding(
                header="Permissions-Policy",
                status="missing",
                severity="low",
                message="No Permissions-Policy header was observed.",
                recommendation="Define the features your application actually needs and disable the rest to reduce browser capability exposure.",
                example="Permissions-Policy: geolocation=(self), camera=(), microphone=()",
            )
        )
    elif "*" in permissions_value or permissions_value.lower() == "*":
        findings.append(
            _finding(
                header="Permissions-Policy",
                status="misconfigured",
                severity="medium",
                message="The policy grants wide browser features and may expose user capabilities unnecessarily.",
                recommendation="Use a minimal allowlist that matches the application's real feature requirements.",
                example="Permissions-Policy: geolocation=(self), camera=(), microphone=()",
            )
        )
    else:
        findings.append(
            _finding(
                header="Permissions-Policy",
                status="present",
                severity="informational",
                message="A feature-policy allowlist is configured.",
                recommendation="Review the allowlist when new browser features are introduced or retired.",
                example="Permissions-Policy: geolocation=(self), camera=(), microphone=()",
            )
        )

    # Cross-Origin-Opener-Policy
    coop_value = normalized.get("cross-origin-opener-policy", "")
    if not coop_value:
        findings.append(
            _finding(
                header="Cross-Origin-Opener-Policy",
                status="missing",
                severity="low",
                message="No COOP header was observed.",
                recommendation="Use a restrictive policy such as 'same-origin' or 'same-origin-allow-popups' when the app needs limited cross-window communication.",
                example="Cross-Origin-Opener-Policy: same-origin",
            )
        )
    elif coop_value.lower().strip() in {"same-origin", "same-origin-allow-popups"}:
        findings.append(
            _finding(
                header="Cross-Origin-Opener-Policy",
                status="present",
                severity="informational",
                message="A non-default opener policy is in place, reducing cross-origin window relationship risks.",
                recommendation="Keep the policy aligned with whether the app needs to interact with opener windows or pop-up flows.",
                example="Cross-Origin-Opener-Policy: same-origin",
            )
        )
    else:
        findings.append(
            _finding(
                header="Cross-Origin-Opener-Policy",
                status="misconfigured",
                severity="low",
                message="The COOP value is not restrictive enough for a modern secure configuration.",
                recommendation="Prefer 'same-origin' or 'same-origin-allow-popups' instead of the default 'unsafe-none' unless there is a clear compatibility need.",
                example="Cross-Origin-Opener-Policy: same-origin",
            )
        )

    # Cross-Origin-Resource-Policy
    corp_value = normalized.get("cross-origin-resource-policy", "")
    if not corp_value:
        findings.append(
            _finding(
                header="Cross-Origin-Resource-Policy",
                status="missing",
                severity="low",
                message="No CORP header was observed.",
                recommendation="Set a policy such as 'same-origin' or 'same-site' to reduce cross-origin resource sharing exposure.",
                example="Cross-Origin-Resource-Policy: same-origin",
            )
        )
    elif corp_value.lower().strip() in {"same-site", "same-origin"}:
        findings.append(
            _finding(
                header="Cross-Origin-Resource-Policy",
                status="present",
                severity="informational",
                message="The application restricts cross-origin resource access to safer scopes.",
                recommendation="Keep the policy as restrictive as the app's cross-origin asset requirements allow.",
                example="Cross-Origin-Resource-Policy: same-origin",
            )
        )
    else:
        findings.append(
            _finding(
                header="Cross-Origin-Resource-Policy",
                status="misconfigured",
                severity="low",
                message="The CORP value is not aligned with a conservative cross-origin resource policy.",
                recommendation="Select 'same-origin' or 'same-site' unless the application intentionally exposes resources cross-origin.",
                example="Cross-Origin-Resource-Policy: same-origin",
            )
        )

    # Cross-Origin-Embedder-Policy
    coop_embedder_value = normalized.get("cross-origin-embedder-policy", "")
    if not coop_embedder_value:
        findings.append(
            _finding(
                header="Cross-Origin-Embedder-Policy",
                status="missing",
                severity="low",
                message="No COEP header was observed.",
                recommendation="Consider 'require-corp' for applications that rely on cross-origin isolation or stricter isolation semantics.",
                example="Cross-Origin-Embedder-Policy: require-corp",
            )
        )
    elif coop_embedder_value.lower().strip() in {"require-corp", "credentialless"}:
        findings.append(
            _finding(
                header="Cross-Origin-Embedder-Policy",
                status="present",
                severity="informational",
                message="A cross-origin embedder policy is configured to improve isolation semantics.",
                recommendation="Retain the policy only if the application actually requires cross-origin isolation or related browser features.",
                example="Cross-Origin-Embedder-Policy: require-corp",
            )
        )
    else:
        findings.append(
            _finding(
                header="Cross-Origin-Embedder-Policy",
                status="misconfigured",
                severity="low",
                message="The embedder policy does not use a secure, recognized value.",
                recommendation="Use 'require-corp' or 'credentialless' when the application requires cross-origin isolation semantics.",
                example="Cross-Origin-Embedder-Policy: require-corp",
            )
        )

    return findings
