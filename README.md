# ShaifSec ASM — Go MVP

A local-only external attack-surface inventory tool. It performs a single, authorized HTTP metadata check for a configured root domain; it is not a vulnerability scanner.

## Requirements and run

- Go 1.22+

```bash
go run .
```

Open <http://127.0.0.1:8080>. The server binds only to loopback.
The redirect limit defaults to five and can be set to an integer from 0 through 10 with `ASM_MAX_REDIRECTS`.

## Use

1. Enter a bare root domain, such as `example.com` (not a URL, IP address, or hostname with a path).
2. Acknowledge that you own the domain or have explicit authorization.
3. Click **Run safe metadata check**.

The acknowledgment is a reminder, not proof of ownership or authorization. The target entered for a check is its scope: the root domain and its subdomains only.

## Security model

- Domain names are normalized to lowercase ASCII using IDNA processing. Trailing dots are normalized; malformed names, ambiguous numeric IP forms, URLs, and IP literals are rejected as root domains.
- Each request is restricted to its exact root domain and DNS-label-bounded subdomains. It uses HTTPS first, then HTTP only when the HTTPS request fails, with fixed ports 443 and 80.
- DNS A/AAAA answers are checked before a connection. If any answer is prohibited, the entire hostname is rejected (fail closed). The transport connects to a validated IP address directly rather than resolving the hostname again. The normalized hostname remains the HTTP Host value and TLS SNI, and the connected peer address is checked against the selected validated IP.
- Redirects are processed one hop at a time (maximum five). Each hop must remain in scope and pass the same DNS/IP checks. Redirect loops, malformed URLs, credentials, unapproved ports/schemes, out-of-scope hosts, and HTTPS-to-HTTP downgrades are rejected. Requests are newly constructed at each hop, so authorization or other sensitive headers are not forwarded.
- Loopback, private, link-local, shared-address, documentation, benchmarking, multicast, unspecified, and other special-purpose IPv4/IPv6 ranges are blocked. IPv4-mapped IPv6 addresses are evaluated as their IPv4 destination; IPv6 zone identifiers are rejected.
- HTTP uses HEAD only, standard TLS certificate verification, bounded timeouts, at most 32 KiB of response headers, and at most 1 KiB of response body data read. Work is limited to four concurrent checks and one request per host at a time; excess checks are rejected rather than queued without bound.
- Request bodies and HTTP server headers are bounded, and request cancellation is honored. Dashboard errors are categorized without exposing internal error details; scan failures are not logged with URLs, query strings, credentials, or headers.

## Tests

Run the deterministic unit and local-network tests with:

```bash
go test ./...
```

The tests inject resolver and dialer dependencies; they do not contact public DNS or external targets.

## Limitations and lab use

- This MVP checks only the entered root domain and safe HTTP metadata. It does not enumerate subdomains, scan ports, exploit systems, retry indefinitely, or assert vulnerabilities.
- Internal/private destinations are not enabled. There is no private-network lab mode; do not make one by relying on the authorization checkbox. Any future lab capability should be a separately configured, isolated scope with explicit network controls and should not weaken the public-target defaults.
- DNS infrastructure and the remote server remain outside this application's control. Pinning prevents a second DNS lookup between validation and connection, but cannot protect against routing manipulation, compromised host networking, malicious public endpoints, or vulnerabilities in Go or system TLS/network components.
- This is a learning/portfolio MVP, not a production scanning service. Keep it on loopback; do not expose it publicly. A production deployment additionally needs authentication, durable authorization/scope records, audit logging, egress firewalling, and operational abuse controls.
