# Security Policy

## Supported scope

NOVA Recon X is a defensive intelligence tool for **authorized** security assessments. Only assess systems you own or have explicit written authorization to assess. This platform is not a scanner; it does not perform brute-force enumeration or intrusive network scans.

## Scope and authorization

- Every assessment must carry explicit authorization (`AssessmentScope.authorized = True`).
- Targets outside the approved scope are rejected before execution.
- Non-public / private ranges (loopback, RFC1918, link-local, TEST-NET) are rejected by default.
- `NOVA_API_KEY` must be set for the API; when unset the API fails closed with `503`.

## Authentication

- API uses a single shared key (`X-NOVA-API-Key`) compared in constant time.
- There is no per-user authentication, no rate limiting, and no audit of individual API callers. Treat the key as a shared secret; rotate it if compromised.

## Data handling

- Do not commit `.env`, API keys, tokens, or credentials to source control.
- SQLite databases (`database/*.db`) contain user assessment data and are excluded from version control.
- Evidence payloads may contain scanned metadata; treat them as sensitive.

## Input handling

- Remote DNS/HTTP/TLS responses are untrusted input and are parsed defensively.
- The TLS inspector blocks non-public destinations and mitigates DNS rebinding (connect to validated IP, SNI preserved, certificate verification enabled).
- No arbitrary shell commands are executed from API requests.

## Audit

- Assessment lifecycle events and results are recorded in an append-only audit chain.
- Keep audit records for assessment activity; do not truncate or alter them.

## Disclosure

Report suspected vulnerabilities or scope abuse to the project owner privately. Do not open public issues for security problems. No security advisories have been published yet.

## Known limitations (not protections)

- Single shared API key; no per-user accounts, roles, or rate limiting.
- No TLS for the local HTTP server (bind to 127.0.0.1 only; do not expose unauthenticated access).
- Assets are global (not assessment-scoped).
- Vulnerability intelligence is offline/fixture-based and may be incomplete.
- No asset inventory API endpoint.
- No license is granted yet — see LICENSE blocker in README/CHANGELOG.