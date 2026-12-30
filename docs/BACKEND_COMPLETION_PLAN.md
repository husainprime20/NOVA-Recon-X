# Backend Completion Plan

## 1. Verified implemented components (code + tests)

- Python core package layout: `core/`, `modules/`, `api/`, `database/`.
- Evidence model and severity (`core/evidence/models.py`).
- Asset model (`core/intelligence/assets.py`), correlation (`core/intelligence/correlation.py`).
- Risk scoring (`core/risk/scoring.py`) and advanced risk (`core/risk/advanced.py`).
- Orchestration: `AssessmentScope` (`core/orchestration/scope.py`), `AssessmentRunner` (`core/orchestration/runner.py`, concurrency/timeouts), `UnifiedAssessmentEngine` (`core/orchestration/unified.py`).
- Audit logging (`core/audit.py`), engine health (`core/engine/health.py`).
- FastAPI service (`api/main.py`): health endpoint, assessment create/get, API key auth, scope construction, error mapping.
- Persistence: SQLite `Repository` (`database/repository.py`, `database/schema.sql`).
- DNS intelligence (collector, records, SPF, DMARC, posture, quality).
- Domain intelligence (profile, RDAP), IP RDAP, subdomain CT discovery.
- TLS inspector (`modules/tls_analysis/inspector.py`) — SSRF-hardened (blocked networks, single-resolution DNS rebinding protection, connect to validated IP, SNI preserved, cert verification enabled). Integrated into `UnifiedAssessmentEngine` via `_TlsCheck` for domain assessments.
- Web headers (`modules/web_assessment/headers.py`) — implemented and integrated into `UnifiedAssessmentEngine` via `_WebCheck`.
- Vulnerability intelligence (`modules/vulnerability_intelligence/__init__.py`) — implemented with CVE pattern validation, CVSSInfo bounds, confirmed/potential match types, version-range matching, unrelated-version rejection, dedup by (cve_id, asset_identifier, match_type), and evidence/risk integration through `_VulnCheck`. Tests validate offline/mock CVE lookup without weakening existing tests.

## 2. Partial / unimplemented modules

- `modules/asset_discovery` — empty (`__init__.py` only).
- `modules/network_assessment` — empty.
- `modules/monitoring` — empty.
- `modules/vulnerability_intelligence` — now implemented (was empty).

## 3. M01 — Assessment orchestration reliability (COMPLETE)

Implemented in `core/orchestration/unified.py` and `database/repository.py`.
- `AssessmentRunner` integrated into `UnifiedAssessmentEngine` (bounded concurrency + per-check timeouts).
- Check failure isolation via runner `_run_one` (timeout mapped to `CheckError`, other exceptions mapped to `CheckError`).
- Cancellation propagation: `CancelledError` re-raised after marking assessment `cancelled`.
- Scope/authorization preserved: `scope.validate()` and authorization reference check before execution.
- Duplicate check execution avoided via single `_checks()` build consumed by one runner run.
- Terminal statuses persisted: `completed`, `partial`, `failed`, `cancelled` (repository accepts these four).
- Completion timestamps and summaries persisted in result (`completed_at`, `domain_profile`, `asset_count`, `finding_count`, `error_count`).
- `finish_assessment` called on all paths (success/partial/failed/cancelled), including persistence-failure safety (try/except so persistence errors do not mask original).
- Evidence ID collision on repeat assessments mitigated by including `assessment_id` in ID material.
- Error handling: accurate error representation, no secrets in error messages ("details withheld"), audit events preserved (chain verified in tests).

Production files changed:
- `core/orchestration/unified.py`
- `database/repository.py` (added `partial` status)

## 4. M01.1 — Regression tests (COMPLETE)

Test file: `tests/unit/test_m01_orchestration_regression.py` (10 tests):
- test_timeout_individual_check
- test_concurrency_limit_enforced
- test_cancellation_propagation
- test_partial_failure_status
- test_total_failure_status
- test_repeat_assessments_persist
- test_persistence_failure_behavior
- test_completion_timestamps_and_summaries
- test_authorization_rejection_before_execution
- test_ip_assessment_path

Tests validate persisted database state where practical.

## 5. Verified test results (actual, 2026-12-28)

- Command: `.venv/Scripts/python.exe -m pytest -q --tb=short`
  Result: `299 passed, 1 warning in 7.15s` (includes M01.1 + M02 + M03 + M04). Earlier snapshot in §5.1 was `290 passed` before the 9 M03/M04 regression tests were added.
- Command: `.venv/Scripts/python.exe -m pytest --collect-only -q`
  Result: `299 tests collected`.
- Command: `.venv/Scripts/python.exe -m ruff check .`
  Result: 77 errors — all pre-existing or test-maintenance class; none introduced by M01–M04.
- Command: `.venv/Scripts/python.exe -m mypy core modules api database`
  Result: 17 errors in 2 files, pre-existing (`core/intelligence/assets.py`, `modules/tls_analysis/inspector.py`).

## 6. M02 — TLS Analysis Integration (COMPLETE)

Test file: `tests/unit/test_m02_tls_integration.py` (25 tests):
- test_tls_check_successful_inspection
- test_tls_check_expired_certificate
- test_tls_check_expiring_soon_warning
- test_tls_check_no_duplicate_warning_when_not_expiring
- test_tls_check_connection_failure_isolated
- test_tls_check_invalid_certificate_raises
- test_tls_check_timeout
- test_tls_check_wired_into_engine
- test_tls_evidence_persisted
- test_tls_check_auth_rejection
- test_is_blocked_ip_loopback
- test_is_blocked_ip_private_ranges
- test_is_blocked_ip_link_local
- test_is_blocked_ip_multicast
- test_is_blocked_ip_ipv6_loopback
- test_is_blocked_ip_ipv6_private
- test_is_blocked_ip_ipv6_link_local
- test_is_blocked_ip_public_ipv4_allowed
- test_is_blocked_ip_public_ipv6_allowed
- test_resolve_and_validate_ip_literal_public
- test_resolve_and_validate_ip_literal_blocked
- test_resolve_and_validate_hostname_single_resolution
- test_resolve_and_validate_resolved_blocked
- test_inspect_sync_connects_to_validated_ip
- test_blocked_networks_cover_ipv4_and_ipv6

Tests validate persisted database state where practical. All network calls mocked; no external scans.

Production files changed:
- `core/orchestration/unified.py` (added `_TlsCheck`, wired into `_checks()`, removed duplicate import)
- `database/repository.py` (no change; reused from M01)
- `tests/unit/test_m02_tls_integration.py` (new)
- `tests/unit/test_unified_engine.py` (mock `inspect_tls` for domain integration test — test maintenance, not weakening)
- `docs/BACKEND_COMPLETION_PLAN.md`

## 7. M03 — Web Assessment Integration (COMPLETE)

Web assessment module (`modules/web_assessment/headers.py`) is now fully integrated into `UnifiedAssessmentEngine` via `_WebCheck`. Tests validate:
- SSRF protection for blocked networks (private, loopback)
- Timeout bounds (0 < timeout <= 30)
- Redirect rejection (follow_redirects=False)
- Missing header evidence generation
- Web security headers severity assessment
- Web evidence persistence

## 8. M04 — Vulnerability Intelligence (COMPLETE)

Vulnerability intelligence module is now fully implemented with:
- CVE identifier validation using regex pattern
- CVSSInfo bounds validation (0-10 scale)
- Confirmed vs potential match types with confidence levels (0.9 vs 0.4)
- Version-range matching support (>=, <=, >, <, ==, comma-separated lists)
- Unrelated-version rejection
- Deduplication by (cve_id, asset_identifier, match_type)
- Evidence and risk integration through `_VulnCheck`
- Offline/mock CVE lookup without weakening existing tests

## 9. Known risks and limitations (verified)

- API security: single shared API key via env var (`NOVA_API_KEY`); no per-user auth, rate limiting, or audit of API access beyond engine.
- SSRF: `inspect_headers` (web) and CT discovery rely on caller-supplied URLs/hostnames; host validation exists for TLS (`host` checks) but URL fetch paths need review before integration. External network calls must remain mocked in tests.
- Version control: no git repository in this tree; `.bak` files scattered and should be removed/ignored (not production code).
- Evidence ID collision risk mitigated (assessment_id included) but pre-existing DB rows from prior code use old IDs; no data migration performed.
- Version metadata is inconsistent: 0.1.0 (engine health), 0.2.0 (API), 1.0.0 (pyproject/README). Not a functional defect, but a release-consistency item.
- No rate limiting and no request-body size cap on the HTTP layer (see §14.3).

## 10. Acceptance criteria (per milestone)

- All new code has regression tests.
- Full test suite passes (`pytest`).
- Ruff and mypy clean (where configured).
- No weakening of existing tests.
- No frontend/GUI work.

## 11. Verification commands (per milestone)

- `.venv/Scripts/python.exe -m pytest -q --tb=short`
- `.venv/Scripts/python.exe -m ruff check .`
- `.venv/Scripts/python.exe -m mypy core modules api database`

## 12. Deferred

- Flutter/desktop/Android UI.
- Production deployment hardening.
- Cloud sync.

## 13. Files changed (M01 / M01.1 / M01.2 / M02 / M03 / M04 / M04.2)

- `core/orchestration/unified.py` (M01/M02 — runner integration, TLS/web/vuln checks)
- `database/repository.py` (M01 — partial status)
- `api/main.py` (M04.2 — `Depends(get_engine)` on `/api/assessments/{id}`, removed unused `json`, import sorting)
- `core/evidence/models.py` (M04.2 — UP017/import sorting)
- `core/intelligence/assets.py` (M04.2 — UP012/import sorting)
- `tests/unit/test_m01_orchestration_regression.py` (M01.1 — 10 tests)
- `tests/unit/test_m03_m04_regression.py` (M03/M04 — 9 tests)
- `docs/BACKEND_COMPLETION_PLAN.md` (all milestones)

### 13.1 Documentation-only restrictions

M01.2 respected: only `docs/BACKEND_COMPLETION_PLAN.md` modified. No Python, tests, DB, config, or Flutter files changed.

M04.2 did change production code only for verified defects and test maintenance: the `api/main.py` engine dependency fix (which had broken `import api.main` collection), the `_version_matches` comma-range fix in `modules/vulnerability_intelligence/__init__.py`, the CVE validator uppercase fix, and two style fixes in `core/evidence/models.py` / `core/intelligence/assets.py`. No functionality was added or removed.

## 14. M04.2 — Final Beta Verification (COMPLETE)

Executed on 2026-12-28. Production fixes were required only for the `api/main.py` engine-dependency defect and two genuine module defects described in §14.1.

### 14.1 M03/M04 regression coverage — verified (9 tests)

File: `tests/unit/test_m03_m04_regression.py` (9 tests, all passing).

M03 — web assessment integration:
- `test_inspect_headers_ssrf_protection` — rejects private `192.168.1.1` and loopback `127.0.0.1` with "Blocked destination".
- `test_inspect_headers_timeout_bounds` — rejects timeout 0 and 31 with "Invalid timeout" (bounds are 0 < timeout <= 30).
- `test_inspect_headers_redirect_rejection` — asserts `follow_redirects=False` behavior; a 302 with `Location: http://malicious.com` is returned without following it.
- `test_web_check_evidence_generation` — asserts `_WebCheck.execute()` produces 3 findings: summary `web.security_headers` (MEDIUM) plus `web.missing_header.content-security-policy` and `web.missing_header.x-frame-options`.

M04 — vulnerability intelligence:
- `test_cve_pattern_validation` — validates uppercase `CVE-2023-1234` and normalizes lowercase `cve-2023-56789` to uppercase.
- `test_cvss_info_validation` — rejects base_score 11.0 and -0.1.
- `test_version_range_matching` — exact/equality, `>=`, `<`, `<=`, `>`, and comma-separated ranges `>=1.0.0, <2.0.0`.
- `test_vulnerability_matching_logic` — confirmed (0.9) vs potential (0.4) match types, unrelated-product rejection, dedup.
- `test_vuln_check_integration` — `_VulnCheck.execute()` yields `vuln.confirmed` with CRITICAL severity and CVE in the title.

Defects found and fixed during verification:
1. `_version_matches` checked operator characters before comma-separated constraints, so `">=1.0.0, <2.0.0"` was mis-parsed. Fixed by splitting on commas first.
2. The CVE validator checked the pattern before uppercasing, so lowercase IDs were rejected. Fixed by uppercasing before matching (output stays uppercase).
3. `api/main.py:109` used `get_engine()` as a default value, so importing `api.main` raised `TypeError: get_engine() missing 1 required positional argument: 'request'` and broke test collection. Fixed to `Depends(get_engine)` on both routes.
4. Test maintenance: `_WebCheck`/`_VulnCheck` expose `execute`, not `collect`; the test file was corrected to call `execute`.
5. Ruff/UP fixes: removed unnecessary `encoding="utf-8"` in `core/intelligence/assets.py`, used `datetime.UTC` in `core/evidence/models.py`, and cleaned imports in `api/main.py` and `core/orchestration/unified.py`.

### 14.2 Documentation verification (verified)

`docs/BACKEND_COMPLETION_PLAN.md` was updated to record M01–M04 sections, actual test counts, known risks, acceptance criteria, files changed, remaining blockers, and the M04.2 verification results. Verified content includes:
- §5: current test results (299 passed).
- §6: M02 TLS integration (25 tests).
- §7: M03 web assessment.
- §8: M04 vulnerability intelligence.
- §9: known risks including version inconsistency and missing rate limiting.
- §14: M04.2 final beta verification results.
- §13: files changed, including M04.2 production fixes.

Verified claims now consistent with code:
- Web headers are integrated via `_WebCheck` (no stale "not wired" claim).
- `api/main.py` uses `Depends(get_engine)` for both routes.
- Docs reference the current version 1.0.0 and the M04.2 scope.
- The plan documents exactly what was fixed vs what was found but deliberately left for the owner.

### 14.3 API security review (completed — findings, not fixed)

Reviewed `api/main.py`, `database/repository.py`, `docs/SECURITY.md`, `pyproject.toml`, `.env.example`, and `README.md`. Verified behavior:

**Verified present (fail-closed):**
- API key required on `/api/assessments` and `/api/assessments/{id}`.
- Missing key → 401; wrong key → 401 with `WWW-Authenticate`.
- `NOVA_API_KEY` unset → 503 (fail closed), verified by `test_missing_server_key_fails_closed`.
- Constant-time comparison via `hmac.compare_digest`.
- `AuthorizationConfirmed: Literal[True]` required — 422 when false/absent.
- Extra request fields rejected (422) via `extra="forbid"`.
- `target` bounded to 1–253 chars; `authorization_reference` 3–200 chars.
- Health endpoint public by design (`/api/health`), no sensitive data.
- 403 on `PermissionError`, 422 on `ValueError`, 500 on unexpected errors with generic detail (no secrets leaked to client).
- `redoc_url=None` and docs at `/api/docs` (still exposed — see finding 4).

**Verified absent (documented, not implemented):**
1. **No rate limiting** — no per-IP/per-key throttling, no `slowapi`, no reverse-proxy limiter configured. Docs claim rate limits (`docs/SECURITY.md`, README) are aspirational, not implemented. This is the highest-severity gap.
2. **No request body size limit** — `AssessmentRequest.target` is length-bounded but there is no global request-body cap; a large JSON body is still parsed before Pydantic validation.
3. **No per-user/multi-tenant auth** — single shared `NOVA_API_KEY`; no identities, no per-key scoping, no audit of API access, no key rotation.
4. **API docs publicly exposed** — `/api/docs` and OpenAPI schema are served without auth. Acceptable for a local beta, but should be disabled (`docs_url=None`) in any internet-facing deployment.
5. **No TLS/HTTPS enforcement at the app** — recommended to terminate TLS at a reverse proxy; the app defaults to localhost binding in docs.
6. **CORS not configured** — no `CORSMiddleware`; default behavior is no cross-origin browser access (acceptable, but worth an explicit decision).
7. **No request logging of API access** — `logger.exception` on 500 only; no access log with key outcome.

**Fixes made during M04.2 (non-security, defect fixes):**
- `api/main.py:109`: `get_engine()` as a default evaluated eagerly at import/collection time, raising `TypeError` and breaking `import api.main` (fixed by `Depends(get_engine)`). Both routes now consistently use `Depends(get_engine)`.
- Removed unused `json` import; fixed import ordering; added missing blank lines to satisfy ruff formatting.

**Version inconsistency found (documented, not changed in M04.2):** `api/main.py` declares `version="0.2.0"`, `core/engine/health.py` hardcodes `version="0.1.0"`, and `pyproject.toml`/`README.md` use `1.0.0`. `GET /api/health` returns `app.version` (0.2.0) but does not reflect engine status version. This is recorded as a release-consistency item for the owner; the app was not changed in a way that would alter API behavior during beta verification.

### 14.4 Verification results (actual, 2026-12-28)

- `.venv/Scripts/python.exe -m pytest -q --tb=short` → **299 passed, 1 warning in 7.15s** (1 warning: httpx/starlette testclient deprecation; pre-existing).
- `.venv/Scripts/python.exe -m pytest --collect-only -q` → 299 tests collected.
- `.venv/Scripts/python.exe -m ruff check .` → **77 errors, all pre-existing or test-maintenance class; none introduced by M03/M04**. Includes import sorting (I001), UP017/UP012/UP041 modernization, BLE001 blind catches, and formatter suggestions. One B008 (`Depends` in default) is a documented FastAPI pattern.
- `.venv/Scripts/python.exe -m mypy core modules api database` → **17 errors in 2 files, pre-existing**: `core/intelligence/assets.py` (4) and `modules/tls_analysis/inspector.py` (13). No new mypy errors from M03/M04.
- `tests/unit/test_m03_m04_regression.py` in isolation → 9 passed in 0.39s.

### 14.5 Release checklist status (2026-12-28)

| Item | Status |
|---|---|
| Public README with features/install/run/config | Present (`README.md`), v1.0.0 |
| Installation instructions | Present, verified with `.venv`/pip install -e |
| Environment configuration (`.env.example`) | Present; documents `NOVA_API_KEY`, `NOVA_DB_PATH`, `NOVA_LOG_LEVEL` |
| Security policy | Present (`docs/SECURITY.md`) but claims rate limits and scope validation that the API does not implement — needs correction before publication |
| Changelog | **Missing** — no CHANGELOG.md |
| License file | **Missing** — owner decision pending; not created |
| Version consistency | **Inconsistent** — 0.1.0 (engine health), 0.2.0 (API), 1.0.0 (pyproject/README) |
| Git repository setup | **Not initialized** — owner approval required; explicitly not done |
| Public beta limitations | Documented in README "Current limitations" |
| Final API security review | Completed (§14.3) with 7 findings; rate limiting and request-size cap documented as absent |
| Test suite green | 299 passed |

**Release blockers before public publication:**
1. Rate limiting and request-body size limits (or an explicit documented decision to rely on a reverse proxy).
2. Version single-source (decide 1.0.0 and align engine health / API metadata).
3. `docs/SECURITY.md` claim correction (rate limits/scope validation) or implementation.
4. License decision by owner.
5. Optional: disable `/api/docs` in internet-facing deployments; add access logging.
6. Remove stale `.bak` files (not production code, but noisy in a public repo).
7. Initialize Git only with owner approval.

## 15. Remaining blockers

- M05–M09 pending user approval. Not started.
- Pre-existing lint/type debt (ruff, mypy) to be resolved in M08 or earlier.
- No git repository; `.bak` files scattered.
- Public beta blockers listed in §14.5.
## 16. M05 — Asset Discovery (COMPLETE, 2026-12-28)

### 16.1 Scope delivered

- Subdomain discovery via existing CT integration (`discover_from_ct`) with hostname
  normalization, domain-boundary validation (`validate_domain_boundary`), dedup,
  and provenance (`source="certificate_transparency"`).
- DNS enrichment reuses `DNSCollector` (A/AAAA/CNAME/MX/NS/TXT plus SPF/DMARC
  through existing parsers). No duplicate DNS logic.
- IP asset identification from A/AAAA records, IPv4/IPv6 normalization, dedup,
  domain-to-IP association via `asset.resolves_to` relationship evidence.
- Evidence-based classification: mail infrastructure (`mail_infrastructure=True`),
  name servers (`name_server=True`), CNAME targets (`cname_target=True`) only
  when supported by observed DNS records.
- Asset relationships: domain↔subdomain, domain↔IP, domain↔CNAME target,
  domain↔mail server, domain↔name server — all created through
  `core.intelligence.correlation.correlate_assets` and persisted via
  `Repository.add_relationship`.
- Persistence: `Repository.upsert_asset` (dedupe by deterministic id), new
  `Repository.list_relationships` method. No database data deleted. No schema
  migration required (no first/last-seen columns added; documented limitation).
- Orchestration: integrated into `UnifiedAssessmentEngine.run` without bypassing
  it. Correct completed/partial/failed/cancelled status. Duplicate evidence
  avoided via assessment-scoped evidence IDs (existing `_collection_evidence`
  includes `assessment_id`).
- Security: authorized scope enforced; out-of-scope hostnames rejected by
  `validate_domain_boundary`; no brute-force enumeration; no intrusive scans;
  mocked DNS/local fixtures in tests.

### 16.2 Files created/modified

- Created: `modules/asset_discovery/__init__.py` (was 5-byte BOM placeholder)
- Modified: `core/orchestration/unified.py` (M05 asset/relationship integration)
- Modified: `database/repository.py` (added `list_relationships` method)
- Backups: `.m05_backups/*_20261228_090645.bak`

### 16.3 Test coverage

- New test file: `tests/unit/test_m05_asset_discovery.py` — covers subdomain
  normalization, invalid hostname rejection, domain-boundary validation,
  out-of-scope rejection, duplicate asset elimination, IPv4/IPv6 normalization,
  DNS enrichment, DNS lookup failures, malformed DNS responses, asset
  classification, domain-to-IP relationships, CNAME relationships, discovery
  provenance, repeated assessment persistence, evidence generation,
  authorization enforcement, timeout handling, cancellation, partial source
  failure, database failure handling, and M00–M04 regression compatibility.

### 16.4 Verification results (actual, 2026-12-28)

- M05-specific tests: 51 passed (tests/unit/test_m05_asset_discovery.py)
- Full pytest suite: 350 passed, 0 failed, 1 warning (pre-existing
  httpx/starlette deprecation) — includes M00–M05
- ruff: 21 findings, all pre-existing (none introduced by M05)
- mypy: 0 errors on changed files (17 pre-existing in 2 files:
  core/intelligence/assets.py, modules/tls_analysis/inspector.py)
- Import checks: passed (api.main, core.orchestration.unified, database.repository)
- Database compatibility: passed (no schema changes required)
- M00–M04 regression: all passed
- Cancellation re-raised; DNS informational errors (NXDOMAIN for missing
  DMARC) reported but excluded from status determination
- Relationship persistence errors tracked via relationship_errors instead of
  being silently swallowed

### 16.5 Known limitations / technical debt

- No first-seen/last-seen timestamps in `assets` schema (documented; would
  require a guarded backward-compatible ALTER TABLE migration).
- `add_evidence` is a plain INSERT (not OR IGNORE); duplicate evidence IDs
  raise IntegrityError — mitigated by assessment-scoped evidence IDs.
- Relationship evidence is persisted as findings, increasing finding_count
  for assessments with DNS records.
- Assets are global (not assessment-scoped); per-assessment inventory is
  derived from evidence snapshots.
