# Changelog

All notable changes to NOVA Recon X are documented here.

## [1.1.0] — 2026-12-30 — Public Beta (M00–M05)

### Added
- **M05 Asset Discovery**: `modules/asset_discovery/__init__.py` with `classify_asset`, `enrich_dns`, `build_asset_relationships`, `discover_subdomains`.
- Deterministic asset IDs (`sha256(type:value)[:24]`).
- `Repository.upsert_asset` (dedupe by id, max-confidence merge), `Repository.list_relationships`.
- `Repository.list_assets`.
- Asset relationships via `core/intelligence/correlation.correlate_assets`.
- Evidence-based classification: `mail_infrastructure`, `name_server`, `cname_target`.
- DNS A/AAAA → IP asset mapping with IPv4/IPv6 normalization.
- Relationship persistence error tracking in `UnifiedAssessmentEngine` (errors no longer silently discarded; cancellation re-raised; status correctly partial on persistence failure).
- `CHANGELOG.md`.

### Security / robustness
- Assessment runner: bounded concurrency, per-check `asyncio.wait_for`, `CancelledError` re-raise.
- DNS errors (e.g. NXDOMAIN for missing DMARC) reported as informational and excluded from status determination.
- API fails closed (503) when `NOVA_API_KEY` unset.

### Tests
- 350 tests passing (0 failures).
- M05: 51 tests.

### Known limitations
- Assets are global, not assessment-scoped.
- No first-seen/last-seen timestamps in `assets` schema.
- No asset inventory API endpoint.
- No network scanning or monitoring modules (M06–M07).
- Vulnerability intelligence is offline/fixture-based.
- API uses single shared key; no per-user auth or rate limiting.
- Pre-existing ruff/mypy debt remains.
- **No license chosen — release blocker.**

## [1.0.0] — 2026-12-28 — Initial Release (M00–M04)

### Added
- M00 foundation, M01 orchestration reliability, M01.1 regression, M02 TLS integration, M03 web headers, M04 vulnerability intelligence.
- FastAPI service, SQLite repository, audit chain, engine health.
- DNS intelligence, domain RDAP, CT subdomain discovery, IP RDAP, TLS inspector (SSRF-hardened), web headers, vulnerability matching.
- Unified assessment engine with bounded concurrency, timeouts, cancellation, persistence.

### Known limitations
- See v1.1.0 limitations.