# NOVA Recon X

A modular Python platform for authorized domain intelligence and security assessment.

## v1.1.0 — Public Beta Release (M00–M05)

### Features
- DNS intelligence (records, SPF, DMARC, posture, quality)
- Domain RDAP registration and profile
- Subdomain discovery via Certificate Transparency
- IP RDAP registration
- TLS certificate inspection (SSRF-hardened, DNS-rebinding protected)
- Web security-header assessment (HSTS, CSP, X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Permissions-Policy)
- Vulnerability intelligence foundation (CVE records, CVSS, confirmed/potential matching)
- **M05 Asset Discovery**: deterministic asset IDs, asset dedup, DNS record to IP asset mapping, evidence-based classification (mail/NS/CNAME), asset relationships via correlation, persisted with relationship-tracking error handling
- Unified assessment engine with bounded concurrency, per-check timeouts, cancellation, persistence, audit chain
- FastAPI local service with API-key authentication

### Supported environment
- Python 3.11+ (tested on 3.13)
- Windows 11 / Linux / macOS
- SQLite persistence

### Installation
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e .
pip install -e ".[dev]"
```

### Configuration
Copy `.env.example` to `.env` and set `NOVA_API_KEY`.

### Running
```powershell
.\.venv\Scripts\python -m uvicorn api.main:app --host 127.0.0.1 --port 8000
```
Health check: `GET /api/health`

### API
All endpoints (except `/api/health`) require the `X-NOVA-API-Key` header. When `NOVA_API_KEY` is unset the server fails closed with `503`.

- `POST /api/assessments` — run an authorized assessment
- `GET /api/assessments/{assessment_id}` — retrieve findings and risk

### Security & responsible use
NOVA Recon X is for **authorized** security assessments and defensive domain intelligence only. You must have explicit authorization before assessing systems you do not own. The platform does not guarantee security, discover every vulnerability, or provide definitive confirmation without sufficient evidence. Vulnerability matches are classified as *confirmed* (product+version evidence) or *potential* (product only).

### Current limitations
- M05 assets are global (not assessment-scoped); per-assessment inventory is derived from evidence snapshots.
- No first-seen/last-seen timestamps in `assets` schema.
- No asset inventory API endpoint; per-assessment findings are exposed via `GET /api/assessments/{id}`.
- No network scanning or monitoring modules yet (M06–M07).
- Vulnerability intelligence is fixture/offline-based; no live feed required.
- API uses a single shared key; no per-user auth or rate limiting.
- Pre-existing ruff/mypy debt remains (see docs).

### Roadmap
- v1.1.0 — M05 Asset Discovery (public beta)
- v1.2.0 — M06 Network Assessment
- v1.3.0 — M07 Monitoring
- v1.4.0 — M08 Backend Hardening
- v2.0.0 — M09 Final Beta Verification

### Contributing
Open issues/PRs via GitHub. Tests must pass: `pytest -q`.

### License
**Not yet licensed.** No LICENSE file is present and no license has been chosen. This release blocker requires owner approval. This project is provided "as is" for evaluation without a license grant; no rights to use, modify, or redistribute are granted until a license is chosen and approved by the owner.