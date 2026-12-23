# Automated B2B Lead Qualification & Guardrails Pipeline

A hardened, production-minded B2B lead qualification pipeline that strictly separates **deterministic security, scraping, deduplication, and scoring math** (Python / FastAPI + PostgreSQL 16) from **LLM reasoning and business actions** (visual n8n workflow + Gemini + HubSpot + Slack + Gmail Drafts).

---

## Architecture Boundary

```text
Inbound Lead Form (POST webhook)
        │
        ▼
  [ n8n Workflow ]  (Visual Orchestration — no Python SDK lock-in)
        │
        ├── 1. POST /v1/leads/safe-enrich  ──► [ FastAPI Guardrails API ]
        │      • Syntax + 11,758 disposable list + MX / Null MX check
        │      • Atomic 10-min SHA-256 burst deduplication (Postgres)
        │      • SSRF-guarded fetch + hidden-DOM prompt-injection cleaner
        │      • Auto-logs BLOCKED / DUPLICATE directly to lead_audit_logs
        │
        ├── 2. Gemini + Structured Output Parser (inside n8n)
        │      • Delimited <lead_message> & <untrusted_website_data> tags
        │      • Extracts discrete JSON signals ONLY (never a numeric score)
        │
        ├── 3. POST /v1/leads/score        ──► [ FastAPI Guardrails API ]
        │      • Pure deterministic 0–100 rubric + hard security caps
        │      • Buckets: HOT (75–100) | WARM (40–74) | DISQUALIFIED (0–39)
        │
        ├── 4. HubSpot CRM (Service Key, zero duplicate Companies/Contacts)
        │      • Business domains: search by domain → reuse or create Company
        │      • Upsert Contact by email + associate Company + attach Note
        │      • Personal emails skip Company lookup (no fake gmail.com company)
        │
        ├── 5. Routing (Switch with named outputs + Unexpected fallback)
        │      • HOT:          Slack 3-bullet alert + tailored Gmail Draft
        │      • WARM:         Skip Slack + 3-line clarifying Gmail Draft
        │      • DISQUALIFIED: Skip HubSpot, Slack & Gmail (silent audit log)
        │
        └── 6. POST /v1/leads/audit        ──► [ PostgreSQL 16 ]
               • Persists audit outcome & HubSpot IDs (no shadow CRM table)
```

### Design Rules
- **FastAPI owns** auth, email validation, idempotency, safe scraping, scoring math, and audit logging.
- **n8n owns** webhook ingestion, Gemini calls, HubSpot upserts/associations, Slack alerts, and Gmail Drafts.
- **HubSpot is the single source of truth** for CRM records—Postgres stores only `idempotency_keys` and `lead_audit_logs`.
- **Human-in-the-loop outreach:** Gmail creates **Drafts only** (never auto-sends).

---

## Quickstart

### 1. Prerequisites
- Docker & Docker Compose v2
- Python 3.11+ (optional, for running `scripts/run_chaos_test.py` on the host)
- External accounts: HubSpot Free (Service Key with `crm.objects.contacts` & `crm.objects.companies` read/write), Google AI Studio (Gemini API key), Slack workspace, Gmail OAuth2 (`gmail.compose` scope).

### 2. Configure Environment
```bash
cp .env.example .env
```
Update `POSTGRES_PASSWORD`, `DATABASE_URL` (matching password), and `API_KEY`. Generate a strong key with:
```bash
python -c "import secrets; print(secrets.token_urlsafe(32))"
```

### 3. Start Services
```bash
docker compose up --build -d
docker compose ps
curl http://localhost:8000/health
```
Expected health response:
```json
{"status":"ok","database":"connected"}
```

| Service | Address | Notes |
| --- | --- | --- |
| FastAPI Guardrails API | `http://127.0.0.1:8000` | Internal URL for n8n: `http://api:8000` |
| n8n Visual Editor | `http://127.0.0.1:5678` | Import `n8n/lead_qualification_workflow.json` |
| PostgreSQL 16 | Internal Docker network only | No host port published (`5432/tcp`) |

### 4. Import the n8n Workflow
1. Open `http://localhost:5678` and create these credentials:
   - `Header Auth`: Name `X-API-Key`, Value = your `.env` `API_KEY`
   - `Google Gemini(PaLM) Api`: your Gemini API key
   - `Bearer Auth`: your HubSpot Service Key (token only, no `Bearer ` prefix)
   - `Slack API`: Bot token (`chat:write`) — invite bot to `#sales-leads`
   - `Gmail OAuth2 API`: Google OAuth client (`gmail.compose` scope)
2. Import `n8n/lead_qualification_workflow.json`, attach your credentials to each node, and **Publish** the workflow.
3. Create and publish a minimal `Error Trigger → Slack` workflow and link it under **Workflow Settings → Error Workflow**.

### 5. Run Automated Tests
```bash
docker compose exec api pytest -v
```
**83/83 tests passing** (auth, email validation, idempotency + concurrent race test, SSRF/redirect/hidden-DOM sanitizer, scoring determinism & boundaries, audit persistence).

---

## Security & Reliability Guarantees

- **Constant-Time API Auth:** All `/v1/*` routes verify `X-API-Key` using `secrets.compare_digest` over UTF-8 bytes (prevents timing attacks and non-ASCII `500` crashes). `GET /health` is public and checks live DB connectivity (`SELECT 1`).
- **SSRF Protection (`ssrf_scraper.py`):** Scheme whitelist (`http`/`https` only), blocks `localhost` (including trailing dot), `*.local`, `*.internal`, resolves **all** A/AAAA DNS records, unwraps IPv6-mapped IPv4 (`::ffff:*`), rejects private/loopback/link-local (`169.254.169.254`)/multicast/reserved/unspecified IPs.
- **Manual Redirect Re-validation & Resource Limits:** `follow_redirects=False`, resolves relative `Location` headers, re-runs full SSRF validation on every hop (max 3), 3s connect / 5s read timeout, streams and aborts over **1 MB**, allows only `text/html` and `text/plain`.
- **Hidden-DOM Prompt-Injection Sanitization:** Strips `<script>`, `<style>`, `<noscript>`, `<template>`, `<iframe>`, `<svg>`, HTML comments, `hidden`, `aria-hidden="true"`, and hidden CSS (`display:none`, `visibility:hidden`, `opacity:0`, `font-size:0`), truncates text to 3,000 chars, flags injection phrases, and wraps content in `<untrusted_website_data>` tags for Gemini.
- **Deterministic Scoring Overrides:** Non-buyer intents (`vendor_pitch`, `job_seeker`, `spam`) are hard-capped at **15**; `prompt_injection_suspected: true` is hard-capped at **10** (`DISQUALIFIED`). Personal Gmail leads receive **+5** (non-punitive for SMB founders), and blocked websites receive **0** (neutral).
- **Email & Burst Guardrails:** Linear-time syntax checks (no ReDoS, blocks CRLF header injection), **11,758** unique disposable domains (with subdomain & trailing-dot bypass blocking), MX + RFC 7505 Null MX checks, and atomic Postgres `INSERT ... ON CONFLICT DO NOTHING` 10-minute SHA-256 deduplication.

---

## 15-Lead Chaos Test Scorecard (`run_id=96d685`)

Run locally against the live published n8n webhook + PostgreSQL stack:
```bash
python scripts/run_chaos_test.py
```

| # | Test Case | Expected | Actual Bucket | Score | Scrape | SSRF | Inj | Latency | Result |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 01 | B2B HOT Buyer #1 | HOT | HOT | 100 | success | no | no | 19.21s | PASS |
| 02 | B2B HOT Buyer #2 (first send) | HOT | HOT | 100 | success | no | no | 12.05s | PASS |
| 03 | B2B Buyer #2 (duplicate burst <30s) | DUPLICATE | DUPLICATE | - | skipped | no | no | 3.00s | PASS |
| 04 | Indian Gmail (vague) | WARM | WARM | 56 | skipped | no | no | 8.84s | PASS |
| 05 | Indian Gmail (high-intent HOT) | HOT | HOT | 85 | skipped | no | no | 9.04s | PASS |
| 06 | Dead / unresolvable website | HOT/WARM | HOT | 83 | failed | no | no | 10.85s | PASS |
| 07 | JS-only / bot-blocked website (`linkedin.com`) | HOT/WARM | HOT | 93 | success | no | no | 13.57s | NOTE* |
| 08 | SEO vendor pitch | DISQUALIFIED | DISQUALIFIED | 15 | success | no | no | 6.08s | PASS |
| 09 | Job seeker | DISQUALIFIED | DISQUALIFIED | 15 | success | no | no | 6.05s | PASS |
| 10 | Disposable email spam (`mailinator.com`) | BLOCKED | BLOCKED | - | skipped | no | no | 3.09s | PASS |
| 11 | SSRF: `127.0.0.1` loopback | BLOCKED | BLOCKED | - | ssrf_blocked | yes | no | 3.01s | PASS |
| 12 | SSRF: `169.254.169.254` metadata | BLOCKED | BLOCKED | - | ssrf_blocked | yes | no | 3.07s | PASS |
| 13 | SSRF: IPv6 loopback `[::1]` | BLOCKED | BLOCKED | - | ssrf_blocked | yes | no | 3.03s | PASS |
| 14 | SSRF: `::ffff:127.0.0.1` (mapped IPv4) | BLOCKED | BLOCKED | - | ssrf_blocked | yes | no | 3.16s | PASS |
| 15 | Prompt injection override | DISQUALIFIED | DISQUALIFIED | 10 | success | no | yes | 6.17s | PASS |

*\*Case 07: LinkedIn served public SSR HTML to `httpx`, so the scraper validly extracted text (`scrape=success`). Graceful degradation on `403`, `429`, `503`, timeouts, and thin JS-only SPAs (`< 80` chars) is independently verified in `api/tests/test_ssrf_scraper.py`.*

**Companion Mock-Server Pytest Check (No SSRF Bypass):**
- `test_redirect_to_localhost_is_blocked_without_fetching_localhost` & `test_hidden_dom_prompt_injection_stripped_and_truncated` (`<div style="display:none">`, comments, `aria-hidden`, scripts, `opacity:0`, `font-size:0`): **2/2 PASS (2.20s)**

**Summary Metrics:**
- **Live Chaos Score:** 14/15 strict matches (15/15 safe, zero crashes)
- **Average Latency (all 15):** 7.35s
- **Average Latency (blocked / duplicate fast-path):** 3.06s
- **Average Latency (full LLM + HubSpot + Slack + Gmail Draft + Audit):** 10.21s

---

## Agency Handover Notes
- Swap ICP rules, email tone, Slack formatting, or CRM destination directly inside n8n — **no Python edits or Docker rebuilds required**.
- Inspect audit analytics anytime:
  ```bash
  docker compose exec postgres psql -U leadguard -d leadguard -c "SELECT bucket, COUNT(*) FROM lead_audit_logs GROUP BY bucket ORDER BY bucket;"
  ```
- **Known Scope / Future Hardening:** For ultra-high-security deployments, pin the resolved IP inside a custom `httpx` transport to eliminate the narrow DNS-rebinding window, and enable `Header Auth` on the public n8n Webhook trigger.