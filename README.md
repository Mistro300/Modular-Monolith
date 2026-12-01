# VulnOps Audit — Vulnerability Assessment & Reporting Platform

A production-grade, **Security-by-Design** web platform for managing, scoring, triaging, and presenting **OWASP Top 10** security assessments with automated **CVSS v3.1** (and v4.0-ready) scoring, multi-tool scan ingestion (**Nmap XML**, **Burp Suite XML**, **OWASP ZAP JSON/XML**), structured PoC evidence management, retest verification workflows, and dual-mode **Interactive Web & Air-Gapped PDF** executive/technical reporting.

---

## Key Capabilities

- **Exact FIRST.org CVSS v3.1 Engine (`packages/cvss-engine`)**:
  - Shared client/server engine implementing Base, Temporal, and Environmental scoring (including v3.1 `0.9731` / exponent `13` Environmental formula and Appendix A integer `RoundUp`), strict `Environmental > Temporal > Base` precedence, and Strategy Pattern extensibility for CVSS v4.0.
  - **Server-Side Source of Truth**: scores and severities are always recomputed on the backend from the canonical `cvss_vector`.
- **XXE-Safe Multi-Tool Scan Ingestion (`packages/scan-parsers`)**:
  - Imports **Nmap XML**, **Burp Suite XML**, and **OWASP ZAP JSON/XML** into a **2-Step Scan Import Wizard** with a Staging Triage table (`NEW / DUPLICATE / FALSE_POSITIVE / IMPORTED`).
  - Automatic OWASP Top 10:2021 & CWE mapping, SHA-256 file & finding deduplication, and automatic discovery of scoped assets.
- **Structured PoC Builder with True Redaction & EXIF Stripping**:
  - Numbered reproduction steps, HTTP Request/Response logs with **`Redact Selection`** (permanently replaces secrets with `[REDACTED]` before database persistence + `DOMPurify` sanitization), and Drag-and-Drop screenshots validated by raw magic bytes and re-encoded via `sharp` to strip all EXIF/GPS metadata prior to private MinIO/S3 storage.
- **Dual-Mode Reporting (Web + Air-Gapped PDF) & Client Passcode Gate**:
  - **Severity Summary Dashboard** powered by **Apache ECharts** (Risk Posture Gauge, OWASP Top 10 horizontal bar, Severity vs. Status stacked chart, Top Vulnerable Assets).
  - **Final Report Page** (`Full / Executive Only / Technical Only`) with frozen **Report Snapshots**, one-time SHA-256 share tokens, brute-force-protected Passcode Gate (`/shared/[token]`), instant revocation, and self-contained Light-Print A4 PDF generation (`--network=none` Playwright Docker container).
- **Remediation & Retest Workflow**:
  - Client Viewers can submit retest requests with patch release notes; Pentesters/Leads verify fixes (`PASSED_FIXED`, `FAILED_STILL_VULNERABLE`, `PARTIALLY_FIXED`) to automatically transition finding status and update remediation KPIs.
- **Swiss Audit Precision Design System**:
  - Light/Document-First palette (`#1E3A5F` Oxford Navy) for 100% Web-to-PDF fidelity + Pentester Dark Mode (never applied in `@media print`), WCAG AA+ severity palette, full Arabic (`RTL` — `IBM Plex Sans Arabic`) and English (`LTR` — `Plus Jakarta Sans` / `Inter` / `JetBrains Mono`) support via `next-intl`.

---

## Security-by-Design Controls Matrix

| Risk / OWASP Category | Implemented Defense |
| :--- | :--- |
| **A01 Broken Access Control** | Global RBAC (`RolesGuard`) + Project-level membership & tenant isolation (`AssessmentAccessGuard` + `assessment_members`); strict read-only isolation for `CLIENT_VIEWER`; cross-assessment asset IDOR checks; clients blocked from self-verifying retests. |
| **A02 Cryptographic Failures** | OWASP `crypto.scrypt` salted password hashing + `timingSafeEqual`; TOTP MFA secrets encrypted at rest with **AES-256-GCM**; refresh tokens & share tokens stored strictly as SHA-256 hashes; fail-closed env validation (`validateEnv`). |
| **A03 Injection & XSS** | Parameterized queries via **Prisma ORM**; strict NestJS `ValidationPipe` (`whitelist + forbidNonWhitelisted` blocking mass assignment); `DOMPurify` sanitization on Markdown/PoCs; strict HTML escaping in PDF templates. |
| **A05 Security Misconfiguration (XXE / XML Bomb)** | Raw byte-level rejection of `<!DOCTYPE` & `<!ENTITY` (`XmlSecurityError` — CWE-611/CWE-776) + `fast-xml-parser` with `processEntities: false` + 10 MB ceiling; Helmet CSP/HSTS headers. |
| **A07 Identification & Authentication** | Short-lived JWT Access Tokens (in-memory frontend storage, never `localStorage`), separate `JWT_MFA_PENDING_SECRET` preventing MFA bypass, `HttpOnly; SameSite=Strict` rotating Refresh Tokens with **Family Reuse Detection**, RFC 6238 TOTP MFA. |
| **A08 Integrity & File Uploads** | Magic-byte verification blocking SVG/HTML polyglots; `sharp` re-encoding stripping EXIF/GPS metadata; private MinIO buckets with short-lived pre-signed URLs; frozen immutable `ReportSnapshot` JSON payloads. |
| **A09 Audit Logging** | Immutable `audit_logs` capturing auth failures, MFA events, token reuse alerts, XXE blocks, severity changes, retests, PDF exports, and shared link accesses with client IP (`trust proxy`). |
| **A10 SSRF (PDF Renderer)** | Air-gapped Playwright Docker container (`network_mode: "none"`, `read_only: true`, `cap_drop: [ALL]`, non-root `pwuser`); trusted worker pre-fetches images as Base64 Data URIs with strict CSP `default-src 'none'; img-src data:;`. |

---

## Monorepo Architecture

```text
vuln-report-platform/
├── apps/
│   ├── api/                 # NestJS 11 + Prisma ORM + PostgreSQL 16 + MinIO/S3
│   └── web/                 # Next.js 15 + Tailwind CSS + Radix UI + ECharts + next-intl
├── packages/
│   ├── cvss-engine/         # Shared FIRST.org CVSS v3.1 engine (23 unit tests)
│   ├── scan-parsers/        # XXE-safe Nmap, Burp, OWASP ZAP parsers (5 unit tests)
│   └── shared-types/        # Shared enums, DTOs, OWASP Top 10:2021 taxonomy
├── infrastructure/
│   └── docker/pdf-renderer/ # Air-gapped Playwright Chromium container (--network=none)
├── samples/                 # Sanitized demo scan files (nmap_demo.xml, burp_demo.xml, zap_demo.json)
└── docker-compose.yml       # PostgreSQL 16, Redis 7, Chainguard MinIO, Air-gapped PDF Renderer
```

---

## Quick Start (Local Development & Portfolio Demo)

```bash
# 1. Install workspace dependencies
pnpm install

# 2. Configure environment (update secrets for production!)
cp .env.example .env
cp .env.example apps/api/.env

# 3. Start PostgreSQL (5434), Redis (6380), and MinIO (9010/9011)
docker compose up -d postgres redis minio

# 4. Generate Prisma client, sync schema, and seed OWASP Top 10 + FinTrust Demo
pnpm db:generate
pnpm db:push
pnpm db:seed

# 5. Run all unit tests (CVSS Engine + Scan Parsers + API AppSec Controls)
pnpm test

# 6. Start Backend API (port 4000) and Frontend Web (port 3000)
pnpm dev:api
pnpm dev:web
```

### Demo Mode Accounts (`NEXT_PUBLIC_DEMO_MODE=true`)
Password for all demo accounts: `DemoPass#2026!`
- **AppSec Admin:** `admin@vulnops.demo`
- **Lead Pentester:** `lead@vulnops.demo`
- **Pentester:** `pentester@vulnops.demo`
- **Client Viewer (Read-Only):** `client@fintrust.demo`
- **Pre-Seeded Client Share Link:** `http://localhost:3000/shared/demo-fintrust-q4-2026-report-token` (Passcode: `246810`)
- **Sample Scan Files for 2-Step Import Wizard:** `samples/nmap_demo.xml`, `samples/burp_demo.xml`, `samples/zap_demo.json`
