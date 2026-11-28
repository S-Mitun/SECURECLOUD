# 🛡️ SecureCloud

> **Security-first cloud storage.** Every upload is analysed by a multi-layer pipeline (magic-byte validation, optional ClamAV signatures, static heuristics, and a LightGBM classifier) before it is stored, shared or served. Verdicts are explained, every security event is recorded, and a SOC console provides application-level incident response.

> 🚀 **Live demo:** **[https://securecloud-xur0.onrender.com](https://securecloud-xur0.onrender.com)**  
> 🩺 **Health / deployed commit:** [https://securecloud-xur0.onrender.com/health](https://securecloud-xur0.onrender.com/health)  
> ⏱️ Hosted on Render's free tier: the first visit after ~15 idle minutes takes 30–60 s while the service wakes up. Demo data resets on each redeploy.

[![CI / CD](https://github.com/S-Mitun/SECURECLOUD/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/S-Mitun/SECURECLOUD/actions/workflows/ci.yml)
[![Live health](https://github.com/S-Mitun/SECURECLOUD/actions/workflows/live-health.yml/badge.svg)](https://github.com/S-Mitun/SECURECLOUD/actions/workflows/live-health.yml)
[![Live](https://img.shields.io/website?url=https%3A%2F%2Fsecurecloud-xur0.onrender.com%2Fhealthz&label=securecloud-xur0.onrender.com&up_message=online&down_message=sleeping)](https://securecloud-xur0.onrender.com)
[![Deploy to Render](https://render.com/images/deploy-to-render-button.svg)](https://render.com/deploy?repo=https://github.com/S-Mitun/SECURECLOUD)
![Backend](https://img.shields.io/badge/Backend-FastAPI-009688?logo=fastapi&logoColor=white)
![Frontend](https://img.shields.io/badge/Frontend-React%2019%20%2B%20Vite%208%20%2B%20Tailwind%204-61DAFB?logo=react&logoColor=black)
![Release](https://img.shields.io/badge/release-v3.1.0-10B981)
![ML](https://img.shields.io/badge/ML-LightGBM%20(CPU)-FF6F00)

> 📘 **Plain-language overview for stakeholders and evaluators:** [docs/SecureCloud_Project_Overview_Guide.docx](docs/SecureCloud_Project_Overview_Guide.docx)

### Release status: v3.1.0

| | |
|---|---|
| **Production** | <https://securecloud-xur0.onrender.com>, deployed from `main` by Render after CI passes |
| **Quality gates** | 222 backend tests · route-level RBAC sweep · dependency check · frontend build · Docker boot test · 20-check live smoke test |
| **Stack** | FastAPI · SQLAlchemy · LightGBM · React 19 · React Router 7 · Vite 8 · Tailwind CSS 4 · Docker (Python 3.11 / Node 26) |
| **Remaining work** | See [Final things to do](#11-final-things-to-do) |

---

## Contents
1. [Features](#1-features)
2. [Architecture](#2-architecture)
3. [Security model](#3-security-model)
4. [Quick start (local)](#4-quick-start-local)
5. [Deploying to Render (free) & CI/CD](#5-deploying-to-render-free--cicd)
6. [Configuration](#6-configuration)
7. [Testing](#7-testing)
8. [Demo walkthrough](#8-demo-walkthrough)
9. [Honest capability matrix](#9-honest-capability-matrix)
10. [Project layout](#10-project-layout)
11. [Final things to do](#11-final-things-to-do)

---

## 1. Features

| Area | What it does |
|---|---|
| **Storage** | Per-user vaults with quotas, versioning + rollback, recycle bin, rename, S3-compatible object storage with local fallback |
| **Threat analysis** | Magic-byte/MIME checks, double-extension and PE-header heuristics, Shannon entropy, LightGBM classifier, optional ClamAV; explainable 0–100 % threat score |
| **Quarantine** | Malicious uploads are isolated, blocked from preview/download/sharing for non-admins, and can be released by the SOC |
| **Sharing** | Expiring public links, server-enforced passwords, view-only mode, revocation, access counting |
| **Confidential vault** | AES-256-GCM with PBKDF2-derived keys, progressive PIN lockout (30 min → 2 h → permanent) |
| **Identity** | Session-bound JWTs, real logout/revocation, email or authenticator-app (TOTP) 2FA, password reset, role management |
| **SOC console** | Dashboards, threat correlation, user risk profiling, SOAR-style policies, IP guard, audit logs, sessions, reports (JSON/CSV/PDF) |
| **Operations** | `/health` with honest component status and deployed commit, Prometheus `/metrics`, request IDs, structured logs, CI-gated deploys with live verification |

## 2. Architecture

```
                 Browser  ──  React 19 SPA (Vite 8, Tailwind 4 compiled at build time)
                    │  same-origin REST + session JWT / short-lived signed file links
                    ▼
            FastAPI (single container, serves SPA + /api)
   ┌───────────┬──────────────┬───────────────┬──────────────────┐
   ▼           ▼              ▼               ▼                  ▼
 Auth &     Postgres or    S3 / R2 or      Scanner pipeline    SOC engines
 sessions   SQLite         local disk      magic bytes →       risk, correlation,
 (bcrypt,   (SQLAlchemy)   (presigned      ClamAV (optional) → policies, audit
 TOTP)                     redirects)      heuristics → LightGBM
```

Content is never served straight from the database's file path. Every byte that leaves the API goes through `backend/app/services/content_delivery.py`. That module adds a sandbox CSP to active content (HTML/SVG/XML/JS), sets RFC 5987 filenames, redirects S3 objects through presigned URLs, and returns 404 when bytes are missing instead of making up content.

## 3. Security model

| Control | Implementation |
|---|---|
| **Sessions** | Every access token carries a `sid` bound to a `user_sessions` row. Logout, password reset, role change and SOC "terminate session" revoke it immediately. |
| **Roles** | `USER`, `SECURITY_ANALYST`, `ADMIN`, enforced server-side. Self-registration only creates `USER` accounts. Admins promote via `PUT /api/soc/users/{id}/role`. Supabase tokens only gain roles from `app_metadata`, never the user-editable `user_metadata`. |
| **2FA** | One-time codes are stored as keyed hashes, expire after 10 min, and are single-use. The 2FA-pending token cannot call the API. TOTP enrolment via `/api/auth/2fa/totp/*`. |
| **File access** | Owner or admin only. Browser elements use 15-minute signed links (`/api/files/{id}/link`) bound to file + purpose, so the session token never appears in URLs. |
| **Shares** | Passwords are verified server-side. Protected content requires the short-lived token `/verify` issues. Quarantined, confidential or deleted files are never served. |
| **Scanner integrity** | The verified-clean trust registry matches exact SHA-256 only (matching by filename was a scanner bypass). |
| **Vault** | AES-256-GCM per file. Every PIN-checking endpoint shares the lockout. "Saved" PINs are sealed with a server key (protects against DB-only leaks; this is not zero-knowledge). |
| **Abuse limits** | Login lockout (5 failures / 5 min per IP and per account), rate limits on registration, reset and share-password checks, upload size limit. |
| **HTTP hardening** | Strict CSP on the SPA, HSTS in production, `nosniff`, frame and referrer policies, `Permissions-Policy`, request IDs, path-traversal-safe static serving. |

## 4. Quick start (local)

Prerequisites: Python 3.11+ and Node.js 20+.

```bash
pip install -r requirements-dev.txt
npm --prefix frontend ci
npm --prefix frontend run build      # builds the SPA that FastAPI serves
python backend/run.py                # http://127.0.0.1:8000  (auto-reload)
```

For frontend hot-reload, run `npm --prefix frontend run dev` and open http://localhost:5173. Vite proxies `/api` to the backend.

Demo accounts are seeded automatically (configurable, see below). These are the **local** defaults; the live deployment uses its own admin password.

| Portal | Email | Password |
|---|---|---|
| User | `analyst@securecloud.com` | `UserPass123!` |
| Admin SOC | `admin@securecloud.com` | `AdminPass123!` |

## 5. Deploying to Render (free) & CI/CD

**Production:** <https://securecloud-xur0.onrender.com> (Render free web service, Docker runtime, built from `main`).

### Delivery pipeline

```
 pull request ──► Backend tests (222) ──┐
                  Dependency check      ├─► Docker image boot + smoke test ──► ✅ mergeable
                  Frontend build ───────┘
 merge to main ─► same gates ──► Render deploy hook (?ref=<exact SHA>) ──► wait until /health
                                  reports that SHA ──► live smoke test (19 checks) ──► ✅ production
 daily 06:17 UTC ─► live smoke test of production (Live health workflow)
```

- [`ci.yml`](.github/workflows/ci.yml) runs every gate on PRs. On `main` it deploys **the exact commit that passed**, then proves it is live: `/health` reports the deployed `commit` (from Render's `RENDER_GIT_COMMIT`), and [`scripts/smoke_live.py`](scripts/smoke_live.py) checks health, the SPA, security headers, assets and auth boundaries. A failure turns the run red, and **Run workflow** redeploys `main` on demand.
- [`live-health.yml`](.github/workflows/live-health.yml) smoke-tests production daily. A failure emails the repo owner.
- [`dependabot.yml`](.github/dependabot.yml) opens weekly update PRs for pip, npm, Docker and Actions. Each one goes through the same gates.
- The smoke test only makes unauthenticated requests. It never needs credentials or writes data to production.

### One-time setup

1. ✅ **Point the service at `main`:** Render → *securecloud* → Settings → Build & Deploy → Branch = `main` (done for the live service). If you deployed from a Blueprint, also set the Blueprint's branch to `main` so `render.yaml` changes sync.
2. **Let CI deploy:** Render → *securecloud* → Settings → **Deploy Hook** → copy the URL. Then GitHub → *Settings → Secrets and variables → Actions* → **New repository secret** `RENDER_DEPLOY_HOOK_URL` = that URL.
   Without the secret, the CI deploy job is skipped. Render then deploys `main` by itself once CI passes (`autoDeployTrigger: checksPass` in [`render.yaml`](render.yaml)).
3. **Set a private admin password:** in the service's *Environment* tab, set `DEMO_ADMIN_PASSWORD`. The default shown below is public, so don't leave it on a public URL.

### Creating your own deployment

1. Fork or push this repository to GitHub.
2. In Render: **New → Blueprint → select the repo** (or use the *Deploy to Render* button above).
3. Render generates `JWT_SECRET`, `VAULT_SEALING_KEY` and `METRICS_TOKEN`. It asks for the optional values (`DATABASE_URL`, `S3_*`, SMTP, demo passwords); leave any of them blank to skip.
4. After the build, open `https://<service>.onrender.com/health`, then follow the one-time setup above. Change `LIVE_URL` in the two workflow files to your URL.

**Free-tier behaviour you should know about:**
- The service sleeps after about 15 minutes idle. The first request wakes it (roughly 30–60 s).
- The container disk is **ephemeral**. Without `DATABASE_URL`/`S3_*` the app runs on SQLite plus local storage that reset on each deploy or restart; demo accounts are re-seeded. For durable data, add a free Postgres ([Neon](https://neon.tech), or a *new* [Supabase](https://supabase.com) project) via `DATABASE_URL`, and a bucket ([Cloudflare R2](https://developers.cloudflare.com/r2/)) via `S3_*`.
- One worker process: the in-memory rate limiter and telemetry counters assume a single instance.

The same image also runs on Fly.io, Koyeb, Railway or plain `docker run -p 8000:8000 -e JWT_SECRET=... securecloud`.

## 6. Configuration

All settings come from environment variables. See [`.env.example`](.env.example) for the full annotated list. The important ones:

| Variable | Default | Purpose |
|---|---|---|
| `ENVIRONMENT` | auto | `production` on Render/Fly/Koyeb/Railway, otherwise `development` |
| `JWT_SECRET` | generated into `DATA_DIR/.jwt_secret` | Signs session and link tokens. **Set it in production.** |
| `DATABASE_URL` | SQLite in `DATA_DIR` | Postgres URL for durable state |
| `S3_ENDPOINT` / `S3_ACCESS_KEY` / `S3_SECRET_KEY` / `S3_BUCKET` | unset | Object storage; local disk if unset |
| `SMTP_HOST` … | unset | Email delivery for 2FA and reset codes |
| `DEMO_INLINE_CODES` | `true` without SMTP | Show codes on screen (labelled demo mode) |
| `SEED_DEMO_ACCOUNTS` | `true` | Create the demo admin and user |
| `ALLOW_ADMIN_SELF_REGISTRATION` | `false` | Keep false |
| `MAX_UPLOAD_SIZE_MB` | `100` | Per-file upload limit |
| `METRICS_TOKEN` | unset | Bearer token required on `/metrics` when set |

## 7. Testing

```bash
python -m pytest            # 222 tests, about 2 minutes
```

The suite (`tests/`) runs against a throwaway data directory and never touches your `securecloud.db`. It covers:

- **Auth:** registration rules, portal separation, brute-force lockout, session revocation, the 2FA flow and its single-use codes, TOTP enrolment, password reset/change, role management, the Supabase metadata trust boundary
- **Files:** scanning verdicts, signed links, cross-user isolation, quarantine blocking, trust-registry bypass, active-content sandboxing, missing-byte honesty, versions, recycle bin
- **Shares:** server-side passwords, token binding, rate limiting, expiry, revocation, quarantine propagation
- **Vault:** encryption round-trip, sealed saved PINs, lockout on every PIN endpoint
- **Route sweep:** every admin route refuses anonymous callers (401) and users (403); every user route refuses anonymous callers; every admin GET returns without a 5xx; new unauthenticated routes fail the build until whitelisted
- **Platform:** health, headers, SPA fallback, metrics token, env parsing, Render detection

GitHub Actions runs the suite, an undeclared-dependency check, the frontend build, and a Docker boot test with the live smoke script on every PR. See [the delivery pipeline](#delivery-pipeline). To run the live smoke test yourself:

```bash
python scripts/smoke_live.py https://securecloud-xur0.onrender.com
```

## 8. Demo walkthrough

Use the [live demo](https://securecloud-xur0.onrender.com) or a local instance.

1. Sign in to the **User Portal** and upload `demo_test_files/clean_quarterly_report.txt`. Verdict: **CLEAN** (~3 %).
2. Upload `demo_test_files/suspicious_invoice_receipt.pdf.sh`. The double extension and shell indicators score 96 %, the file is **quarantined**, and preview, download and sharing are blocked.
3. Open **Security Details** to see the detection layers and the reasons behind the verdict.
4. Share the clean file with a password and open the link in a private window: content loads only after the password is verified.
5. Sign in to the **Admin SOC Portal** to see the incident, event correlation, user risk, audit log and quarantine vault. Release or delete the file, enforce 2FA, or block an IP.

`python scripts/create_demo_test_files.py` regenerates the harmless demo fixtures.

## 9. Honest capability matrix

| Capability | Status | Notes |
|---|---|---|
| Multi-layer static scanning + LightGBM | Implemented | CPU-only model, loaded once at startup |
| ClamAV signatures | Environment dependent | Used when a `clamd` daemon is reachable; otherwise reported as unavailable, never faked |
| S3-compatible storage | Environment dependent | Local disk fallback is for development and demos |
| Email delivery of codes | Environment dependent | SMTP; demo mode shows codes on screen and says so |
| Supabase Auth | Optional | Tokens are accepted alongside native sessions |
| Distributed rate limiting | Future work | In-memory and single-instance today (Redis for horizontal scale) |
| Dynamic sandbox / EDR | Out of scope | SecureCloud does static analysis; it is not an antivirus, sandbox, EDR or SIEM |

## 10. Project layout

```
backend/app/
  api/            REST routers (auth, files, shares, confidential, recycle_bin, soc, ml, reports, telemetry)
  security/       JWT/session handling, IP guard + rate limits, vault cryptography
  services/       storage, content delivery, scanning glue, risk/threat engines, audit, events
  models/ schemas/ config.py database.py main.py
scanner/          ClamAV client, PE analyser, unified scanner
ml/               feature engineering, training, registry, trained models
frontend/         React 19 SPA (Vite 8 + Tailwind 4)
docs/             plain-language project overview guide (.docx)
tests/            pytest regression suite
scripts/          live smoke test, dataset/model/demo-fixture generators, DB init, Supabase SQL migration
.github/          CI/CD + daily live-health workflows, Dependabot
render.yaml       Render Blueprint      Dockerfile  production image
```

## 11. Final things to do

The app is feature-complete for its demo scope. These are the remaining steps, in priority order, to run it as a durable service.

**Owner actions (dashboard settings, no code changes):**
- [ ] **Set a private `DEMO_ADMIN_PASSWORD`** (and `DEMO_USER_PASSWORD`) in Render → Environment. The defaults in this README are public.
- [ ] **Add the `RENDER_DEPLOY_HOOK_URL` GitHub secret** so CI deploys and live-verifies each tested commit (today Render auto-deploys `main` and the CI deploy step is skipped).
- [ ] **Enable "Allow auto-merge"** (Settings → General) and a branch protection rule on `main` requiring the CI / CD checks, so Dependabot PRs merge themselves once green.
- [ ] **Durable data:** set `DATABASE_URL` to a new free Postgres (Neon, or a new Supabase project) and `S3_*` to a bucket (Cloudflare R2). Until then, files and accounts reset on every redeploy or restart.
- [ ] **Real email:** set `SMTP_*` and `DEMO_INLINE_CODES=false`, so 2FA and reset codes are emailed instead of shown on screen.
- [ ] **Purge history:** the old SQLite DB and sample uploads (including `.exe` test files) are untracked but still in git history. Scrub them with `git filter-repo` if the repository should be clean.

**Engineering follow-ups:**
- [ ] Run the regression suite against Postgres in CI (a `services: postgres` job). Today it runs on SQLite, and the Postgres path is untested.
- [ ] Run a ClamAV sidecar (for example a second Render service or `clamav/clamav` in Docker Compose) so signature scanning shows `AVAILABLE`.
- [ ] Move rate limiting and counters to Redis before running more than one instance.
- [ ] Add Alembic migrations in place of `create_all` + the SQLite column patcher.
- [ ] Split `backend/app/api/soc.py` (~2,000 lines) into focused routers, and add frontend unit tests (Vitest) for the auth, upload and share flows.
- [ ] Add a settings page for TOTP enrolment (the `/api/auth/2fa/totp/*` API exists; the UI doesn't yet).

---

Distributed under the MIT License.
