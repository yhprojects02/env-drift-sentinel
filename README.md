# Env Drift Sentinel

Multi-environment configuration drift auditor, secret leak scanner (regex + Shannon entropy), and production safety gate built with **C# / .NET 8 Minimal API**, **PostgreSQL (`Npgsql`)**, and a light-first architectural Vanilla ES Modules frontend.

Live Demo: **https://env-drift-sentinel-demo.easyflowtech.com**

## Why This Exists

Production outages and credential leaks frequently happen right before release when `.env.example`, Staging, and Production drift out of sync:

- A teammate adds a new `LHDN_CLIENT_SECRET` or `MAILGUN_API_KEY` locally and to Staging, but forgets to inject it into Production (Dokploy / Kubernetes / Cloud Run).
- Someone accidentally pastes a real PostgreSQL connection string or high-entropy signing key into `.env.example` and commits it to Git.
- Production ships with `DEBUG_MODE=true`, `ASPNETCORE_ENVIRONMENT=Development`, a `localhost` payment URL, missing `?sslmode=require`, or the exact same webhook signing secret as Staging.

**Env Drift Sentinel** catches these issues in one pass across both `.env` files and nested ASP.NET Core `appsettings.json` documents, then generates masked deployment patches (`.env` patch, Docker `-e` flags, and `appsettings.json` snippet) ready for secret managers.

## Key Capabilities

- **Dual-Format Config Parser (`ConfigParser.cs`)**: Parses standard `.env` syntax (`export`, single/double quotes, inline `#` comments) and automatically flattens nested `appsettings.json` objects using `__` double-underscore notation.
- **Secret Leak Detection (`DriftEngine.cs`)**: Scans committed `.env.example` templates with compiled regex rules (AWS Access Keys, GitHub PATs, Stripe Live Keys, PEM private keys, hardcoded JWTs, embedded PostgreSQL passwords) plus Shannon entropy scoring (`>= 3.85 bits/char` on sensitive keys).
- **Production Safety Invariants**: Flags missing Production keys, weak placeholder secrets (`changeme`, `password123`, `<SET_...>`), `localhost`/`127.0.0.1` URLs in Production, PostgreSQL URIs missing `sslmode=require`, `DEBUG_MODE=true` / `Development` mode, Staging/Production secret reuse, invalid numeric ports/timeouts, and undocumented stray keys.
- **Masked Deployment Patches**: Exports ready-to-paste `.env`, Docker/Dokploy `-e`, and `appsettings.json` patches where sensitive keys are always replaced with `<SET_FROM_SECRET_MANAGER>`.
- **PostgreSQL Audit Persistence (`AuditStore.cs`)**: Persists every scan verdict and metric to isolated schema `env_drift_sentinel.drift_audits` via `Npgsql` (auto-applying `migrations/001_init.sql` on startup), with automatic in-memory fallback when `DATABASE_URL` is omitted.

## Tech Stack

- **Backend**: C# 12 / .NET 8 (`Microsoft.NET.Sdk.Web`, ASP.NET Core Minimal API)
- **Database**: PostgreSQL 16 via `Npgsql` 8.0.5 (isolated schema `env_drift_sentinel`)
- **Frontend**: Vanilla ES Modules + Architectural Light-First CSS (`Space Grotesk` + `IBM Plex Mono`, `Motion: On / Reduced` toggle)
- **Container & CI/CD**: Multi-stage `.NET 8` Docker image built automatically to GHCR (`linux/amd64`) via GitHub Actions and deployed on Dokploy

## Local Development

### Prerequisites

- [.NET 8 SDK](https://dotnet.microsoft.com/download/dotnet/8.0)
- Optional: PostgreSQL database (if `DATABASE_URL` is unset, the server runs cleanly with in-memory audit history)

### Run Tests & Start Locally

```bash
# 1. Copy environment template (or use your own PostgreSQL DATABASE_URL)
cp .env.example .env

# 2. Run the built-in 16-assertion verification suite
dotnet run -- --test

# 3. Start the web server (default http://localhost:8080)
dotnet run
```

Open `http://localhost:8080` in your browser.

## API Endpoints

| Method | Endpoint | Description |
| --- | --- | --- |
| `GET` | `/api/health` | Runtime health check, `.NET 8` metadata, and active `storageMode` (`postgres` or `memory`) |
| `GET` | `/api/presets` | Returns 4 built-in multi-environment drift scenarios (`.env` and `appsettings.json`) |
| `POST` | `/api/scan` | Audits `{ projectLabel, templateText, stagingText, productionText }`, persists summary, and returns findings, matrix, and masked patches |
| `GET` | `/api/history` | Returns the latest 15 persisted audit records |

## Docker & Dokploy Deployment

```bash
# Build local image
docker build -t env-drift-sentinel:local .

# Run container on port 8080
docker run --rm -p 8080:8080 \
  -e PORT=8080 \
  -e DB_SCHEMA=env_drift_sentinel \
  -e DATABASE_URL="postgresql://user:pass@host:5432/all_projects?sslmode=require" \
  env-drift-sentinel:local
```

When pushed to `main`, `.github/workflows/build.yml` builds and publishes `ghcr.io/yhprojects02/env-drift-sentinel:latest` (`linux/amd64`) for one-click deployment in Dokploy on port `8080`.
