# Cybokron Forbidden Content Checker

Cybokron Forbidden Content Checker is a secure, multilingual, WordPress-first scanning platform for detecting forbidden keywords across websites at scale.

Current release: **[v3.3.3](https://github.com/ercanatay/cybokron-forbidden-content-checker/releases/tag/v3.3.3)** (December 28, 2026)

Reliability and security release. Included changes in this release:
- Findings of a site that could not be read are no longer reported as resolved. Comparisons list them as `unverified`.
- CSV, JSON and XLSX reports are signed like PDF reports. Recipients check them with `php bin/verify-report.php` or OpenSSL.
- Secrets in the table `webhooks` are encrypted in the database.
- A failed export is a message on the page, not JSON in a new tab.
- Dependabot proposes updates of the pinned base image and CI actions, and 23 translations are corrected.

Upgrade notes:
- Back up the database and `.env` first, and restart the worker after the update. No setting has to be changed.
- If you use the table `webhooks`: its secrets are encrypted at the first start, and version 3.3.2 cannot read them afterwards. Keep your own copy.
- If a program reads comparisons, let it read `unverified` as well. These findings used to be in `resolved`.

[docs/SECURITY.md](docs/SECURITY.md#upgrading-from-332) has the details. If you come from an earlier version, read the notes for [v3.3.2](#what-is-new-in-v332) and [v3.3.1](#what-is-new-in-v331) as well.

See [CHANGELOG.md](CHANGELOG.md) for the full list and [docs/SECURITY.md](docs/SECURITY.md) for safe settings, what is covered and what is not.

> **What a scan checks:** only the text of links, not the text of pages, scripts or images. "No findings" does not prove that a site is clean, see [What a scan does not find](docs/SECURITY.md#what-a-scan-does-not-find).

## Table of Contents

1. Overview
2. Screenshots
3. What Is New in v3.3.3
4. What Is New in v3.3.2
5. What Is New in v3.3.1
6. What Is New in v3.3
7. What Is New in v3.2
8. Core Capabilities
9. Architecture
10. Requirements
11. Quick Start
12. Configuration
13. Security Model
14. API Reference
15. Queue and Worker
16. Scheduled Scans
17. Internationalization (10 languages)
18. Tags
19. Reporting and Exports
20. Monitoring and Operations
21. Automatic Updater
22. Compatibility and Migration
23. Testing and CI
24. Troubleshooting
25. Changelog and Release Policy
26. License

## Overview

v3 upgrades the project from a single-file checker to a modular application with:

- Web UI + REST API (`/api/v1/*`)
- SQLite persistence
- Role-based access control (`admin`, `analyst`, `viewer`)
- Secure scanning pipeline with SSRF protection and retry/circuit-breaker logic
- Queue + worker model for large batches
- Localization in 10 languages (including Turkish and Arabic/RTL)
- Multi-format reporting (`csv`, `json`, `xlsx`, `pdf`)

## Screenshots

All screenshots use made-up demo data (`example.com` / `demo.test` domains).

### Login

![Login screen with language selector and optional MFA code](docs/screenshots/login.png)

### Scan workspace

![New scan form with progress bar, scan summary and export buttons](docs/screenshots/scan-workspace.png)

### Findings

![Findings table with highlighted keywords, severity and source](docs/screenshots/findings.png)

### Dashboard

![Dashboard with totals and top keywords](docs/screenshots/dashboard.png)

### Tags and scheduled scans

![Color-coded tags and recurring scan schedules](docs/screenshots/tags-schedules.png)

### Software updates

![Software update panel with an approved update waiting for the CLI](docs/screenshots/software-updates.png)

### Dark theme

![Scan workspace in the dark theme](docs/screenshots/dark-theme.png)

### Mobile

<img src="docs/screenshots/mobile.png" alt="Findings shown as cards on a phone-width screen" width="390">

## What Is New in v3.3.3

- **Comparisons**: `unverified` next to `resolved`, with `target_status` and `error_code`; `unverified_target_count` in trends; a note in the scan summary
- **Reports**: detached signature for CSV, JSON and XLSX in the header `X-FCC-Report-Signature` and from `GET /reports/{id}.{format}.sig`; `bin/verify-report.php --signature`
- **Webhooks**: secrets in the database are encrypted with AES-256-GCM; a webhook whose secret cannot be read is not sent
- **Interface**: reports are downloaded without a new tab, and errors are explained on the page
- **Dependencies**: `.github/dependabot.yml` for the base image, the CI actions and Composer, with [review steps](docs/SECURITY.md#pinned-dependencies)
- **Translations**: corrections in 9 languages

## What Is New in v3.3.2

- **PDF reports**: standard signature (RSA-3072, SHA-256), all findings attached as JSON, `bin/verify-report.php`, certificate from `bin/keys.php` or `GET /reports/certificate`
- **Webhooks**: signed as described by [Standard Webhooks](https://www.standardwebhooks.com), sent through the SSRF guard, repeated after temporary failures
- **Ownership**: analysts change their own scans, schedules and rules only (`403`, `not_owner`); reading stays shared
- **MFA**: secrets are encrypted with AES-256-GCM
- **Scanning**: `FCC_ALLOWED_PORTS`, IPv6 spellings of IPv4 addresses follow the domain policy, names with letters like `ş` work on macOS
- **Comparisons**: `suppressed` and `was_suppressed` next to `new` and `resolved`; hidden findings are counted in trends and on the dashboard
- **Docker and CI**: `www-data` on port 8080, no capabilities, base image pinned by digest, actions pinned to commits, `tests/docker-smoke.sh`
- **Interface**: note on what a scan checks in 10 languages; the phone menu closes when it is left and with `Esc`; focus is kept after login and logout; screen readers get each message once; explanation when JavaScript is off
- **Documentation**: [docs/SECURITY.md](docs/SECURITY.md) with threat model, safe settings and accepted risks

Upgrade notes for 3.3.1, see also [docs/SECURITY.md](docs/SECURITY.md#upgrading-from-331):

- Back up the database and `.env` first. MFA secrets are encrypted at the first start, and version 3.3.1 cannot read them afterwards.
- Set `FCC_ALLOWED_PORTS` if you scan other ports than 80 and 443.
- Webhooks need HTTPS and a public address. List receivers in your own network in `FCC_WEBHOOK_INTERNAL_HOSTS`.
- The PHP extension `zlib` is required. Restart the worker after the update.
- Docker: the container listens on port 8080 instead of 80. On Linux run `sudo chown -R 33:33 storage`.
- If you maintain a copy of this repository on GitHub, turn on private vulnerability reporting (Settings, Security), so that problems can be reported confidentially.

## What Is New in v3.3.1

- **API tokens**: enforced scopes, `GET /auth/tokens`, `DELETE /auth/tokens/{id}`, 90 days default lifetime
- **Accounts**: `bin/user.php` for passwords, roles, MFA, tokens and ending all access
- **Policies and rules**: `DELETE /domain-policies/{id}`, `POST /suppression-rules/{id}/toggle`, hidden findings are counted
- **Limits**: size of answers, scans, sitemaps and request bodies (`422 limit_exceeded`, `413`)
- **Monitoring**: `/metrics` needs a login or a `metrics:read` token, `/readyz` returns no queue length
- **Updater**: approval bound to a commit, verified rollback, no zip archive over a git repository

In detail:

- No default credentials: published example secrets and passwords are refused, and accounts are managed with `php bin/user.php`.
- Scans connect only to the address that passed the SSRF check, and the domain policy applies to every request: pages, redirects, sitemaps and next pages.
- API token scopes are enforced (`403` without the scope, `422` for unknown scopes). Tokens can be listed and revoked, and new ones expire after 90 days by default.
- Sessions are checked against the database for every request, so role changes, revocation and disabled accounts take effect at once.
- Repeated failed logins are delayed, an MFA code works once, and visitors cannot use up the rate limit of logged-in users.
- Updates install exactly the approved commit, and `rolled_back` is reported only after the old code has been verified.
- Oversized answers no longer stop the worker, and a job is given up after three interruptions. Targets, keywords and sitemap requests have limits.
- CSV reports neutralize formulas; XLSX cells are written as text.
- Findings hidden by suppression rules are stored and counted in scans and reports (`?includeSuppressed=1` lists them). Changes of rules and settings are audited.
- `Content-Security-Policy` and other security headers, restricted file permissions, and a `.dockerignore` that keeps `.env` and `storage/` out of the image.
- New settings for limits, sessions, tokens, proxies, audit retention and HSTS, see [Configuration](#configuration).

Upgrade notes for 3.3.0 and earlier:

- `FCC_APP_SECRET` must be set to a value of your own; otherwise the application answers `503 setup_required`.
- Recommended in `.env`: `FCC_APP_DEBUG=0`. Set `FCC_COMPAT_LEGACY_ENABLED=0` if nothing uses `/forbidden_checker.php`, `FCC_UPDATE_ALLOW_ZIP_FALLBACK=0` for git installations (without git it turns updates off), and `FCC_TRUSTED_PROXIES` behind a reverse proxy.
- Restart the worker after the update. All users have to log in again once.
- Review existing API tokens and suppression rules. Older tokens without an expiry stay valid until they are revoked (`php bin/user.php tokens`), and older broad rules stay active.
- Prometheus needs a token with the scope `metrics:read`; `/metrics` is no longer public.
- Web server, worker and cron must run as the same user, unless the database is group-writable.

## What Is New in v3.3

- **New interface**: light and dark themes, self-hosted IBM Plex Sans and JetBrains Mono, section links, skip link and keyboard-friendly dialogs
- **Phone layout**: menu and finding cards
- **Safer defaults**: `.env` loading, API token expiry, role check on the legacy endpoint
- **More reliable scanning**: better keyword matching, sitemap redirects checked against the SSRF policy, cron and queue fixes
- **Exports**: RFC 4180 CSV, valid XLSX with control characters, correct PDF match counts

## What Is New in v3.2

- **Sitemap.xml Auto-Discovery**: auto-detect URLs from target site's sitemap
- **Scheduled Scans**: recurring scans on daily/weekly/monthly/hourly basis
- **Tag System**: organize and filter scans with color-coded tags
- **Bulk URL Import**: import from CSV/TXT with deduplication
- **Dashboard**: aggregated statistics, top keywords, daily activity
- Modular architecture under `src/`, `public/`, `database/`, `locales/`, `tests/`
- New API envelope and stable error model
- Auth hardening (Argon2id, CSRF, secure sessions, API tokens)
- Deterministic scan queue behavior and resumable worker flow
- Baseline diff and trend analytics
- Full release documentation + changelog-driven versioning

## Core Capabilities

1. Role-based access control (`admin`, `analyst`, `viewer`)
2. Session login + API token authentication
3. Optional TOTP MFA support
4. Domain allowlist/denylist policy enforcement
5. WordPress-first scan strategy with generic HTML fallback
6. Include/exclude keyword model and regex mode (excluding removes keywords from the search, it does not filter findings)
7. Retry with backoff + jitter and per-domain circuit breaker
8. False-positive suppression rules
9. Historical scan records and immutable run outputs
10. CSV, JSON, XLSX and PDF reports with a signature that others can verify
11. Signed webhooks and email notifications
12. Health/readiness/metrics endpoints
13. Full i18n support for UI and API messages
14. Sitemap.xml auto-discovery for target URL detection
15. Scheduled/recurring scans with cron-like scheduling
16. Tag/label system for scan organization
17. Bulk URL import from CSV/TXT files
18. Dashboard with aggregated statistics

## Architecture

```text
public/
  index.php
  forbidden_checker.php            # deprecated compatibility shim
  .htaccess
  assets/
    app.css
    app.js
    fonts.css
    fonts/                         # self-hosted IBM Plex and JetBrains Mono (SIL OFL 1.1)
src/
  App.php
  Config.php
  bootstrap.php
  Http/
  Domain/
  Infrastructure/
database/
  schema.sql
locales/
  en-US.json tr-TR.json es-ES.json fr-FR.json de-DE.json
  it-IT.json pt-BR.json nl-NL.json ar-SA.json ru-RU.json
bin/
  worker.php
  updater.php
  scheduler.php
  user.php
  keys.php                         # webhook secret, certificate for reports
  verify-report.php                # checks signed reports
docs/
  SECURITY.md
tests/
  run.php
```

## Requirements

- PHP 8.2+
- PHP extensions:
  - `curl`
  - `dom`
  - `intl` (recommended; without it targets with non-ASCII domain names are refused)
  - `mbstring`
  - `openssl`
  - `pdo_sqlite`
  - `zlib`
  - `zip` (recommended)
- Apache/Nginx or PHP built-in server

## Quick Start

### Local (PHP built-in)

```bash
cp .env.example .env
# Set FCC_APP_SECRET (long random value) and FCC_ADMIN_PASSWORD (at least 12 characters) in .env
php -r 'echo bin2hex(random_bytes(32)), PHP_EOL;'
php -S 127.0.0.1:8080 -t public
```

There are no built-in credentials. Without these two settings the application answers `503 setup_required`; the server log names the missing one.

Open: `http://127.0.0.1:8080`

### Docker

```bash
export FCC_APP_SECRET="$(openssl rand -hex 32)"   # keep this value, it must stay the same
export FCC_ADMIN_PASSWORD='...'                   # at least 12 characters
docker compose up --build
```

The port is bound to `127.0.0.1`. Put a reverse proxy with TLS in front of it to publish the service.

The container runs as `www-data` without root, on port 8080. On Linux the mounted `storage/` must belong to that user: `mkdir -p storage && sudo chown -R 33:33 storage`. Update by building a new image; the built-in updater cannot change the code in the container.

Queued scans and schedules need the worker and the scheduler:

```bash
docker compose exec -d app php bin/worker.php
docker compose exec app php bin/scheduler.php --once   # every minute from cron
```

Open: `http://127.0.0.1:8080`

### Shared Hosting

1. Upload repository files.
2. Point document root to `public/`.
3. Ensure `storage/` is writable.
4. Ensure Apache rewrite is enabled (`public/.htaccess` included). The `.htaccess` of the project directory refuses everything but `public/`, in case the document root is wrong; other servers need an own rule for that.
5. Define environment variables in hosting panel.

## Configuration

Primary settings are loaded from environment variables or a `.env` file in the project root.
See: `.env.example`

- Variables that already exist in the process environment take precedence over `.env`.
- Values are literal: one pair of surrounding quotes is removed; there is no interpolation or inline comment support.
- Relative `FCC_DB_PATH` / `FCC_LOG_FILE` values are resolved against the project root.
- `FCC_ADMIN_EMAIL` / `FCC_ADMIN_PASSWORD` create the first administrator while there are no accounts. Changing them later has no effect; use `php bin/user.php`.

Most important variables:

- `FCC_APP_SECRET`: required, no default; published example values are refused. Changing it invalidates all API tokens, MFA secrets and stored webhook secrets, see [docs/SECURITY.md](docs/SECURITY.md#changing-fcc_app_secret)
- `FCC_DB_PATH`: SQLite path (default `storage/checker.sqlite`)
- `FCC_LOG_FILE`: log output path
- `FCC_DEFAULT_LOCALE`: default locale (recommended `en-US`)
- `FCC_ALLOW_PRIVATE_NETWORK`: keep `0` unless fully trusted internal targets
- `FCC_ALLOWED_PORTS`: ports that scans and sitemap discovery may connect to (default `80,443`; `*` for all)
- `FCC_MAX_RESPONSE_BYTES`, `FCC_MAX_SITEMAP_BYTES`: decoded size of one answer of a scanned site (defaults 5 MB and 10 MB)
- `FCC_MAX_TARGETS_PER_SCAN`, `FCC_MAX_KEYWORDS_PER_SCAN`, `FCC_MAX_CHECKS_PER_SCAN`, `FCC_MAX_CHECKS_PER_SYNC_SCAN`, `FCC_MAX_QUEUED_SCANS_PER_USER`, `FCC_MAX_SITEMAP_REQUESTS`: size of one scan (defaults 1000, 100, 10000, 50, 100, 50); a check is one keyword on one target
- `FCC_SESSION_IDLE_SEC`, `FCC_SESSION_MAX_SEC`: a login ends after 2 hours without a request and after 12 hours in any case
- `FCC_API_TOKEN_DAYS`, `FCC_API_TOKEN_MAX_DAYS`: default and longest lifetime of new API tokens (90 and 365 days)
- `FCC_RATE_LIMIT_USER`, `FCC_RATE_LIMIT_GLOBAL`: requests per minute of one account or address, and of all together; logged-in users and visitors have separate totals
- `FCC_TRUSTED_PROXIES`: addresses or CIDR ranges of your reverse proxies. Set it behind a proxy, or all visitors share one rate limit
- `FCC_HSTS_MAX_AGE`: sends `Strict-Transport-Security` over HTTPS (default `0`, off)
- `FCC_COMPAT_LEGACY_ENABLED`: set to `0` to turn off the deprecated `/forbidden_checker.php` and its button
- `FCC_AUDIT_RETENTION_DAYS`: age at which audit entries are removed (default 365)
- `FCC_APP_DEBUG`: internal messages in answers; ignored while `FCC_APP_ENV=production`
- `FCC_WEBHOOK_URL`: optional global webhook endpoint (HTTPS)
- `FCC_WEBHOOK_SECRET`: signs webhooks; if empty it is derived from `FCC_APP_SECRET`. Show it with `php bin/keys.php webhook-secret`
- `FCC_WEBHOOK_INTERNAL_HOSTS`: webhook receivers in your own network; only these may have a private address or use plain HTTP
- `FCC_EMAIL_ENABLED`: set to `1` to enable email digest notifications
- `FCC_UPDATE_ENABLED`: set to `1` to enable update checking/apply flow
- `FCC_UPDATE_REPO`: GitHub repository slug (default `ercanatay/cybokron-forbidden-content-checker`)
- `FCC_UPDATE_CHECK_INTERVAL_SEC`: periodic check interval (default `21600`, 6 hours)
- `FCC_UPDATE_REQUIRE_APPROVAL`: require admin approval before apply (default `1`)
- `FCC_UPDATE_ALLOW_ZIP_FALLBACK`: allow updates from the release zip for installations without git (default `1`); a git repository never uses it
- `FCC_GITHUB_TOKEN`: optional GitHub token to reduce API rate-limit issues
- `FCC_ADMIN_EMAIL` / `FCC_ADMIN_PASSWORD`: first administrator, see above

### Accounts

Accounts are managed on the command line:

```bash
php bin/user.php list
php bin/user.php create <email> <admin|analyst|viewer>
php bin/user.php password <email>     # also ends all sessions and tokens of the account
php bin/user.php role <email> <admin|analyst|viewer>
php bin/user.php revoke <email>       # ends all sessions and tokens
php bin/user.php disable <email>      # or enable
php bin/user.php mfa <email> on       # or off, e.g. after a lost phone
php bin/user.php tokens               # and: revoke-token <id>
```

Accounts that still have the example password of versions up to 3.3.0 cannot log in; set a new one with `password`.

## Security Model

### Authentication and Authorization

- Session authentication for UI
- Bearer token authentication for automation/API integrations. If a request has a token, its session is not considered
- Role, account status and revocation are read again for every request
- RBAC permissions:
  - `admin`: full administration
  - `analyst`: scans, profiles, rules, reports; changes own records only
  - `viewer`: read-only access to scans/reports/metrics
- One installation is one team: everybody sees all scans, reports and schedules. Only the creator of a record and administrators can cancel, tag, pause or switch it. Use separate installations for customers who must not see each other
- API tokens need a scope for what they do, and never exceed the role of their owner:

| Scope | Allows |
|---|---|
| `scan:read` | read scans, results, rules, tags, schedules, dashboard, update status |
| `scan:write` | start and cancel scans, import, sitemap discovery, create rules, profiles, tags and schedules |
| `report:read` | download reports |
| `metrics:read` | `GET /metrics` |
| `admin:write` | change domain policies, delete tags and schedules, check for updates (administrators only) |

  Issuing and revoking tokens, approving updates and logging out need an interactive login. The default scope is `scan:read scan:write report:read`. Every new token expires.

### Security Controls

- CSRF required for state-changing session-auth requests
- Rate limiting (global + per user/IP). Repeated failed logins of an account are delayed: from the 5th on by 30 seconds, doubling up to 15 minutes, per network
- SSRF protection for every request and redirect of a scan:
  - HTTP(S)-only enforcement
  - private/reserved IP blocking, IPv4 and IPv6
  - ports 80 and 443 only (`FCC_ALLOWED_PORTS`)
  - connection to exactly the address that was checked
- Domain policy controls (allow/deny), asked for every request and redirect. A denied domain covers its subdomains; an allowed one covers itself and its `www.` form. With an allowlist nothing else is scanned
- Limits for the size of answers, scans, sitemaps and request bodies
- Suppressed findings are stored and counted; rules that match everything are refused
- `Content-Security-Policy` and other security headers from the application
- Storage readable by its owner only (`0700`/`0600`). Run web server, worker and cron as the same user, or make the database group-writable to keep group access
- Circuit breaker for unstable or failing domains
- Audit logging for logins, tokens, accounts, updates, scans and all changes of rules and settings
- MFA secrets and the secrets in the table `webhooks` are encrypted with keys derived from `FCC_APP_SECRET`
- Webhooks are signed ([Standard Webhooks](https://www.standardwebhooks.com)) and sent to public HTTPS addresses only, unless you name internal ones
- Reports have a signature that others can verify

[docs/SECURITY.md](docs/SECURITY.md) has the threat model, recommended settings, how to check webhooks and reports, accepted risks, and how to report a vulnerability.

## API Reference

Base path: `/api/v1`

### Envelope

Success:

```json
{
  "success": true,
  "data": {},
  "error": null,
  "meta": {}
}
```

Error:

```json
{
  "success": false,
  "data": null,
  "error": {
    "code": "validation_error",
    "message": "Validation failed.",
    "locale": "en-US",
    "traceId": "...",
    "details": {}
  },
  "meta": {}
}
```

### Core Endpoints

- `POST /auth/login`
- `POST /auth/logout`
- `POST /auth/tokens` (`name`, `scope`, `expiresAt`), `GET /auth/tokens`, `DELETE /auth/tokens/{id}`
- `GET /me`
- `GET /locales`
- `POST /scans`
- `GET /scans/{id}`
- `GET /scans/{id}/results` (`?includeSuppressed=1` lists hidden matches too)
- `GET /scans/{id}/diff/{baselineId}`: `new` (with `was_suppressed`), `resolved`, `unverified` (the target was not read completely, see `target_status` and `error_code`), `suppressed` (still there, but hidden by a rule) and `unchanged_count`
- `POST /scans/{id}/cancel`
- `GET /analytics/trends?period=day|week|month`: scans, matches, hidden matches and `unverified_target_count` (targets that were not read completely)
- `GET /reports/{id}.{format}` where `format=csv|json|xlsx|pdf`. All but `pdf` have their signature in the header `X-FCC-Report-Signature`
- `GET /reports/{id}.{format}.sig`: the same signature as a file (`404` for `pdf`, which contains its own)
- `GET /reports/certificate`: certificate for checking reports (public; `404` before the first report)
- `GET /domain-policies`, `POST /domain-policies`, `DELETE /domain-policies/{id}`
- `GET /suppression-rules`, `POST /suppression-rules`, `POST /suppression-rules/{id}/toggle` (`{"active": false}`)
- `GET /scan-profiles`, `POST /scan-profiles`
- `GET /keyword-sets`, `POST /keyword-sets`
- `GET /healthz`, `GET /readyz`, `GET /metrics`
- `GET /updates/status`
- `POST /updates/check`
- `POST /updates/approve`
- `POST /updates/revoke-approval`
- `POST /sitemap/discover`
- `POST /bulk-import`
- `GET /tags`, `POST /tags`, `DELETE /tags/{id}`
- `POST /scans/{id}/tags`, `GET /scans/{id}/tags`
- `GET /schedules`, `POST /schedules`, `POST /schedules/{id}/toggle`, `DELETE /schedules/{id}`
- `GET /dashboard`

Requests beyond a limit get `422` with the code `limit_exceeded` and the name of the limit in `details.field`; bodies above 2 MB get `413`, too many requests `429`. Changing a record of somebody else gets `403` with `details.reason` `not_owner`. `POST /auth/login` accepts `application/json` only.

### Example: Create Scan

```bash
curl -X POST http://127.0.0.1:8080/api/v1/scans \
  -H "Authorization: Bearer <TOKEN>" \
  -H "Content-Type: application/json" \
  -d '{
    "targets": ["example.com", "https://news.example.org"],
    "keywords": ["casino", "betting"],
    "excludeKeywords": ["demo"],
    "keywordMode": "exact",
    "exactMatch": false,
    "sync": false
  }'
```

## Queue and Worker

Queued jobs are stored in SQLite (`scan_jobs`).

Run one cycle:

```bash
php bin/worker.php --once
```

Run continuously:

```bash
php bin/worker.php
```

Interrupted running jobs are recovered by the worker once they exceed `FCC_WORKER_STALE_AFTER_SEC`. After three interruptions a job is given up as `failed`.
Restart a long-running worker after changing `.env` or updating the code.

## Scheduled Scans

Set up recurring scans that run automatically on a schedule.

### Creating a Schedule

```bash
curl -X POST http://127.0.0.1:8080/api/v1/schedules \
  -H "Authorization: Bearer <TOKEN>" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "Weekly Production Scan",
    "targets": ["example.com", "blog.example.com"],
    "keywords": ["casino", "betting"],
    "cron": "weekly"
  }'
```

Supported schedule intervals: `hourly`, `daily`, `weekly`, `monthly`, or a 5-part cron expression (numeric lists, ranges and steps; evaluated in UTC).

### Running Due Schedules

```bash
php bin/scheduler.php --once
```

Recommended crontab entry:

```bash
* * * * * php /path/to/bin/scheduler.php --once >> /path/to/storage/scheduler.log 2>&1
```

List all schedules: `php bin/scheduler.php --list`

## Tags

Organize scans with color-coded tags. Tags can be created, attached to scan jobs, and used for filtering.

```bash
# Create a tag
curl -X POST http://127.0.0.1:8080/api/v1/tags \
  -H "Authorization: Bearer <TOKEN>" \
  -H "Content-Type: application/json" \
  -d '{"name": "production", "color": "#ef4444"}'

# Attach tags to a scan
curl -X POST http://127.0.0.1:8080/api/v1/scans/42/tags \
  -H "Authorization: Bearer <TOKEN>" \
  -H "Content-Type: application/json" \
  -d '{"tagIds": [1, 2]}'
```

## Internationalization (10 Languages)

Supported locales:

- `en-US`
- `tr-TR`
- `es-ES`
- `fr-FR`
- `de-DE`
- `it-IT`
- `pt-BR`
- `nl-NL`
- `ar-SA` (RTL)
- `ru-RU`

Fallback order:

1. explicit query (`?lang=`)
2. user profile locale
3. `Accept-Language`
4. `en-US`

All locale files must keep the same key set.

## Reporting and Exports

Available report outputs:

- `csv` (UTF-8 BOM). Text that a spreadsheet would run as a formula starts with an apostrophe
- `json` (full structured metadata)
- `xlsx`
- `pdf` (summary, with all findings as an attached JSON file and a signature over both)

All formats tell how many matches were hidden by suppression rules; JSON lists them under `suppressed`.

Report endpoint:

- `GET /api/v1/reports/{scanId}.{format}`, and `GET /api/v1/reports/{scanId}.{format}.sig` for the signature of CSV, JSON and XLSX reports

Check a report, also on another computer:

```bash
php bin/keys.php report-certificate > report-certificate.pem      # on the server, once
php bin/verify-report.php scan-42.pdf --key report-certificate.pem
php bin/verify-report.php scan-42.csv --key report-certificate.pem   # with scan-42.csv.sig next to it
```

See [Signed reports](docs/SECURITY.md#signed-reports).

## Monitoring and Operations

- Health: `GET /api/v1/healthz`
- Readiness: `GET /api/v1/readyz`
- Metrics (Prometheus): `GET /api/v1/metrics`, with a token of the scope `metrics:read`
- Logs: `storage/logs/app.log`
- Reports: `storage/reports/`
- Database: `storage/checker.sqlite`

## Automatic Updater

Updater mode is designed for VPS/dedicated deployments where shell + write access exists.

- Release channel: stable semantic tags only (`vX.Y.Z`)
- Check policy: periodic (`FCC_UPDATE_CHECK_INTERVAL_SEC`) or manual API/CLI check
- Apply policy: admin approval required by default
- Apply execution: CLI/cron only (no in-request web apply)
- Approval is bound to the commit of the tag. If the tag is moved later, the approval is void and nothing is installed. Signatures of tags are not checked, see [docs/SECURITY.md](docs/SECURITY.md#updates).
- A git repository is updated by git only. If git refuses (local changes, diverged branch, moved tag), the update stops.
- Installations without git use the release archive of the approved commit. New code is unpacked and checked in `.fcc-update-*` inside the project before it replaces the old code.
- Safety: DB backup + code snapshot (the 5 newest are kept in `storage/backups/updater`), and a rollback that is verified file by file. `rolled_back` means the old code is back; `failed` means that nothing was changed or, with `rollbackSucceeded: false`, that manual work is needed.
- The database is never written back automatically, because other processes have it open. The path of its backup is in `rollbackMeta.dbBackupPath`.
- A failed update clears the approval. Approve it again to retry.

Updater API:

- `GET /api/v1/updates/status`
- `POST /api/v1/updates/check` (optional body: `{"force": true}`)
- `POST /api/v1/updates/approve` (body: `{"version":"X.Y.Z"}`, optional `"commit"` to approve only the commit you have seen)
- `POST /api/v1/updates/revoke-approval` (body: `{"version":"X.Y.Z"}`)

Updater CLI:

```bash
php bin/updater.php --status
php bin/updater.php --check
php bin/updater.php --check --force
php bin/updater.php --apply-approved
```

Recommended cron:

```bash
0 */6 * * * php /path/to/bin/updater.php --check
*/5 * * * * php /path/to/bin/updater.php --apply-approved
```

## Compatibility and Migration

Legacy endpoint remains available for one release cycle:

- `/public/forbidden_checker.php`
- root `forbidden_checker.php` wrapper

Legacy AJAX contract is still supported and marked deprecated.
Use `/api/v1/*` for all new integrations.

## Testing and CI

Run tests:

```bash
php tests/run.php
```

Checks currently included:

- URL normalization
- locale key completeness
- severity scoring
- TOTP validation
- schema + seed verification
- semantic version comparator and updater state persistence
- updater check/approval flow
- updater: approved commit, refusals, and rollback after failures
- UI assets and browser-side behavior checks
- tag service CRUD operations
- bulk import URL parsing and deduplication
- scheduled scan lifecycle
- dashboard statistics aggregation
- `.env` loading and path resolution
- cron expression evaluation
- scan, schedule, sitemap and webhook flow against a local fixture site
- report exports (CSV, JSON, XLSX, PDF), their signatures and the verification
- webhook signature, retries and address check
- concurrent queue claims and rate limiting
- HTTP API (authentication, roles, error envelope)
- sessions, token scopes of every route, login throttling, security headers
- interface under its Content-Security-Policy, in Chrome or Chromium if installed
- file permissions, and the `.htaccess` files if Apache is installed

The suite uses temporary files only; it does not touch `storage/` data or `.env`.

The suite makes 4637 assertions with Chrome, Apache and `pdfsig` (Poppler) installed. Without Chrome or Apache the interface or `.htaccess` test is skipped, and the last line says so; without `pdfsig` or the command `openssl` the checks with these programs are left out.

GitHub Actions CI pipeline:

- PHP lint for all `.php` files
- test run via `php tests/run.php`
- `tests/docker-smoke.sh`: builds the image, starts it and checks that it has no secrets and no root (needs Docker, also runs locally)

Dependabot proposes updates of the base image and the actions every week. [Pinned dependencies](docs/SECURITY.md#pinned-dependencies) says how to review them.

## Troubleshooting

### Route not found

- Confirm web root points to `public/`.
- Confirm rewrite is enabled for Apache.

### Authentication required

- Use UI login or Bearer token.

- Apache with PHP-FPM drops the `Authorization` header unless `CGIPassAuth On` is set (included in `public/.htaccess`; needs `AllowOverride AuthConfig` or `All`).

### CSRF errors

- Send `X-CSRF-Token` for session-auth POST/PUT/PATCH/DELETE calls.

### SSRF block errors

- Target resolves to blocked private/reserved address.
- Set `FCC_ALLOW_PRIVATE_NETWORK=1` only in trusted environments.
- `Port ... is not allowed`: add the port to `FCC_ALLOWED_PORTS`.

### Webhooks do not arrive

- The log names the reason. Receivers without HTTPS or in your own network must be listed in `FCC_WEBHOOK_INTERNAL_HOSTS`.

### XLSX export issues

- Ensure `zip` extension is installed.

## Changelog and Release Policy

- Changelog file: [CHANGELOG.md](CHANGELOG.md)
- Version file: [VERSION](VERSION)
- Versioning model: Semantic Versioning (`MAJOR.MINOR.PATCH`)

## License

MIT License. See [LICENSE](LICENSE).
