# Changelog

All notable changes to this project are documented in this file.

This project follows [Semantic Versioning](https://semver.org/).

## [3.3.3] - 2026-12-28

### Before you upgrade

- Back up the database and `.env`, and restart the worker after the update.
- Secrets in the table `webhooks` are encrypted at the first start. Version 3.3.2 cannot read them, and neither can the application after a change of `FCC_APP_SECRET`.
- Programs that read comparisons find some findings in `unverified` that used to be in `resolved`.

### Added

- Comparisons have the list `unverified`: findings of targets that the later scan did not read completely, with `target_status` (`failed`, `partial`, `cancelled`, `not_scanned`) and `error_code`. Trends have `unverified_target_count`. The scan summary points it out.
- Dependabot proposes updates of the pinned base image, the CI actions and future Composer packages.
- CSV, JSON and XLSX reports are signed with the key of the PDF reports: header `X-FCC-Report-Signature`, `GET /reports/{id}.{format}.sig`, checked by `php bin/verify-report.php` or OpenSSL.

### Changed

- The interface downloads reports directly instead of opening a new tab.

### Security

- Secrets in the table `webhooks` are encrypted with AES-256-GCM, existing ones at the first start. A webhook whose secret cannot be read is not sent.

### Fixed

- Two simultaneous downloads of the same report could deliver an incomplete file.
- A failed export showed raw JSON in a new tab. It is a message on the page now, and an ended session leads to the login.
- 23 wrong or inconsistent translations: gender, agreement, spelling, and terms that were left in English.
- Findings of a site that could not be read were reported as resolved.

## [3.3.2] - 2026-12-28

### Before you upgrade

- Scans of other ports than 80 and 443 need `FCC_ALLOWED_PORTS`.
- Webhooks need HTTPS and a public address. List receivers in your own network in `FCC_WEBHOOK_INTERNAL_HOSTS`.
- Docker: the container listens on port 8080 instead of 80 and runs as `www-data` (33:33). On Linux `storage/` must belong to that user.
- Back up the database and `.env`. MFA secrets are encrypted at the first start. Earlier versions cannot read them, and neither can the application after a change of `FCC_APP_SECRET`; turn MFA off and on again in that case.
- The PHP extension `zlib` is required.
- Restart the worker after the update.

### Added

- `docs/SECURITY.md`: threat model, recommended settings, verification of reports and webhooks, limits of a scan, accepted risks.
- `php bin/verify-report.php` checks PDF reports. `php bin/keys.php` and `GET /reports/certificate` provide the certificate.
- `FCC_ALLOWED_PORTS`, `FCC_WEBHOOK_SECRET`, `FCC_WEBHOOK_INTERNAL_HOSTS`.
- Comparisons have the list `suppressed` and `was_suppressed` for new findings; trends have `match_count` and `suppressed_count`, the dashboard `total_suppressed`.
- The interface says what a scan checks, and that excluded keywords do not filter findings.
- `tests/docker-smoke.sh`, also in CI.
- Without JavaScript the page explains why it is empty, in all 10 languages.

### Changed

- Analysts can cancel and tag only their own scans, and switch only their own schedules and suppression rules (`403`, `not_owner`). Reading stays shared. Unknown schedules get `404`.
- PDF reports contain all findings as an attached JSON file. The HMAC line is gone.
- Webhooks are repeated after temporary failures and do not follow redirects. `notifications` keeps the status, but not the answer of the receiver.
- On phones the menu lies over the page instead of moving it down.

### Security

- PDF reports have a standard signature over the whole document that others can verify (FCC-SEC-25).
- Records are changed by their creator and administrators only; tagging is audited (FCC-SEC-26).
- Webhooks are signed and pass the SSRF guard (FCC-SEC-27).
- The container runs without root and capabilities, with read-only code. The base image and the CI actions are pinned, and CI jobs get only the permissions they need (FCC-SEC-24).
- MFA secrets are encrypted in the database.
- Scans and sitemap discovery connect to allowed ports only.
- IPv6 spellings of an IPv4 address (`[::ffff:8.8.8.8]`, `[64:ff9b::808:808]`) no longer get around the domain policy.

### Fixed

- Target names with letters like `ş` were refused or damaged on macOS.
- Domain policy entries with an IPv6 address had no effect.
- A finding hidden by a new suppression rule was reported as resolved (now `suppressed`).
- The phone menu stayed open and covered the focused field after leaving it with the keyboard, and `Esc` did not close it from there. It also closes when the page is pressed.
- Keyboard focus was lost after login and logout. It is on the heading of the main content or in the email field now.
- Messages were inside two live regions, so screen readers could read them twice. Errors and warnings are announced at once, other messages politely, and each only once.
- The product name had lost "Cybokron" in 8 languages. Translations also got back missing details (small batches, MFA code, baseline), clearer terms and shorter notes.
- Sitemap entries with non-ASCII letters were dropped, and `ftp://` targets were turned into a site called `ftp`.

## [3.3.1] - 2026-12-27

Security release. Read "Before you upgrade" first.

### Before you upgrade

- Set `FCC_APP_SECRET` and, for new installations, `FCC_ADMIN_PASSWORD`. Without them, or with a published example value, the application answers `503 setup_required`.
- An account that still has the example password cannot log in: `php bin/user.php password <email>`.
- All sessions end once. Tokens stay valid, but need a matching scope: other text than the documented scopes grants nothing.
- Prometheus needs a token with the scope `metrics:read`; `/metrics` is no longer public and `/readyz` no longer returns `pending_jobs`.
- Behind a reverse proxy set `FCC_TRUSTED_PROXIES`.
- Web server, worker and cron must run as the same user, unless the database is group-writable. Files in `storage/` become readable by their owner only.
- An update that was approved in an earlier version must be approved again. Restart the worker after the update.

### Added

- `php bin/user.php`: accounts, passwords, roles, MFA, tokens, and ending all access of an account.
- `GET /auth/tokens`, `DELETE /auth/tokens/{id}`, `DELETE /domain-policies/{id}`, `POST /suppression-rules/{id}/toggle`, `?includeSuppressed=1` for scan results.
- Settings for limits, sessions, tokens, proxies, audit retention and HSTS, see README.
- CSV and XLSX reports have the last column `suppressed_matches`, JSON reports the list `suppressed`, scans the field `suppressed_count`.

### Changed

- API tokens expire after 90 days by default and after 365 days at the latest.
- Scans, schedules, keyword sets and request bodies have a maximum size (`422 limit_exceeded`, `413`). Synchronous scans are limited to 50 checks.
- Domain policies store the host only. A denied domain now covers its subdomains.
- A git installation is never updated from a zip archive. A failed update clears its approval, and the database is not written back.
- `/updates/status` shows `lastError`, `rollbackMeta` and `approvedBy` to administrators only.
- The legacy endpoint needs the CSRF token of the session, and answers `410` with `FCC_COMPAT_LEGACY_ENABLED=0`.
- `FCC_APP_DEBUG` is ignored while `FCC_APP_ENV=production`.

### Security

- Removed the default administrator password and secret, also from `docker-compose.yml` (FCC-SEC-03).
- The SSRF guard compares canonical host names, connects to the checked address only and blocks all non-public ranges (FCC-SEC-01, FCC-SEC-17).
- Token scopes are enforced and tokens can be revoked (FCC-SEC-02).
- Sessions follow role changes, revocation and deactivation at once; only a hash of the session identifier is stored (FCC-SEC-04).
- CSRF protection of bulk import, sitemap discovery and login; an invalid token no longer skips the check (FCC-SEC-16).
- Visitors cannot use up the rate limit of logged-in users; password and MFA guessing is delayed, MFA codes work once, and malformed logins no longer fill the audit log (FCC-SEC-05, FCC-SEC-06, FCC-SEC-14).
- Oversized answers no longer stop the worker (FCC-SEC-07); targets, keywords and sitemap requests are limited (FCC-SEC-08).
- Updates install exactly the approved commit, and rollbacks are verified (FCC-SEC-09, FCC-SEC-10).
- Formulas in CSV reports are neutralized (FCC-SEC-11).
- The domain policy applies to redirects, sitemaps and next pages (FCC-SEC-12).
- Suppressed findings stay visible as a number, and changes of rules and settings are audited (FCC-SEC-13).
- A regular expression that gives up is reported instead of a clean result (FCC-SEC-18); log entries cannot be forged (FCC-SEC-20).
- Security headers with a Content-Security-Policy; no PHP messages in answers (FCC-SEC-19, FCC-SEC-22).
- Restricted file permissions, a safe `.htaccess` in the project directory, `.dockerignore`, and a read-only CI token (FCC-SEC-23, FCC-SEC-24).

### Fixed

- The Dockerfile installs only the extensions that the base image lacks, with the libraries they need, and enables `mod_rewrite`.

## [3.3.0] - 2026-12-27

### Added

- Light and dark theme that follow the system setting, self-hosted fonts (IBM Plex Sans, JetBrains Mono) and a phone layout with a menu and finding cards.
- Section links, a skip link, waiting, empty and error states in every panel, and field errors below empty required fields.
- Matched keywords are highlighted in finding titles and URLs.
- Notes and disabled controls for viewers, who cannot start scans, issue tokens or change tags and schedules.

### Changed

- Rebuilt the interface. API and server behavior are unchanged.
- API token and bulk import use dialogs instead of browser prompts; a new token is shown once, even if copying fails. Revoking an update approval asks first.
- Form values, focus and messages survive a language change. The password and MFA code are not kept.
- The legacy run lists targets that could not be scanned as failed rows, and its "Matches" count includes these rows. They were left out before.
- The scan and legacy buttons are locked while either request is being answered, so the two cannot be started at the same time.
- Known limitation: starting a legacy run while a scan is still queued or running ends the display of that scan. The scan finishes on the server, but the page shows neither its result nor a message.
- Dates and numbers follow the selected language; times are shown in UTC. Language names replace locale codes.

### Security

- `.env` is now loaded. It was documented but never read, so such installs kept the default secret and admin password. Check for a leftover `admin@example.com` account after upgrading.
- Relative `FCC_DB_PATH` / `FCC_LOG_FILE` resolve against the project root instead of the working directory (`public/` under PHP-FPM).
- API tokens with an ISO 8601 expiry are rejected on time; invalid or past expiry dates return `422`.
- The legacy scan endpoint requires the `admin` or `analyst` role.

### Fixed

- Settings can be disabled with `0` (`FCC_UPDATE_ENABLED`, `FCC_UPDATE_REQUIRE_APPROVAL`, `FCC_MAX_RETRIES`, ...).
- Bearer authentication behind Apache + PHP-FPM; `HEAD` requests; unexpected errors return the JSON envelope with status `500`.
- "database is locked" and unique-key failures under concurrent requests or workers; `FCC_RATE_LIMIT_WINDOW_SEC` above 60 is honoured.
- Keywords match regardless of case for Turkish, Cyrillic and other non-ASCII text, and across line breaks in link text.
- Targets with a path are scanned themselves, not only the site's home page. Blocked or missing pages are reported as failed instead of clean.
- `maxPages`, `maxResultsPerKeyword` and scan profile options are applied; invalid regular expressions and unknown profiles are rejected.
- `mailto:`/`tel:` links are ignored, trailing slashes are kept and relative links resolve correctly.
- Sitemap discovery follows redirects (WordPress core serves `/wp-sitemap.xml`), checking every hop against the SSRF policy.
- Bulk import detects CSV files with full URLs and skips headers and labels.
- 5-part cron expressions are evaluated instead of running hourly; due schedules run once even if a scan outlasts the scheduler interval or fails.
- Interrupted jobs are recovered while the worker is running; synchronous scans are no longer picked up by the worker as well.
- Finished scans can no longer be cancelled, and cancelling a running scan stops it.
- The circuit breaker works with non-UTC PHP time zones.
- CSV exports follow RFC 4180, XLSX files stay valid with control characters, and the PDF counts only real matches.
- Updater backups include the SQLite write-ahead log, and validation uses the running PHP binary.
- The test suite no longer writes to `storage/`.
- Queued and running scans no longer look failed, and "Scan started" appears only after the server accepts the scan.
- A failed update check is no longer reported as successful; an expired session leads to the login screen.
- Errors of update checks, approvals and revocations appear in the selected language instead of English only.

## [3.2.2] - 2026-02-12

### Changed

- Rebranded project and default runtime metadata to **Cybokron Forbidden Content Checker**.
- Updated updater default repository slug to `ercanatay/cybokron-forbidden-content-checker`.

## [3.2.1] - 2026-02-10

### Fixed

- Added password-hash algorithm fallback for environments that do not expose `PASSWORD_ARGON2ID`, preventing runtime failures during migration and authentication timing mitigation paths.
- Hardened default-admin bootstrap hash creation with explicit validation and clear failure messaging.

### Documentation

- Updated README release notes and corrected configuration path reference to `.env.example`.

## [3.2.0] - 2026-02-10

### Added

- Sitemap.xml auto-discovery: automatically discover target URLs from a site's sitemap.
  - New API endpoint: `POST /api/v1/sitemap/discover`
  - Supports sitemap index files and recursive traversal (up to depth 2).
  - SSRF-safe URL fetching with DNS pinning.
- Scheduled recurring scans: set up automatic scans on daily, weekly, monthly, or hourly intervals.
  - New API endpoints: `GET /api/v1/schedules`, `POST /api/v1/schedules`, `POST /api/v1/schedules/{id}/toggle`, `DELETE /api/v1/schedules/{id}`
  - New CLI scheduler entrypoint: `php bin/scheduler.php`
  - Crontab-compatible execution for due scheduled scans.
- Tag/label system for organizing scan jobs with color-coded tags.
  - New API endpoints: `GET /api/v1/tags`, `POST /api/v1/tags`, `DELETE /api/v1/tags/{id}`
  - Attach/detach tags on scan jobs: `POST /api/v1/scans/{id}/tags`, `GET /api/v1/scans/{id}/tags`
- Bulk URL import from CSV or line-separated text.
  - New API endpoint: `POST /api/v1/bulk-import`
  - Automatic format detection, deduplication, and validation (up to 1000 URLs).
- Dashboard summary endpoint with aggregated statistics.
  - New API endpoint: `GET /api/v1/dashboard`
  - Overview metrics: total scans, targets, matches, active schedules, tags.
  - Top keywords, status breakdown, and 30-day daily activity.
- Frontend UI panels for all new features:
  - Dashboard panel with live statistics.
  - Tags management panel with color picker.
  - Scheduled scans panel with create/pause/resume controls.
  - "Discover from Sitemap" and "Bulk Import" buttons on scan form.
- Full i18n translations for all new features across all 10 locales.
- Database schema additions: `tags`, `scan_job_tags`, `scheduled_scans` tables.
- Test coverage for TagService, BulkImportService, ScheduleService, and DashboardService.

## [3.1.5] - 2026-02-10

### Security

- Added authentication enforcement to the deprecated legacy endpoint (`/forbidden_checker.php`) and now return `401` for unauthenticated requests.
- Legacy compatibility scans are now attributed to the authenticated user instead of defaulting to the first database user.

## [3.1.4] - 2026-02-10

### Changed

- Added `JSON_HEX_TAG` escaping to inline UI bootstrap state rendering.
- Added missing Prometheus `# HELP`/`# TYPE` annotations for `fcc_scan_jobs_status`.
- Replaced rate-limit cleanup string concatenation with parameterized SQL execution.

### Fixed

- Corrected updater path normalization to replace single backslashes.
- Ensured keyword-set creation transaction rolls back on insert failures.
- Fixed strict-type handling in `Request::uriPath()` when `parse_url()` returns non-string values.
- Fixed minimal PDF stream delimiters to emit actual newline characters.

### Security

- Sanitized download filenames before setting `Content-Disposition` headers.
- Replaced raw exception messages with safe API error output in update endpoints.

## [3.1.3] - 2026-02-10

### Changed

- Enhanced frontend `notify()` rendering with icon-backed, accessible notices and inline close controls.
- Added keyboard-visible focus behavior for notification close button interaction parity with hover states.

### Fixed

- Set notification close button `type="button"` to prevent accidental form submission when rendered inside forms.
- Corrected palette journal entry date for chronological consistency with 2026 entries.

## [3.1.2] - 2026-02-09

### Changed

- Refreshed domain-policy and suppression-rule caches per scan job in long-lived worker flows.
- Sanitized API controller error responses to prevent leaking internal exception details by default.
- Hardened authentication timing mitigation by using representative password-hash verification for unknown users.
- Improved auth test isolation with per-test log files, explicit session lifecycle handling, and SQLite sidecar cleanup.

### Fixed

- Fixed updater git-root detection to avoid applying git operations against parent repositories in nested-path scenarios.

### Security

- Mitigated user-enumeration timing side channels in authentication.
- Mitigated information leakage through raw API exception messages.

## [3.1.1] - 2026-02-09

### Changed

- Completed updater UI translations (`update.*` keys) across all non-English locales:
  - tr-TR
  - es-ES
  - fr-FR
  - de-DE
  - it-IT
  - pt-BR
  - nl-NL
  - ru-RU
  - ar-SA
- Removed English fallback text from updater labels/messages in localized language packs.

## [3.1.0] - 2026-02-09

### Added

- Automatic updater domain with GitHub stable tag checks (`vX.Y.Z`) and semantic version comparison.
- Admin update management API endpoints:
  - `GET /api/v1/updates/status`
  - `POST /api/v1/updates/check`
  - `POST /api/v1/updates/approve`
  - `POST /api/v1/updates/revoke-approval`
- CLI updater entrypoint (`bin/updater.php`) with:
  - `--status`
  - `--check` and `--check --force`
  - `--apply-approved`
- Safe apply pipeline with updater lock, DB backup, code snapshot backup, post-apply validation, and rollback.
- Git-first apply transport with optional zip fallback and rollback telemetry in updater state.
- New updater UI panel for admin users in web frontend.
- Updater configuration variables in `.env.example` and runtime config loading.
- Test coverage for version comparator, updater state storage, updater service checks, and apply fallback/rollback scenarios.

## [3.0.0] - 2026-02-08

### Added

- Modular architecture with dedicated `public`, `src`, `database`, `locales`, and `tests` directories.
- REST API v1 with standardized success/error envelope.
- Role-based access control (`admin`, `analyst`, `viewer`).
- Session auth, API token auth, and optional TOTP MFA support.
- CSRF protection and secure session cookie settings.
- Rate limiting for global and per-user/IP controls.
- SQLite persistence schema for users, scans, profiles, keyword sets, suppression rules, notifications, and audit data.
- Queue-backed scan execution and worker process (`bin/worker.php`) with stale job recovery.
- WordPress-first scan strategy (`/?s=` and WordPress REST search) with generic HTML fallback mode.
- Retry with exponential backoff and jitter.
- Domain circuit breaker and allowlist/denylist governance.
- Severity scoring and false-positive suppression rules.
- Baseline diff endpoint and trend analytics endpoint.
- Export engine for CSV, JSON, XLSX, and signed PDF reports.
- Webhook notification channel and optional email digest channel.
- Health (`/healthz`), readiness (`/readyz`), and Prometheus metrics (`/metrics`) endpoints.
- Full i18n runtime support with 10 locales:
  - en-US
  - tr-TR
  - es-ES
  - fr-FR
  - de-DE
  - it-IT
  - pt-BR
  - nl-NL
  - ar-SA (RTL)
  - ru-RU
- Shared-hosting rewrite configuration (`public/.htaccess`).
- Docker support (`Dockerfile`, `docker-compose.yml`).
- CI workflow for linting and tests.
- MIT license file.

### Changed

- Replaced legacy single-file runtime path with modular bootstrap flow.
- Updated user interface to consume REST API and render results using safe DOM APIs.
- Upgraded project documentation to full US-English v3 release documentation.

### Fixed

- Fixed legacy frontend concurrency race by introducing deterministic worker-pool execution logic.
- Removed unsafe rendering patterns that could enable reflected/stored XSS from remote content.
- Implemented robust XPath literal handling for keywords including quotes.
- Improved URL normalization and relative URL resolution behavior.
- Introduced clearer scan status model: `completed`, `partial`, `failed`, `cancelled`.

### Security

- Added SSRF safeguards with host/IP validation and blocked private/reserved ranges.
- Added RBAC enforcement across protected API endpoints.
- Added CSRF validation for session-based state-changing requests.
- Added audit trail records for sensitive auth/config operations.
