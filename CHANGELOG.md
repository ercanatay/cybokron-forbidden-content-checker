# Changelog

All notable changes to this project are documented in this file.

This project follows [Semantic Versioning](https://semver.org/).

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
