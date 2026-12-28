# Security

What the application protects, how to set it up safely, and what it does not cover.

## Reporting a vulnerability

Please do not describe a vulnerability in a public issue. Use "Report a vulnerability" in the Security tab of the repository. If it is not offered there, open an issue that only asks for a private contact.

Include the version, the configuration that matters and the steps to reproduce it. Test on your own installation only. Fixes are released for the latest version.

## What it protects against

| Who | What they could try | What stops them |
|---|---|---|
| Visitor without account | Guess passwords or MFA codes, fill the database, use up the rate limit | Growing delays per account and network, MFA codes that work once, separate limits for visitors, no session before the login |
| Website that is scanned | Lead the scanner to internal servers, exhaust its memory, put formulas or scripts into reports | Address check for every request and redirect, connection to the checked address only, allowed ports, size limits, escaped output |
| Viewer or analyst | Change more than their role allows, or records of others | Role and account status read for every request, records changed by their creator and administrators only, audit log |
| Finder of an API token | Use it for something else, or forever | Scopes, expiry, revocation; tokens cannot create tokens or approve updates |
| Finder of a database copy | Read secrets | Passwords (Argon2id), tokens and sessions are stored as hashes, MFA secrets and the secrets of webhooks are encrypted |
| Sender of a forged webhook or report | Pass it off as genuine | Signed webhooks, signed reports |
| Attacker who moves a release tag | Get other code installed | The approval is bound to the commit |

Not defended against: somebody who can read `.env` or run code as the user of the application, and administrators.

## Settings to check

| Setting | Recommended | Why |
|---|---|---|
| `FCC_APP_SECRET` | 32 random bytes | Protects tokens, MFA secrets and webhooks. See [below](#changing-fcc_app_secret) before you change it |
| `FCC_APP_DEBUG` | `0` | Internal messages in answers. Ignored while `FCC_APP_ENV=production` |
| `FCC_ALLOW_PRIVATE_NETWORK` | `0` | With `1` every analyst can scan your internal network |
| `FCC_ALLOWED_PORTS` | `80,443` (default) | Ports for scans and sitemaps. `*` allows all |
| `FCC_UPDATE_ALLOW_ZIP_FALLBACK` | `0` with git | Without git, `0` turns updates off |
| `FCC_COMPAT_LEGACY_ENABLED` | `0` | Unless something still uses `/forbidden_checker.php` |
| `FCC_TRUSTED_PROXIES` | Your proxy | Only behind a reverse proxy |
| `FCC_HSTS_MAX_AGE` | `31536000` | Only if the host will always have HTTPS |
| `FCC_WEBHOOK_SECRET` | Own value, or empty | Empty: derived from `FCC_APP_SECRET` |

Also:

- Use HTTPS. Set the document root to `public/`. The `.htaccess` in the project directory refuses everything else if Apache is set up wrongly; other servers ignore it.
- Run web server, worker and cron as the same user. `storage/` is readable by its owner only.
- Turn MFA on for administrators: `php bin/user.php mfa <email> on`. It is not enforced.
- Back up `storage/` and `.env` separately and protect both.

## Who may do what

| | viewer | analyst | admin |
|---|:-:|:-:|:-:|
| See all scans, reports, rules, tags, schedules | ✓ | ✓ | ✓ |
| Start scans, create schedules, rules, tags, profiles | – | ✓ | ✓ |
| Cancel and tag scans, pause schedules, switch rules | – | own | all |
| Change domain policies, delete tags and schedules, approve updates | – | – | ✓ |

One installation is one team: everybody sees everything. Viewers create nothing, so they could not work otherwise, and a team compares its findings. **If customers must not see each other's scans, give each of them an own installation** with its own database and secret.

A suppression rule applies to the scans of the whole team. Hidden findings stay in the database and are counted in every scan and report.

Disabling an account does not stop its schedules; an administrator can pause them.

## Outgoing requests

Scans and sitemap discovery:

- HTTP and HTTPS only, to the ports in `FCC_ALLOWED_PORTS`.
- Every request and redirect is checked. All addresses of a host must be public, and the connection goes to the address that was checked.
- The domain policy sees one spelling of each host. `[::ffff:8.8.8.8]`, `[64:ff9b::808:808]` and `134744072` are `8.8.8.8`. A policy for an address does not cover names that lead to it.
- The public address of your own server is not blocked. Limit that with a firewall if it matters.

Webhooks:

- HTTPS to public addresses. Receivers in your own network must be listed in `FCC_WEBHOOK_INTERNAL_HOSTS`; only these may use plain HTTP. `FCC_ALLOW_PRIVATE_NETWORK=1` allows both for all.
- The domain policy and `FCC_ALLOWED_PORTS` do not apply, because an administrator chooses the address.
- Redirects are not followed. The answer of the receiver is not stored.
- After a connection error, `408`, `429` or `5xx` the webhook is repeated up to `FCC_MAX_RETRIES` times.

### Checking a webhook

Webhooks are signed as described by [Standard Webhooks](https://www.standardwebhooks.com), which has libraries for many languages. The headers are `webhook-id`, `webhook-timestamp` and `webhook-signature`.

The secret is, in this order, the column `secret` of the table `webhooks`, `FCC_WEBHOOK_SECRET`, or a value derived from `FCC_APP_SECRET`. Show the last two with `php bin/keys.php webhook-secret`. A secret that starts with `whsec_` is Base64, any other is used as it is.

There is no interface for the table. Write the secret into it as it is; the application encrypts it at its next start, which is the next request or cron run. After that nobody can read it back, neither from the database nor from the API or the command line, so keep the copy for the receiver before.

```php
$body = file_get_contents('php://input');
$id = $_SERVER['HTTP_WEBHOOK_ID'] ?? '';
$time = $_SERVER['HTTP_WEBHOOK_TIMESTAMP'] ?? '';
$key = base64_decode(substr($secret, strlen('whsec_')));
$expected = 'v1,' . base64_encode(hash_hmac('sha256', "$id.$time.$body", $key, true));

if (!hash_equals($expected, $_SERVER['HTTP_WEBHOOK_SIGNATURE'] ?? '') || abs(time() - (int) $time) > 300) {
    http_response_code(401);
    exit;
}
// A repeated webhook has the same id.
```

## Signed reports

All reports are signed, so that no number and no finding can be changed, removed or added:

| Format | Where the signature is |
|---|---|
| PDF | Inside the document. It covers everything, including all findings, which are attached as a JSON file |
| CSV, JSON, XLSX | Next to the file: in the header `X-FCC-Report-Signature` of the download (Base64), and as a file from `GET /api/v1/reports/{id}.{format}.sig`. It covers every byte |

The key pair belongs to the installation. It is created with the first report in `keys/report-signing.pem` next to the database. The certificate contains the public key only.

1. Give the recipient the certificate once, over a channel they trust: `php bin/keys.php report-certificate`, or `GET /api/v1/reports/certificate` over HTTPS.
2. They check a report with:

```bash
php bin/verify-report.php scan-42.pdf --key report-certificate.pem
php bin/verify-report.php scan-42.pdf --key report-certificate.pem --data findings.json
php bin/verify-report.php scan-42.csv --key report-certificate.pem   # needs scan-42.csv.sig, or --signature <file>
```

The exit code is `0` for a genuine report, `1` for a changed or foreign one, and `2` if it could not be checked. The command needs PHP, but no configuration or database.

Both kinds are standard signatures (CMS), so other software can check them as well:

- PDF readers and `pdfsig` check PDF reports. They call the issuer unknown, because the certificate is self-signed. Compare its SHA-256 fingerprint with the one you were given. The certificate inside a report proves nothing on its own.
- OpenSSL checks the others. It has to say that the verification was successful:

```bash
openssl cms -verify -binary -inform DER -in scan-42.csv.sig -content scan-42.csv \
  -nointern -certfile report-certificate.pem -noverify -out /dev/null
```

To know:

- Get the `.sig` file of CSV, JSON and XLSX reports together with the report. The interface has no button for it: open its address in the browser in which you are logged in, for example `/api/v1/reports/42.csv.sig`. A finished scan always makes the same file, but another version of the application can write it differently.
- Opening and saving a CSV or XLSX file in a spreadsheet changes it. Check the file as it was downloaded.
- The signature covers the content, not the file name. Every row and the JSON data name the scan. A CSV or XLSX report without any row is one of a scan that has checked nothing yet.
- To change the key, move the file away. The next report creates a new one. Keep the old certificate to check older reports.
- If the key is lost, older reports can still be checked with their certificate. If it is stolen, change it and tell the recipients.
- CSV, JSON and XLSX reports up to version 3.3.2 are not signed, and PDF reports up to 3.3.1 have an HMAC that nobody can check. Export them again if you need a signature.

## What a scan does not find

"No findings" does not mean that a site is clean:

- Only the text of links is checked: on the WordPress search pages, in the WordPress REST search, on the start page, and on a page that is given as target. The text of pages, scripts, images, and links without text are not.
- Pages that need JavaScript or a login are seen as they are delivered to a visitor without either.
- A site can answer the scanner differently than its visitors.
- "Exclude Keywords" removes words from the list of keywords before the scan. It does not filter findings; suppression rules do.
- In a comparison (`/scans/{id}/diff/{baselineId}`) "resolved" means that the later scan read the target completely and did not find it again. If the target failed, was read in part, was cancelled or was not part of the later scan, its findings are "unverified". Findings hidden by a rule are "suppressed"; scans before version 3.3.1 did not store them.
- Compare scans with the same keywords and settings. A finding whose keyword was not searched again is listed as resolved, and a target that failed in the earlier scan shows all its findings as new.

## Docker

- The container runs as `www-data` (33:33) on port 8080 and can write to `storage/` only. It needs no capabilities.
- On Linux the mounted directory must belong to this user: `sudo chown -R 33:33 storage`. The same is true for volumes of versions up to 3.3.1, whose files can belong to root. The container cannot change that itself, because it does not start as root. For a named volume: `docker run --rm -v <volume>:/data alpine chown -R 33:33 /data`.
- Update by building a new image. The built-in updater cannot change the code in the container.
- The base image is pinned by digest and gets security updates only when the digest in the `Dockerfile` is replaced, see [Pinned dependencies](#pinned-dependencies). Build the image again after that.
- `bash tests/docker-smoke.sh` builds the image and checks all this.

## Pinned dependencies

The base image is pinned by digest and the CI actions by commit, so nothing changes without a review. Dependabot (`.github/dependabot.yml`) looks for updates every week and opens a pull request for each. Nothing is merged automatically.

1. **Digest of the image**: only the 64 hexadecimal digits after `php:8.3-apache@sha256:` may change. Compare them with `docker buildx imagetools inspect php:8.3-apache`; a newer image may already be out.
2. **CI actions**: the commit must belong to the version in the comment: `git ls-remote https://github.com/actions/checkout 'refs/tags/v4.4.0*'`. If a line ends with `^{}`, that is the commit.
3. Wait for CI. The job `docker` builds the image and runs `tests/docker-smoke.sh`, and `tests/RepositoryTest.php` refuses anything that is not pinned.
4. Merge, and build the image again where it runs: `docker compose up --build -d`.

Another version of PHP is not proposed. Change the tag and digest in the `Dockerfile` and `php-version` in `.github/workflows/ci.yml` together. A fork has to enable Dependabot version updates in its settings.

## Updates

- An administrator approves a version. The approval is bound to the commit that the tag had at that time, and nothing else is installed.
- The updater does not check signatures of tags, and release tags are not signed. It trusts GitHub, the account of the maintainer, and your approval. Tags `v*` are protected on GitHub by the ruleset `Release tags`, so that they cannot be moved or deleted. A copy of the repository needs an own ruleset.
- To review a version, compare the commits before you approve it. If a tag is signed, `git tag -v vX.Y.Z` checks it.

## Changing FCC_APP_SECRET

- All API tokens stop working.
- MFA secrets cannot be read any more. Run `php bin/user.php mfa <email> off`, then `on`, for every account that uses MFA. Until then these accounts cannot log in, and the log names the reason.
- The derived webhook secret changes. Give receivers the new one.
- Secrets in the table `webhooks` cannot be read any more. Write them into the table again. Until then these webhooks are not sent, and the log names them.
- Passwords and the key for reports are not affected.

## Upgrading from 3.3.2

- Back up the database and `.env` first. Restart the worker after the update.
- Secrets in the table `webhooks` are encrypted at the first start. Version 3.3.2 would sign with the encrypted value, so write them into the table again after going back. Backups from before the upgrade still contain the old values.

## Upgrading from 3.3.1

- Back up the database and `.env` first.
- The PHP extension `zlib` is required.
- Scans of other ports than 80 and 443 fail with `Port ... is not allowed`. Set `FCC_ALLOWED_PORTS` if you need them.
- Webhooks to `http://` or internal addresses fail. Use HTTPS, or list the host in `FCC_WEBHOOK_INTERNAL_HOSTS`. Redirects are no longer followed.
- MFA secrets are encrypted at the first start. After going back to 3.3.1, accounts with MFA cannot log in until MFA is turned off and on again. Backups from before the upgrade still contain the old values.
- Analysts can no longer change records of others.
- Docker: the container listens on 8080 instead of 80. `docker-compose.yml` is adapted; change own port mappings and health checks.
- Restart the worker.

## Accepted risks

- **No signed release tags.** The ruleset `Release tags` protects them from being moved, and the approval is bound to a commit, see [Updates](#updates).
- **MFA is optional.** Accounts are created on the command line, so whoever creates them can turn it on.
- **Shared visibility**: everybody who can log in reads all scans and reports, see [Who may do what](#who-may-do-what).
- **Storage of old Docker installations** has to be given to the new user by hand, see [Docker](#docker).
- **`.htaccess` is a second line of defense** for Apache only. Other servers need the right document root.
- **A new certificate has to be trusted once.** There is no authority behind it.
- **Passwords inside webhook addresses** are stored as they are, in the tables `webhooks` and `notifications`. Use the secret instead.
- **Reports stay in `storage/reports/`** until you delete them.
- **Accessibility is tested in browsers only**: keyboard, focus, live regions and sizes in Chrome, partly in WebKit and Firefox. Nobody has tried it with VoiceOver or another screen reader, or on a real phone. Please report what does not work.
