#!/usr/bin/env bash
# Builds the image and starts it once: no secrets inside, no root, and the application answers.
# Uses its own image, container and volume, and removes them. Needs Docker, curl and git.
set -euo pipefail

cd "$(dirname "$0")/.."
name="fcc-smoke-$$"
context="$(mktemp -d)"
cleanup() {
  docker rm -f "$name" >/dev/null 2>&1 || true
  docker volume rm "$name" >/dev/null 2>&1 || true
  docker image rm "$name" >/dev/null 2>&1 || true
  rm -rf "$context"
}
trap cleanup EXIT

fail() {
  echo "FAIL: $1"
  docker logs "$name" 2>&1 | tail -20 || true
  exit 1
}

# A copy of the project with everything that must stay out of the image.
git ls-files -co --exclude-standard -z | while IFS= read -r -d '' file; do
  [ -f "$file" ] && printf '%s\0' "$file"
done | tar --null -T - -cf - | tar -xf - -C "$context"
mkdir -p "$context/storage/keys" "$context/storage/logs" "$context/.git" "$context/public/old"
for decoy in .env .env.local public/old/.env .git/config storage/checker.sqlite storage/checker.sqlite-wal \
  storage/keys/report-signing.pem storage/logs/app.log copy.sqlite; do
  echo 'smoke-test-decoy' > "$context/$decoy"
done

docker build --quiet -t "$name" "$context" >/dev/null
echo "ok   image builds"

leaked="$(docker run --rm --entrypoint sh "$name" -c 'grep -rl smoke-test-decoy /var/www/html || true')"
[ -z "$leaked" ] || fail "files that must not be in the image: $leaked"
echo "ok   no .env, .git or storage content in the image"

docker volume create "$name" >/dev/null
docker run -d --name "$name" --cap-drop ALL --security-opt no-new-privileges:true \
  -p 127.0.0.1::8080 -v "$name:/var/www/html/storage" \
  -e FCC_APP_SECRET="smoke-$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')" \
  -e FCC_ADMIN_PASSWORD='smoke-test-password-1' \
  "$name" >/dev/null
base="http://$(docker port "$name" 8080/tcp | head -1)"

status=''
for _ in $(seq 1 30); do
  status="$(curl -s -o /dev/null -w '%{http_code}' "$base/api/v1/healthz" || true)"
  [ "$status" = 200 ] && break
  sleep 1
done
[ "$status" = 200 ] || fail "/api/v1/healthz: $status"
curl -s "$base/api/v1/healthz"; echo
echo "ok   /api/v1/healthz 200"

status="$(curl -s -o /dev/null -w '%{http_code}' "$base/")"
[ "$status" = 200 ] || fail "/: $status"
echo "ok   / 200"

login="$(curl -s -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' \
  -d '{"email":"admin@example.com","password":"smoke-test-password-1"}' "$base/api/v1/auth/login")"
[ "$login" = 200 ] || fail "login: $login"
echo "ok   login 200 (database and sessions are writable)"

[ "$(docker exec "$name" id -u)" != 0 ] || fail 'the container runs as root'
users="$(docker exec "$name" sh -c 'for p in /proc/[0-9]*; do [ -r "$p/status" ] && sed -n "s/^Uid:\t\([0-9]*\).*/\1/p" "$p/status"; done | sort -u')"
[ "$users" = 33 ] || fail "processes run as: $users"
echo "ok   every process runs as uid 33 ($(docker exec "$name" id -un))"

docker exec "$name" sh -c '! touch /var/www/html/src/x 2>/dev/null && ! touch /var/www/html/public/x 2>/dev/null' || fail 'the server can change the code'
echo "ok   the code is read-only for the server"

mode="$(docker exec "$name" stat -c '%a %U' /var/www/html/storage/checker.sqlite)"
[ "$mode" = '600 www-data' ] || fail "database: $mode"
echo "ok   the database is readable by its owner only"

docker exec "$name" php -r 'exit(@file_get_contents("http://127.0.0.1:8080/api/v1/healthz") === false ? 1 : 0);' || fail 'health check'
echo "ok   health check"
echo 'Docker smoke test passed.'
