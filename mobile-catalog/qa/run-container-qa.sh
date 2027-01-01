#!/bin/bash
set -Eeuo pipefail
# CI-only. Uses Docker host-local network and entirely synthetic secrets.
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
IMAGE="${1:-yuejing-mobile-durable-qa:local}"
TMP="$(mktemp -d)"
NET="yuejing-mobile-qa-net"
DB="yuejing-mobile-qa-db"
APP="yuejing-mobile-qa-app"
cleanup() {
  local status=$?
  if [ "$status" -ne 0 ];then
    echo "Synthetic QA failed; local container status follows."
    docker ps -a --filter "name=$APP" --filter "name=$DB" --format '{{.Names}} {{.Status}}' || true
    docker logs --tail 60 "$APP" 2>&1 || true
  fi
  docker rm -f "$APP" "$DB" >/dev/null 2>&1 || true
  docker network rm "$NET" >/dev/null 2>&1 || true
  rm -rf "$TMP"
  exit "$status"
}
trap cleanup EXIT
docker network create "$NET" >/dev/null
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=Mobile-QA-CA -keyout "$TMP/ca.key" -out "$TMP/ca.crt" >/dev/null 2>&1
openssl req -newkey rsa:2048 -nodes -subj /CN=mobile-db.qa.test -keyout "$TMP/server.key" -out "$TMP/server.csr" >/dev/null 2>&1
printf 'subjectAltName=DNS:mobile-db.qa.test\nextendedKeyUsage=serverAuth\n' > "$TMP/extensions"
openssl x509 -req -in "$TMP/server.csr" -CA "$TMP/ca.crt" -CAkey "$TMP/ca.key" -CAcreateserial -days 1 -extfile "$TMP/extensions" -out "$TMP/server.crt" >/dev/null 2>&1
chmod 644 "$TMP/ca.crt" "$TMP/server.crt"
cat /etc/ssl/certs/ca-certificates.crt "$TMP/ca.crt" > "$TMP/ca-bundle.crt"
chmod 644 "$TMP/ca-bundle.crt"
DBPASS="$(openssl rand -hex 20)"
OWNERPASS="$(openssl rand -hex 20)"
ADMINPASS="$(openssl rand -hex 20)"
KEY="$(openssl rand -base64 32)"
DBURL="postgresql://yuejing_mobile_oauth_runtime:$DBPASS@mobile-db.qa.test:5432/mobile_qa?sslmode=verify-full"
INITURL="postgresql://yuejing_mobile_oauth_owner:$OWNERPASS@mobile-db.qa.test:5432/mobile_qa?sslmode=verify-full"
HOST="reader-mobile-qa.example"
# Dedicated database role and new, TLS-only, container-local test state.
docker run -d --name "$DB" --network "$NET" --network-alias mobile-db.qa.test \
  -e POSTGRES_USER=postgres -e "POSTGRES_PASSWORD=$ADMINPASS" \
  -v "$TMP/server.key:/qa/server.key:ro" -v "$TMP/server.crt:/qa/server.crt:ro" \
  --entrypoint sh postgres:17-alpine -ec '
    mkdir -p /tmp/mobile-tls
    cp /qa/server.key /tmp/mobile-tls/server.key
    cp /qa/server.crt /tmp/mobile-tls/server.crt
    chown -R postgres:postgres /tmp/mobile-tls
    chmod 600 /tmp/mobile-tls/server.key
    exec docker-entrypoint.sh postgres -c ssl=on -c ssl_cert_file=/tmp/mobile-tls/server.crt -c ssl_key_file=/tmp/mobile-tls/server.key
  ' >/dev/null
for _ in $(seq 1 60);do
  if docker exec "$DB" pg_isready -h 127.0.0.1 -U postgres >/dev/null 2>&1;then break;fi
  sleep 1
done
docker exec "$DB" pg_isready -h 127.0.0.1 -U postgres
docker exec "$DB" psql -U postgres -d postgres -v ON_ERROR_STOP=1 -c "CREATE ROLE yuejing_mobile_oauth_runtime LOGIN NOINHERIT PASSWORD '$DBPASS';" >/dev/null
docker exec "$DB" psql -U postgres -d postgres -v ON_ERROR_STOP=1 -c "CREATE ROLE yuejing_mobile_oauth_owner LOGIN PASSWORD '$OWNERPASS';" >/dev/null
docker exec "$DB" psql -U postgres -d postgres -v ON_ERROR_STOP=1 -c "CREATE DATABASE mobile_qa OWNER yuejing_mobile_oauth_owner;" >/dev/null
docker exec "$DB" psql -U postgres -d postgres -v ON_ERROR_STOP=1 -c "REVOKE TEMPORARY, CREATE ON DATABASE mobile_qa FROM PUBLIC;" >/dev/null
docker exec -i "$DB" psql -U yuejing_mobile_oauth_owner -d mobile_qa -v ON_ERROR_STOP=1 < "$ROOT/mobile-catalog/durable/schema.sql" >/dev/null
# Do not expose synthetic upstream/account variables to the actual image build.
# No test mock is included in the image; production binary remains the pinned ELF.
docker run --rm --entrypoint sh "$IMAGE" -ec '
  python3 -c "assert open(\"/usr/local/bin/zlib\",\"rb\").read(4)==b\"\\x7fELF\"; import psycopg,cryptography,mcp_stdio"
  test ! -e /opt/yuejing-mobile/qa
  sh -n /opt/yuejing-mobile/entrypoint-durable.sh
  test ! -e /opt/yuejing-mobile/start-mobile-standalone.sh
  test ! -e /opt/yuejing-mobile/start-mobile-durable.sh
  echo "PASS production image includes actual upstream binary and dependencies, no QA mock path"
'
# Explicit migration/init-store. Normal app startup must not initialize by itself.
COMMON_STATE=(-e "MOBILE_OAUTH_DATABASE_URL=$DBURL" -e "MOBILE_OAUTH_STATE_KEY_B64=$KEY" -e "MOBILE_PUBLIC_ORIGIN=https://$HOST" -e "MOBILE_VERIFIED_CALLBACK=https://$HOST/mobile/callback" -e "MOBILE_HOME=/run/yuejing-mobile/home" -v "$TMP/ca-bundle.crt:/etc/ssl/certs/ca-certificates.crt:ro")
set +e
missing_output="$(timeout 30s docker run --rm --network "$NET" --user 10001:10001 "${COMMON_STATE[@]}" --entrypoint python3 "$IMAGE" /opt/yuejing-mobile/durable/durable_oauth.py serve 2>&1)"
missing_status=$?
set -e
[ "$missing_status" -eq 1 ] && [[ "$missing_output" == *"mobile OAuth durable state/configuration unavailable; stopped safely"* ]] || { echo "Expected clean missing-row rejection";exit 1; }
echo "PASS normal server refuses missing database row"
docker run --rm --network "$NET" --user 10001:10001 -e "MOBILE_OAUTH_INIT_DATABASE_URL=$INITURL" -e "MOBILE_OAUTH_STATE_KEY_B64=$KEY" -e "MOBILE_PUBLIC_ORIGIN=https://$HOST" -e "MOBILE_VERIFIED_CALLBACK=https://$HOST/mobile/callback" -e "MOBILE_HOME=/run/yuejing-mobile/home" -v "$TMP/ca-bundle.crt:/etc/ssl/certs/ca-certificates.crt:ro" --entrypoint python3 "$IMAGE" /opt/yuejing-mobile/durable/durable_oauth.py init-store
docker exec "$DB" psql -U postgres -d mobile_qa -v ON_ERROR_STOP=1 -tAc "SELECT NOT has_schema_privilege('yuejing_mobile_oauth_runtime','yuejing_mobile_oauth','CREATE') AND NOT has_table_privilege('yuejing_mobile_oauth_runtime','yuejing_mobile_oauth.state_v1','INSERT') AND NOT has_table_privilege('yuejing_mobile_oauth_runtime','yuejing_mobile_oauth.state_v1','DELETE') AND has_column_privilege('yuejing_mobile_oauth_runtime','yuejing_mobile_oauth.state_v1','revision','UPDATE') AND has_column_privilege('yuejing_mobile_oauth_runtime','yuejing_mobile_oauth.state_v1','payload','UPDATE');" | grep -qx t
echo "PASS explicit once-only owner initialization over verified TLS, runtime INSERT/DDL/DELETE always denied"
start_app() {
  # The mock is externally mounted only here, never in the production Dockerfile.
  # It checks exact fictional login args and refuses all non-metadata calls.
  docker run -d --name "$APP" --network "$NET" --memory=512m --memory-swap=512m --cpus=0.15 -p 127.0.0.1:18080:10000 \
    -e "YUEJING_MOBILE_HOST=$HOST" -e "YUEJING_MOBILE_OWNER_USER=fixture-owner" \
    -e "YUEJING_MOBILE_OWNER_PASSWORD=fixture-only-browser-password" \
    -e "YUEJING_ZLIB_DOMAIN=https://upstream-qa.example" -e "YUEJING_ZLIB_EMAIL=qa-owner@fixture.invalid" \
    -e "YUEJING_ZLIB_PASSWORD=fixture-only-upstream-password" -e PORT=10000 \
    -e "MOBILE_OAUTH_DATABASE_URL=$DBURL" -e "MOBILE_OAUTH_STATE_KEY_B64=$KEY" \
    -v "$TMP/ca-bundle.crt:/etc/ssl/certs/ca-certificates.crt:ro" \
    -v "$ROOT/mobile-catalog/qa/mock-zlib:/usr/local/bin/zlib:ro" "$IMAGE" >/dev/null
  for _ in $(seq 1 60);do
    if curl --max-time 2 -fsS -H "Host: $HOST" http://127.0.0.1:18080/health >/dev/null;then return;fi
    if [ "$(docker inspect -f '{{.State.Running}}' "$APP")" != true ];then return 1;fi
    sleep 1
  done
  return 1
}
start_app
docker exec -i "$APP" python3 - <<'PY'
import pathlib
found={10001:0,10002:0}
for p in pathlib.Path("/proc").iterdir():
    if not p.name.isdecimal():continue
    try:
        status=dict(line.split(":",1) for line in (p/"status").read_text().splitlines() if ":" in line)
        uid=int(status["Uid"].split()[1])
        if uid in found:
            # Do not depend on cmdline/environ visibility of nondumpable gateway.
            assert int(status["PPid"].strip())==1 and status["Name"].strip().startswith("python"), "unexpected same-UID supervisor process"
            found[uid]+=1
    except (OSError,ValueError,KeyError):pass
assert found=={10001:1,10002:1}, "unexpected mobile process UID separation"
print("PASS guard and durable gateway distinct OS identities, direct root-supervised Python processes")
PY
python3 "$ROOT/mobile-catalog/qa/standalone_http_fixture.py" initial "$TMP/grant.json"
docker stats --no-stream --format 'Synthetic snapshot: {{.Name}} memory {{.MemUsage}} CPU {{.CPUPerc}}' "$APP"
# Remove, do not restart: prove a fresh filesystem/new process receives prior DB grant.
docker rm -f "$APP" >/dev/null
start_app
python3 "$ROOT/mobile-catalog/qa/standalone_http_fixture.py" restarted "$TMP/grant.json"
docker stats --no-stream --format 'Synthetic snapshot: {{.Name}} memory {{.MemUsage}} CPU {{.CPUPerc}}' "$APP"
docker exec "$DB" psql -U postgres -d mobile_qa -v ON_ERROR_STOP=1 -tAc "SELECT count(*)=1 AND min(revision)>0 FROM yuejing_mobile_oauth.state_v1;" | grep -qx t
echo "PASS one encrypted state row advanced under runtime least privilege"
echo "PASS durable standalone container replacement + verified TLS DB + synthetic metadata end-to-end"
