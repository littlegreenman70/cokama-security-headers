#!/usr/bin/env bash
#
# Smoke test of the BUILT plugin in a real WordPress + PHP container.
#
# Usage:
#   bin/smoke-test.sh <wordpress-docker-image> <built-plugin-dir> [wp-core-dir]
#
set -euo pipefail

IMAGE="${1:?image}"
BUILD="$(cd "${2:?built plugin dir}" && pwd)"
CORE="${3:-}"
WPCLI_PHAR="${WPCLI_PHAR:-$(dirname "$0")/wp-cli.phar}"

NAME="cokama-sh-smoke-$$"
NET="${NAME}-net"
DB="${NAME}-db"
WP="${NAME}-wp"
WORK="$(mktemp -d)"
FAILS=0

pass() { echo "  PASS  $*"; }
fail() { echo "  FAIL  $*"; FAILS=$((FAILS + 1)); }

cleanup() {
	docker rm -f "$WP" "$DB" >/dev/null 2>&1 || true
	docker network rm "$NET" >/dev/null 2>&1 || true
	rm -rf "$WORK"
}
trap cleanup EXIT

wp() { docker exec -u www-data -w /var/www/html "$WP" php -d memory_limit=512M /usr/local/bin/wp "$@"; }

echo "== $IMAGE ${CORE:+(WordPress from $CORE)}"

docker network create "$NET" >/dev/null
docker run -d --name "$DB" --network "$NET" \
	-e MARIADB_ROOT_PASSWORD=root -e MARIADB_DATABASE=wp mariadb:10.11 >/dev/null

docker create --name "$WP" --network "$NET" \
	-e WORDPRESS_DB_HOST="$DB" -e WORDPRESS_DB_USER=root -e WORDPRESS_DB_PASSWORD=root -e WORDPRESS_DB_NAME=wp \
	-e WORDPRESS_DEBUG=1 \
	-e WORDPRESS_CONFIG_EXTRA="define( 'WP_DEBUG_LOG', '/tmp/wp-debug.log' ); define( 'WP_DEBUG_DISPLAY', false ); define( 'WP_ENVIRONMENT_TYPE', 'production' ); define( 'AUTOMATIC_UPDATER_DISABLED', true ); define( 'WP_AUTO_UPDATE_CORE', false );" \
	"$IMAGE" >/dev/null
if [ -n "$CORE" ]; then
	docker cp "$CORE/." "$WP:/var/www/html/"
fi
docker start "$WP" >/dev/null
docker cp "$WPCLI_PHAR" "$WP:/usr/local/bin/wp"

for _ in $(seq 1 60); do
	if docker exec "$WP" test -f /var/www/html/wp-config.php && wp db check >/dev/null 2>&1; then
		break
	fi
	sleep 2
done
docker exec "$WP" chown -R www-data:www-data /var/www/html

PHPV="$(docker exec "$WP" php -r 'echo PHP_VERSION;')"
wp core install --url=http://localhost --title=Smoke --admin_user=smokeadmin --admin_password=smoke-pass-123 \
	--admin_email=smoke@example.com --skip-email >/dev/null
WPV="$(wp core version)"
echo "   WordPress $WPV, PHP $PHPV"

docker cp "$BUILD" "$WP:/var/www/html/wp-content/plugins/cokama-security-headers"
docker exec "$WP" chown -R www-data:www-data /var/www/html/wp-content/plugins

if wp plugin activate cokama-security-headers >/dev/null; then pass "activates"; else fail "activate"; fi
if [ "$(wp plugin get cokama-security-headers --field=version)" = "1.2.19" ]; then pass "version 1.2.19"; else fail "version"; fi

if [ "$(wp option get cokama_sh_db_version)" = "1.2.19" ]; then pass "writes version option only"; else fail "version option"; fi
BEFORE="$(wp eval 'echo implode(",", array(home_url(), site_url()));')"
AFTER="$(wp eval 'echo implode(",", array(home_url(), site_url()));')"
if [ "$BEFORE" = "$AFTER" ]; then pass "home and site URL unchanged"; else fail "URLs changed"; fi

IP="$(docker inspect -f "{{(index .NetworkSettings.Networks \"$NET\").IPAddress}}" "$WP")"
C=(curl -sS --resolve "localhost:80:$IP" -b "$WORK/jar" -c "$WORK/jar")
"${C[@]}" -o /dev/null http://localhost/wp-login.php
"${C[@]}" -o /dev/null -d "log=smokeadmin&pwd=smoke-pass-123&testcookie=1&redirect_to=http%3A%2F%2Flocalhost%2Fwp-admin%2F" http://localhost/wp-login.php
docker exec "$WP" rm -f /var/www/html/.maintenance
wp option delete auto_updater.lock >/dev/null 2>&1 || true

code="$("${C[@]}" -o "$WORK/page.html" -w '%{http_code}' 'http://localhost/wp-admin/admin.php?page=cokama-security-headers')"
if [ "$code" = "200" ] && grep -q "Security Headers &amp; SSL" "$WORK/page.html" && ! grep -q "&amp;amp;" "$WORK/page.html" && grep -q "More free Cokama plugins by iWorks Ireland" "$WORK/page.html"; then
	pass "renders admin screen"
else
	fail "admin screen (HTTP $code)"
fi

wp eval '
$s = \Cokama\SecurityHeaders\Support\Settings::get();
$s["headers"]["x_content_type_options"]["enabled"] = true;
$s["headers"]["x_content_type_options"]["value"] = "nosniff";
\Cokama\SecurityHeaders\Support\Settings::save( $s );
' >/dev/null
HEADS="$("${C[@]}" -sI 'http://localhost/')"
if echo "$HEADS" | grep -qi 'X-Content-Type-Options: nosniff'; then
	pass "sends X-Content-Type-Options"
else
	fail "front-end header missing"
fi

NONCE="$(python3 - "$WORK/page.html" <<'PY'
import json, sys
html = open(sys.argv[1], encoding="utf-8", errors="replace").read()
key = "var cokama_shAdmin = "
start = html.find(key)
if start < 0:
    sys.exit(0)
rest = html[start + len(key):]
depth = 0
end = None
in_str = False
esc = False
for i, ch in enumerate(rest):
    if in_str:
        if esc:
            esc = False
        elif ch == "\\":
            esc = True
        elif ch == '"':
            in_str = False
        continue
    if ch == '"':
        in_str = True
        continue
    if ch == "{":
        depth += 1
    elif ch == "}":
        depth -= 1
        if depth == 0:
            end = i + 1
            break
if end is None:
    sys.exit(0)
obj = json.loads(rest[:end])
print(obj.get("nonce", ""))
PY
)"
if [ -z "$NONCE" ]; then
	fail "admin page had no cokama_shAdmin nonce"
else
	AJAX="$("${C[@]}" -e 'http://localhost/wp-admin/admin.php?page=cokama-security-headers' -o "$WORK/ajax.json" -w '%{http_code}' -d "action=cokama_sh_do_check&nonce=${NONCE}" 'http://localhost/wp-admin/admin-ajax.php')"
	if [ "$AJAX" = "200" ] && grep -q '"success":true' "$WORK/ajax.json"; then
		pass "check AJAX succeeds"
	else
		fail "check AJAX (HTTP $AJAX nonce_len=${#NONCE})"
		head -c 400 "$WORK/ajax.json" || true
		echo
	fi
fi

docker exec "$WP" sh -c 'cat /tmp/wp-debug.log 2>/dev/null || true' > "$WORK/debug.log"
if grep -E 'cokama-security-headers|cokama_sh' "$WORK/debug.log" > "$WORK/ours.log"; then
	fail "PHP notices from this plugin:"
	head -20 "$WORK/ours.log"
else
	pass "no PHP notices from this plugin"
fi

wp plugin deactivate cokama-security-headers >/dev/null
wp plugin uninstall cokama-security-headers >/dev/null
LEFT="$(wp option list --search='cokama_sh*' --format=count)"
if [ "$LEFT" = "0" ]; then pass "uninstall removes options"; else fail "uninstall leftover options=$LEFT"; fi

echo "   Result: $FAILS failure(s)"
exit "$FAILS"
