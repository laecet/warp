#!/usr/bin/env bash
# Database access with real binaries: a throwaway PostgreSQL server set up
# from the cluster's CAs, an agent in front of it, and psql through
# `wsh db connect`. Needs initdb and psql; PGBIN names their directory when
# pg_config is not on the path.
set -euo pipefail
cd "$(dirname "$0")/.."
PGBIN=${PGBIN:-$(pg_config --bindir 2>/dev/null || ls -d /opt/homebrew/opt/postgresql@*/bin /usr/lib/postgresql/*/bin 2>/dev/null | tail -1)}
[ -x "$PGBIN/initdb" ] || { echo "no PostgreSQL installation found; set PGBIN"; exit 1; }
export PATH="$PGBIN:$PATH"
D=$(mktemp -d); export WARP_HOME="$D/home"
AP=$((20000 + RANDOM % 10000)); PP=$((30000 + RANDOM % 10000)); DP=$((40000 + RANDOM % 10000))
cleanup() { kill ${PIDS:-} 2>/dev/null || true; wait 2>/dev/null; pg_ctl -D "$D/pg" -m immediate stop >/dev/null 2>&1 || true; rm -rf "$D"; }
trap cleanup EXIT; PIDS=""
wait_port() { for i in $(seq 1 50); do (echo > "/dev/tcp/127.0.0.1/$1") 2>/dev/null && return 0; sleep 0.1; done; echo "port $1 never opened"; exit 1; }

wl() { ./target/debug/wctl --data-dir "$D/auth" --cluster e2e "$@"; }

wl init >/dev/null
PIN=$(wl ca pin)
cat > "$D/roles.yaml" <<YAML
kind: role
metadata: {name: analyst}
spec:
  allow:
    db_labels: {env: [dev]}
    db_users: [reader]
    db_names: [postgres]
    rules: [{resources: [database, session], verbs: [list, read]}]
---
kind: role
metadata: {name: maker}
spec:
  options: {create_db_user_mode: keep}
  allow:
    db_labels: {'*': ['*']}
    db_names: ['*']
    db_roles: [pg_monitor]
    rules: [{resources: [database], verbs: [list, read]}]
---
kind: role
metadata: {name: admin}
spec: {allow: {rules: [{resources: [user, role, database, session, event], verbs: [create, read, update, delete, list]}]}}
YAML
wl resources apply -f "$D/roles.yaml" >/dev/null
for u in alice:analyst carl:maker root:admin; do
  wl users add "${u%%:*}" --roles "${u##*:}" >/dev/null
  echo "correct horse battery" | wl users set-password "${u%%:*}" >/dev/null
done

echo "== a PostgreSQL server that trusts only the cluster's db_client CA:"
initdb -U postgres -A trust --no-sync -D "$D/pg" >/dev/null
wl db sign --host 127.0.0.1,localhost --out "$D/pg/warp" | head -1 | sed "s|$D|<tmp>|"
printf 'CREATE ROLE reader LOGIN;\nCREATE ROLE "warp-admin" LOGIN CREATEROLE;\nGRANT pg_monitor TO "warp-admin" WITH ADMIN OPTION;\n' \
  | postgres --single -D "$D/pg" postgres >/dev/null 2>&1
cat >> "$D/pg/postgresql.conf" <<CONF
port = $DP
listen_addresses = '127.0.0.1'
unix_socket_directories = ''
ssl = on
ssl_cert_file = 'warp/server.crt'
ssl_key_file = 'warp/server.key'
ssl_ca_file = 'warp/client-ca.pem'
CONF
echo "hostssl all all 127.0.0.1/32 cert" > "$D/pg/pg_hba.conf"
pg_ctl -D "$D/pg" -l "$D/pg.log" -w start >/dev/null
echo "without a certificate: $(PGCONNECT_TIMEOUT=3 psql "host=127.0.0.1 port=$DP user=reader dbname=postgres" -c 'select 1' 2>&1 | tail -1)"

PTOKEN=$(wl tokens add --roles proxy --ttl 10m); DTOKEN=$(wl tokens add --roles db --ttl 10m)
./target/debug/warpd auth --data-dir "$D/auth" --cluster e2e --listen "127.0.0.1:$AP" >"$D/auth.log" 2>&1 &
PIDS="$PIDS $!"; wait_port $AP
./target/debug/warpd proxy --data-dir "$D/proxy" --listen "127.0.0.1:$PP" --auth "https://127.0.0.1:$AP" --ca-pin "$PIN" --token "$PTOKEN" \
  >"$D/proxy.log" 2>&1 &
PIDS="$PIDS $!"; wait_port $PP
./target/debug/warpd agent --data-dir "$D/agent" --ca-pin "$PIN" --token "$DTOKEN" --proxy "https://127.0.0.1:$PP" --hostname db-agent \
  --db "orders=127.0.0.1:$DP" --db-label orders:env=dev --db-admin orders=warp-admin >"$D/agent.log" 2>&1 &
PIDS="$PIDS $!"
for i in $(seq 1 50); do grep -q "tunnel established" "$D/agent.log" && break; sleep 0.1; done
grep -q "tunnel established" "$D/agent.log" || { echo "agent never connected"; cat "$D/agent.log"; exit 1; }

echo "== login, list databases:"
P="https://127.0.0.1:$PP"
echo "correct horse battery" | ./target/debug/wsh --proxy "$P" login --user alice --ca-pin "$PIN" --ttl 1h | head -1
for u in carl root; do
  echo "correct horse battery" | WARP_HOME="$D/$u" ./target/debug/wsh --proxy "$P" login --user $u --ca-pin "$PIN" --ttl 1h >/dev/null
done
wa() { WARP_HOME="$D/root" ./target/debug/wctl --proxy "$P" "$@"; }
./target/debug/wsh db ls
wa db ls | sed "s/$DP/<port>/"
echo "== wsh db connect runs psql as the database user the roles allow:"
./target/debug/wsh db login orders --db-user reader --db-name postgres | head -1
./target/debug/wsh db connect orders -- -Atc "select current_user || ' over ' || version from pg_stat_ssl where pid = pg_backend_pid()"
echo "== a user the roles do not list is refused by the proxy:"
./target/debug/wsh db connect orders --db-user postgres -- -Atc 'select 1' 2>&1 | grep -m1 -o 'warp: .*' || true
echo "== wsh db proxy: a local port for any client, here psql on its own:"
LP=$((50000 + RANDOM % 10000))
./target/debug/wsh db proxy orders --port $LP >/dev/null 2>&1 &
PIDS="$PIDS $!"; wait_port $LP
PGSSLMODE=disable psql -h 127.0.0.1 -p $LP -U reader -d postgres -Atc "select 'via the local port as ' || current_user"
echo "== create_db_user: carl gets a database user of his own, with the roles his Warp role names:"
WARP_HOME="$D/carl" ./target/debug/wsh db connect orders --db-name postgres -- -Atc \
  "select current_user || ', pg_monitor: ' || pg_has_role('pg_monitor', 'member')"
for i in $(seq 1 50); do [ "$(wa events list --type db.user.disabled | grep -c carl)" -ge 1 ] && break; sleep 0.1; done
echo "afterwards carl may log in: $(./target/debug/wsh db connect orders -- -Atc "select rolcanlogin from pg_roles where rolname = 'carl'")"
echo "== the audit log has every statement:"
sleep 0.5
wa events list --type db.query --user alice | grep -c 'select' | sed 's/^/alice statements recorded: /'
wa events list --type db.session | grep -o 'db\.session\.[a-z]*' | sort | uniq -c | sed 's/^ *//'
wa events list --type access.denied | grep -c postgres | sed 's/^/denials recorded: /'
echo "== a long query shows up as a session, and wctl kills it:"
./target/debug/wsh db connect orders -- -Atc "select pg_sleep(30)" >"$D/long.out" 2>&1 &
LONG=$!
for i in $(seq 1 50); do [ "$(wa sessions list | grep -c orders)" -ge 1 ] && break; sleep 0.1; done
SID=$(wa sessions list | awk '/orders/ {print $2}' | head -1)
wa sessions kill "$SID"
wait $LONG && echo "psql exited cleanly?!" || echo "psql exited with $? after kill"
