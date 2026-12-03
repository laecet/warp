#!/usr/bin/env bash
# ClickHouse with real binaries: a throwaway server set up from the
# cluster's CAs, an agent in front of its native and HTTPS ports, and
# `clickhouse client` and curl through wsh. Needs `clickhouse` on the path.
set -euo pipefail
cd "$(dirname "$0")/.."
command -v clickhouse >/dev/null || { echo "no clickhouse binary on the path"; exit 1; }
D=$(mktemp -d); export WARP_HOME="$D/home"
AP=$((20000 + RANDOM % 10000)); PP=$((30000 + RANDOM % 10000)); NP=$((40000 + RANDOM % 5000)); HP=$((45000 + RANDOM % 5000))
cleanup() { kill ${PIDS:-} 2>/dev/null || true; wait 2>/dev/null; rm -rf "$D"; }
trap cleanup EXIT; PIDS=""
wait_port() { for i in $(seq 1 300); do (echo > "/dev/tcp/127.0.0.1/$1") 2>/dev/null && return 0; sleep 0.1; done; echo "port $1 never opened"; exit 1; }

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
    rules: [{resources: [database, session], verbs: [list, read]}]
---
kind: role
metadata: {name: admin}
spec: {allow: {rules: [{resources: [user, role, database, session, event], verbs: [create, read, update, delete, list]}]}}
YAML
wl resources apply -f "$D/roles.yaml" >/dev/null
for u in alice:analyst root:admin; do
  wl users add "${u%%:*}" --roles "${u##*:}" >/dev/null
  echo "correct horse battery" | wl users set-password "${u%%:*}" >/dev/null
done

echo "== a ClickHouse server whose users sign in with certificates from the db_client CA:"
mkdir -p "$D/ch"
wl db sign --host 127.0.0.1,localhost --out "$D/ch/warp" | head -1 | sed "s|$D|<tmp>|"
user() { echo "<$1><ssl_certificates><common_name>$1</common_name></ssl_certificates><networks><ip>::/0</ip></networks><profile>default</profile><quota>default</quota></$1>"; }
echo "<clickhouse><profiles><default/></profiles><quotas><default/></quotas><users>$(user reader)$(user writer)</users></clickhouse>" > "$D/ch/users.xml"
cat > "$D/ch/config.xml" <<XML
<clickhouse>
  <logger><level>warning</level><log>$D/ch/server.log</log><errorlog>$D/ch/server.log</errorlog></logger>
  <listen_host>127.0.0.1</listen_host><https_port>$HP</https_port><tcp_port_secure>$NP</tcp_port_secure>
  <path>$D/ch/data/</path><tmp_path>$D/ch/data/tmp/</tmp_path><user_files_path>$D/ch/data/user_files/</user_files_path>
  <format_schema_path>$D/ch/data/format_schemas/</format_schema_path>
  <users_config>users.xml</users_config>
  <openSSL><server>
    <certificateFile>$D/ch/warp/server.crt</certificateFile><privateKeyFile>$D/ch/warp/server.key</privateKeyFile>
    <caConfig>$D/ch/warp/client-ca.pem</caConfig><loadDefaultCAFile>false</loadDefaultCAFile>
    <verificationMode>relaxed</verificationMode><cacheSessions>false</cacheSessions>
  </server></openSSL>
</clickhouse>
XML
(cd "$D/ch" && exec clickhouse server --config-file config.xml >/dev/null 2>&1) &
PIDS="$PIDS $!"; wait_port $NP; wait_port $HP

PTOKEN=$(wl tokens add --roles proxy --ttl 10m); DTOKEN=$(wl tokens add --roles db --ttl 10m)
./target/debug/warpd auth --data-dir "$D/auth" --cluster e2e --listen "127.0.0.1:$AP" >"$D/auth.log" 2>&1 &
PIDS="$PIDS $!"; wait_port $AP
./target/debug/warpd proxy --data-dir "$D/proxy" --listen "127.0.0.1:$PP" --auth "https://127.0.0.1:$AP" --ca-pin "$PIN" --token "$PTOKEN" \
  >"$D/proxy.log" 2>&1 &
PIDS="$PIDS $!"; wait_port $PP
./target/debug/warpd agent --data-dir "$D/agent" --ca-pin "$PIN" --token "$DTOKEN" --proxy "https://127.0.0.1:$PP" --hostname db-agent \
  --db "events=clickhouse://127.0.0.1:$NP" --db-label events:env=dev \
  --db "events-http=clickhouse-http://127.0.0.1:$HP" --db-label events-http:env=dev >"$D/agent.log" 2>&1 &
PIDS="$PIDS $!"
for i in $(seq 1 50); do grep -q "tunnel established" "$D/agent.log" && break; sleep 0.1; done
grep -q "tunnel established" "$D/agent.log" || { echo "agent never connected"; cat "$D/agent.log"; exit 1; }

P="https://127.0.0.1:$PP"
echo "correct horse battery" | ./target/debug/wsh --proxy "$P" login --user alice --ca-pin "$PIN" --ttl 1h | head -1
echo "correct horse battery" | WARP_HOME="$D/root" ./target/debug/wsh --proxy "$P" login --user root --ca-pin "$PIN" --ttl 1h >/dev/null
wa() { WARP_HOME="$D/root" ./target/debug/wctl --proxy "$P" "$@"; }
./target/debug/wsh db ls
echo "== wsh db connect runs clickhouse client as the user the roles allow:"
./target/debug/wsh db connect events --db-user reader -- --query "SELECT currentUser() || ' via the native protocol'"
echo "== a user the roles do not list is refused by the proxy:"
./target/debug/wsh db connect events --db-user writer -- --query "SELECT 1" 2>&1 | grep -m1 -o 'access denied.*' || true
echo "== wsh db proxy: a local port for curl, whatever user the request names:"
LP=$((50000 + RANDOM % 10000))
./target/debug/wsh db proxy events-http --port $LP --db-user reader >/dev/null 2>&1 &
PIDS="$PIDS $!"; wait_port $LP
curl -s "http://127.0.0.1:$LP/" -u writer:secret --data-binary "SELECT currentUser() || ' over HTTP'"
curl -s "http://127.0.0.1:$LP/?query=SELECT%2040%2B2"
echo "== the audit log has the HTTP statements, and a session for each connection:"
sleep 0.5
wa events list --type db.query | grep -c 'SELECT' | sed 's/^/statements recorded: /'
wa events list --type db.session | grep -o 'db\.session\.[a-z]*' | sort | uniq -c | sed 's/^ *//'
wa events list --type access.denied | grep -c writer | sed 's/^/denials recorded: /'
