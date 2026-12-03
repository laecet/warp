#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
D=$(mktemp -d); export WARP_HOME="$D/home"; export KUBECONFIG="$D/kubeconfig"
AP=$((20000 + RANDOM % 10000)); PP=$((30000 + RANDOM % 10000)); UP=$((50000 + RANDOM % 10000))
cleanup() { kill ${PIDS:-} 2>/dev/null || true; rm -rf "$D"; }; trap cleanup EXIT; PIDS=""
wait_port() { for i in $(seq 1 50); do (echo > "/dev/tcp/127.0.0.1/$1") 2>/dev/null && return 0; sleep 0.1; done; echo "port $1 never opened"; exit 1; }
python3 - "$UP" >"$D/upstream.log" 2>&1 <<'PY' &
import json, sys
from http.server import BaseHTTPRequestHandler, HTTPServer
class H(BaseHTTPRequestHandler):
    def do_GET(self):
        h = {k.lower(): v for k, v in self.headers.items() if k.lower().startswith(("impersonate", "warp-", "x-forwarded")) or k.lower() in ("authorization", "cookie")}
        body = json.dumps({"path": self.path, "headers": h}).encode()
        self.send_response(200); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def log_message(self, *a): pass
HTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
PY
PIDS="$PIDS $!"; wait_port $UP

wl() { ./target/debug/wctl --data-dir "$D/auth" --cluster e2e "$@"; }
wl init >/dev/null
PIN=$(wl ca pin)
wl resources apply -f examples/dev-role.yaml >/dev/null
wl users add alice --roles dev --logins alice >/dev/null
echo "correct horse battery" | wl users set-password alice >/dev/null
PTOKEN=$(wl tokens add --roles proxy --ttl 10m); ATOKEN=$(wl tokens add --roles kube,app --ttl 10m)
./target/debug/warpd auth --data-dir "$D/auth" --cluster e2e --listen "127.0.0.1:$AP" >"$D/auth.log" 2>&1 &
PIDS="$PIDS $!"; wait_port $AP
./target/debug/warpd proxy --data-dir "$D/proxy" --listen "127.0.0.1:$PP" --auth "https://127.0.0.1:$AP" --ca-pin "$PIN" --token "$PTOKEN" \
  --web-domain portal.test >"$D/proxy.log" 2>&1 &
PIDS="$PIDS $!"; wait_port $PP
printf 'apiVersion: v1\nkind: Config\ncurrent-context: c\nclusters: [{name: c, cluster: {server: http://127.0.0.1:%s}}]\ncontexts: [{name: c, context: {cluster: c, user: u}}]\nusers: [{name: u, user: {token: upstream-secret}}]\n' "$UP" > "$D/upstream.kubeconfig"
./target/debug/warpd agent --data-dir "$D/agent" --ca-pin "$PIN" --token "$ATOKEN" --proxy "https://127.0.0.1:$PP" --hostname agent-1 \
  --kube "dev=$D/upstream.kubeconfig" --kube-label dev:env=dev --app "echo=http://127.0.0.1:$UP" --app-public "echo=echo.portal.test:$PP" >"$D/agent.log" 2>&1 &
PIDS="$PIDS $!"
for i in $(seq 1 50); do grep -q "tunnel established" "$D/agent.log" && break; sleep 0.1; done
grep -q "tunnel established" "$D/agent.log" || { echo "agent never connected"; cat "$D/agent.log"; exit 1; }

echo "== login, kube through the tunnel:"
echo "correct horse battery" | ./target/debug/wsh --proxy "https://127.0.0.1:$PP" login --user alice --ca-pin "$PIN" --ttl 1h | head -1
./target/debug/wsh kube login dev >/dev/null
kubectl get --raw /api/v1/namespaces | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d["path"], d["headers"].get("impersonate-user"), d["headers"].get("authorization"))'
echo "== wsh apps ls / apps login:"
./target/debug/wsh apps ls
URL=$(./target/debug/wsh apps login | tail -1); echo "${URL%%code=*}code=…"
echo "== browser flow with macOS curl (ECDSA web cert), portal then app through the tunnel:"
R="--resolve portal.test:$PP:127.0.0.1 --resolve echo.portal.test:$PP:127.0.0.1"
curl -sk -c "$D/jar" -b "$D/jar" $R "$URL" -o /dev/null -w "login code: %{http_code} -> %{redirect_url}\n"
curl -sk -b "$D/jar" $R "https://portal.test:$PP/-/warp/api/me" | python3 -c 'import json,sys; print("console session for", json.load(sys.stdin)["username"])'
curl -sk -L -c "$D/jar" -b "$D/jar" $R "https://echo.portal.test:$PP/dashboard?tab=1" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d["path"], d["headers"].get("warp-user"), d["headers"].get("x-forwarded-host"), "jwt:", d["headers"].get("warp-jwt","")[:20]+"…", "cookie:", d["headers"].get("cookie"))'
echo "== logs:"; sed "s/\x1b\[[0-9;]*m//g" "$D/proxy.log" | grep -E "tunnel connected|app user=|kube user=" | sed 's/^.*INFO //' | cut -c1-120
