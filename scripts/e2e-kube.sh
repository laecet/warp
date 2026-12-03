#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
D=$(mktemp -d); export WARP_HOME="$D/home"; export KUBECONFIG="$D/kubeconfig"
AP=$((20000 + RANDOM % 10000)); PP=$((30000 + RANDOM % 10000)); UP=$((40000 + RANDOM % 10000))
cleanup() { kill ${PIDS:-} 2>/dev/null || true; rm -rf "$D"; }; trap cleanup EXIT; PIDS=""
wait_port() { for i in $(seq 1 50); do (echo > "/dev/tcp/127.0.0.1/$1") 2>/dev/null && return 0; sleep 0.1; done; echo "port $1 never opened"; exit 1; }

python3 - "$UP" >"$D/upstream.log" 2>&1 <<'PY' &
import json, sys
from http.server import BaseHTTPRequestHandler, HTTPServer
class H(BaseHTTPRequestHandler):
    def do_GET(self):
        body = json.dumps({"path": self.path, "impersonate": {k: v for k, v in self.headers.items() if k.lower().startswith("impersonate")}, "auth": self.headers.get("Authorization")}).encode()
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
TOKEN=$(wl tokens add --roles proxy --ttl 10m); ATOKEN=$(wl tokens add --roles kube --ttl 10m)
./target/debug/warpd auth --data-dir "$D/auth" --cluster e2e --listen "127.0.0.1:$AP" >"$D/auth.log" 2>&1 &
PIDS="$PIDS $!"; wait_port $AP

printf 'apiVersion: v1\nkind: Config\ncurrent-context: c\nclusters: [{name: c, cluster: {server: http://127.0.0.1:%s}}]\ncontexts: [{name: c, context: {cluster: c, user: u}}]\nusers: [{name: u, user: {token: upstream-secret}}]\n' "$UP" > "$D/upstream.kubeconfig"
./target/debug/warpd proxy --data-dir "$D/proxy" --listen "127.0.0.1:$PP" --auth "https://127.0.0.1:$AP" --ca-pin "$PIN" --token "$TOKEN" >"$D/proxy.log" 2>&1 &
PIDS="$PIDS $!"; wait_port $PP
./target/debug/warpd agent --data-dir "$D/agent" --ca-pin "$PIN" --token "$ATOKEN" --proxy "https://127.0.0.1:$PP" --hostname agent-1 \
  --kube "dev=$D/upstream.kubeconfig" --kube-label dev:env=dev >"$D/agent.log" 2>&1 &
PIDS="$PIDS $!"
for i in $(seq 1 50); do grep -q "tunnel established" "$D/agent.log" && break; sleep 0.1; done
grep -q "tunnel established" "$D/agent.log" || { echo "agent never connected"; cat "$D/agent.log"; exit 1; }

echo "== wsh login + kube ls + kube login:"
echo "correct horse battery" | ./target/debug/wsh --proxy "https://127.0.0.1:$PP" login --user alice --ca-pin "$PIN" --ttl 1h | head -1
./target/debug/wsh kube ls
./target/debug/wsh kube login dev
echo "== kubectl through the proxy (Ed25519 mTLS, impersonation):"
kubectl config current-context
kubectl get --raw /api/v1/namespaces?limit=2
echo
echo "== proxy audit line:"; sed "s/\x1b\[[0-9;]*m//g" "$D/proxy.log" | grep -m1 "user=alice" | sed "s/^.*INFO//" | cut -c1-170
echo "== restart proxy without a token reuses its identity; the agent reconnects:"
kill $(pgrep -f "warpd proxy --data-dir $D/proxy") 2>/dev/null; sleep 0.3
./target/debug/warpd proxy --data-dir "$D/proxy" --listen "127.0.0.1:$PP" --auth "https://127.0.0.1:$AP" >"$D/proxy2.log" 2>&1 &
PIDS="$PIDS $!"; wait_port $PP
for i in $(seq 1 100); do [ "$(grep -c "tunnel established" "$D/agent.log")" -ge 2 ] && break; sleep 0.1; done
kubectl get --raw /api/v1/pods | head -c 60; echo
echo "== a user whose role grants no cluster gets a readable kubectl error:"
printf 'kind: role\nmetadata: {name: viewer}\nspec: {allow: {rules: [{resources: [kube_cluster], verbs: [read, list]}]}}\n' > "$D/viewer.yaml"
wl resources apply -f "$D/viewer.yaml" >/dev/null
wl users add bob --roles viewer >/dev/null
echo "bob-password-123" | wl users set-password bob >/dev/null
echo "bob-password-123" | ./target/debug/wsh --proxy "https://127.0.0.1:$PP" login --user bob --ttl 1h >/dev/null
./target/debug/wsh kube login dev >/dev/null
kubectl get --raw /api 2>&1 | head -1 || true
