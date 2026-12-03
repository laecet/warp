#!/usr/bin/env bash
# Two clusters as separate processes: a root user reaches the leaf's
# Kubernetes cluster through the root proxy with the leaf's roles.
set -euo pipefail
cd "$(dirname "$0")/.."
D=$(mktemp -d); export WARP_HOME="$D/home"; export KUBECONFIG="$D/kubeconfig"
RA=$((20000 + RANDOM % 5000)); RP=$((25000 + RANDOM % 5000)); LA=$((30000 + RANDOM % 5000)); LP=$((35000 + RANDOM % 5000)); UP=$((40000 + RANDOM % 5000))
cleanup() { kill ${PIDS:-} 2>/dev/null || true; rm -rf "$D"; }; trap cleanup EXIT; PIDS=""
wait_port() { for i in $(seq 1 50); do (echo > "/dev/tcp/127.0.0.1/$1") 2>/dev/null && return 0; sleep 0.1; done; echo "port $1 never opened"; exit 1; }
wait_log() { for i in $(seq 1 100); do grep -q "$2" "$1" && return 0; sleep 0.1; done; echo "never saw '$2' in $1"; cat "$1"; exit 1; }

python3 - "$UP" >"$D/upstream.log" 2>&1 <<'PY' &
import json, sys
from http.server import BaseHTTPRequestHandler, HTTPServer
class H(BaseHTTPRequestHandler):
    def do_GET(self):
        body = json.dumps({"path": self.path, "impersonate": {k: v for k, v in self.headers.items() if k.lower().startswith("impersonate")}}).encode()
        self.send_response(200); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def log_message(self, *a): pass
HTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
PY
PIDS="$PIDS $!"; wait_port $UP

echo "== root cluster: alice (dev)"
wr() { ./target/debug/wctl --data-dir "$D/root-auth" --cluster root "$@"; }
wr init >/dev/null; RPIN=$(wr ca pin)
wr resources apply -f examples/dev-role.yaml >/dev/null
wr users add alice --roles dev --logins alice >/dev/null
echo "correct horse battery" | wr users set-password alice >/dev/null
RTOKEN=$(wr tokens add --roles proxy --ttl 10m); TTOKEN=$(wr tokens add --roles trusted-cluster --ttl 10m)
./target/debug/warpd auth --data-dir "$D/root-auth" --cluster root --listen "127.0.0.1:$RA" >"$D/root-auth.log" 2>&1 &
PIDS="$PIDS $!"; wait_port $RA
./target/debug/warpd proxy --data-dir "$D/root-proxy" --hostname root-proxy --listen "127.0.0.1:$RP" --auth "https://127.0.0.1:$RA" --ca-pin "$RPIN" --token "$RTOKEN" >"$D/root-proxy.log" 2>&1 &
PIDS="$PIDS $!"; wait_port $RP

echo "== leaf cluster: an admin, the dev role, an agent serving kube 'dev'"
wl() { ./target/debug/wctl --data-dir "$D/leaf-auth" --cluster leaf "$@"; }
wl init >/dev/null; LPIN=$(wl ca pin)
wl resources apply -f examples/dev-role.yaml >/dev/null
wl resources apply -f examples/admin-role.yaml >/dev/null
wl users add ladmin --roles admin >/dev/null
echo "leaf admin password" | wl users set-password ladmin >/dev/null
LTOKEN=$(wl tokens add --roles proxy --ttl 10m); ATOKEN=$(wl tokens add --roles kube --ttl 10m)
./target/debug/warpd auth --data-dir "$D/leaf-auth" --cluster leaf --listen "127.0.0.1:$LA" >"$D/leaf-auth.log" 2>&1 &
PIDS="$PIDS $!"; wait_port $LA
./target/debug/warpd proxy --data-dir "$D/leaf-proxy" --hostname leaf-proxy --listen "127.0.0.1:$LP" --auth "https://127.0.0.1:$LA" --ca-pin "$LPIN" --token "$LTOKEN" >"$D/leaf-proxy.log" 2>&1 &
PIDS="$PIDS $!"; wait_port $LP
printf 'apiVersion: v1\nkind: Config\ncurrent-context: c\nclusters: [{name: c, cluster: {server: http://127.0.0.1:%s}}]\ncontexts: [{name: c, context: {cluster: c, user: u}}]\nusers: [{name: u, user: {token: upstream-secret}}]\n' "$UP" > "$D/upstream.kubeconfig"
./target/debug/warpd agent --data-dir "$D/agent" --ca-pin "$LPIN" --token "$ATOKEN" --proxy "https://127.0.0.1:$LP" --hostname agent-1 \
  --kube "dev=$D/upstream.kubeconfig" --kube-label dev:env=dev >"$D/agent.log" 2>&1 &
PIDS="$PIDS $!"; wait_log "$D/agent.log" "tunnel established"

echo "== the leaf's admin applies the trusted_cluster through the API:"
echo "leaf admin password" | ./target/debug/wsh --proxy "https://127.0.0.1:$LP" login --user ladmin --ca-pin "$LPIN" --ttl 1h | head -1
printf 'kind: trusted_cluster\nmetadata: {name: root}\nspec:\n  proxy_url: https://127.0.0.1:%s\n  token: %s\n  ca_pin: %s\n  role_map:\n    - {remote: dev, local: [dev]}\n' "$RP" "$TTOKEN" "$RPIN" > "$D/trusted.yaml"
./target/debug/wctl --proxy "https://127.0.0.1:$LP" resources apply -f "$D/trusted.yaml"
wait_log "$D/leaf-auth.log" "trust established"
wait_log "$D/leaf-proxy.log" "tunnel to root established"
wait_log "$D/root-proxy.log" "tunnel connected"
echo "-- remote clusters on the leaf (token not shown):"
./target/debug/wctl --proxy "https://127.0.0.1:$LP" resources list remote_cluster | sed -n 4p
echo "-- token lines in the stored trusted_cluster (expect 0):"
./target/debug/wctl --proxy "https://127.0.0.1:$LP" resources get trusted_cluster root | grep -c 'token' || true

echo "== alice logs in at the root and reaches the leaf:"
echo "correct horse battery" | ./target/debug/wsh --proxy "https://127.0.0.1:$RP" login --user alice --ca-pin "$RPIN" --ttl 1h | head -1
./target/debug/wsh clusters
./target/debug/wsh --cluster leaf kube ls
./target/debug/wsh --cluster leaf kube login dev
kubectl config current-context
kubectl get --raw /api/v1/namespaces?limit=1
echo
echo "== the leaf proxy saw alice@root:"
sed "s/\x1b\[[0-9;]*m//g" "$D/leaf-proxy.log" | grep -m1 "alice@root" | sed "s/^.*INFO//" | cut -c1-160
echo "== a leaf nobody trusts:"
./target/debug/wsh --cluster nowhere kube ls 2>&1 | head -1 || true
echo "== removing the trusted_cluster removes the trust on the leaf:"
./target/debug/wctl --proxy "https://127.0.0.1:$LP" resources delete trusted_cluster root
sleep 0.5
echo "remote clusters left on the leaf: $(./target/debug/wctl --proxy "https://127.0.0.1:$LP" resources list remote_cluster | grep -c '│ root' || true)"
