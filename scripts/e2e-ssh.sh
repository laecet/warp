#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
D=$(mktemp -d); export WARP_HOME="$D/home"
AP=$((20000 + RANDOM % 10000)); PP=$((30000 + RANDOM % 10000)); SP=$((40000 + RANDOM % 10000))
cleanup() { kill ${PIDS:-} 2>/dev/null || true; wait 2>/dev/null; rm -rf "$D"; }; trap cleanup EXIT; PIDS=""
wait_port() { for i in $(seq 1 50); do (echo > "/dev/tcp/127.0.0.1/$1") 2>/dev/null && return 0; sleep 0.1; done; echo "port $1 never opened"; exit 1; }
ME=$(id -un)

wl() { ./target/debug/wctl --data-dir "$D/auth" --cluster e2e "$@"; }

wl init >/dev/null
PIN=$(wl ca pin)
wl resources apply -f examples/dev-role.yaml >/dev/null
printf 'kind: role\nmetadata: {name: admin}\nspec: {allow: {rules: [{resources: [user, role, cert_authority, server, app, kube_cluster, token, session, event, oidc_connector, recording], verbs: [create, read, update, delete, list]}]}}\n' > "$D/admin.yaml"
wl resources apply -f "$D/admin.yaml" >/dev/null
wl users add alice --roles dev --logins "$ME" >/dev/null
echo "correct horse battery" | wl users set-password alice >/dev/null
wl users add root --roles admin >/dev/null
echo "root password here!" | wl users set-password root >/dev/null
PTOKEN=$(wl tokens add --roles proxy --ttl 10m); STOKEN=$(wl tokens add --roles server --ttl 10m)
./target/debug/warpd auth --data-dir "$D/auth" --cluster e2e --listen "127.0.0.1:$AP" >"$D/auth.log" 2>&1 &
PIDS="$PIDS $!"; wait_port $AP
./target/debug/warpd proxy --data-dir "$D/proxy" --listen "127.0.0.1:$PP" --auth "https://127.0.0.1:$AP" --ca-pin "$PIN" --token "$PTOKEN" \
  --web-domain portal.test >"$D/proxy.log" 2>&1 &
PIDS="$PIDS $!"; wait_port $PP
./target/debug/warpd server --data-dir "$D/server" --ca-pin "$PIN" --token "$STOKEN" --proxy "https://127.0.0.1:$PP" \
  --hostname node-1 --ssh-listen "127.0.0.1:$SP" --label env=dev --recordings "$D/recordings" >"$D/server.log" 2>&1 &
PIDS="$PIDS $!"
for i in $(seq 1 50); do grep -q "tunnel established" "$D/server.log" && break; sleep 0.1; done
grep -q "tunnel established" "$D/server.log" || { echo "server never connected"; cat "$D/server.log"; exit 1; }

echo "== login, list servers:"
echo "correct horse battery" | ./target/debug/wsh --proxy "https://127.0.0.1:$PP" login --user alice --ca-pin "$PIN" --ttl 1h | head -1
echo "root password here!" | WARP_HOME="$D/admin" ./target/debug/wsh --proxy "https://127.0.0.1:$PP" login --user root --ca-pin "$PIN" --ttl 1h | head -1
wa() { WARP_HOME="$D/admin" ./target/debug/wctl --proxy "https://127.0.0.1:$PP" "$@"; }
./target/debug/wsh ls
echo "== wsh ssh (exec) through proxy and tunnel with OpenSSH $(ssh -V 2>&1 | cut -d, -f1):"
./target/debug/wsh ssh "$ME@node-1" 'echo "hello from $(hostname -s) as $USER, warp user $WARP_USER"; exit 7' || echo "exit status $?"
echo "== denied login:"
./target/debug/wsh ssh "root@node-1" true 2>&1 | tail -1 || true
echo "== pty session is recorded, uploaded to auth, and fetched back:"
./target/debug/wsh ssh -t "$ME@node-1" 'echo recorded-marker' >/dev/null 2>&1 || true
for i in $(seq 1 50); do [ "$(wa recordings list | grep -c node-1)" -ge 1 ] && break; sleep 0.1; done
wa recordings list | cut -c1-110
RID=$(wa recordings list | awk 'NR==4 {print $2}')
wa recordings get "$RID" --out "$D/fetched.cast" >/dev/null
grep -c recorded-marker "$D/fetched.cast"
echo "local copies left: $(ls "$D/recordings" 2>/dev/null | wc -l | tr -d ' ')"
echo "== sessions: a long-running ssh shows up, and wctl kills it:"
./target/debug/wsh ssh "$ME@node-1" 'echo started; sleep 30; echo never' >"$D/long.out" 2>&1 &
LONG=$!
for i in $(seq 1 50); do grep -q started "$D/long.out" && break; sleep 0.1; done
./target/debug/wsh sessions
SID=$(wa sessions list | awk 'NR==4 {print $2}')
wa sessions kill "$SID"
wait $LONG && echo "ssh exited cleanly?!" || echo "ssh exited with $? after kill; output: $(cat "$D/long.out" | tr '\n' ' ')"
echo "== lock alice: new ssh refused:"
wa users lock alice
sleep 1
./target/debug/wsh ssh "$ME@node-1" true 2>&1 | tail -1 || true
echo "alice's own wctl is refused too: $(./target/debug/wctl --proxy "https://127.0.0.1:$PP" users unlock alice 2>&1 | tail -1)"
wa users unlock alice; sleep 1
./target/debug/wsh ssh "$ME@node-1" true >/dev/null 2>&1 && echo "unlocked again"
echo "== port forwarding: -L to the server's own ssh port, read the banner:"
FP=$((50000 + RANDOM % 10000))
./target/debug/wsh ssh -L "127.0.0.1:$FP:127.0.0.1:$SP" "$ME@node-1" 'sleep 4' >/dev/null 2>&1 &
FWD=$!; wait_port $FP
exec 3<>"/dev/tcp/127.0.0.1/$FP"; head -c 7 <&3; echo; exec 3>&-
wait $FWD || true
echo "== remote forwarding (-R) back to the server's ssh port, and sftp:"
RP=$((50000 + RANDOM % 10000))
./target/debug/wsh ssh -R "127.0.0.1:$RP:127.0.0.1:$SP" "$ME@node-1" 'sleep 4' >/dev/null 2>&1 &
FWD=$!; wait_port $RP
exec 3<>"/dev/tcp/127.0.0.1/$RP"; head -c 7 <&3; echo; exec 3>&-
wait $FWD || true
echo "sftp payload" > "$D/up.txt"; mkdir "$D/remote"
printf 'put %s %s/\nls -1 %s\n' "$D/up.txt" "$D/remote" "$D/remote" | ./target/debug/wsh sftp "$ME@node-1" -b - 2>&1 | grep -v "^sftp>" | tail -2
cat "$D/remote/up.txt"
echo "== web console with macOS curl: UI page, password login, console API as root:"
R="--resolve portal.test:$PP:127.0.0.1"
curl -sk -L $R "https://portal.test:$PP/" | grep -o "<title>[^<]*</title>"
curl -sk $R -c "$D/jar" -H 'content-type: application/json' -d '{"username":"root","password":"root password here!"}' "https://portal.test:$PP/-/warp/api/login"; echo
curl -sk $R -b "$D/jar" "https://portal.test:$PP/-/warp/api/resources/session" | python3 -c 'import json,sys; print("sessions:", len(json.load(sys.stdin)))'
curl -sk $R -b "$D/jar" "https://portal.test:$PP/-/warp/api/events?type=session.end&limit=2" | python3 -c 'import json,sys; print("events:", [e["spec"]["details"]["reason"] for e in json.load(sys.stdin)])'
curl -sk $R -b "$D/jar" -X POST "https://portal.test:$PP/-/warp/api/users/alice/lock" -o /dev/null -w "lock without header: %{http_code}\n"
curl -sk $R -b "$D/jar" -X POST -H 'x-warp-ui: 1' "https://portal.test:$PP/-/warp/api/users/alice/lock"; echo
sleep 1; ./target/debug/wsh ssh "$ME@node-1" true 2>&1 | tail -1 | cut -c1-80 || true
curl -sk $R -b "$D/jar" -X POST -H 'x-warp-ui: 1' "https://portal.test:$PP/-/warp/api/users/alice/unlock" >/dev/null; sleep 1
curl -sk $R -b "$D/jar" -X PUT -H 'x-warp-ui: 1' -H 'content-type: application/json' -d '{"current":"root password here!","password":"a new root password"}' "https://portal.test:$PP/-/warp/api/me/password"; echo
curl -sk $R -c "$D/jar2" -H 'content-type: application/json' -d '{"username":"root","password":"a new root password"}' "https://portal.test:$PP/-/warp/api/login" | cut -c1-60; echo
curl -sk $R -b "$D/jar2" "https://portal.test:$PP/-/warp/api/me/mfa"; echo
echo "== audit log (alice's dev role may not read it):"
./target/debug/wctl --proxy "https://127.0.0.1:$PP" events list 2>&1 | tail -1 || true
wa events list --since 10m --limit 40 | cut -c1-160
echo "== logs:"; sed "s/\x1b\[[0-9;]*m//g" "$D/proxy.log" | grep -E "ssh session" | sed 's/^.*INFO //' | cut -c1-120
sed "s/\x1b\[[0-9;]*m//g" "$D/server.log" | grep -E "ssh login" | sed 's/^.*(INFO|WARN) //' | cut -c1-120
