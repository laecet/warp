# Warp

Identity-aware access to infrastructure: SSH servers, Kubernetes clusters,
databases and internal web applications sit behind a proxy that authenticates people with
short-lived certificates and authorises every request against roles.

Written in Rust. One signature algorithm, Ed25519, for SSH certificates, TLS
certificates and JWTs, so a certificate authority is a single key pair.

## Layout

| Crate | Purpose |
|---|---|
| `warp-types` | Resource types: users, roles, certificate authorities, servers, apps, Kubernetes clusters, databases, join tokens. |
| `warp-backend` | Key/value storage with TTL, revisions and watches: in-memory, SQLite and PostgreSQL, one conformance suite. |
| `warp-ca` | Keys, TLS and SSH certificate authorities, JWTs, and the identity embedded in certificates. |
| `warp-rbac` | The access checker: roles plus traits to allow/deny decisions. |
| `warp-auth` | The auth service: typed resource store, local passwords and TOTP, certificate issuance, join tokens. |
| `warp-api` | The auth service's network API: HTTPS and JSON over mutual TLS, plus the client. |
| `warp-ssh` | SSH server that trusts only the user CA: principal checks, PTY sessions as the login user, asciicast recordings. |
| `warp-proxy` | The proxy: terminates TLS with user certificates, authorises, forwards. Kubernetes access with impersonation, including `exec` and `port-forward` upgrades; SSH streams for `wsh ssh`; database connections for `wsh db`, with the agent's PostgreSQL engine. |
| `web` | The web console (React, Tailwind, shadcn/ui), embedded into `warpd` from `web/dist`. |
| `warp-operator` | Kubernetes operator: CRDs for users, roles, connectors and join tokens, reconciled into the auth service. |
| `warpd` | The server binary: `warpd auth`, `warpd proxy`, `warpd agent`, `warpd server`. |
| `wctl` | Cluster administration, against the data directory or over the API. |
| `wsh` | What people run: `wsh login`, `wsh ls`, `wsh apps ls`, `wsh kube ls`, `wsh kube login`, `wsh db connect`. |

## Trying it

```sh
cargo build
export WARP_DATA_DIR=/tmp/warp-demo WARP_CLUSTER=demo
w=target/debug/wctl

$w init
$w resources apply -f examples/admin-role.yaml   # roles are resources; none exist on a fresh cluster
$w resources apply -f examples/dev-role.yaml
$w users add alice --roles dev --logins alice
echo 'correct horse battery' | $w users set-password alice

target/debug/warpd auth --listen 127.0.0.1:3025 &
pin=$($w ca pin)
token=$($w tokens add --roles proxy)
target/debug/warpd proxy --listen 127.0.0.1:3080 --auth https://127.0.0.1:3025 --ca-pin "$pin" --token "$token" &

target/debug/wsh --proxy https://127.0.0.1:3080 login --user alice --ca-pin "$pin"
target/debug/wsh status
target/debug/wsh ls

$w --proxy https://127.0.0.1:3080 users list
```

The proxy's port is the only one anybody needs: TLS ALPN tells it whether a
connection wants the auth service (passed through untouched, so the client's
certificate reaches the auth service), the proxy's own API, or the browser
side. The auth service's certificate therefore answers for the proxy's
public names too: automatically when both run in one `warpd start`, and
through `auth.names` when the auth service runs elsewhere. `kubectl`, which cannot set ALPN, names the server `kube.warp.local`.
Agents and servers join through the proxy the same way. The auth service's
port is for the proxy and in-cluster callers.

A first login has to learn which CA the cluster uses. When the console has a
publicly trusted certificate, `wsh login --proxy https://warp.example --user
alice` needs nothing more: `wsh` asks the console for the cluster's CA and
address over that certificate, the way a browser trusts it, and keeps them
from then on; `--proxy` may name the console or the proxy. Agents and
servers given neither `--ca` nor `--ca-pin` discover the CA the same way and
keep it in their data directory. The pin (`wctl ca pin`, a SHA-256 of the host
CA) covers a console with a self-signed certificate, as above: the connection
is verified against the CA the service presents, provided it matches the pin.
A CA file (`wctl ca export host --format tls`, `--ca`) does the same job.

### Kubernetes

An agent joins the cluster with a token and serves the clusters it can
reach, by kubeconfig (including `exec` credential plugins such as
`aws eks get-token`) or from inside a pod, keeping a tunnel to the proxy:

```sh
token=$($w tokens add --roles kube)
target/debug/warpd agent --proxy https://127.0.0.1:3080 --ca-pin "$pin" --token "$token" \
  --kube "dev=$HOME/.kube/dev-config" --kube-label dev:env=dev &

target/debug/wsh kube login dev
kubectl get pods
```

`wsh kube login` writes a context whose server is `https://<proxy>/kube/<cluster>`
under the server name `kube.warp.local`. Its user is an `exec` credential
plugin, `wsh kube credentials`, which hands kubectl the certificate from the
latest `wsh login`; the context is written once and survives every login
after that, and when the login has expired kubectl says so and asks for a
new one. The proxy checks the user's roles against the
cluster's labels and forwards each request with `Impersonate-User` and
`Impersonate-Group` headers, so Kubernetes RBAC sees the person, not the
proxy.

### Developing in a pod

`wsh kube up` turns a workload into a development environment: one of its
containers is replaced by your image, running `warp-dev-remote` (a Warp SSH
server, built static so it runs in any image) and syncthing, both copied in
by an init container from the Warp image. You get a shell in the pod, your
working tree synced both ways, and the ports you ask for. `wsh kube down`
puts the original back; the original template is kept in an annotation on
the workload until then, so any machine can restore it.

Nothing in the cluster is needed beyond what `kubectl` needs: the
kubeconfig context does the reaching, whether it points at the API server
directly or at a Warp proxy after `wsh kube login`.

```yaml
# .warp.yaml, next to the code
context: dev                          # kubeconfig context; the current one unless set
namespace: shop
workload: deployment/api
image: ghcr.io/acme/api-dev:latest   # has your toolchain; optional
workdir: /app
sync: [".:/app"]
ignore: ["target", "node_modules"]
forward: ["8080:8080"]
command: ["bash"]
```

```sh
wsh kube up            # swap, wait, sync, shell
wsh kube status
wsh kube down          # restore the deployment
```

The shell is `ssh` through `wsh kube dev-proxy`, a port-forward to the pod.
`up` mints a certificate authority for the entry under `~/.warp/dev/<name>/`
and hands the pod its public key alone, so only this machine can log in;
the entry it writes into `~/.ssh/config` (host `<name>.warp-dev`) lets an
editor's remote mode connect the same way. Sessions run as the container's
own user, whatever `login` says. Access to the workload and its pods is
whatever your kubeconfig grants, as with `kubectl`. Syncthing is fetched
once into `~/.warp/bin` (or taken from `WARP_SYNCTHING`), checked against
the digest pinned in the source, and leaves a `.stfolder` marker in each
synced directory.

### Agents and tunnels

Every cluster, app and SSH host is served by an agent next to it; the proxy
itself only routes. The agent joins with its own token, announces what it
serves, and keeps a tunnel open to the proxy; nothing needs to be reachable
from outside, and `warpd start` can run an agent in the same process.

```sh
token=$($w tokens add --roles kube,app)
target/debug/warpd agent --proxy https://warp.example --ca host-ca.pem --token "$token" \
  --kube-in-cluster prod --kube-label prod:env=prod \
  --app grafana=http://grafana.monitoring:3000
```

The tunnel is a yamux session over mutual TLS; the proxy opens one stream per
request, so `kubectl exec` and websockets work through it unchanged.

An agent announces its targets again every 30 seconds, and an announcement
expires 90 seconds after the last renewal: a cluster or app whose agent is
gone drops out of the listings, and its name is free for another agent. A
name another agent still renews is refused and retried at the next beat, so
an agent restarted under a new hostname takes over its old names within a
couple of minutes, with nothing to delete by hand. A record without an expiry
predates this and is taken over at once.

On AWS an agent needs no secret at all. An `iam` token names the identities
it admits, is applied like any resource (`wctl resources apply`), and is not
spent:

```yaml
kind: token
metadata: { name: aws-agents }
spec:
  roles: [kube]
  join_method: iam
  allow:
    - aws_account: "123456789012"
      aws_arn: "arn:aws:sts::123456789012:assumed-role/warp-agent*"
```

The same token can be declared in the hub's `warp.yaml` under `auth.tokens`
(`auth.tokens` in the chart's values), where it is upserted at every start
and removed when it leaves the file, so nothing has to be applied by hand:

```yaml
auth:
  tokens:
    - name: aws-agents
      roles: [kube]
      allow:
        - aws_account: "123456789012"
          aws_arn: "arn:aws:sts::123456789012:assumed-role/warp-agent*"
```

`warpd agent --join-method iam --token aws-agents` asks the auth service for a
challenge, signs an `sts:GetCallerIdentity` request carrying it with the
credentials it finds (environment, or EKS Pod Identity and ECS), and hands the
signed request over. The auth service checks it is exactly that call to an
STS endpoint, sends it to STS itself, and admits the caller when the answer
matches a rule. The role needs no permissions. In Helm: `agent.joinMethod: iam`
and `agent.tokenName`.

Inside the Kubernetes cluster the auth service runs in, a pod needs no
secret either: a `kubernetes` token admits service accounts, and the joining
pod presents the token the kubelet projected for it with the cluster's name
as audience (`--join-method kubernetes`, `--kubernetes-token-file`, default
`/var/run/secrets/warp/token`). The auth service asks the API server whose
token it is (`TokenReview`, so it needs `create` on `tokenreviews`) and
admits the caller when namespace and account match a rule. The chart's
proxies and the operator join this way:

```yaml
auth:
  tokens:
    - name: in-cluster-operator
      roles: [operator]
      method: kubernetes
      allow:
        - namespace: warp
          service_account: warp-operator
```

A pod in another cluster joins the same way when that cluster publishes its
service account issuer, as AKS, GKE and EKS do. The token names the issuer,
and the auth service then checks the presented token's signature against the
keys the issuer lists through OIDC discovery instead of asking an API server:
the issuer and the audience (the cluster's name) must match, the token must
not have expired, and its subject must be a service account a rule admits.
Keys are cached for an hour and fetched again when a token names one the
cache lacks, at most once a minute. Only asymmetric algorithms are accepted.
In Helm: `agent.joinMethod: kubernetes` and `agent.tokenName`; the chart
projects the token with `agent.kubernetesAudience` as audience, the name of
the cluster being joined (`clusterName` unless set).

```yaml
auth:
  tokens:
    - name: aks-agents
      roles: [kube, app]
      method: kubernetes
      kubernetes_issuer: https://westeurope.oic.prod-aks.azure.com/<tenant>/<cluster>/
      allow:
        - namespace: warp
          service_account: warp-agent
```

#### Several proxies

Proxies share one address and need no state of their own. Each announces
itself as a `proxy` resource with the address its siblings reach it on
(`proxy.peer_url`, or `WARP_PEER_URL` from the pod's IP), and writes a
`tunnel` resource (`<agent>.<proxy>`) for every agent tunnelled to it; both
expire with the proxy.

An agent keeps a tunnel to every proxy. It dials the shared address; the
proxy that answers names itself and its live siblings, so the agent dials
again until it holds one tunnel to each. A proxy it already holds answers
409 instead of opening a second one. Once it holds them all, the agent dials
every 30 seconds to learn of new proxies, and at once when a tunnel closes.
Every proxy can therefore reach every agent itself.

While an agent is still reconnecting to some proxy, that proxy looks up a
sibling holding the target and hands the request over at `/v1/peer` with
its host certificate, already authorised and shaped for the agent; the
sibling relays it into the tunnel and never onwards. Upgrades (`kubectl
exec`, websockets, SSH) cross the peer link like anything else, and a leaf
cluster's connection a root forwards by SNI does too. Browser
sessions, console sign-ins in flight and the one-time codes that carry a
session to an app's hostname live in the store, so any proxy finishes what
another started.

### Trusted clusters

Clusters can be linked: a **leaf** trusts a **root**, and the root's users
reach the leaf's clusters, servers and apps through the root proxy, with the
leaf deciding what their roles are worth. Each cluster keeps its own CAs,
users and roles; only the trust crosses.

On the root, mint a token; on the leaf, apply a `trusted_cluster` naming the
root (see `examples/trusted-cluster.yaml`):

```sh
$w tokens add --roles trusted-cluster                  # on the root
$w resources apply -f trusted-cluster.yaml             # on the leaf
```

The leaf's auth service spends the token at the root, which keeps the leaf's
host CA; the leaf keeps the root's user CA and the `role_map`, which turns
each root role into leaf roles (`"*"` matches every role; a root role with no
entry grants nothing). Both sides record this as a `remote_cluster`, and the
leaf's proxy opens a tunnel to the root's, announcing the whole cluster.

From then on, for a root user:

```sh
wsh clusters                        # this cluster and its leaves
wsh --cluster leaf kube ls          # what the leaf's roles allow them
wsh --cluster leaf kube login prod  # kubectl context through the root proxy
wsh --cluster leaf ssh node-1
```

A connection for a leaf names it in TLS (`<leaf>.cluster.warp.local`, or
`kube.<leaf>…` for `kubectl`); the root proxy copies it byte for byte over
the leaf's tunnel, so the leaf terminates TLS, sees the user's certificate
from the root's user CA, and applies the mapped roles. On the leaf the user
is `alice@root` in sessions and the audit log. Root users may read on the
leaf; what they change, they change at home. Removing the `trusted_cluster`
on the leaf drops the trust there; delete the `remote_cluster` on the root
to forget the leaf.

### Applications

The proxy's browser-facing listener serves a portal and the apps behind it,
routed by hostname. Browsers do not hold Warp certificates, so `wsh apps
login` turns yours into a one-time link that starts a cookie session:

```sh
target/debug/warpd proxy ... --listen 0.0.0.0:443 --web-domain apps.example \
  --web-cert fullchain.pem --web-key privkey.pem
target/debug/warpd agent ... --app grafana=http://grafana:3000   # reachable as grafana.apps.example

target/debug/wsh apps login            # prints https://apps.example/-/warp/login?code=…
target/debug/wsh apps login grafana    # straight to https://grafana.apps.example
```

Apps receive `warp-user`, `warp-roles` and a `warp-jwt` signed by the
cluster, verifiable with the public key from `GET /v1/ca`. The cookie on an
app's hostname is `SameSite=None`, so an app that signs people in with SAML
behind the proxy still receives its provider's cross-site POST. Without
`--web-cert` the listener uses a self-signed ECDSA certificate for
development; browsers will warn.

### Databases

An agent next to a PostgreSQL or ClickHouse server gives people access to it without
database passwords. `wsh db connect` runs `psql` against a listener on
your own machine; each connection goes to the proxy with your certificate,
the proxy checks your roles, and the agent signs in to the server with a
certificate issued for that one database user, valid for ten minutes.

The cluster has two more certificate authorities for this: `db` signs the
certificate a database server presents, and `db_client` signs the
certificates agents sign in with. A server trusts only the second, and
nothing in Warp accepts either as an identity, so a database certificate
opens nothing but the database.

```sh
# On the auth host: the server's certificate, and the CA it accepts clients from.
$w db sign --host db.internal,10.0.0.9 --out /etc/postgresql/warp
#   postgresql.conf   ssl = on, ssl_cert_file, ssl_key_file, ssl_ca_file = client-ca.pem
#   pg_hba.conf       hostssl all all <agent address>/32 cert

token=$($w tokens add --roles db)
target/debug/warpd agent --proxy https://warp.example --ca host-ca.pem --token "$token" \
  --db orders=db.internal:5432 --db-label orders:env=dev

target/debug/wsh db ls
target/debug/wsh db connect orders --db-user reader --db-name shop     # psql
target/debug/wsh db connect orders -- -c 'select now()'                # arguments after -- go to psql
target/debug/wsh db login orders --db-user reader --db-name shop       # remembered from here on
target/debug/wsh db proxy orders --port 5433                           # a port for any other client
```

A server with a certificate from elsewhere (a managed database) works too:
`--db-ca orders=bundle.pem` adds the CA its certificate comes from, and it
needs the `db_client` CA (`wctl ca export db-client`) as its client CA. In a
configuration file that is `ca_file:` on the database; the chart mounts the
file with `extraVolumes` and `extraVolumeMounts`.

Roles say which databases, which users on them, and which databases
within a server:

```yaml
kind: role
metadata: {name: analyst}
spec:
  allow:
    db_labels: {env: [dev]}
    db_users: [reader, "{{trait.db_users}}"]
    db_names: [shop, "*"]
    rules: [{resources: [database], verbs: [list, read]}]
  deny:
    db_users: [postgres]
```

The proxy refuses anything else before a byte reaches the agent, and the
agent holds the client to what was authorised: a startup message asking
for another user or database is refused.

`--db-admin orders=warp-admin` names a database user with `CREATEROLE`;
with it, roles that set `options: {create_db_user_mode: keep}` sign people
in under their own Warp name. The agent creates that user on first
connection and grants it exactly the `db_roles` the person's roles list.
When their last connection closes, `keep` takes the login and the grants
away again; `best_effort_drop` drops the user, and falls back to `keep`
while the user owns anything. `create_db_user: true` is the older spelling
of `keep`; a role that says `keep` outweighs another that would drop.

Users the agent creates are members of `warp-auto-user`, and it never
touches one that is not: a name already taken by somebody else's user is
refused. While a user has connections open, a new one is accepted only
with the same roles; after a role change the person closes them all and
connects again. The admin user needs no right on any schema: what it runs
lives in `pg_temp`, takes names as parameters, and is gone with the
connection. It connects to the database the person asked for, or to the
one `--db-admin-database orders=postgres` names. Each time a user is
prepared or retired there is a `db.user.created`, `db.user.disabled` or
`db.user.deleted` event, or `db.user.create.failed` and
`db.user.cleanup.failed` with the reason.

A database connection is a `session` like an SSH one: `wsh sessions` lists
it, `wctl sessions kill` and a user lock end it. The agent reports
`db.session.start`, `db.session.end` with the statement count,
`db.session.failed` with the server's reason, and a `db.query` event for
every statement, simple or prepared, with its text (the first 4 KiB):

```sh
$w events list --type db.query --user alice
```

In a configuration file, databases sit beside the agent's other targets:

```yaml
agent:
  enabled: true
  databases:
    - {name: orders, uri: "db.internal:5432", labels: {env: dev}, admin_user: warp-admin}
```

ClickHouse is served both ways in, each as a database of its own:
`clickhouse://host:9440` is the native protocol over TLS and
`clickhouse-http://host:8443` the HTTPS interface. The server gets the same
files from `wctl db sign` under `openSSL.server` (`certificateFile`,
`privateKeyFile`, `caConfig` the client CA, `verificationMode` `relaxed`),
and each user is `IDENTIFIED WITH ssl_certificate CN '<user>'`:

```sh
warpd agent … --db events=clickhouse://ch.internal:9440 --db-label events:env=dev \
              --db events-http=clickhouse-http://ch.internal:8443 --db-label events-http:env=dev

wsh db connect events --db-user reader             # clickhouse client
wsh db proxy events-http --db-user reader --port 8123
curl 'http://127.0.0.1:8123/' --data-binary 'SELECT currentUser()'
```

Roles need `db_labels` and `db_users` for it; `db_names` does not apply,
since which databases a ClickHouse user reads is that user's own grants,
and users are not created on demand. Over HTTP the agent reads every
request: whatever it carries to sign in with is dropped, it is passed on
as the authorised user, and its statement is a `db.query` event (the
`query` parameter and the body, unpacked when it is gzip or deflate).
Requests are read whole, up to 64 MiB. The native protocol is carried as
it is, so its sessions are on record and its statements are not; the
certificate is for the one authorised user, and a client that names
another is refused by the server.

### Servers and SSH

`warpd server` gives SSH access to the host it runs on. It joins as `server`,
listens on loopback, and tunnels that listener to the proxy, so the host
needs no open port. Only certificates from the cluster's user CA are accepted,
the login must be among the certificate's principals, and PTY sessions are
recorded as asciicasts when `--recordings` is set:

```sh
token=$($w tokens add --roles server)
sudo target/debug/warpd server --proxy https://warp.example --ca host-ca.pem --token "$token" \
  --label env=dev --recordings /var/lib/warp-server/recordings

target/debug/wsh ls
target/debug/wsh ssh alice@node-1            # OpenSSH's ssh with a ProxyCommand
target/debug/wsh ssh node-1 uptime           # login defaults to $USER
target/debug/wsh ssh -L 8080:grafana:3000 node-1   # ssh -L through the proxy
target/debug/wsh ssh -A -R 2222:localhost:22 node-1 # agent and reverse forwarding
target/debug/wsh sftp node-1
```

Run as root, any local account a role grants is a valid login; run as a
regular user, only that user is. The proxy checks `logins` and
`server_labels` from the roles before a byte reaches the server, and logs
every session with its user, login and duration.

Port forwarding (`-L`, `-W`, `-R`) works when the role's `port_forwarding`
option is on (the default) and agent forwarding (`-A`) when `forward_agent`
is; the certificate carries both permissions, so the server needs no
configuration. `wsh sftp host` runs OpenSSH's `sftp` through the proxy; the
server hands the subsystem to the system's `sftp-server` (set
`WARP_SFTP_SERVER` if it lives elsewhere) as the login user.

Services renew their own certificates halfway to expiry (`POST /v1/renew`)
and listeners pick the new one up without a restart.

### Web console

The browser-facing listener also serves a console at `/-/warp/ui/` (the
portal root redirects there): sign in with your password and second factor,
open applications, open a terminal on a server or see the `wsh` command to
reach it, watch and kill live sessions, read the audit log, change your
password and set up or remove your authenticator, and manage users (add,
lock, unlock, delete, set a password, reset a second factor) and roles (edit
as JSON).

The terminal is xterm.js over a WebSocket that the proxy bridges to the
server's SSH port with the certificate issued at login, so it is subject to
the same `logins` and `server_labels` rules, shows up in `wsh sessions`,
can be killed, is audited, and is recorded by the server like any session. Everything is subject
to your roles, since the console calls the auth API as you: a password login
has the auth service issue certificates to a key the proxy generates for the
session and keeps, with the certificates, in the session's `web_session`
resource, so every proxy behind the address serves the session. Sessions
opened from `wsh apps login` keep the certificate on your machine and get
the applications page only.

The console is a React + Tailwind + shadcn/ui app in `web/`, embedded into
`warpd` at build time:

```sh
cd web && npm install && npm run build && cd ..
cargo build          # picks up web/dist; without it a placeholder page is embedded
cd web && WARP_WEB=https://localhost:3080 npm run dev   # live reload against a running proxy
```

### Passkeys

With the console URL configured (`auth.web_url`, or the proxy's web
listener in an all-in-one node), people add passkeys on their Account page
— Touch ID, Windows Hello, security keys. A passkey is a second factor like
an authenticator code: a login presents either. `wsh login` asks for a
code; when only a passkey is registered, `wsh login --web-login` signs in
through the console's page and hands the certificates to the CLI the way
`--sso` does. Passkeys are bound to the console's origin, so they cannot
be phished to another site.

A Mac can hold a passkey for the terminal itself: `wsh mfa add-touch-id`
makes a key in the Secure Enclave, enrols it as a passkey for the user you
are logged in as (Touch ID confirms), and from then on `wsh login` asks for
Touch ID instead of a code. The key never leaves the chip; `~/.warp/passkeys`
holds a handle only that Mac can use. The passkeys a browser keeps, in iCloud
Keychain or a password manager, are out of a terminal's reach by design, so
this is a separate credential; `wsh mfa ls` shows both kinds and
`wsh mfa rm-touch-id` removes the Mac's.

A passkey signs in on its own. Touch ID, a PIN or a security key's
verification is the second factor, so a Mac with a Touch ID passkey gets
`wsh login` with no password at all, and the console offers "Sign in with a
passkey" before asking for one. A user with no passkey gets a challenge that
nothing can answer, so the page gives away nothing about the account.

### Single sign-on

Two connector kinds let people sign in with the company directory, so
nobody creates Warp users by hand: an `oidc_connector` for any OpenID
Connect provider (Okta, Entra ID, Google, Keycloak, GitHub via an OIDC
bridge) and a `saml_connector` for SAML 2.0 providers, which is what AWS
IAM Identity Center speaks and what carries group memberships out of Entra
ID and Google Workspace. The proxy sends the browser to the provider; the
auth service alone checks what comes back — for OIDC it exchanges the code
(PKCE, nonce, signature against the provider's JWKS), for SAML it verifies
the XML signature on the assertion or the response against the certificates
in the provider's metadata, then the issuer, audience, recipient, request ID
and validity window. Claims or attributes map to roles with
`claims_to_roles` or `attributes_to_roles`; the user is created or updated
with those roles and `email`/`groups`/`name` traits, and certificates are
issued. Someone whose claims match no mapping is refused and not created; a
locked user stays locked whatever the provider says; a user created locally
or by another connector is never taken over.

A user a connector created signs in through it alone. No password, passkey
or authenticator code can be set for them, by themselves or by an admin, and
none is accepted at login, so removing someone at the provider is the whole
of removing them: nothing they enrolled outlives it. Their Account page says
so, and `wsh login --sso <connector>` is their way into the CLI. Passkeys
and passwords are for local users, such as a break-glass admin.

An `oidc_connector` without `client_secret` is a public client: the code
exchange carries the PKCE verifier alone, which is what Entra ID expects of
a redirect URI registered on its public-client platform. Applying a
connector with the field absent keeps a stored secret, so a redacted export
re-applies; an empty string clears it, and that is what the operator sends
for a `WarpOidcConnector` with no `clientSecretRef`.

```sh
$w resources apply -f examples/oidc-connector.yaml
$w resources apply -f examples/saml-connector.yaml
target/debug/wsh --proxy https://warp.example login --sso okta   # opens the browser
```

The console shows a "Sign in with …" button per connector. `wsh login
--sso` listens on localhost for the certificates issued to a key it
generated, so nothing private leaves the machine. A bare `wsh login`
signs in the way the last login to that proxy did (`--sso <connector>`,
`--web-login` or password), so the connector is typed once. Roles are refreshed on
every sign-in, so a group change at the provider takes effect at the next
login; removing someone from the application stops new logins, and `wctl
users rm` (or locking them) ends what they hold.

Setting up the providers:

- **AWS IAM Identity Center**: add a *customer managed application* of
  type SAML 2.0. Its metadata URL goes in `idp_metadata_url`; give it the
  ACS URL `https://<console>/-/warp/sso/saml/acs` and the same value as
  audience (or download `https://<console>/-/warp/sso/<name>/metadata` and
  upload that). Map the subject to `${user:email}` with the emailAddress
  format, and the attributes `email` to `${user:email}` and `groups` to
  `${user:groups}`; assign the users and groups that may sign in. Roles then
  come from `attributes_to_roles` on `groups`.
- **Entra ID**: an *app registration* with OIDC works for sign-in; to map
  roles on groups, add a groups claim (token configuration) and match its
  values, which are group IDs. The *enterprise application* SAML path
  sends group names or IDs in the `groups` claim too; the attribute's full
  name is `http://schemas.microsoft.com/ws/2008/06/identity/claims/groups`,
  which `attributes_to_roles` may call `groups`.
- **Google Workspace**: OIDC has no group claim, so use a custom SAML app:
  the IdP metadata is downloadable from the app, the ACS URL and entity ID
  are as above, and under *group membership* pick the groups to send as an
  attribute named `groups`.

Assertions must be signed with RSA and SHA-256 or stronger; encrypted
assertions are not supported (turn assertion encryption off at the
provider), and `AuthnRequest`s are not signed.

### Sessions, revocation and the audit log

Every SSH or database connection through a proxy is a `session` resource
while it lasts:

```sh
target/debug/wsh sessions                # yours, or everyone's with a `session` list rule
$w sessions list
$w sessions kill <id>                    # the proxy closes it within seconds
$w users lock alice                      # no new logins; live sessions end; browser sessions too
$w users unlock alice
```

Certificates cannot be recalled, so proxies check on every request that the
user still exists and is not locked. They follow user and session changes
on a watch, so a lock, a deletion or a kill takes effect at once; a check
every five seconds covers anything missed while a watch reconnects.
Deleting a user therefore revokes their certificates as surely as locking
them. Browser sessions are `web_session` resources, one per cookie, with
the certificate's expiry; locking or deleting a user deletes them on every
proxy. Only proxies read their keys: anyone else with a `web_session` rule
sees who is signed in and nothing that could act as them.

Servers upload each finished PTY recording to the auth service, which
keeps it for the retention period beside a `recording` record; the local
file is removed once the upload succeeds and kept when it fails. Only
output and resizes are recorded, never keystrokes, and the files are
readable by the service user alone. The
console's Recordings page plays them back (asciinema player), `wctl
recordings list` and `wctl recordings get <id>` fetch them, and reading
them needs a `read`/`list` rule on `recording`.

The auth service keeps an audit log for 90 days: logins and failed logins,
certificates issued, services joining and renewing, tokens, resource
changes, and what proxies and agents report — session start and end with
duration, browser logins, access denied with the reason, and every
statement sent to a database.

```sh
$w events list --since 7d
$w events list --user alice --type session
```

Events are resources of kind `event` whose names sort by time, so `--since`
is a key-range scan and the newest `--limit` (default 200) come back.
A role needs a `list` rule on them to read the log. They cannot be written through the resources API, only
recorded by the auth service and by services holding a host certificate.

Warp services present Ed25519 certificates. Clients built on rustls (every
Warp binary) verify them; Apple's TLS stack and the LibreSSL `curl` shipped
with macOS do not, so use `wsh` and `wctl` rather than `curl` against the API.

## Deploying

`warpd start --config warp.yaml` runs every role the file enables in one
process; roles that run together join the auth service over loopback with
no tokens. `examples/warp.yaml` is an all-in-one node (auth, proxy, console,
SSH access to the host); `warpd start --config warp.yaml --check` validates
a file. Split roles across machines by giving the remote ones `auth:`,
`token_file:` and `ca_file:`.

- **Store**: SQLite in the data directory by default; `auth.database:
  postgres://…` (or `WARP_DATABASE`) switches to PostgreSQL, where several
  auth processes can share one database — writes are serialised by a
  sequence and watches ride on `NOTIFY`, so every process sees every change.
- **Passwords**: at least 8 characters unless `auth.password_min_length`
  (or `WARP_PASSWORD_MIN_LENGTH`) says otherwise; the limit is enforced by
  the auth service, so every client sees the same rule.
- **Logging and signals**: `RUST_LOG` sets the level and modules (`info`
  unless set); SIGTERM and SIGINT both shut the process down.
- **systemd**: `deploy/systemd/warpd.service` with the config in `/etc/warp`.
- **Docker**: the `Dockerfile` builds the console and the binaries and ships
  them with OpenSSH's `sftp-server`. Mount your own config: `docker run -v
  warp:/var/lib/warp -v ./warp.yaml:/etc/warp/warp.yaml -p 443:443
  ghcr.io/laecet/warp` (the baked-in example advertises
  `warp.example` and serves SSH into the container).
- **Helm**: `deploy/helm/warp` installs either the cluster (`mode:
  cluster`) or an agent that serves the hosting Kubernetes cluster and apps
  (`mode: agent`, join token in a Secret or an `iam` token). The cluster is
  an auth StatefulSet `<release>-auth` of one replica on a volume, with the
  agent for the hosting cluster and apps in the same pod, and a proxy
  Deployment `<release>-proxy` (`proxy.replicas`, default 2, with a
  disruption budget and anti-affinity) behind the Service `<release>`. The proxies join with their service account: the auth
  service publishes its host CA to the ConfigMap `<release>-ca`, the chart
  declares a `kubernetes` token for the proxies' account, and each proxy
  joins afresh at every start, so nothing is stored or shared by hand. The
  proxies terminate mutual TLS themselves, so expose them with a
  LoadBalancer or TCP passthrough, not an HTTP ingress. The chart's
  ClusterRoles grant the auth pod `impersonate` (its agent forwards requests
  as the person) and `tokenreviews` (it vouches for the proxies), and a Role
  lets it write the CA ConfigMap.
- **Operator**: `warp-operator` (chart `deploy/helm/warp-operator`) watches
  `WarpUser`, `WarpRole`, `WarpOidcConnector`, `WarpSamlConnector` and
  `WarpJoinToken` resources
  (`examples/kubernetes/resources.yaml`) and applies them to the auth
  service, joining as the `operator` service role: with a token in a Secret,
  on AWS with `joinMethod: iam` and an `iam` token that admits the pod's
  role, or in the hub's own cluster with `joinMethod: kubernetes`, a
  `kubernetes` token that admits its service account and `caConfigMap`
  pointing at the hub's CA ConfigMap; the last two need no Secret, and
  declared under the hub's `auth.tokens` the operator is admitted without
  anyone running `wctl`. Deleting a resource
  deletes it in Warp (a finalizer makes sure); a `WarpJoinToken` mints a
  join token into a Secret, together with the host CA, so agents and
  servers in the cluster join without anyone running `wctl`. Status
  (`synced`, `lastError`) is written back on each resource. The operator
  reconciles one namespace (its own by default); Warp names are global, so
  keep all Warp resources in that namespace. The CRDs ship in the chart's
  `crds/` directory (Helm installs but never upgrades CRDs; apply the file
  by hand on upgrades) and come from `warp-operator crds`.
- **CI**: `.github/workflows/ci.yml` runs fmt, clippy, the tests that
  need no outside server, the console build and the charts; the Postgres
  and ClickHouse tests run by hand (`WARP_TEST_POSTGRES`,
  `WARP_TEST_CLICKHOUSE`);
  `release.yml` runs the same checks on `main` and, if they pass, semantic-release: Conventional Commits since
  the last `v*` tag decide the next version (a breaking change a major,
  `feat:` a minor, anything else a patch), which is tagged with release notes and built into a `linux/amd64`
  image and the two charts on GHCR, with `wsh` for macOS (Apple silicon),
  Linux (amd64 and arm64) and Windows attached to the GitHub release and put in the
  image, where the console's download page serves them
  (`scripts/build-wsh.sh`). The version in `Cargo.toml` and the
  charts is stamped from the tag at build time by `scripts/stamp-version.sh`
  and is not committed back. A `v*` tag pushed by hand is built the same way.
- `scripts/e2e-*.sh` drive real `ssh`, `kubectl`, `psql`, `clickhouse client` and `curl` through a
  cluster started from `target/debug`.

## Licence and identifiers

Warp is licensed under the AGPL-3.0-only; see `LICENSE`. The X.509 extension
that carries a user's identity uses the OID `1.3.6.1.4.1.99999.1`, a
placeholder under an unregistered private-enterprise arc. Before certificates
leave a lab, register a PEN with IANA and change `IDENTITY_OID` in
`warp-ca`; certificates issued with the placeholder stay valid until then
but could collide with another vendor's extension.

## Developing

```sh
cargo test
cargo clippy --all-targets
cargo fmt --check
```
