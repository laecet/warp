use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use base64::Engine;
use serde_json::{Value, json};
use warp_types::Kind;

use crate::profile::{Profile, home};

/// Writes a kubeconfig context that reaches `cluster` through the proxy.
/// The user entry does not hold a certificate: it runs `wsh kube
/// credentials`, which hands kubectl whatever `wsh login` issued last, so
/// the context outlives every login. `kubectl` cannot set ALPN, so the
/// context names the server `kube.warp.local`, which the proxy's one port
/// recognises and its certificate answers for.
pub async fn login(proxy: Option<&str>, trusted: Option<&str>, cluster: &str) -> Result<()> {
    let (profile, key) = Profile::load(proxy)?;
    let proxy = profile.proxy_url.clone();
    let wsh = std::env::current_exe().context("locate wsh")?;
    let clusters = profile.client_for(&key, trusted).await?.list_resources(Kind::KubeCluster).await?;
    if !clusters.iter().any(|c| c["metadata"]["name"] == cluster) {
        bail!("cluster {cluster:?} is not registered; `wsh kube ls` lists the ones you may use");
    }
    // In a trusted leaf, the root proxy forwards by the server name and the
    // leaf's own certificate is what kubectl verifies.
    let (server_name, ca_pem, prefix) = match profile.cluster_info(&key, trusted).await? {
        Some(leaf) => {
            (warp_api::kube_cluster_server_name(&leaf.name), leaf.host_ca_pem, format!("warp-{}-", leaf.name))
        }
        None => (warp_api::KUBE_SERVER_NAME.to_owned(), profile.host_ca_pem.clone(), "warp-".to_owned()),
    };

    let b64 = |s: &str| base64::engine::general_purpose::STANDARD.encode(s.as_bytes());
    let cluster_name = format!("{prefix}{cluster}");
    let user_name = format!("{prefix}{}@{cluster}", profile.username);
    let entry_cluster = json!({ "name": cluster_name, "cluster": {
        "server": format!("{proxy}/kube/{cluster}"),
        "tls-server-name": server_name,
        "certificate-authority-data": b64(&ca_pem),
    }});
    let entry_user = json!({ "name": user_name, "user": exec_user(&wsh, &proxy, trusted, cluster) });
    let entry_context = json!({ "name": cluster_name, "context": { "cluster": cluster_name, "user": user_name } });

    let standalone = json!({
        "apiVersion": "v1", "kind": "Config",
        "clusters": [entry_cluster.clone()], "users": [entry_user.clone()], "contexts": [entry_context.clone()],
        "current-context": cluster_name,
    });
    let dir = home()?.join("kube");
    std::fs::create_dir_all(&dir)?;
    let standalone_path = dir.join(format!("{cluster}.yaml"));
    write_private(&standalone_path, &serde_yaml_ng::to_string(&standalone)?)?;

    let kubeconfig = kubeconfig_path();
    let mut doc: Value = match std::fs::read_to_string(&kubeconfig) {
        Ok(text) if !text.trim().is_empty() => {
            serde_yaml_ng::from_str(&text).with_context(|| format!("parse {}", kubeconfig.display()))?
        }
        _ => json!({ "apiVersion": "v1", "kind": "Config" }),
    };
    upsert(&mut doc, "clusters", entry_cluster);
    upsert(&mut doc, "users", entry_user);
    upsert(&mut doc, "contexts", entry_context);
    doc["current-context"] = json!(cluster_name);
    if let Some(parent) = kubeconfig.parent() {
        std::fs::create_dir_all(parent)?;
    }
    write_private(&kubeconfig, &serde_yaml_ng::to_string(&doc)?)?;

    println!("context {cluster_name} written to {} and set as current", kubeconfig.display());
    println!("standalone copy: {}", standalone_path.display());
    println!(
        "credentials come from `wsh kube credentials`; log in again when they expire ({})",
        profile.expires.to_rfc3339()
    );
    Ok(())
}

/// The exec credential plugin kubectl runs for a Warp context: this very
/// binary, told which proxy (and trusted cluster) the context belongs to.
fn exec_user(wsh: &Path, proxy: &str, trusted: Option<&str>, cluster: &str) -> Value {
    let mut args = vec!["--proxy".to_owned(), proxy.to_owned()];
    if let Some(leaf) = trusted {
        args.extend(["--cluster".to_owned(), leaf.to_owned()]);
    }
    args.extend(["kube".to_owned(), "credentials".to_owned(), cluster.to_owned()]);
    json!({ "exec": {
        "apiVersion": "client.authentication.k8s.io/v1",
        "command": wsh,
        "args": args,
        "interactiveMode": "Never",
        "provideClusterInfo": false,
        "installHint": "wsh is missing or moved; run `wsh kube login` again from where it is installed",
    }})
}

/// `wsh kube credentials`: prints the current login's certificate as an
/// `ExecCredential` for kubectl. A context written by `wsh kube login`
/// names this command, so a new `wsh login` is all it takes to keep using
/// it. `_cluster` is carried for the reader of the kubeconfig and for
/// certificates that may one day be minted per cluster.
pub fn credentials(proxy: Option<&str>, _cluster: &str) -> Result<()> {
    let (profile, key) = Profile::load(proxy)?;
    if profile.is_expired() {
        bail!("your Warp login expired at {}; run `wsh login`", profile.expires.to_rfc3339());
    }
    println!("{}", serde_json::to_string(&exec_credential(&profile.tls_cert_pem, &key, &profile.expires))?);
    Ok(())
}

fn exec_credential(cert_pem: &str, key_pem: &str, expires: &chrono::DateTime<chrono::Utc>) -> Value {
    json!({
        "apiVersion": "client.authentication.k8s.io/v1",
        "kind": "ExecCredential",
        "status": {
            "clientCertificateData": cert_pem,
            "clientKeyData": key_pem,
            "expirationTimestamp": expires.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        }
    })
}

fn upsert(doc: &mut Value, list: &str, entry: Value) {
    let name = entry["name"].clone();
    let items = doc[list].as_array_mut().map_or_default(std::mem::take);
    let mut items: Vec<Value> = items.into_iter().filter(|i| i["name"] != name).collect();
    items.push(entry);
    doc[list] = Value::Array(items);
}

fn kubeconfig_path() -> PathBuf {
    if let Ok(env) = std::env::var("KUBECONFIG")
        && let Some(first) = env.split(':').find(|p| !p.is_empty())
    {
        return PathBuf::from(first);
    }
    dirs::home_dir().unwrap_or_else(|| PathBuf::from(".")).join(".kube").join("config")
}

#[cfg(unix)]
fn write_private(path: &Path, contents: &str) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("write {}", path.display()))?;
    file.write_all(contents.as_bytes())?;
    Ok(())
}

#[cfg(not(unix))]
fn write_private(path: &Path, contents: &str) -> Result<()> {
    std::fs::write(path, contents).with_context(|| format!("write {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exec_user_names_this_binary_and_the_context() {
        let user = exec_user(Path::new("/opt/wsh"), "https://warp.example", None, "dev");
        assert_eq!(user["exec"]["command"], "/opt/wsh");
        assert_eq!(user["exec"]["args"], json!(["--proxy", "https://warp.example", "kube", "credentials", "dev"]));
        assert_eq!(user["exec"]["apiVersion"], "client.authentication.k8s.io/v1");
        assert!(user.get("client-certificate-data").is_none());

        let leaf = exec_user(Path::new("/opt/wsh"), "https://warp.example", Some("leaf"), "prod");
        assert_eq!(
            leaf["exec"]["args"],
            json!(["--proxy", "https://warp.example", "--cluster", "leaf", "kube", "credentials", "prod"])
        );
    }

    #[test]
    fn exec_credential_is_what_kubectl_expects() {
        let expires =
            chrono::DateTime::parse_from_rfc3339("2026-10-14T21:00:00.5Z").unwrap().with_timezone(&chrono::Utc);
        let cred = exec_credential("CERT", "KEY", &expires);
        assert_eq!(cred["kind"], "ExecCredential");
        assert_eq!(cred["status"]["clientCertificateData"], "CERT");
        assert_eq!(cred["status"]["clientKeyData"], "KEY");
        assert_eq!(cred["status"]["expirationTimestamp"], "2026-10-14T21:00:00Z");
    }

    #[test]
    fn upsert_replaces_by_name() {
        let mut doc = json!({ "clusters": [ { "name": "a", "cluster": 1 }, { "name": "b", "cluster": 2 } ] });
        upsert(&mut doc, "clusters", json!({ "name": "a", "cluster": 3 }));
        upsert(&mut doc, "users", json!({ "name": "u", "user": {} }));
        assert_eq!(doc["clusters"].as_array().unwrap().len(), 2);
        assert_eq!(doc["clusters"][1]["cluster"], 3);
        assert_eq!(doc["users"][0]["name"], "u");
    }
}
