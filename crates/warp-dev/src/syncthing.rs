//! Syncthing, driven: one instance on each side, told about each other and
//! about the folders through the REST API. Discovery, relays and NAT
//! traversal are off: the only route between them is the port-forward.

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

/// The release `wsh` fetches and the image ships.
pub const VERSION: &str = "2.1.6";

struct Release {
    os: &'static str,
    arch: &'static str,
    sha256: &'static str,
}

const RELEASES: [Release; 4] = [
    Release { os: "linux", arch: "amd64", sha256: "524ef4e1df1850b719e2378c8369956f4e5f2ab9a46fdf7f45f2b925012147aa" },
    Release { os: "linux", arch: "arm64", sha256: "f054de02462d5d58bd126908f2f92b63aba74f162a5be85e50e96d656e7db47d" },
    Release { os: "macos", arch: "amd64", sha256: "d1464be24a7157440dfb52e2d84939f83caf89c129761945abcdd4956e09ffb1" },
    Release { os: "macos", arch: "arm64", sha256: "f86bfa0bdbb5b1b13229a7e5643e898e3c4e017a4fff6dd525994ebaf28ff6e2" },
];

/// Download URL, expected digest and whether it is a zip, for this platform.
pub fn release(os: &str, arch: &str) -> Option<(String, &'static str, bool)> {
    let os = match os {
        "macos" => "macos",
        "linux" => "linux",
        _ => return None,
    };
    let arch = match arch {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        _ => return None,
    };
    let release = RELEASES.iter().find(|r| r.os == os && r.arch == arch)?;
    let zip = os == "macos";
    let ext = if zip { "zip" } else { "tar.gz" };
    let url = format!(
        "https://github.com/syncthing/syncthing/releases/download/v{VERSION}/syncthing-{os}-{arch}-v{VERSION}.{ext}"
    );
    Some((url, release.sha256, zip))
}

/// The syncthing binary for this machine under `dir`, fetched and checked
/// against the pinned digest when not there yet.
pub async fn ensure_binary(dir: &Path) -> Result<PathBuf> {
    if let Ok(path) = std::env::var("WARP_SYNCTHING") {
        return Ok(PathBuf::from(path));
    }
    let binary = dir.join(format!("syncthing-v{VERSION}"));
    if binary.is_file() {
        return Ok(binary);
    }
    let (url, expected, zip) =
        release(std::env::consts::OS, std::env::consts::ARCH).context("no syncthing release for this platform")?;
    tokio::fs::create_dir_all(dir).await?;
    eprintln!("fetching syncthing v{VERSION} …");
    let bytes = reqwest::get(&url).await?.error_for_status()?.bytes().await?;
    let digest = hex(&Sha256::digest(&bytes));
    ensure!(digest == expected, "syncthing download does not match the pinned digest; not installing it");
    let unpack = dir.join(format!(".unpack-{}", std::process::id()));
    tokio::fs::create_dir_all(&unpack).await?;
    let archive = unpack.join(if zip { "syncthing.zip" } else { "syncthing.tar.gz" });
    tokio::fs::write(&archive, &bytes).await?;
    let status = if zip {
        tokio::process::Command::new("unzip").arg("-q").arg(&archive).arg("-d").arg(&unpack).status().await
    } else {
        tokio::process::Command::new("tar").arg("-xzf").arg(&archive).arg("-C").arg(&unpack).status().await
    }
    .context("unpack syncthing")?;
    ensure!(status.success(), "unpacking syncthing failed");
    let mut found = None;
    let mut entries = tokio::fs::read_dir(&unpack).await?;
    while let Some(entry) = entries.next_entry().await? {
        let candidate = entry.path().join("syncthing");
        if candidate.is_file() {
            found = Some(candidate);
        }
    }
    let found = found.context("the syncthing archive holds no binary")?;
    tokio::fs::rename(&found, &binary).await?;
    let _ = tokio::fs::remove_dir_all(&unpack).await;
    Ok(binary)
}

/// A fresh config with everything but the port-forward switched off.
pub fn config_for_dev(xml: &str, listen: &str) -> String {
    let replacements = [
        ("<listenAddress>default</listenAddress>", format!("<listenAddress>{listen}</listenAddress>")),
        (
            "<globalAnnounceEnabled>true</globalAnnounceEnabled>",
            "<globalAnnounceEnabled>false</globalAnnounceEnabled>".into(),
        ),
        (
            "<localAnnounceEnabled>true</localAnnounceEnabled>",
            "<localAnnounceEnabled>false</localAnnounceEnabled>".into(),
        ),
        ("<relaysEnabled>true</relaysEnabled>", "<relaysEnabled>false</relaysEnabled>".into()),
        ("<startBrowser>true</startBrowser>", "<startBrowser>false</startBrowser>".into()),
        ("<natEnabled>true</natEnabled>", "<natEnabled>false</natEnabled>".into()),
        ("<urAccepted>0</urAccepted>", "<urAccepted>-1</urAccepted>".into()),
        ("<autoUpgradeIntervalH>12</autoUpgradeIntervalH>", "<autoUpgradeIntervalH>0</autoUpgradeIntervalH>".into()),
        (
            "<crashReportingEnabled>true</crashReportingEnabled>",
            "<crashReportingEnabled>false</crashReportingEnabled>".into(),
        ),
        (
            "<announceLANAddresses>true</announceLANAddresses>",
            "<announceLANAddresses>false</announceLANAddresses>".into(),
        ),
    ];
    let mut out = xml.to_owned();
    for (from, to) in replacements {
        out = out.replace(from, &to);
    }
    out
}

/// A 32-character API key.
pub fn random_key() -> String {
    let bytes: [u8; 16] = rand::random();
    hex(&bytes)
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::with_capacity(bytes.len() * 2), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

/// A port nobody is listening on right now.
pub async fn free_port() -> Result<u16> {
    Ok(tokio::net::TcpListener::bind("127.0.0.1:0").await?.local_addr()?.port())
}

/// A running `syncthing serve`, stopped when dropped.
#[derive(Debug)]
pub struct Instance {
    child: tokio::process::Child,
    pub api: Api,
    pub home: PathBuf,
}

impl Instance {
    /// Starts syncthing with its state under `home`, generating the config
    /// on first use, listening for the other side on `listen` and
    /// answering the API on `api_port` with `api_key`.
    pub async fn start(binary: &Path, home: &Path, api_key: &str, api_port: u16, listen: &str) -> Result<Self> {
        tokio::fs::create_dir_all(home).await?;
        let config = home.join("config.xml");
        if !config.exists() {
            let status = tokio::process::Command::new(binary)
                .arg("generate")
                .arg("--home")
                .arg(home)
                .arg("--no-port-probing")
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .await
                .with_context(|| format!("run {}", binary.display()))?;
            ensure!(status.success(), "syncthing generate failed");
            let xml = tokio::fs::read_to_string(&config).await?;
            tokio::fs::write(&config, config_for_dev(&xml, listen)).await?;
        }
        let log = std::fs::File::create(home.join("syncthing.log"))?;
        let child = tokio::process::Command::new(binary)
            .arg("serve")
            .arg("--home")
            .arg(home)
            .args(["--no-browser", "--no-restart", "--no-upgrade", "--no-port-probing", "--log-level", "WARN"])
            .arg("--gui-address")
            .arg(format!("127.0.0.1:{api_port}"))
            .arg("--gui-apikey")
            .arg(api_key)
            .env("STNOUPGRADE", "1")
            .stdin(std::process::Stdio::null())
            .stdout(log.try_clone()?)
            .stderr(log)
            .kill_on_drop(true)
            .spawn()
            .with_context(|| format!("run {}", binary.display()))?;
        let api = Api::new(&format!("http://127.0.0.1:{api_port}"), api_key);
        api.wait_ready(Duration::from_secs(30))
            .await
            .with_context(|| format!("syncthing did not start; see {}", home.join("syncthing.log").display()))?;
        Ok(Self { child, api, home: home.to_owned() })
    }

    /// Asks syncthing to exit, then makes sure it did.
    pub async fn stop(mut self) {
        let _ = self.api.shutdown().await;
        if tokio::time::timeout(Duration::from_secs(5), self.child.wait()).await.is_err() {
            let _ = self.child.kill().await;
        }
    }

    /// Whether the process is still running.
    pub fn alive(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }
}

/// Syncthing's REST API.
#[derive(Clone, Debug)]
pub struct Api {
    http: reqwest::Client,
    base: String,
    key: String,
}

/// Progress of one folder towards one device.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Completion {
    pub completion: f64,
    #[serde(default)]
    pub need_items: u64,
    #[serde(default)]
    pub need_deletes: u64,
    #[serde(default)]
    pub need_bytes: u64,
    #[serde(default)]
    pub remote_state: String,
}

impl Completion {
    pub fn done(&self) -> bool {
        self.need_items == 0 && self.need_deletes == 0 && self.completion >= 100.0
    }
}

impl Api {
    pub fn new(base: &str, key: &str) -> Self {
        // Plain HTTP on loopback: no trust store, so this also works in a
        // container that has no CA certificates at all.
        let tls =
            rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .expect("rustls defaults")
                .with_root_certificates(rustls::RootCertStore::empty())
                .with_no_client_auth();
        let http = reqwest::Client::builder()
            .tls_backend_preconfigured(tls)
            .timeout(Duration::from_secs(30))
            .build()
            .expect("reqwest client");
        Self { http, base: base.trim_end_matches('/').to_owned(), key: key.to_owned() }
    }

    fn request(&self, method: reqwest::Method, path: &str) -> reqwest::RequestBuilder {
        self.http.request(method, format!("{}{path}", self.base)).header("X-API-Key", &self.key)
    }

    async fn send(&self, request: reqwest::RequestBuilder) -> Result<reqwest::Response> {
        let response = request.send().await?;
        if !response.status().is_success() {
            let status = response.status();
            let body = response.text().await.unwrap_or_default();
            bail!("syncthing api: {status} {}", body.trim());
        }
        Ok(response)
    }

    async fn get(&self, path: &str) -> Result<Value> {
        Ok(self.send(self.request(reqwest::Method::GET, path)).await?.json().await?)
    }

    pub async fn wait_ready(&self, timeout: Duration) -> Result<()> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if self
                .request(reqwest::Method::GET, "/rest/system/ping")
                .send()
                .await
                .is_ok_and(|r| r.status().is_success())
            {
                return Ok(());
            }
            if tokio::time::Instant::now() > deadline {
                bail!("no answer from the syncthing api at {}", self.base);
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }

    pub async fn device_id(&self) -> Result<String> {
        let status = self.get("/rest/system/status").await?;
        status["myID"].as_str().map(str::to_owned).context("syncthing reports no device id")
    }

    /// Tells this instance about the other one, reachable at `addresses`
    /// (`dynamic` for one it never dials).
    pub async fn add_device(&self, id: &str, name: &str, addresses: &[&str]) -> Result<()> {
        let mut device = self.get("/rest/config/defaults/device").await?;
        device["deviceID"] = json!(id);
        device["name"] = json!(name);
        device["addresses"] = json!(addresses);
        device["autoAcceptFolders"] = json!(false);
        self.send(self.request(reqwest::Method::POST, "/rest/config/devices").json(&device)).await?;
        Ok(())
    }

    /// Shares `path` as folder `id` with `device`, both ways, watching the
    /// filesystem for changes.
    pub async fn add_folder(&self, id: &str, path: &str, device: &str) -> Result<()> {
        let mut folder = self.get("/rest/config/defaults/folder").await?;
        folder["id"] = json!(id);
        folder["label"] = json!(id);
        folder["path"] = json!(path);
        folder["type"] = json!("sendreceive");
        folder["devices"] = json!([{ "deviceID": device, "introducedBy": "", "encryptionPassword": "" }]);
        folder["fsWatcherEnabled"] = json!(true);
        folder["fsWatcherDelayS"] = json!(1);
        folder["rescanIntervalS"] = json!(300);
        folder["ignorePerms"] = json!(false);
        self.send(self.request(reqwest::Method::POST, "/rest/config/folders").json(&folder)).await?;
        Ok(())
    }

    /// Writes the folder's `.stignore`; the folder may still be starting,
    /// so this retries for a few seconds.
    pub async fn set_ignores(&self, folder: &str, patterns: &[String]) -> Result<()> {
        let body = json!({ "ignore": patterns });
        let mut last = None;
        for _ in 0..50 {
            match self
                .send(self.request(reqwest::Method::POST, &format!("/rest/db/ignores?folder={folder}")).json(&body))
                .await
            {
                Ok(_) => return Ok(()),
                Err(err) => last = Some(err),
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        Err(last.unwrap_or_else(|| anyhow::anyhow!("set ignores")))
    }

    pub async fn completion(&self, folder: &str, device: &str) -> Result<Completion> {
        let value = self.get(&format!("/rest/db/completion?folder={folder}&device={device}")).await?;
        Ok(serde_json::from_value(value)?)
    }

    pub async fn shutdown(&self) -> Result<()> {
        self.send(self.request(reqwest::Method::POST, "/rest/system/shutdown")).await?;
        Ok(())
    }
}

/// A folder as the two sides see it.
#[derive(Debug)]
pub struct Folder<'a> {
    pub id: &'a str,
    pub local_path: &'a str,
    pub remote_path: &'a str,
}

/// The two device ids once paired.
#[derive(Debug)]
pub struct Pair {
    pub local: String,
    pub remote: String,
}

/// Introduces the two instances and shares `folders` between them. The
/// local side dials the remote at `remote_addr`, a forwarded port; the
/// remote never dials.
pub async fn pair(
    local: &Api,
    remote: &Api,
    remote_addr: &str,
    folders: &[Folder<'_>],
    ignore: &[String],
) -> Result<Pair> {
    let (local_id, remote_id) = (local.device_id().await?, remote.device_id().await?);
    local.add_device(&remote_id, "pod", &[remote_addr]).await.context("tell the local syncthing about the pod")?;
    remote.add_device(&local_id, "wsh", &["dynamic"]).await.context("tell the pod's syncthing about this machine")?;
    for folder in folders {
        remote
            .add_folder(folder.id, folder.remote_path, &local_id)
            .await
            .with_context(|| format!("share {} in the pod", folder.remote_path))?;
        local
            .add_folder(folder.id, folder.local_path, &remote_id)
            .await
            .with_context(|| format!("share {}", folder.local_path))?;
        if !ignore.is_empty() {
            remote.set_ignores(folder.id, ignore).await?;
            local.set_ignores(folder.id, ignore).await?;
        }
    }
    Ok(Pair { local: local_id, remote: remote_id })
}

/// Waits until every folder is complete in both directions, reporting
/// progress through `report` whenever it changes.
pub async fn wait_synced(
    local: &Api,
    remote: &Api,
    pair: &Pair,
    folders: &[Folder<'_>],
    mut report: impl FnMut(&str),
) -> Result<()> {
    let mut last = String::new();
    loop {
        let mut pending = Vec::new();
        for folder in folders {
            let up = local.completion(folder.id, &pair.remote).await?;
            let down = remote.completion(folder.id, &pair.local).await?;
            if !up.done() {
                pending
                    .push(format!("{} → pod {:.0}% ({} items left)", folder.local_path, up.completion, up.need_items));
            }
            if !down.done() {
                pending.push(format!(
                    "pod → {} {:.0}% ({} items left)",
                    folder.local_path, down.completion, down.need_items
                ));
            }
        }
        if pending.is_empty() {
            return Ok(());
        }
        let line = pending.join("; ");
        if line != last {
            report(&line);
            last = line;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn releases_cover_the_desktop_platforms() {
        let (url, sha, zip) = release("macos", "aarch64").unwrap();
        assert!(url.ends_with(&format!("syncthing-macos-arm64-v{VERSION}.zip")));
        assert_eq!(sha.len(), 64);
        assert!(zip);
        let (url, _, zip) = release("linux", "x86_64").unwrap();
        assert!(url.ends_with(".tar.gz"));
        assert!(!zip);
        assert!(release("windows", "x86_64").is_none());
    }

    #[test]
    fn dev_config_turns_the_internet_off() {
        let xml = "<options>\n<listenAddress>default</listenAddress>\n<globalAnnounceEnabled>true</globalAnnounceEnabled>\n<relaysEnabled>true</relaysEnabled>\n<urAccepted>0</urAccepted>\n</options>";
        let out = config_for_dev(xml, "tcp://127.0.0.1:22000");
        assert!(out.contains("<listenAddress>tcp://127.0.0.1:22000</listenAddress>"));
        assert!(out.contains("<globalAnnounceEnabled>false</globalAnnounceEnabled>"));
        assert!(out.contains("<relaysEnabled>false</relaysEnabled>"));
        assert!(out.contains("<urAccepted>-1</urAccepted>"));
    }

    #[test]
    fn keys_are_hex() {
        let key = random_key();
        assert_eq!(key.len(), 32);
        assert!(key.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(key, random_key());
    }

    /// Two real instances on this machine, when `WARP_TEST_SYNCTHING`
    /// points at the binary: a file written on one side appears on the other.
    #[tokio::test]
    async fn two_instances_sync_a_file() {
        let Ok(binary) = std::env::var("WARP_TEST_SYNCTHING") else { return };
        let dir = tempfile::tempdir().unwrap();
        let (a_dir, b_dir) = (dir.path().join("a"), dir.path().join("b"));
        std::fs::create_dir_all(&a_dir).unwrap();
        std::fs::create_dir_all(&b_dir).unwrap();
        let (a_port, b_port, listen) =
            (free_port().await.unwrap(), free_port().await.unwrap(), free_port().await.unwrap());
        let a = Instance::start(Path::new(&binary), &dir.path().join("a-home"), "ka", a_port, "tcp://127.0.0.1:0")
            .await
            .unwrap();
        let b = Instance::start(
            Path::new(&binary),
            &dir.path().join("b-home"),
            "kb",
            b_port,
            &format!("tcp://127.0.0.1:{listen}"),
        )
        .await
        .unwrap();
        std::fs::write(a_dir.join("hello.txt"), "hi").unwrap();
        let folders = [Folder { id: "f", local_path: a_dir.to_str().unwrap(), remote_path: b_dir.to_str().unwrap() }];
        let pair =
            pair(&a.api, &b.api, &format!("tcp://127.0.0.1:{listen}"), &folders, &["*.tmp".to_owned()]).await.unwrap();
        tokio::time::timeout(
            Duration::from_secs(60),
            wait_synced(&a.api, &b.api, &pair, &folders, |line| eprintln!("{line}")),
        )
        .await
        .expect("synced within a minute")
        .unwrap();
        assert_eq!(std::fs::read_to_string(b_dir.join("hello.txt")).unwrap(), "hi");
        assert!(std::fs::read_to_string(b_dir.join(".stignore")).unwrap().contains("*.tmp"));
        a.stop().await;
        b.stop().await;
    }
}
