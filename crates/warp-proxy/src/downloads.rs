//! `wsh` builds for people to download from the console, served from a
//! directory the image fills at build time. Only the names below are ever
//! served, so the directory cannot leak anything else.

use std::path::{Path as FsPath, PathBuf};
use std::sync::Arc;

use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::http::header::{CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_LENGTH, CONTENT_TYPE};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::Serialize;
use tokio_util::io::ReaderStream;

use crate::ProxyState;
use crate::ui::API_PATH;

pub const DOWNLOADS_PATH: &str = "/-/warp/downloads";
/// Where the image puts the builds and their `SHA256SUMS`.
pub const DEFAULT_DIR: &str = "/usr/share/warp/downloads";
const SUMS: &str = "SHA256SUMS";
const PLATFORMS: [(&str, &str); 4] =
    [("darwin", "arm64"), ("linux", "amd64"), ("linux", "arm64"), ("windows", "amd64")];

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct Download {
    pub name: String,
    pub os: &'static str,
    pub arch: &'static str,
    pub size: u64,
    pub sha256: String,
}

#[derive(Debug, Serialize)]
struct Listing {
    version: &'static str,
    downloads: Vec<Download>,
}

pub fn routes(router: Router<Arc<ProxyState>>) -> Router<Arc<ProxyState>> {
    router.route(&format!("{API_PATH}/downloads"), get(list)).route(&format!("{DOWNLOADS_PATH}/{{name}}"), get(file))
}

fn file_name(os: &str, arch: &str) -> String {
    let suffix = if os == "windows" { ".exe" } else { "" };
    format!("wsh-{os}-{arch}{suffix}")
}

fn allowed(name: &str) -> bool {
    PLATFORMS.iter().any(|(os, arch)| file_name(os, arch) == name)
}

/// The builds present in `dir` that `SHA256SUMS` vouches for, in platform
/// order. A build without a checksum is not offered.
pub async fn available(dir: &FsPath) -> Vec<Download> {
    let Ok(sums) = tokio::fs::read_to_string(dir.join(SUMS)).await else {
        return Vec::new();
    };
    let mut downloads = Vec::new();
    for (os, arch) in PLATFORMS {
        let name = file_name(os, arch);
        let Some(sha256) = sums.lines().find_map(|line| {
            let (sum, file) = line.split_once(char::is_whitespace)?;
            (file.trim_start().trim_start_matches('*') == name).then(|| sum.to_ascii_lowercase())
        }) else {
            continue;
        };
        if let Ok(meta) = tokio::fs::metadata(dir.join(&name)).await
            && meta.is_file()
        {
            downloads.push(Download { name, os, arch, size: meta.len(), sha256 });
        }
    }
    downloads
}

async fn list(State(state): State<Arc<ProxyState>>) -> Response {
    Json(Listing { version: env!("CARGO_PKG_VERSION"), downloads: available(&state.downloads).await }).into_response()
}

async fn file(State(state): State<Arc<ProxyState>>, Path(name): Path<String>) -> Response {
    if !allowed(&name) {
        return (StatusCode::NOT_FOUND, "not found").into_response();
    }
    let saved_as = if name.contains("-windows-") { "wsh.exe" } else { "wsh" };
    let path: PathBuf = state.downloads.join(&name);
    let Ok(file) = tokio::fs::File::open(&path).await else {
        return (StatusCode::NOT_FOUND, "not found").into_response();
    };
    let Ok(meta) = file.metadata().await else {
        return (StatusCode::NOT_FOUND, "not found").into_response();
    };
    (
        [
            (CONTENT_TYPE, "application/octet-stream".to_owned()),
            (CONTENT_LENGTH, meta.len().to_string()),
            (CONTENT_DISPOSITION, format!("attachment; filename=\"{saved_as}\"")),
            (CACHE_CONTROL, "no-cache".to_owned()),
        ],
        Body::from_stream(ReaderStream::new(file)),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_known_platforms_are_served() {
        assert!(allowed("wsh-darwin-arm64"));
        assert!(allowed("wsh-linux-amd64"));
        assert!(allowed("wsh-windows-amd64.exe"));
        for name in [
            "SHA256SUMS",
            "wsh",
            "wsh-windows-amd64",
            "wsh-darwin-amd64",
            "wsh-linux-amd64.exe",
            "../wsh-linux-amd64",
            "wsh-linux-amd64/..",
            "warpd",
        ] {
            assert!(!allowed(name), "{name}");
        }
    }

    #[tokio::test]
    async fn offers_only_checksummed_builds() {
        let dir = tempfile::tempdir().unwrap();
        tokio::fs::write(dir.path().join("wsh-darwin-arm64"), b"mac").await.unwrap();
        tokio::fs::write(dir.path().join("wsh-linux-amd64"), b"linux").await.unwrap();
        tokio::fs::write(dir.path().join("wsh-linux-arm64"), b"no sum").await.unwrap();
        tokio::fs::write(
            dir.path().join(SUMS),
            "ABC  wsh-darwin-arm64\ndef *wsh-linux-amd64\n0123  wsh-windows-amd64.exe\n",
        )
        .await
        .unwrap();

        let found = available(dir.path()).await;
        assert_eq!(
            found,
            vec![
                Download {
                    name: "wsh-darwin-arm64".into(),
                    os: "darwin",
                    arch: "arm64",
                    size: 3,
                    sha256: "abc".into()
                },
                Download { name: "wsh-linux-amd64".into(), os: "linux", arch: "amd64", size: 5, sha256: "def".into() },
            ]
        );
    }

    #[tokio::test]
    async fn no_directory_offers_nothing() {
        assert!(available(FsPath::new("/nonexistent/warp-downloads")).await.is_empty());
    }
}
