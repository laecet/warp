//! `wsh login --sso`: the browser signs in at the console; the certificates
//! for a key generated here come back to a listener on localhost.

use std::io::{Read, Write};
use std::net::TcpListener;

use anyhow::{Context, Result, bail};
use base64::Engine;
use warp_api::html::{Tone, page};
use warp_api::{Client, DEFAULT_LOGIN_TTL_SECS, UserCertsResponse};
use warp_ca::Key;

use crate::Target;
use crate::profile::{Method, Profile};

pub async fn login(target: Target, connector: &str, web: Option<&str>, ttl: &str) -> Result<()> {
    let method = Method::Sso { connector: connector.to_owned() };
    browser_login(target, web, ttl, method, |web, port, key, ttl_secs, state| {
        format!(
            "{web}/-/warp/sso/{connector}/start?public_key={}&ttl={ttl_secs}&redirect={}",
            urlencode(&key.public().to_base64()),
            urlencode(&format!("http://127.0.0.1:{port}/callback?state={state}"))
        )
    })
    .await
}

/// `wsh login --web-login`: the console's login page (password, passkey) signs
/// in for a key generated here.
pub async fn login_web(target: Target, web: Option<&str>, ttl: &str, user: &str) -> Result<()> {
    let user = user.to_owned();
    browser_login(target, web, ttl, Method::WebLogin, move |web, port, key, ttl_secs, state| {
        format!(
            "{web}/-/warp/ui/login?cli={}&public_key={}&ttl={ttl_secs}&user={}",
            urlencode(&format!("http://127.0.0.1:{port}/callback?state={state}")),
            urlencode(&key.public().to_base64()),
            urlencode(&user)
        )
    })
    .await
}

async fn browser_login(
    target: Target,
    web: Option<&str>,
    ttl: &str,
    method: Method,
    page: impl FnOnce(&str, u16, &Key, u64, &str) -> String,
) -> Result<()> {
    let Target { api_url: proxy_url, trust, web_url } = target;
    let ttl_secs = humantime::parse_duration(ttl).context("invalid --ttl")?.as_secs().max(1);
    let client = Client::anonymous(&proxy_url, &trust)?;
    let ca_info = client.ca().await?;
    // The console is the proxy itself unless `--proxy` named it, or a load
    // balancer serves it elsewhere, which the auth service then advertises.
    let web = web
        .map(str::to_owned)
        .or_else(|| web_url.clone())
        .or_else(|| ca_info.web_url.clone())
        .unwrap_or_else(|| proxy_url.clone());
    let web = web.trim_end_matches('/').to_owned();

    let key = Key::generate();
    let listener = TcpListener::bind("127.0.0.1:0").context("listen on localhost for the browser")?;
    let port = listener.local_addr()?.port();
    // The state ties the callback to this run; anything else hitting the
    // port is ignored. The answer is then checked against the key made
    // here and the CAs fetched over the already trusted channel.
    let state = random_state();
    let url = page(&web, port, &key, if ttl_secs == 0 { DEFAULT_LOGIN_TTL_SECS } else { ttl_secs }, &state);
    println!("Opening the browser to sign in; if it does not open, visit:\n{url}");
    open_browser(&url);

    let certs = tokio::task::spawn_blocking(move || wait_for_callback(&listener, &state)).await??;
    let cert_key = warp_ca::tls::certificate_public_key(&warp_api::pem_to_der(&certs.tls_cert_pem))?;
    if cert_key.to_base64() != key.public().to_base64() {
        bail!("the certificate returned is not for the key generated here; refusing it");
    }
    if certs.host_ca_pem != ca_info.host_tls_pem
        || certs.user_ca_pem != ca_info.user_tls_pem
        || certs.ssh_host_ca != ca_info.host_ssh
    {
        bail!("the certificate authorities returned differ from the auth service's; refusing them");
    }
    let profile = Profile::from_login(&proxy_url, certs).with_web_url(web_url).with_method(method);
    let path = profile.save(&key.pkcs8_pem()?, &key.to_openssh_private()?)?;
    println!("logged in to cluster {} as {} until {}", profile.cluster, profile.username, profile.expires.to_rfc3339());
    println!("profile: {}", path.display());
    Ok(())
}

/// Serves requests until one carries the certificates with the expected
/// state; anything else is answered and ignored.
fn wait_for_callback(listener: &TcpListener, state: &str) -> Result<UserCertsResponse> {
    loop {
        let (mut stream, _) = listener.accept()?;
        let Some(request) = read_request_head(&mut stream) else {
            let _ = stream.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n");
            continue;
        };
        let line = request.lines().next().unwrap_or_default();
        let path = line.split_whitespace().nth(1).unwrap_or_default();
        let Some(query) = path.split_once('?').map(|(_, q)| q) else {
            let _ = stream.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n");
            continue;
        };
        let param =
            |name: &str| query.split('&').find_map(|kv| kv.strip_prefix(&format!("{name}=")).map(str::to_owned));
        let (Some(encoded), Some(got_state)) = (param("response"), param("state")) else {
            let _ = stream.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n");
            continue;
        };
        if got_state != state {
            let _ = stream.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n");
            continue;
        }
        let parsed = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(&encoded)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<UserCertsResponse>(&bytes).ok());
        let Some(certs) = parsed else {
            let _ = stream.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n");
            continue;
        };
        let body = page(Tone::Done, "Signed in", "You can close this tab and return to the terminal.");
        let _ = stream.write_all(
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .as_bytes(),
        );
        return Ok(certs);
    }
}

/// Reads up to the end of the headers, across several segments.
fn read_request_head(stream: &mut std::net::TcpStream) -> Option<String> {
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 || buf.len() > 256 * 1024 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    Some(String::from_utf8_lossy(&buf).into_owned())
}

fn random_state() -> String {
    let bytes: [u8; 16] = rand::random();
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

fn open_browser(url: &str) {
    let program = if cfg!(target_os = "macos") { "open" } else { "xdg-open" };
    let _ = std::process::Command::new(program)
        .arg(url)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();
}

fn urlencode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(b as char),
            _ => {
                use std::fmt::Write as _;
                let _ = write!(out, "%{b:02X}");
            }
        }
    }
    out
}
