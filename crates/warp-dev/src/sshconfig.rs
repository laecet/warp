//! A `Host` entry in `~/.ssh/config` per dev entry, so editors and plain
//! `ssh` reach the pod the way `wsh kube up` does.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

/// The host name `ssh` and editors use for `name`.
pub fn host_alias(name: &str) -> String {
    format!("{name}.warp-dev")
}

fn begin(name: &str) -> String {
    format!("# warp dev {name} begin")
}

fn end(name: &str) -> String {
    format!("# warp dev {name} end")
}

/// The entry for `name`: `ssh` through `proxy_command` with the profile's
/// key and certificate, trusting whatever host key the pod presents since
/// the tunnel to it is already authenticated.
pub fn entry(name: &str, login: &str, proxy_command: &str, key: &Path, cert: &Path) -> String {
    format!(
        "{}\nHost {}\n  User {login}\n  ProxyCommand {proxy_command}\n  IdentityFile {}\n  CertificateFile {}\n  IdentitiesOnly yes\n  StrictHostKeyChecking no\n  UserKnownHostsFile /dev/null\n  LogLevel ERROR\n{}\n",
        begin(name),
        host_alias(name),
        key.display(),
        cert.display(),
        end(name)
    )
}

/// `text` with the entry for `name` replaced or appended.
pub fn upsert(text: &str, name: &str, entry: &str) -> String {
    let mut out = remove(text, name);
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    if !out.is_empty() {
        out.push('\n');
    }
    out.push_str(entry);
    out
}

/// `text` without the entry for `name`.
pub fn remove(text: &str, name: &str) -> String {
    let (begin, end) = (begin(name), end(name));
    let mut out = String::with_capacity(text.len());
    let mut inside = false;
    for line in text.lines() {
        if line.trim() == begin {
            inside = true;
            continue;
        }
        if inside {
            if line.trim() == end {
                inside = false;
            }
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    // An entry is followed by a blank line; drop the ones left behind.
    while out.ends_with("\n\n") {
        out.pop();
    }
    out
}

pub fn path() -> Result<PathBuf> {
    Ok(dirs::home_dir().context("cannot determine home directory")?.join(".ssh").join("config"))
}

pub fn install(name: &str, entry: &str) -> Result<()> {
    let path = path()?;
    let text = std::fs::read_to_string(&path).unwrap_or_default();
    write(&path, &upsert(&text, name, entry))
}

pub fn uninstall(name: &str) -> Result<()> {
    let path = path()?;
    let Ok(text) = std::fs::read_to_string(&path) else { return Ok(()) };
    write(&path, &remove(&text, name))
}

fn write(path: &Path, text: &str) -> Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
        }
    }
    std::fs::write(path, text).with_context(|| format!("write {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entries_come_and_go_around_other_hosts() {
        let entry = entry("api", "root", "'/x/wsh' kube dev-proxy api", Path::new("/k"), Path::new("/c"));
        assert!(entry.contains("Host api.warp-dev\n  User root\n  ProxyCommand '/x/wsh' kube dev-proxy api\n"));
        let existing = "Host bastion\n  User me\n";
        let with = upsert(existing, "api", &entry);
        assert!(with.starts_with("Host bastion\n  User me\n\n# warp dev api begin\n"));
        let twice = upsert(&with, "api", &entry);
        assert_eq!(twice, with, "upsert replaces rather than appends");
        assert_eq!(remove(&with, "api"), existing);
        assert_eq!(remove(existing, "api"), existing);
        assert!(upsert("", "api", &entry).starts_with("# warp dev api begin\n"));
    }
}
