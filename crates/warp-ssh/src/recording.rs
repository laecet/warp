//! Session recordings in asciicast v2, which `asciinema play` and the
//! asciinema web player read directly.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Instant;

use std::sync::Arc;

use chrono::{DateTime, Utc};

/// A finished recording, handed to the hook so it can be uploaded.
#[derive(Clone, Debug)]
pub struct RecordingDone {
    pub path: PathBuf,
    pub user: String,
    pub login: String,
    pub host: String,
    pub started: DateTime<Utc>,
    pub ended: DateTime<Utc>,
    pub cols: u16,
    pub rows: u16,
}

pub type RecordingHook = Arc<dyn Fn(RecordingDone) + Send + Sync>;

pub struct Recorder {
    file: std::fs::File,
    path: PathBuf,
    started: Instant,
    done: RecordingDone,
    hook: Option<RecordingHook>,
}

impl std::fmt::Debug for Recorder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Recorder").field("path", &self.path).finish_non_exhaustive()
    }
}

impl Drop for Recorder {
    fn drop(&mut self) {
        let _ = self.file.flush();
        if let Some(hook) = self.hook.take() {
            let mut done = self.done.clone();
            done.ended = Utc::now();
            hook(done);
        }
    }
}

impl Recorder {
    /// Starts a recording under `dir`, named after the time, user, login
    /// and host so a directory listing reads as an audit trail.
    #[allow(clippy::too_many_arguments)]
    pub fn start(
        dir: &Path,
        user: &str,
        login: &str,
        host: &str,
        cols: u16,
        rows: u16,
        term: &str,
        hook: Option<RecordingHook>,
    ) -> std::io::Result<Self> {
        // Transcripts are audit material readable by the service only.
        if !dir.exists() {
            let mut builder = std::fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
            builder.create(dir)?;
        }
        let now = Utc::now();
        let path = dir.join(format!("{}-{user}-{login}@{host}-{:x}.cast", now.format("%Y%m%dT%H%M%SZ"), rand_suffix()));
        let mut options = std::fs::OpenOptions::new();
        options.create_new(true).write(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut file = options.open(&path)?;
        let header = serde_json::json!({
            "version": 2,
            "width": cols,
            "height": rows,
            "timestamp": now.timestamp(),
            "env": { "TERM": term, "SHELL": "/bin/sh" },
            "title": format!("{user} as {login}@{host}"),
        });
        writeln!(file, "{header}")?;
        let done = RecordingDone {
            path: path.clone(),
            user: user.to_owned(),
            login: login.to_owned(),
            host: host.to_owned(),
            started: now,
            ended: now,
            cols,
            rows,
        };
        Ok(Self { file, path, started: Instant::now(), done, hook })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn output(&mut self, data: &[u8]) {
        self.event("o", data);
    }

    pub fn resize(&mut self, cols: u16, rows: u16) {
        let t = self.started.elapsed().as_secs_f64();
        let _ = writeln!(self.file, "[{t:.6}, \"r\", \"{cols}x{rows}\"]");
    }

    fn event(&mut self, kind: &str, data: &[u8]) {
        let t = self.started.elapsed().as_secs_f64();
        let text = serde_json::to_string(&String::from_utf8_lossy(data)).unwrap_or_else(|_| "\"\"".into());
        let _ = writeln!(self.file, "[{t:.6}, \"{kind}\", {text}]");
    }
}

fn rand_suffix() -> u32 {
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.subsec_nanos());
    nanos ^ (std::process::id() & 0xffff)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_a_valid_asciicast() {
        let dir = tempfile::tempdir().unwrap();
        let seen = Arc::new(std::sync::Mutex::new(None));
        let hook: RecordingHook = {
            let seen = seen.clone();
            Arc::new(move |done| *seen.lock().unwrap() = Some(done))
        };
        let mut rec = Recorder::start(dir.path(), "alice", "root", "node1", 80, 24, "xterm", Some(hook)).unwrap();
        rec.output(b"$ ls\r\n");
        rec.resize(100, 30);
        drop(rec);
        let name = std::fs::read_dir(dir.path()).unwrap().next().unwrap().unwrap().file_name().into_string().unwrap();
        assert!(
            name.contains("-alice-root@node1-") && Path::new(&name).extension().is_some_and(|e| e == "cast"),
            "{name}"
        );
        let text = std::fs::read_to_string(dir.path().join(&name)).unwrap();
        let mut lines = text.lines();
        let header: serde_json::Value = serde_json::from_str(lines.next().unwrap()).unwrap();
        assert_eq!(header["version"], 2);
        assert_eq!(header["width"], 80);
        for line in lines {
            let event: serde_json::Value = serde_json::from_str(line).unwrap();
            assert!(event[0].is_f64());
            assert!(matches!(event[1].as_str(), Some("o" | "r")), "keystrokes are never recorded");
        }
        assert!(text.contains("\"o\", \"$ ls\\r\\n\""));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(dir.path().join(&name)).unwrap().permissions().mode() & 0o777, 0o600);
        }
        let done = seen.lock().unwrap().clone().expect("the hook ran when the recorder was dropped");
        assert_eq!(
            (done.user.as_str(), done.login.as_str(), done.host.as_str(), done.cols),
            ("alice", "root", "node1", 80)
        );
        assert_eq!(done.path, dir.path().join(&name));
    }
}
