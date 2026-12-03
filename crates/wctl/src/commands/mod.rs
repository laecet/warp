pub mod ca;
pub mod db;
pub mod events;
pub mod recordings;
pub mod resources;
pub mod sessions;
pub mod sign;
pub mod tokens;
pub mod users;

use std::path::Path;

use anyhow::{Context, Result};

pub fn parse_ttl(value: &str) -> Result<std::time::Duration> {
    humantime::parse_duration(value).with_context(|| format!("invalid duration {value:?}"))
}

/// Reads a file, or standard input when `path` is `-`.
pub fn read_file(path: &Path) -> Result<String> {
    if path == Path::new("-") {
        let mut text = String::new();
        std::io::Read::read_to_string(&mut std::io::stdin(), &mut text).context("read stdin")?;
        return Ok(text);
    }
    std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))
}
