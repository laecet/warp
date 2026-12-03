//! The web UI is embedded from `web/dist`. A checkout without a built UI
//! still compiles: a placeholder page explains how to build it.

use std::path::Path;

fn main() {
    let dist = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../web/dist");
    println!("cargo:rerun-if-changed={}", dist.display());
    if !dist.join("index.html").exists() {
        std::fs::create_dir_all(&dist).expect("create web/dist");
        std::fs::write(
            dist.join("index.html"),
            "<!doctype html><meta charset=utf-8><title>Warp</title><p style=\"font:16px system-ui;margin:3rem auto;max-width:32rem;padding:0 1rem;text-align:center\">The web UI is not built. Run <code>npm install &amp;&amp; npm run build</code> in <code>web/</code> and rebuild warpd.</p>",
        )
        .expect("write placeholder");
        println!(
            "cargo:warning=web/dist is missing; embedding a placeholder UI (build it with `npm run build` in web/)"
        );
    }
}
