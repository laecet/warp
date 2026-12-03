use warp_backend::memory::Memory;
use warp_backend::sqlite::Sqlite;
use warp_backend::testing::conformance;

#[tokio::test]
async fn memory_conforms() {
    conformance(&Memory::new()).await;
}

#[tokio::test]
async fn sqlite_conforms() {
    let dir = tempfile::tempdir().unwrap();
    let backend = Sqlite::open(dir.path().join("warp.db")).await.unwrap();
    conformance(&backend).await;
}

#[tokio::test]
async fn sqlite_revisions_survive_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("warp.db");
    let first = Sqlite::open(&path).await.unwrap();
    let key = warp_backend::Key::of(["reopen", "a"]);
    let r1 = warp_backend::Backend::put(&first, key.clone(), b"x".to_vec(), None).await.unwrap();
    drop(first);
    let second = Sqlite::open(&path).await.unwrap();
    let r2 = warp_backend::Backend::put(&second, key, b"y".to_vec(), None).await.unwrap();
    assert!(r2 > r1);
}

/// Runs against a real server when `WARP_TEST_POSTGRES` holds a URL, as CI
/// does; skipped otherwise.
#[tokio::test]
async fn postgres() {
    let Ok(url) = std::env::var("WARP_TEST_POSTGRES") else {
        eprintln!("skipping: WARP_TEST_POSTGRES not set");
        return;
    };
    let backend = warp_backend::postgres::Postgres::open(&url).await.unwrap();
    backend.clear().await.unwrap();
    warp_backend::testing::conformance(&backend).await;
}
