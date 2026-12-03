//! Behavioural tests every backend must pass.

use std::time::Duration;

use chrono::Utc;

use crate::{Backend, Error, Event, Key, SegmentRange};

pub async fn conformance<B: Backend>(backend: &B) {
    basic_crud(backend).await;
    create_and_update_guard_revisions(backend).await;
    listing_is_ordered_and_scoped(backend).await;
    ranges_scan_by_segment(backend).await;
    expiry_hides_items(backend).await;
    watchers_see_changes_under_prefix(backend).await;
}

async fn basic_crud<B: Backend>(b: &B) {
    let key = Key::of(["crud", "a"]);
    assert!(b.get(&key).await.unwrap().is_none());
    let r1 = b.put(key.clone(), b"one".to_vec(), None).await.unwrap();
    let item = b.get(&key).await.unwrap().unwrap();
    assert_eq!(item.value, b"one");
    assert_eq!(item.revision, r1);
    let r2 = b.put(key.clone(), b"two".to_vec(), None).await.unwrap();
    assert!(r2 > r1, "revisions must increase");
    assert_eq!(b.get(&key).await.unwrap().unwrap().value, b"two");
    b.delete(&key).await.unwrap();
    assert!(b.get(&key).await.unwrap().is_none());
    assert!(matches!(b.delete(&key).await, Err(Error::NotFound(_))));
}

async fn create_and_update_guard_revisions<B: Backend>(b: &B) {
    let key = Key::of(["cas", "a"]);
    let r1 = b.create(key.clone(), b"v1".to_vec(), None).await.unwrap();
    assert!(matches!(b.create(key.clone(), b"again".to_vec(), None).await, Err(Error::AlreadyExists(_))));
    assert!(matches!(
        b.update(key.clone(), b"stale".to_vec(), None, r1 + 100).await,
        Err(Error::RevisionMismatch { expected, actual, .. }) if expected == r1 + 100 && actual == r1
    ));
    let r2 = b.update(key.clone(), b"v2".to_vec(), None, r1).await.unwrap();
    assert!(r2 > r1);
    assert_eq!(b.get(&key).await.unwrap().unwrap().value, b"v2");
    assert!(matches!(b.update(Key::of(["cas", "missing"]), b"x".to_vec(), None, 1).await, Err(Error::NotFound(_))));
    b.delete(&key).await.unwrap();
}

async fn listing_is_ordered_and_scoped<B: Backend>(b: &B) {
    let prefix = Key::of(["list"]);
    for name in ["b", "a", "c"] {
        b.put(prefix.child(name).unwrap(), name.as_bytes().to_vec(), None).await.unwrap();
    }
    b.put(Key::of(["list-other", "z"]), b"z".to_vec(), None).await.unwrap();
    b.put(Key::of(["list", "a", "nested"]), b"n".to_vec(), None).await.unwrap();
    let names: Vec<String> = b.list(&prefix, None).await.unwrap().iter().map(|i| i.key.to_string()).collect();
    assert_eq!(names, ["/list/a", "/list/a/nested", "/list/b", "/list/c"]);
    assert_eq!(b.list(&prefix, Some(2)).await.unwrap().len(), 2);
    assert_eq!(b.delete_prefix(&prefix).await.unwrap(), 4);
    assert!(b.list(&prefix, None).await.unwrap().is_empty());
    assert!(b.get(&Key::of(["list-other", "z"])).await.unwrap().is_some());
    b.delete(&Key::of(["list-other", "z"])).await.unwrap();
}

async fn ranges_scan_by_segment<B: Backend>(b: &B) {
    let prefix = Key::of(["events"]);
    for name in ["20260101-a", "20260102-b", "20260103-c", "20260104-d"] {
        b.put(prefix.child(name).unwrap(), name.as_bytes().to_vec(), None).await.unwrap();
    }
    b.put(Key::of(["eventsx", "20260105-e"]), b"other".to_vec(), None).await.unwrap();
    let names = |items: Vec<crate::Item>| items.iter().map(|i| i.key.last_segment().to_owned()).collect::<Vec<_>>();

    let all = b.list_range(&prefix, SegmentRange::default(), None, false).await.unwrap();
    assert_eq!(names(all), ["20260101-a", "20260102-b", "20260103-c", "20260104-d"]);
    let from = SegmentRange { from: Some("20260102"), to: None };
    assert_eq!(
        names(b.list_range(&prefix, from, None, false).await.unwrap()),
        ["20260102-b", "20260103-c", "20260104-d"]
    );
    let window = SegmentRange { from: Some("20260102"), to: Some("20260104") };
    assert_eq!(names(b.list_range(&prefix, window, None, false).await.unwrap()), ["20260102-b", "20260103-c"]);
    let newest = b.list_range(&prefix, SegmentRange::default(), Some(2), true).await.unwrap();
    assert_eq!(names(newest), ["20260104-d", "20260103-c"]);
    let before = SegmentRange { from: None, to: Some("20260103-c") };
    assert_eq!(names(b.list_range(&prefix, before, Some(1), true).await.unwrap()), ["20260102-b"]);
}

async fn expiry_hides_items<B: Backend>(b: &B) {
    let key = Key::of(["ttl", "a"]);
    let soon = Utc::now() + chrono::Duration::milliseconds(150);
    b.put(key.clone(), b"x".to_vec(), Some(soon)).await.unwrap();
    assert!(b.get(&key).await.unwrap().is_some());
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert!(b.get(&key).await.unwrap().is_none());
    assert!(b.list(&Key::of(["ttl"]), None).await.unwrap().is_empty());
    let r = b.create(key.clone(), b"fresh".to_vec(), None).await.unwrap();
    assert!(r > 0, "an expired key can be created again");
    b.delete(&key).await.unwrap();
    b.put(key.clone(), b"x".to_vec(), Some(Utc::now() - chrono::Duration::seconds(1))).await.unwrap();
    assert_eq!(b.purge_expired().await.unwrap(), 1);
}

async fn watchers_see_changes_under_prefix<B: Backend>(b: &B) {
    let mut watcher = b.watch(Key::of(["watch"]));
    b.put(Key::of(["elsewhere", "x"]), b"x".to_vec(), None).await.unwrap();
    let key = Key::of(["watch", "a"]);
    let revision = b.put(key.clone(), b"v".to_vec(), None).await.unwrap();
    b.delete(&key).await.unwrap();
    let first = tokio::time::timeout(Duration::from_secs(1), watcher.next()).await.unwrap().unwrap();
    match first {
        Event::Put(item) => {
            assert_eq!(item.key, key);
            assert_eq!(item.revision, revision);
        }
        other @ Event::Delete { .. } => panic!("expected put, got {other:?}"),
    }
    let second = tokio::time::timeout(Duration::from_secs(1), watcher.next()).await.unwrap().unwrap();
    assert!(matches!(second, Event::Delete { key: k, .. } if k == key));
    b.delete(&Key::of(["elsewhere", "x"])).await.unwrap();
}
