use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::SeqCst},
    },
    thread,
    time::{Duration, Instant},
};

use crate::{encryptor::KekEncryptor, repository::*, *};

/// Memory store that can fail or be slow.
#[derive(Default)]
struct Flaky {
    inner: MemoryRepository,
    down: AtomicBool,
    delay_ms: AtomicU64,
    loads: AtomicUsize,
    hide_revocations: AtomicBool,
}

impl KeyRepository for Flaky {
    fn load(&self) -> Result<Vec<String>> {
        self.loads.fetch_add(1, SeqCst);
        thread::sleep(Duration::from_millis(self.delay_ms.load(SeqCst)));
        if self.down.load(SeqCst) {
            return Err(Error::Storage("down".into()));
        }
        let mut records = self.inner.load()?;
        if self.hide_revocations.load(SeqCst) {
            records.retain(|r| !r.contains("revocation"));
        }
        Ok(records)
    }
    fn store(&self, name: &str, record: &str) -> Result<()> {
        if self.down.load(SeqCst) {
            return Err(Error::Storage("down".into()));
        }
        self.inner.store(name, record)
    }
}

fn builder(repo: &Arc<Flaky>) -> DataProtectionBuilder {
    DataProtectionProvider::builder(repo.clone(), KekEncryptor::new([1; 32]))
}

const MS: Duration = Duration::from_millis(1);

#[test]
fn slow_refresh_is_single_flight_and_does_not_block() {
    let repo = Arc::new(Flaky::default());
    let s = builder(&repo)
        .refresh_interval(MS * 200)
        .build()
        .unwrap()
        .create_protector("p");
    let token = s.protect(b"v").unwrap();
    repo.delay_ms.store(500, SeqCst);
    thread::sleep(MS * 250);
    let before = repo.loads.load(SeqCst);
    let slow = thread::scope(|scope| {
        let all: Vec<_> = (0..16)
            .map(|_| {
                scope.spawn(|| {
                    let t = Instant::now();
                    s.unprotect(&token).unwrap();
                    t.elapsed()
                })
            })
            .collect();
        all.into_iter()
            .map(|h| h.join().unwrap())
            .filter(|d| *d > MS * 250)
            .count()
    });
    assert_eq!(repo.loads.load(SeqCst) - before, 1);
    assert_eq!(slow, 1);
}

#[test]
fn outage_serves_cache_only_for_max_stale() {
    let repo = Arc::new(Flaky::default());
    let s = builder(&repo)
        .refresh_interval(MS * 50)
        .max_stale(MS * 400)
        .retry_interval(MS * 100)
        .build()
        .unwrap()
        .create_protector("p");
    let token = s.protect(b"v").unwrap();
    repo.down.store(true, SeqCst);
    thread::sleep(MS * 80);
    let before = repo.loads.load(SeqCst);
    for _ in 0..1000 {
        s.unprotect(&token).unwrap();
        s.protect(b"v").unwrap();
    }
    assert!(
        repo.loads.load(SeqCst) - before <= 3,
        "retries must back off"
    );
    thread::sleep(MS * 450);
    assert!(s.unprotect(&token).is_err());
    assert!(s.protect(b"v").is_err());
    repo.down.store(false, SeqCst);
    thread::sleep(MS * 120);
    s.unprotect(&token).unwrap();
}

#[test]
fn revocation_propagates_and_is_remembered_after_deletion() {
    let repo = Arc::new(Flaky::default());
    let a = builder(&repo).build().unwrap();
    let b = builder(&repo)
        .refresh_interval(MS * 100)
        .build()
        .unwrap()
        .create_protector("p");
    let token = a.create_protector("p").protect(b"v").unwrap();
    b.unprotect(&token).unwrap();
    a.key_manager().revoke_all("leak").unwrap();
    thread::sleep(MS * 120);
    assert!(matches!(b.unprotect(&token), Err(Error::Revoked)));

    // attacker deletes the revocation record: a running instance still remembers it
    let all = repo.inner.load().unwrap().len();
    repo.hide_revocations.store(true, SeqCst);
    assert_eq!(
        repo.load().unwrap().len(),
        all - 1,
        "the record really is gone"
    );
    thread::sleep(MS * 120);
    assert!(matches!(b.unprotect(&token), Err(Error::Revoked)));
    // a fresh instance cannot know, which is why storage access must be restricted
    assert!(
        builder(&repo)
            .build()
            .unwrap()
            .create_protector("p")
            .unprotect(&token)
            .is_ok()
    );
}

#[test]
fn tampered_or_forged_records_fail_closed() {
    let repo = Arc::new(Flaky::default());
    let p = builder(&repo).refresh_interval(MS * 50).build().unwrap();
    let s = p.create_protector("p");
    let token = s.protect(b"v").unwrap();
    let good = repo.inner.load().unwrap().remove(0);
    let revocation = r#"{"body":"{\"type\":\"revocation\",\"key_id\":\"AAAAAAAAAAAAAAAAAAAAAA\",\"revoked_at\":1,\"reason\":\"x\"}","mac":"AAAA"}"#;
    for bad in [
        good.replace("activates", "activateZ"),
        revocation.to_string(),
        "{}".to_string(),
    ] {
        repo.inner.store("evil", &bad).unwrap();
        thread::sleep(MS * 80);
        assert!(matches!(s.unprotect(&token), Err(Error::Tampered)));
        assert!(s.unprotect(&token).is_err(), "stays closed");
        assert!(builder(&repo).build().is_err());
        repo.inner.store("evil", &good).unwrap(); // harmless duplicate
        p.key_manager().refresh().unwrap();
        s.unprotect(&token).unwrap();
    }
}

#[test]
fn unknown_key_reload_is_throttled() {
    let repo = Arc::new(Flaky::default());
    let s = builder(&repo)
        .refresh_interval(Duration::from_secs(3600))
        .miss_refresh_interval(MS * 500)
        .build()
        .unwrap()
        .create_protector("p");
    let _ = s.protect(b"v").unwrap();

    // valid payload header shape, unknown key id
    let mut unknown = vec![0u8; 80];
    unknown[..4].copy_from_slice(b"RDP2");
    unknown[4..20].copy_from_slice(&[9u8; 16]);
    let before = repo.loads.load(SeqCst);
    for _ in 0..50 {
        assert!(s.unprotect(&unknown).is_err());
    }
    assert_eq!(
        repo.loads.load(SeqCst) - before,
        1,
        "miss must be throttled"
    );

    thread::sleep(MS * 550);
    assert!(s.unprotect(&unknown).is_err());
    assert_eq!(
        repo.loads.load(SeqCst) - before,
        2,
        "a reload is allowed after miss_refresh_interval"
    );
}

#[test]
fn failed_rotation_keeps_current_key() {
    let repo = Arc::new(Flaky::default());
    let now = Arc::new(AtomicU64::new(1_000_000));
    let clock = now.clone();
    let mut b = builder(&repo).key_lifetime(Duration::from_secs(10 * 86_400));
    b.clock = Arc::new(move || clock.load(SeqCst));
    let s = b.build().unwrap().create_protector("p");
    s.protect(b"v").unwrap();
    repo.down.store(true, SeqCst);
    now.fetch_add(9 * 86_400, SeqCst);
    s.protect(b"v").unwrap();
}

#[test]
fn many_instances_rotate_concurrently() {
    let repo = Arc::new(Flaky::default());
    let now = Arc::new(AtomicU64::new(1_000_000));
    let all: Vec<_> = (0..4)
        .map(|_| {
            let clock = now.clone();
            let mut b = builder(&repo)
                .key_lifetime(Duration::from_secs(10 * 86_400))
                .refresh_interval(MS)
                .miss_refresh_interval(Duration::ZERO);
            b.clock = Arc::new(move || clock.load(SeqCst));
            b.build().unwrap().create_protector("p")
        })
        .collect();
    let mut history = Vec::new();
    for _day in 0..40 {
        let tokens: Vec<Vec<u8>> = thread::scope(|scope| {
            let h: Vec<_> = all
                .iter()
                .map(|s| scope.spawn(|| s.protect(b"v").unwrap()))
                .collect();
            h.into_iter().map(|h| h.join().unwrap()).collect()
        });
        history.extend(tokens);
        for t in &history {
            for s in &all {
                s.unprotect(t).unwrap();
            }
        }
        now.fetch_add(86_400, SeqCst);
    }
    let keys = repo.inner.load().unwrap().len();
    assert!((4..=24).contains(&keys), "{keys}");
}
