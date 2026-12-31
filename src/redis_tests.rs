use std::{
    env, fs,
    net::{Shutdown, SocketAddr, TcpListener, TcpStream},
    sync::{
        Arc, Barrier,
        atomic::{AtomicBool, AtomicU64, Ordering::SeqCst},
    },
    thread,
    time::{Duration, UNIX_EPOCH},
};

use crate::{encryptor::KekEncryptor, repository::*, *};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};

const DAY: Duration = Duration::from_secs(86_400);

fn require_env(name: &str, marker: &str) -> Option<String> {
    match env::var(name) {
        Ok(value) => Some(value),
        Err(_) => {
            assert!(
                env::var_os(marker).is_none(),
                "{name} must be set when {marker} is enabled"
            );
            None
        }
    }
}

fn url() -> Option<String> {
    require_env("DP_REDIS_URL", "DP_TEST_REQUIRE_REDIS")
}

fn unique_hash() -> String {
    format!("dp-redis-test-{:x}", u128::from_le_bytes(random()))
}

fn provider(url: &str, hash: &str, kek: u8) -> DataProtectionProvider {
    DataProtectionProvider::builder(
        RedisRepository::new(url, hash).unwrap(),
        KekEncryptor::new([kek; 32]),
    )
    .build()
    .unwrap()
}

fn delete_hash(client: &redis::Client, hash: &str) -> std::result::Result<(), String> {
    let mut conn = client
        .get_connection_with_timeout(Duration::from_secs(5))
        .map_err(|error| error.to_string())?;
    let _: i64 = redis::cmd("DEL")
        .arg(hash)
        .query(&mut conn)
        .map_err(|error| error.to_string())?;
    Ok(())
}

/// Deletes the test hash at scope exit, including when a test panics.
struct RedisCleanup {
    client: Option<redis::Client>,
    hash: String,
}

impl RedisCleanup {
    fn new(url: &str, hash: &str) -> Self {
        Self {
            client: Some(redis::Client::open(url).expect("test Redis URL must open")),
            hash: hash.to_owned(),
        }
    }

    fn with_tls(url: &str, hash: &str, certificates: RedisTlsCertificates) -> Self {
        Self {
            client: Some(
                redis::Client::build_with_tls(url, certificates)
                    .expect("test Redis TLS client must build"),
            ),
            hash: hash.to_owned(),
        }
    }
}

impl Drop for RedisCleanup {
    fn drop(&mut self) {
        let Some(client) = self.client.take() else {
            return;
        };
        if let Err(error) = delete_hash(&client, &self.hash) {
            if std::thread::panicking() {
                eprintln!(
                    "warning: Redis test cleanup failed for {}: {error}",
                    self.hash
                );
            } else {
                panic!("Redis test cleanup failed for {}: {error}", self.hash);
            }
        }
    }
}

/// TCP relay that can drop new connections to simulate a temporary Redis outage
/// without touching the shared Redis server used by the other tests.
struct TcpProxy {
    addr: SocketAddr,
    enabled: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl TcpProxy {
    fn start(target: String) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let enabled = Arc::new(AtomicBool::new(true));
        let stop = Arc::new(AtomicBool::new(false));
        let enabled_thread = enabled.clone();
        let stop_thread = stop.clone();
        let handle = thread::spawn(move || {
            while !stop_thread.load(SeqCst) {
                match listener.accept() {
                    Ok((client, _)) if enabled_thread.load(SeqCst) => {
                        let target = target.clone();
                        thread::spawn(move || {
                            if client.set_nonblocking(false).is_err() {
                                return;
                            }
                            let Ok(server) = TcpStream::connect(target) else {
                                return;
                            };
                            let Ok(mut client_read) = client.try_clone() else {
                                return;
                            };
                            let Ok(mut server_read) = server.try_clone() else {
                                return;
                            };
                            let mut client_write = client;
                            let mut server_write = server;
                            let upstream = thread::spawn(move || {
                                let _ = std::io::copy(&mut client_read, &mut server_write);
                                let _ = server_write.shutdown(Shutdown::Write);
                            });
                            let _ = std::io::copy(&mut server_read, &mut client_write);
                            let _ = client_write.shutdown(Shutdown::Write);
                            let _ = upstream.join();
                        });
                    }
                    Ok((client, _)) => drop(client),
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            addr,
            enabled,
            stop,
            handle: Some(handle),
        }
    }

    fn set_enabled(&self, enabled: bool) {
        self.enabled.store(enabled, SeqCst);
    }
}

impl Drop for TcpProxy {
    fn drop(&mut self) {
        self.stop.store(true, SeqCst);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

/// Splits a Redis URL into (scheme, credentials prefix, target host:port, path suffix).
fn split_redis_url(url: &str) -> (&str, String, String, String) {
    let (scheme, rest) = url.split_once("://").unwrap();
    let (authority, path) = match rest.split_once('/') {
        Some((authority, path)) => (authority, format!("/{path}")),
        None => (rest, String::new()),
    };
    let (credentials, target) = match authority.rsplit_once('@') {
        Some((credentials, target)) => (format!("{credentials}@"), target),
        None => (String::new(), authority),
    };
    let target = if target.contains(':') {
        target.to_owned()
    } else {
        format!("{target}:6379")
    };
    (scheme, credentials, target, path)
}

fn redis_target(url: &str) -> String {
    split_redis_url(url).2
}

/// Returns a URL that points the original credentials and database at `proxy`.
fn proxied_url(url: &str, proxy: SocketAddr) -> String {
    let (scheme, credentials, _, path) = split_redis_url(url);
    format!("{scheme}://{credentials}{proxy}{path}")
}

#[test]
fn redis_roundtrip_isolation_and_fail_closed() {
    let Some(url) = url() else {
        return;
    };
    let hash = unique_hash();
    let other = unique_hash();
    let _cleanup = RedisCleanup::new(&url, &hash);
    let _cleanup_other = RedisCleanup::new(&url, &other);

    let a = provider(&url, &hash, 5);
    let token = a.create_protector("p").protect(b"v").unwrap();

    let b = provider(&url, &hash, 5);
    assert_eq!(b.create_protector("p").unprotect(&token).unwrap(), b"v");

    // A different KEK cannot authenticate the stored key record.
    let wrong = DataProtectionProvider::builder(
        RedisRepository::new(&url, &hash).unwrap(),
        KekEncryptor::new([6; 32]),
    )
    .build();
    assert!(matches!(wrong, Err(Error::Tampered)));

    // A different Redis hash is a separate key ring.
    let isolated = provider(&url, &other, 5);
    assert!(isolated.create_protector("p").unprotect(&token).is_err());
}

#[test]
fn redis_text_protect_unprotect_roundtrip() {
    let Some(url) = url() else {
        return;
    };
    let hash = unique_hash();
    let _cleanup = RedisCleanup::new(&url, &hash);
    let a = provider(&url, &hash, 21);
    let sa = a.create_protector("p");

    for text in [
        "",
        "merhaba dünya",
        "ğüşiöçĞÜŞİÖÇ",
        "emoji: 🔐🦀",
        &"uzun metin ".repeat(20_000),
    ] {
        let token = sa.protect_str(text).unwrap();
        assert_eq!(sa.unprotect_str(&token).unwrap(), text);

        // A separately constructed provider reads the same key ring from Redis.
        let b = provider(&url, &hash, 21);
        assert_eq!(b.create_protector("p").unprotect_str(&token).unwrap(), text);
    }

    // The key ring is actually persisted in Redis, not kept only in memory.
    let records = RedisRepository::new(&url, &hash).unwrap().load().unwrap();
    assert_eq!(records.len(), 1);

    let token = sa.protect_str("gizli").unwrap();
    assert!(matches!(
        sa.create_protector("other").unprotect_str(&token),
        Err(Error::Invalid)
    ));
    assert!(matches!(
        sa.unprotect_str("not base64!"),
        Err(Error::Invalid)
    ));
    let mut corrupted = token.into_bytes();
    corrupted[0] = if corrupted[0] == b'A' { b'B' } else { b'A' };
    let corrupted = String::from_utf8(corrupted).unwrap();
    assert!(matches!(sa.unprotect_str(&corrupted), Err(Error::Invalid)));

    // The ciphertext is valid, but its plaintext is not UTF-8.
    let non_utf8 = B64.encode(sa.protect(&[0xff, 0xfe]).unwrap());
    assert!(matches!(sa.unprotect_str(&non_utf8), Err(Error::Invalid)));
}

#[test]
fn redis_repository_store_load_overwrite_and_errors() {
    let Some(url) = url() else {
        return;
    };
    let hash = unique_hash();
    let _cleanup = RedisCleanup::new(&url, &hash);
    let repo = RedisRepository::new(&url, &hash).unwrap();
    assert!(repo.load().unwrap().is_empty());

    repo.store("key-a", "one").unwrap();
    repo.store("key-b", "two").unwrap();
    let mut records = repo.load().unwrap();
    records.sort();
    assert_eq!(records, ["one".to_string(), "two".to_string()]);

    repo.store("key-a", "updated").unwrap();
    let mut records = repo.load().unwrap();
    records.sort();
    assert_eq!(records, ["two".to_string(), "updated".to_string()]);

    let unreachable = RedisRepository::new("redis://127.0.0.1:1", &hash).unwrap();
    assert!(matches!(unreachable.load(), Err(Error::Storage(_))));
    assert!(matches!(
        unreachable.store("x", "y"),
        Err(Error::Storage(_))
    ));
    assert!(RedisRepository::new("not a redis url", &hash).is_err());
}

#[test]
fn redis_revocation_propagates_and_persists() {
    let Some(url) = url() else {
        return;
    };
    let hash = unique_hash();
    let _cleanup = RedisCleanup::new(&url, &hash);
    let a = provider(&url, &hash, 12);
    let b = provider(&url, &hash, 12);
    let sa = a.create_protector("p");
    let sb = b.create_protector("p");
    let token = sa.protect(b"v").unwrap();
    assert_eq!(sb.unprotect(&token).unwrap(), b"v");

    a.key_manager().revoke_all("leak").unwrap();
    b.key_manager().refresh().unwrap();
    assert!(matches!(sb.unprotect(&token), Err(Error::Revoked)));
    let unlocked = sb.dangerous_unprotect(&token, true).unwrap();
    assert!(unlocked.was_revoked && unlocked.requires_migration);
    assert_eq!(unlocked.data, b"v");

    // A fresh instance sees the revocation record stored in Redis.
    let c = provider(&url, &hash, 12);
    assert!(matches!(
        c.create_protector("p").unprotect(&token),
        Err(Error::Revoked)
    ));
    // One key record plus one revocation record.
    let records = RedisRepository::new(&url, &hash).unwrap().load().unwrap();
    assert_eq!(records.len(), 2);
}

#[test]
fn redis_rotation_refresh_and_wait_for_change() {
    let Some(url) = url() else {
        return;
    };
    let hash = unique_hash();
    let _cleanup = RedisCleanup::new(&url, &hash);
    let now = Arc::new(AtomicU64::new(1_000_000));
    let make = |clock: Arc<AtomicU64>| {
        let mut builder = DataProtectionProvider::builder(
            RedisRepository::new(&url, &hash).unwrap(),
            KekEncryptor::new([14; 32]),
        )
        .key_lifetime(DAY * 10)
        .refresh_interval(Duration::from_millis(10))
        .miss_refresh_interval(Duration::ZERO);
        builder.clock = Arc::new(move || clock.load(SeqCst));
        builder.build().unwrap()
    };
    let a = make(now.clone());
    let b = make(now.clone());
    let sa = a.create_protector("p");

    let first = sa.protect(b"v1").unwrap();
    b.key_manager().refresh().unwrap();
    assert_eq!(b.create_protector("p").unprotect(&first).unwrap(), b"v1");

    let since = b.key_manager().revision();
    assert_eq!(
        b.key_manager()
            .wait_for_change(since, Duration::from_millis(10)),
        since
    );
    let waiter = b.key_manager();
    let handle = thread::spawn(move || waiter.wait_for_change(since, Duration::from_secs(5)));
    thread::sleep(Duration::from_millis(30));

    // Inside the propagation window A creates a successor but keeps using the old key.
    now.fetch_add(9 * 86_400, SeqCst);
    let second = sa.protect(b"v2").unwrap();
    assert_eq!(first[4..20], second[4..20]);

    // B picks up A's new key on refresh, which also wakes local waiters.
    b.key_manager().refresh().unwrap();
    let after = handle.join().unwrap();
    assert!(after > since);
    assert_eq!(b.create_protector("p").unprotect(&first).unwrap(), b"v1");
    assert_eq!(b.create_protector("p").unprotect(&second).unwrap(), b"v2");
    let keys = b.key_manager().keys().unwrap();
    assert_eq!(keys.len(), 2);
    assert!(keys.iter().any(|k| k.status == KeyStatus::Pending));
    assert!(keys.iter().any(|k| k.status == KeyStatus::Active));

    // After the old key expires, new payloads use the successor; old payloads still decrypt.
    now.fetch_add(2 * 86_400, SeqCst);
    let third = sa.protect(b"v3").unwrap();
    assert_ne!(first[4..20], third[4..20]);
    let old = sa.dangerous_unprotect(&first, false).unwrap();
    assert!(old.requires_migration && !old.was_revoked);
    assert_eq!(old.data, b"v1");
}

#[test]
fn redis_fifteen_day_key_lifetime_rotation() {
    let Some(url) = url() else {
        return;
    };
    let hash = unique_hash();
    let _cleanup = RedisCleanup::new(&url, &hash);
    let now = Arc::new(AtomicU64::new(1_000_000));
    let t0 = 1_000_000u64;
    let day = 86_400u64;
    let at = |secs: u64| UNIX_EPOCH + Duration::from_secs(secs);
    let make = |clock: Arc<AtomicU64>| {
        let mut builder = DataProtectionProvider::builder(
            RedisRepository::new(&url, &hash).unwrap(),
            KekEncryptor::new([22; 32]),
        )
        .key_lifetime(DAY * 15)
        .refresh_interval(Duration::from_millis(10))
        .miss_refresh_interval(Duration::ZERO);
        builder.clock = Arc::new(move || clock.load(SeqCst));
        builder.build().unwrap()
    };
    let provider = make(now.clone());
    let s = provider.create_protector("p");

    let first = s.protect(b"v1").unwrap();
    let keys = provider.key_manager().keys().unwrap();
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0].created, at(t0));
    assert_eq!(keys[0].activates, at(t0));
    assert_eq!(keys[0].expires, at(t0 + 15 * day));
    assert_eq!(keys[0].status, KeyStatus::Active);

    // Before the two-day propagation window no successor is created.
    now.fetch_add(12 * day, SeqCst);
    let early = s.protect(b"v1b").unwrap();
    assert_eq!(first[4..20], early[4..20]);
    assert_eq!(provider.key_manager().keys().unwrap().len(), 1);

    // Two days before expiration a successor is stored as Pending while the
    // current key keeps protecting new payloads.
    now.fetch_add(day, SeqCst); // day 13
    let second = s.protect(b"v2").unwrap();
    assert_eq!(first[4..20], second[4..20]);
    let keys = provider.key_manager().keys().unwrap();
    assert_eq!(keys.len(), 2);
    let active = keys.iter().find(|k| k.status == KeyStatus::Active).unwrap();
    let pending = keys
        .iter()
        .find(|k| k.status == KeyStatus::Pending)
        .unwrap();
    assert_eq!(active.expires, at(t0 + 15 * day));
    assert_eq!(pending.activates, at(t0 + 15 * day));
    // The successor is created on day 13 and stays active for a full 15 days.
    assert_eq!(pending.expires, at(t0 + 30 * day));

    // Repeated protects do not create duplicate successors.
    let again = s.protect(b"v2b").unwrap();
    assert_eq!(again[4..20], second[4..20]);
    assert_eq!(provider.key_manager().keys().unwrap().len(), 2);

    // At day 15 the successor takes over; old payloads still decrypt.
    now.fetch_add(2 * day, SeqCst);
    let third = s.protect(b"v3").unwrap();
    assert_eq!(&third[4..20], &pending.id);
    assert_eq!(s.unprotect(&first).unwrap(), b"v1");
    assert_eq!(s.unprotect(&second).unwrap(), b"v2");
    assert_eq!(s.unprotect(&third).unwrap(), b"v3");
    let old = s.dangerous_unprotect(&first, false).unwrap();
    assert_eq!(old.data, b"v1");
    assert!(old.requires_migration && !old.was_revoked);
    let keys = provider.key_manager().keys().unwrap();
    assert_eq!(keys.len(), 2);
    assert_eq!(
        keys.iter().find(|k| k.id == third[4..20]).unwrap().status,
        KeyStatus::Active
    );
    assert_eq!(
        keys.iter().find(|k| k.id == first[4..20]).unwrap().status,
        KeyStatus::Expired
    );

    // A fresh provider reads the rotated ring and old/new payloads from Redis.
    let fresh = make(now.clone());
    assert_eq!(
        fresh.create_protector("p").unprotect(&first).unwrap(),
        b"v1"
    );
    assert_eq!(
        fresh.create_protector("p").unprotect(&third).unwrap(),
        b"v3"
    );

    // The next cycle again creates its successor two days early: it is
    // created on day 28, activates on day 30 and expires on day 45.
    now.fetch_add(13 * day, SeqCst); // day 28
    let fourth = s.protect(b"v4").unwrap();
    assert_eq!(third[4..20], fourth[4..20]);
    let keys = provider.key_manager().keys().unwrap();
    assert_eq!(keys.len(), 3);
    let pending = keys
        .iter()
        .find(|k| k.status == KeyStatus::Pending)
        .unwrap();
    assert_eq!(pending.activates, at(t0 + 30 * day));
    assert_eq!(pending.expires, at(t0 + 45 * day));

    now.fetch_add(2 * day, SeqCst); // day 30
    let fifth = s.protect(b"v5").unwrap();
    assert_eq!(&fifth[4..20], &pending.id);
    for (token, expected) in [
        (&first, &b"v1"[..]),
        (&second, &b"v2"[..]),
        (&third, &b"v3"[..]),
        (&fourth, &b"v4"[..]),
        (&fifth, &b"v5"[..]),
    ] {
        assert_eq!(s.unprotect(token).unwrap(), expected);
    }
}

#[test]
fn redis_outage_during_rotation_and_recovery() {
    let Some(url) = url() else {
        return;
    };
    let hash = unique_hash();
    let _cleanup = RedisCleanup::new(&url, &hash);
    let proxy = TcpProxy::start(redis_target(&url));
    let proxy_url = proxied_url(&url, proxy.addr);
    let now = Arc::new(AtomicU64::new(1_000_000));
    let make = |clock: Arc<AtomicU64>| {
        let mut builder = DataProtectionProvider::builder(
            RedisRepository::new(&proxy_url, &hash).unwrap(),
            KekEncryptor::new([24; 32]),
        )
        .key_lifetime(DAY * 10)
        .refresh_interval(Duration::from_secs(3600))
        .miss_refresh_interval(Duration::ZERO)
        .retry_interval(Duration::from_millis(20));
        builder.clock = Arc::new(move || clock.load(SeqCst));
        builder.build().unwrap()
    };
    let provider = make(now.clone());
    let s = provider.create_protector("p");
    let old_token = s.protect(b"old").unwrap();

    // Day 9 is inside the propagation window. Rotate while Redis is unreachable:
    // the old key remains usable, but the successor cannot be written yet.
    now.fetch_add(9 * 86_400, SeqCst);
    proxy.set_enabled(false);
    let during_outage = s.protect(b"during-outage").unwrap();
    assert_eq!(old_token[4..20], during_outage[4..20]);
    assert_eq!(
        RedisRepository::new(&url, &hash)
            .unwrap()
            .load()
            .unwrap()
            .len(),
        1
    );

    // Redis comes back. After the retry interval the successor is written and
    // the next cycle switches to it without losing any existing payloads.
    proxy.set_enabled(true);
    thread::sleep(Duration::from_millis(50));
    let recovered = s.protect(b"after-recovery").unwrap();
    assert_eq!(old_token[4..20], recovered[4..20]);
    assert_eq!(
        RedisRepository::new(&url, &hash)
            .unwrap()
            .load()
            .unwrap()
            .len(),
        2
    );
    let keys = provider.key_manager().keys().unwrap();
    assert_eq!(keys.len(), 2);
    assert!(keys.iter().any(|k| k.status == KeyStatus::Pending));
    assert!(keys.iter().any(|k| k.status == KeyStatus::Active));

    now.fetch_add(2 * 86_400, SeqCst);
    let new_token = s.protect(b"new").unwrap();
    assert_ne!(old_token[4..20], new_token[4..20]);

    let restarted = make(now.clone());
    let protector = restarted.create_protector("p");
    for (token, expected) in [
        (&old_token, &b"old"[..]),
        (&during_outage, &b"during-outage"[..]),
        (&recovered, &b"after-recovery"[..]),
        (&new_token, &b"new"[..]),
    ] {
        assert_eq!(s.unprotect(token).unwrap(), expected);
        assert_eq!(protector.unprotect(token).unwrap(), expected);
    }
    assert_eq!(
        RedisRepository::new(&url, &hash)
            .unwrap()
            .load()
            .unwrap()
            .len(),
        2
    );
}

#[test]
fn redis_rotation_survives_restart() {
    let Some(url) = url() else {
        return;
    };
    let hash = unique_hash();
    let _cleanup = RedisCleanup::new(&url, &hash);
    let now = Arc::new(AtomicU64::new(1_000_000));
    let make = |clock: Arc<AtomicU64>| {
        let mut builder = DataProtectionProvider::builder(
            RedisRepository::new(&url, &hash).unwrap(),
            KekEncryptor::new([23; 32]),
        )
        .key_lifetime(DAY * 10)
        .refresh_interval(Duration::from_millis(10))
        .miss_refresh_interval(Duration::ZERO);
        builder.clock = Arc::new(move || clock.load(SeqCst));
        builder.build().unwrap()
    };
    let original = make(now.clone());
    let old_token = original.create_protector("p").protect(b"old").unwrap();

    // Day 9 is inside the propagation window: the successor is created but the
    // old key still protects new payloads.
    now.fetch_add(9 * 86_400, SeqCst);
    let transition_token = original.create_protector("p").protect(b"during").unwrap();
    assert_eq!(old_token[4..20], transition_token[4..20]);

    // Day 11 is past the old key's expiration: the successor is now active.
    now.fetch_add(2 * 86_400, SeqCst);
    let new_token = original.create_protector("p").protect(b"new").unwrap();
    assert_ne!(old_token[4..20], new_token[4..20]);
    drop(original);

    let restarted = make(now.clone());
    let protector = restarted.create_protector("p");
    assert_eq!(protector.unprotect(&old_token).unwrap(), b"old");
    assert_eq!(protector.unprotect(&transition_token).unwrap(), b"during");
    assert_eq!(protector.unprotect(&new_token).unwrap(), b"new");

    // The restarted provider continues using the rotated active key from Redis.
    let restarted_token = protector.protect(b"restarted").unwrap();
    assert_eq!(&restarted_token[4..20], &new_token[4..20]);
    assert_eq!(protector.unprotect(&restarted_token).unwrap(), b"restarted");
    assert_eq!(
        RedisRepository::new(&url, &hash)
            .unwrap()
            .load()
            .unwrap()
            .len(),
        2
    );
}

#[test]
fn redis_concurrent_rotation_single_successor() {
    let Some(url) = url() else {
        return;
    };
    let hash = unique_hash();
    let _cleanup = RedisCleanup::new(&url, &hash);
    const INSTANCES: usize = 16;
    let now = Arc::new(AtomicU64::new(1_000_000));
    let t0 = 1_000_000u64;
    let day = 86_400u64;
    let at = |secs: u64| UNIX_EPOCH + Duration::from_secs(secs);
    let make = |clock: Arc<AtomicU64>| {
        let mut builder = DataProtectionProvider::builder(
            RedisRepository::new(&url, &hash).unwrap(),
            KekEncryptor::new([25; 32]),
        )
        .key_lifetime(DAY * 10)
        .refresh_interval(Duration::from_secs(3600))
        .miss_refresh_interval(Duration::ZERO);
        builder.clock = Arc::new(move || clock.load(SeqCst));
        builder.build().unwrap()
    };

    let seed = make(now.clone());
    let seed_token = seed.create_protector("p").protect(b"seed").unwrap();
    drop(seed);

    let providers: Vec<_> = (0..INSTANCES).map(|_| make(now.clone())).collect();
    let protectors: Vec<_> = providers
        .iter()
        .map(|provider| provider.create_protector("p"))
        .collect();
    now.fetch_add(9 * day, SeqCst);

    let barrier = Arc::new(Barrier::new(INSTANCES));
    let tokens: Vec<Vec<u8>> = thread::scope(|scope| {
        let handles: Vec<_> = protectors
            .iter()
            .map(|protector| {
                let barrier = barrier.clone();
                scope.spawn(move || {
                    barrier.wait();
                    protector.protect(b"concurrent").unwrap()
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .collect()
    });
    for token in &tokens {
        assert_eq!(seed_token[4..20], token[4..20]);
        for protector in &protectors {
            assert_eq!(protector.unprotect(token).unwrap(), b"concurrent");
        }
    }

    // All concurrent instances converged on exactly one successor.
    let records = RedisRepository::new(&url, &hash).unwrap().load().unwrap();
    assert_eq!(records.len(), 2);
    let keys = providers[0].key_manager().keys().unwrap();
    assert_eq!(keys.len(), 2);
    assert_eq!(
        keys.iter()
            .filter(|k| k.status == KeyStatus::Active)
            .count(),
        1
    );
    assert_eq!(
        keys.iter()
            .filter(|k| k.status == KeyStatus::Pending)
            .count(),
        1
    );
    let pending = keys
        .iter()
        .find(|k| k.status == KeyStatus::Pending)
        .unwrap();
    assert_eq!(pending.activates, at(t0 + 10 * day));
    assert_eq!(pending.expires, at(t0 + 20 * day));

    // After the old key expires every instance uses that same single successor.
    now.fetch_add(2 * day, SeqCst);
    let new_tokens: Vec<Vec<u8>> = thread::scope(|scope| {
        let handles: Vec<_> = protectors
            .iter()
            .map(|protector| scope.spawn(move || protector.protect(b"new").unwrap()))
            .collect();
        handles
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .collect()
    });
    for token in &new_tokens {
        assert_eq!(&token[4..20], &pending.id);
        for protector in &protectors {
            assert_eq!(protector.unprotect(&seed_token).unwrap(), b"seed");
            assert_eq!(protector.unprotect(token).unwrap(), b"new");
        }
    }
    assert_eq!(
        RedisRepository::new(&url, &hash)
            .unwrap()
            .load()
            .unwrap()
            .len(),
        2
    );
    let keys = providers[0].key_manager().keys().unwrap();
    assert_eq!(keys.len(), 2);
    assert_eq!(
        keys.iter()
            .filter(|k| k.status == KeyStatus::Active)
            .count(),
        1
    );
    assert_eq!(
        keys.iter()
            .filter(|k| k.status == KeyStatus::Expired)
            .count(),
        1
    );
}

#[test]
fn redis_concurrent_instances_rotate() {
    let Some(url) = url() else {
        return;
    };
    let hash = unique_hash();
    let _cleanup = RedisCleanup::new(&url, &hash);
    let now = Arc::new(AtomicU64::new(1_000_000));
    let providers: Vec<_> = (0..2)
        .map(|_| {
            let clock = now.clone();
            let mut builder = DataProtectionProvider::builder(
                RedisRepository::new(&url, &hash).unwrap(),
                KekEncryptor::new([15; 32]),
            )
            .key_lifetime(DAY * 10)
            .refresh_interval(Duration::from_millis(5))
            .miss_refresh_interval(Duration::ZERO);
            builder.clock = Arc::new(move || clock.load(SeqCst));
            builder.build().unwrap().create_protector("p")
        })
        .collect();

    let mut history = Vec::new();
    for _ in 0..10 {
        let tokens: Vec<Vec<u8>> = thread::scope(|scope| {
            let handles: Vec<_> = providers
                .iter()
                .map(|s| scope.spawn(|| s.protect(b"v").unwrap()))
                .collect();
            handles
                .into_iter()
                .map(|handle| handle.join().unwrap())
                .collect()
        });
        history.extend(tokens);
        for token in &history {
            for s in &providers {
                assert_eq!(s.unprotect(token).unwrap(), b"v");
            }
        }
        now.fetch_add(86_400, SeqCst);
    }

    let records = RedisRepository::new(&url, &hash).unwrap().load().unwrap();
    assert!(
        (1..=4).contains(&records.len()),
        "unexpected key count {}",
        records.len()
    );
}

#[test]
fn redis_tls_invalid_configuration_is_rejected() {
    let hash = unique_hash();

    // The redis crate's #insecure fragment disables certificate verification.
    assert!(matches!(
        RedisRepository::new("rediss://127.0.0.1:6380/#insecure", &hash),
        Err(Error::Config(_))
    ));
    assert!(matches!(
        RedisRepository::with_tls_certificates(
            "rediss://127.0.0.1:6380/#insecure",
            &hash,
            RedisTlsCertificates {
                root_cert: None,
                client_tls: None,
            },
        ),
        Err(Error::Config(_))
    ));

    // Caller-supplied certificates require the rediss:// scheme.
    assert!(matches!(
        RedisRepository::with_tls_certificates(
            "redis://127.0.0.1:6379",
            &hash,
            RedisTlsCertificates {
                root_cert: None,
                client_tls: None,
            },
        ),
        Err(Error::Storage(_))
    ));

    // Malformed client certificate/key PEM is rejected when the client is built.
    assert!(matches!(
        RedisRepository::with_tls_certificates(
            "rediss://127.0.0.1:6380",
            &hash,
            RedisTlsCertificates {
                root_cert: None,
                client_tls: Some(RedisClientTlsConfig {
                    client_cert: b"not a certificate".to_vec(),
                    client_key: b"not a key".to_vec(),
                }),
            },
        ),
        Err(Error::Storage(_))
    ));
}

#[test]
fn redis_tls_custom_ca_and_system_root_rejection() {
    let Some(url) = require_env("DP_REDIS_TLS_URL", "DP_TEST_REQUIRE_REDIS_TLS") else {
        return;
    };
    let Some(ca) = require_env("DP_REDIS_TLS_CA", "DP_TEST_REQUIRE_REDIS_TLS") else {
        return;
    };
    let hash = unique_hash();
    let certs = || RedisTlsCertificates {
        root_cert: Some(fs::read(&ca).unwrap()),
        client_tls: None,
    };
    let _cleanup = RedisCleanup::with_tls(&url, &hash, certs());
    let make = || {
        DataProtectionProvider::builder(
            RedisRepository::with_tls_certificates(&url, &hash, certs()).unwrap(),
            KekEncryptor::new([18; 32]),
        )
        .build()
        .unwrap()
    };

    let a = make();
    let token = a.create_protector("p").protect(b"tls").unwrap();
    let b = make();
    assert_eq!(b.create_protector("p").unprotect(&token).unwrap(), b"tls");
    a.key_manager().revoke_all("tls leak").unwrap();
    b.key_manager().refresh().unwrap();
    assert!(matches!(
        b.create_protector("p").unprotect(&token),
        Err(Error::Revoked)
    ));

    // The default trust store must reject the test CA's self-signed server.
    let system_roots = RedisRepository::new(&url, &hash).unwrap();
    assert!(
        DataProtectionProvider::builder(system_roots, KekEncryptor::new([18; 32]))
            .build()
            .is_err()
    );

    // Malformed CA PEM is rejected when the client is built.
    let bad = RedisRepository::with_tls_certificates(
        &url,
        &hash,
        RedisTlsCertificates {
            root_cert: Some(b"not a certificate".to_vec()),
            client_tls: None,
        },
    );
    assert!(matches!(bad, Err(Error::Storage(_))));
}

#[test]
fn redis_tls_client_certificate() {
    let Some(url) = require_env("DP_REDIS_MTLS_URL", "DP_TEST_REQUIRE_REDIS_TLS") else {
        return;
    };
    let Some(ca) = require_env("DP_REDIS_TLS_CA", "DP_TEST_REQUIRE_REDIS_TLS") else {
        return;
    };
    let Some(cert) = require_env("DP_REDIS_MTLS_CERT", "DP_TEST_REQUIRE_REDIS_TLS") else {
        return;
    };
    let Some(key) = require_env("DP_REDIS_MTLS_KEY", "DP_TEST_REQUIRE_REDIS_TLS") else {
        return;
    };
    let hash = unique_hash();
    let certs = || RedisTlsCertificates {
        root_cert: Some(fs::read(&ca).unwrap()),
        client_tls: Some(RedisClientTlsConfig {
            client_cert: fs::read(&cert).unwrap(),
            client_key: fs::read(&key).unwrap(),
        }),
    };
    let _cleanup = RedisCleanup::with_tls(&url, &hash, certs());

    let repo = RedisRepository::with_tls_certificates(&url, &hash, certs()).unwrap();
    let provider = DataProtectionProvider::builder(repo, KekEncryptor::new([19; 32]))
        .build()
        .unwrap();
    let protector = provider.create_protector("p");
    let token = protector.protect(b"mtls").unwrap();
    assert_eq!(protector.unprotect(&token).unwrap(), b"mtls");

    // The same server rejects a client that does not present the certificate.
    let no_client = RedisRepository::with_tls_certificates(
        &url,
        &hash,
        RedisTlsCertificates {
            root_cert: Some(fs::read(&ca).unwrap()),
            client_tls: None,
        },
    )
    .unwrap();
    assert!(
        DataProtectionProvider::builder(no_client, KekEncryptor::new([19; 32]))
            .build()
            .is_err()
    );
}
