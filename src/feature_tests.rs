use std::{
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering::SeqCst},
    },
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use crate::{
    crypto::AuthenticatedEncryptor,
    encryptor::{KekEncryptor, KeyEncryptor},
    repository::*,
    web::*,
    *,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use hmac::{Hmac, KeyInit as HmacKeyInit, Mac};
use sha2::Sha256;

const DAY: Duration = Duration::from_secs(86_400);

fn dir() -> PathBuf {
    std::env::temp_dir().join(format!("dp-feature-{:x}", u128::from_le_bytes(random())))
}

struct FnResolver<F>(F);

impl<F> KeyResolver for FnResolver<F>
where
    F: Fn(&KeyId) -> Result<Option<ResolvedKey>> + Send + Sync,
{
    fn resolve(&self, id: &KeyId) -> Result<Option<ResolvedKey>> {
        (self.0)(id)
    }
}

/// Extracts the key needed to resolve a token created in another provider.
fn extract_external(repo: &MemoryRepository, kek: [u8; 32]) -> (KeyId, ResolvedKey) {
    let raw = repo.load().unwrap().remove(0);
    let signed: serde_json::Value = serde_json::from_str(&raw).unwrap();
    let body: serde_json::Value = serde_json::from_str(signed["body"].as_str().unwrap()).unwrap();
    let id_text = body["id"].as_str().unwrap();
    let id = parse_key_id(id_text).unwrap();
    let algorithm: Algorithm = serde_json::from_value(body["algorithm"].clone()).unwrap();
    let created = body["created"].as_u64().unwrap();
    let activates = body["activates"].as_u64().unwrap();
    let expires = body["expires"].as_u64().unwrap();
    let aad = format!(
        "dp2|{id_text}|{created}|{activates}|{expires}|{algorithm:?}|{}",
        body["encryptor"].as_str().unwrap()
    );
    let blob = B64.decode(body["secret"].as_str().unwrap()).unwrap();
    let secret = KekEncryptor::new(kek)
        .decrypt(&blob, aad.as_bytes())
        .unwrap()
        .to_vec();
    let to_time = |secs| UNIX_EPOCH + Duration::from_secs(secs);
    (
        id,
        ResolvedKey::new(
            secret,
            algorithm,
            to_time(created),
            to_time(activates),
            to_time(expires),
        ),
    )
}

/// Creates a token in one provider and extracts the key needed to resolve it elsewhere.
fn external_token(kek: [u8; 32]) -> (Vec<u8>, KeyId, ResolvedKey) {
    let repo = Arc::new(MemoryRepository::default());
    let source = DataProtectionProvider::builder(repo.clone(), KekEncryptor::new(kek))
        .build()
        .unwrap();
    let token = source.create_protector("p").protect(b"external").unwrap();
    let (id, resolved) = extract_external(&repo, kek);
    (token, id, resolved)
}

#[test]
fn all_builtin_algorithms_roundtrip_and_fail_closed() {
    use Algorithm as A;
    use EncryptionAlgorithm as E;
    use ValidationAlgorithm as V;
    let suites = [
        (E::Aes128Gcm, V::HmacSha256, A::Aes128Gcm),
        (E::Aes192Gcm, V::HmacSha256, A::Aes192Gcm),
        (E::Aes256Gcm, V::HmacSha256, A::Aes256Gcm),
        (E::ChaCha20Poly1305, V::HmacSha512, A::ChaCha20Poly1305),
        (E::Aes128Cbc, V::HmacSha256, A::Aes128CbcHmacSha256),
        (E::Aes192Cbc, V::HmacSha256, A::Aes192CbcHmacSha256),
        (E::Aes256Cbc, V::HmacSha256, A::Aes256CbcHmacSha256),
        (E::Aes128Cbc, V::HmacSha512, A::Aes128CbcHmacSha512),
        (E::Aes192Cbc, V::HmacSha512, A::Aes192CbcHmacSha512),
        (E::Aes256Cbc, V::HmacSha512, A::Aes256CbcHmacSha512),
    ];
    for (enc, val, expected) in suites {
        let p = DataProtectionProvider::builder(
            MemoryRepository::default(),
            KekEncryptor::new([41; 32]),
        )
        .cryptographic_algorithms(enc, val)
        .build()
        .unwrap();
        let s = p.create_protector("p");
        let payload = b"payload-1234567890";
        let token = s.protect(payload).unwrap();
        assert_eq!(s.unprotect(&token).unwrap(), payload, "{expected:?}");
        assert!(p.create_protector("q").unprotect(&token).is_err());
        let info = p.key_manager().keys().unwrap();
        assert_eq!(info[0].algorithm, expected);
        assert_eq!(info[0].encryptor, "kek");

        for i in [0, 4, 20, 52, 64, 70, token.len() / 2, token.len() - 1] {
            let mut bad = token.clone();
            bad[i] ^= 1;
            assert!(s.unprotect(&bad).is_err(), "{expected:?} byte {i}");
        }
        for cut in [0, 3, 63, 64, 65, token.len() - 1] {
            assert!(
                s.unprotect(&token[..cut]).is_err(),
                "{expected:?} cut {cut}"
            );
        }

        let empty = s.protect(b"").unwrap();
        assert_eq!(s.unprotect(&empty).unwrap(), b"");
    }

    // Old serialized algorithm names and the default stay unchanged.
    assert_eq!(
        serde_json::to_string(&Algorithm::Aes256Gcm).unwrap(),
        "\"Aes256Gcm\""
    );
    assert_eq!(
        serde_json::to_string(&Algorithm::ChaCha20Poly1305).unwrap(),
        "\"ChaCha20Poly1305\""
    );
    assert_eq!(Algorithm::default(), Algorithm::Aes256Gcm);
}

struct XorHmac;

fn xor_stream(key: &[u8], nonce: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(data.len());
    let mut counter = 0u64;
    while out.len() < data.len() {
        let mut m =
            <Hmac<Sha256> as HmacKeyInit>::new_from_slice(key).map_err(|_| Error::Invalid)?;
        m.update(b"stream");
        m.update(nonce);
        m.update(&counter.to_be_bytes());
        for b in m.finalize().into_bytes() {
            if out.len() < data.len() {
                let i = out.len();
                out.push(data[i] ^ b);
            }
        }
        counter += 1;
    }
    Ok(out)
}

impl AuthenticatedEncryptor for XorHmac {
    fn kind(&self) -> &str {
        "xor-hmac"
    }
    fn seal(&self, key: &[u8], nonce: &[u8], plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        let mut body = xor_stream(key, nonce, plaintext)?;
        let mut m =
            <Hmac<Sha256> as HmacKeyInit>::new_from_slice(key).map_err(|_| Error::Invalid)?;
        m.update(aad);
        m.update(nonce);
        m.update(&body);
        body.extend_from_slice(&m.finalize().into_bytes());
        Ok(body)
    }
    fn open(&self, key: &[u8], nonce: &[u8], ciphertext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        if ciphertext.len() < 32 {
            return Err(Error::Invalid);
        }
        let (ct, tag) = ciphertext.split_at(ciphertext.len() - 32);
        let mut m =
            <Hmac<Sha256> as HmacKeyInit>::new_from_slice(key).map_err(|_| Error::Invalid)?;
        m.update(aad);
        m.update(nonce);
        m.update(ct);
        m.verify_slice(tag).map_err(|_| Error::Invalid)?;
        xor_stream(key, nonce, ct)
    }
}

struct EmptyKind;

impl AuthenticatedEncryptor for EmptyKind {
    fn kind(&self) -> &str {
        ""
    }
    fn seal(&self, _: &[u8], _: &[u8], _: &[u8], _: &[u8]) -> Result<Vec<u8>> {
        Err(Error::Invalid)
    }
    fn open(&self, _: &[u8], _: &[u8], _: &[u8], _: &[u8]) -> Result<Vec<u8>> {
        Err(Error::Invalid)
    }
}

#[test]
fn custom_payload_algorithm_and_fail_closed() {
    let repo = Arc::new(MemoryRepository::default());
    let kek = KekEncryptor::new([31; 32]);
    let p = DataProtectionProvider::builder(repo.clone(), kek)
        .custom_algorithm(XorHmac)
        .algorithm(Algorithm::Custom("xor-hmac".into()))
        .build()
        .unwrap();
    let s = p.create_protector("p");
    let payload = b"custom payload of arbitrary length";
    let token = s.protect(payload).unwrap();
    assert_eq!(s.unprotect(&token).unwrap(), payload);
    assert!(p.create_protector("other").unprotect(&token).is_err());

    let mut bad = token.clone();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    assert!(s.unprotect(&bad).is_err());
    assert!(s.unprotect(&token[..token.len() - 1]).is_err());
    assert_eq!(
        p.key_manager().keys().unwrap()[0].algorithm,
        Algorithm::Custom("xor-hmac".into())
    );

    // Restart with the custom algorithm registered: old payload still opens.
    let p2 = DataProtectionProvider::builder(repo.clone(), KekEncryptor::new([31; 32]))
        .custom_algorithm(XorHmac)
        .build()
        .unwrap();
    assert_eq!(p2.create_protector("p").unprotect(&token).unwrap(), payload);

    // Restart without it: fail closed instead of trying something else.
    let p3 = DataProtectionProvider::builder(repo.clone(), KekEncryptor::new([31; 32]))
        .build()
        .unwrap();
    assert!(p3.create_protector("p").unprotect(&token).is_err());

    let missing =
        DataProtectionProvider::builder(MemoryRepository::default(), KekEncryptor::new([31; 32]))
            .algorithm(Algorithm::Custom("missing".into()))
            .build();
    assert!(matches!(missing, Err(Error::Config(_))));

    let empty =
        DataProtectionProvider::builder(MemoryRepository::default(), KekEncryptor::new([31; 32]))
            .custom_algorithm(EmptyKind)
            .build();
    assert!(matches!(empty, Err(Error::Config(_))));
}

#[derive(Clone, Debug)]
struct SeenKey {
    id: KeyId,
    created: SystemTime,
    activates: SystemTime,
    expires: SystemTime,
    algorithm: Algorithm,
    secret: Vec<u8>,
}

#[derive(Default)]
struct RecordingSink {
    seen: Mutex<Vec<SeenKey>>,
}

impl KeyEscrowSink for RecordingSink {
    fn store(&self, key: &EscrowedKey<'_>) -> Result<()> {
        self.seen.lock().unwrap().push(SeenKey {
            id: key.id,
            created: key.created,
            activates: key.activates,
            expires: key.expires,
            algorithm: key.algorithm.clone(),
            secret: key.secret.to_vec(),
        });
        Ok(())
    }
}

struct FailingSink;

impl KeyEscrowSink for FailingSink {
    fn store(&self, _: &EscrowedKey<'_>) -> Result<()> {
        Err(Error::Storage("escrow denied".into()))
    }
}

#[test]
fn escrow_sinks_receive_raw_key_and_fail_closed() {
    let repo = Arc::new(MemoryRepository::default());
    let one = Arc::new(RecordingSink::default());
    let two = Arc::new(RecordingSink::default());
    let kek = [21u8; 32];
    let p = DataProtectionProvider::builder(repo.clone(), KekEncryptor::new(kek))
        .add_escrow_sink(one.clone())
        .add_escrow_sink(two.clone())
        .disable_automatic_key_generation()
        .build()
        .unwrap();
    let km = p.key_manager();
    let now = SystemTime::now();
    let trunc = |t: SystemTime| {
        UNIX_EPOCH + Duration::from_secs(t.duration_since(UNIX_EPOCH).unwrap().as_secs())
    };
    let activates = trunc(now + Duration::from_secs(1));
    let expires = activates + DAY * 30;
    let id = km.create_key(activates, expires).unwrap();

    let seen = one.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 1);
    assert_eq!(two.seen.lock().unwrap().len(), 1);
    assert_eq!(seen[0].id, id);
    assert!(seen[0].created <= activates);
    assert_eq!(seen[0].activates, activates);
    assert_eq!(seen[0].expires, expires);
    assert_eq!(seen[0].algorithm, Algorithm::Aes256Gcm);
    assert_eq!(seen[0].secret.len(), 32);

    // The escrowed secret is exactly the master key encrypted inside the stored record.
    let raw_records = repo.load().unwrap();
    assert_eq!(raw_records.len(), 1);
    let signed: serde_json::Value = serde_json::from_str(&raw_records[0]).unwrap();
    let body: serde_json::Value = serde_json::from_str(signed["body"].as_str().unwrap()).unwrap();
    let id_b64 = body["id"].as_str().unwrap();
    let algorithm: Algorithm = serde_json::from_value(body["algorithm"].clone()).unwrap();
    let aad = format!(
        "dp2|{id_b64}|{}|{}|{}|{:?}|{}",
        body["created"].as_u64().unwrap(),
        body["activates"].as_u64().unwrap(),
        body["expires"].as_u64().unwrap(),
        algorithm,
        body["encryptor"].as_str().unwrap()
    );
    let blob = B64.decode(body["secret"].as_str().unwrap()).unwrap();
    let decrypted = KekEncryptor::new(kek)
        .decrypt(&blob, aad.as_bytes())
        .unwrap();
    assert_eq!(&*decrypted, seen[0].secret.as_slice());

    // A failing sink prevents key creation and persistence.
    let repo = Arc::new(MemoryRepository::default());
    let p = DataProtectionProvider::builder(repo.clone(), KekEncryptor::new([22; 32]))
        .add_escrow_sink(FailingSink)
        .build()
        .unwrap();
    let s = p.create_protector("p");
    assert!(matches!(s.protect(b"v"), Err(Error::Storage(_))));
    assert!(p.key_manager().keys().unwrap().is_empty());
    assert!(repo.load().unwrap().is_empty());
    assert!(p.key_manager().create_key(now, now + DAY * 30).is_err());
    assert!(repo.load().unwrap().is_empty());
}

#[test]
fn file_escrow_sink_writes_secure_records_and_rejects_duplicates() {
    let d = dir();
    let sink = Arc::new(crate::escrow::FileEscrowSink::new(&d).unwrap());
    let provider =
        DataProtectionProvider::builder(MemoryRepository::default(), KekEncryptor::new([24; 32]))
            .add_escrow_sink(sink.clone())
            .build()
            .unwrap();
    provider.create_protector("p").protect(b"v").unwrap();
    let infos = provider.key_manager().keys().unwrap();
    assert_eq!(infos.len(), 1);
    let info = &infos[0];
    let name = format!("escrow-{}.json", info.id.to_guid_string());
    let files: Vec<String> = std::fs::read_dir(&d)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(files, vec![name.clone()]);

    let raw = std::fs::read_to_string(d.join(&name)).unwrap();
    let body: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(body["id"].as_str().unwrap(), info.id.to_guid_string());
    assert_eq!(body["created"].as_u64().unwrap(), secs(info.created));
    assert_eq!(body["activates"].as_u64().unwrap(), secs(info.activates));
    assert_eq!(body["expires"].as_u64().unwrap(), secs(info.expires));
    assert_eq!(
        serde_json::from_value::<Algorithm>(body["algorithm"].clone()).unwrap(),
        info.algorithm
    );
    let secret = B64.decode(body["secret"].as_str().unwrap()).unwrap();
    assert_eq!(secret.len(), 32);

    let duplicate = EscrowedKey {
        id: info.id,
        created: info.created,
        activates: info.activates,
        expires: info.expires,
        algorithm: &info.algorithm,
        secret: &secret,
    };
    assert!(matches!(sink.store(&duplicate), Err(Error::Storage(_))));
    assert_eq!(std::fs::read_dir(&d).unwrap().count(), 1);
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn escrow_sinks_reject_invalid_dates_and_paths() {
    use crate::escrow::{FileEscrowSink, KeyEscrowSink};

    let d = dir();
    std::fs::create_dir_all(&d).unwrap();
    let file = d.join("not-a-dir");
    std::fs::write(&file, "x").unwrap();
    assert!(FileEscrowSink::new(&file).is_err());

    #[cfg(feature = "sqlite")]
    {
        assert!(matches!(
            crate::escrow::SqliteEscrowSink::new(&d),
            Err(Error::Storage(_))
        ));
        let missing = d.join("missing").join("escrow.db");
        assert!(matches!(
            crate::escrow::SqliteEscrowSink::new(&missing),
            Err(Error::Storage(_))
        ));
    }

    let secret = [1u8; 32];
    let before_epoch = EscrowedKey {
        id: [2; 16],
        created: UNIX_EPOCH - Duration::from_secs(1),
        activates: UNIX_EPOCH,
        expires: UNIX_EPOCH + DAY,
        algorithm: &Algorithm::Aes256Gcm,
        secret: &secret,
    };
    let file_sink = FileEscrowSink::new(d.join("escrow")).unwrap();
    assert!(matches!(
        file_sink.store(&before_epoch),
        Err(Error::Config(_))
    ));
    #[cfg(feature = "sqlite")]
    {
        let sqlite_sink = crate::escrow::SqliteEscrowSink::new(d.join("escrow.db")).unwrap();
        assert!(matches!(
            sqlite_sink.store(&before_epoch),
            Err(Error::Config(_))
        ));
    }
    std::fs::remove_dir_all(d).unwrap();
}

fn secs(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH).unwrap().as_secs()
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_escrow_sink_stores_raw_keys_and_rejects_duplicates() {
    let d = dir();
    std::fs::create_dir_all(&d).unwrap();
    let path = d.join("escrow.db");
    let sink = Arc::new(crate::escrow::SqliteEscrowSink::new(&path).unwrap());
    let provider =
        DataProtectionProvider::builder(MemoryRepository::default(), KekEncryptor::new([25; 32]))
            .add_escrow_sink(sink.clone())
            .build()
            .unwrap();
    provider.create_protector("p").protect(b"v").unwrap();
    let infos = provider.key_manager().keys().unwrap();
    assert_eq!(infos.len(), 1);
    let info = &infos[0];

    let conn = rusqlite::Connection::open(&path).unwrap();
    let (id, algorithm, secret): (String, String, Vec<u8>) = conn
        .query_row("SELECT id, algorithm, secret FROM dp_escrow", [], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .unwrap();
    assert_eq!(id, info.id.to_guid_string());
    assert_eq!(algorithm, serde_json::to_string(&info.algorithm).unwrap());
    assert_eq!(secret.len(), 32);

    let duplicate = EscrowedKey {
        id: info.id,
        created: info.created,
        activates: info.activates,
        expires: info.expires,
        algorithm: &info.algorithm,
        secret: &secret,
    };
    assert!(matches!(sink.store(&duplicate), Err(Error::Storage(_))));
    let count: i64 = conn
        .query_row("SELECT COUNT(*) FROM dp_escrow", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, 1);
    drop(conn);
    drop(provider);
    drop(sink);
    std::fs::remove_dir_all(d).unwrap();
}

#[cfg(feature = "postgres")]
static POSTGRES_TEST_LOCK: Mutex<()> = Mutex::new(());

#[cfg(feature = "postgres")]
fn postgres_env(name: &str, marker: &str) -> Option<String> {
    match std::env::var(name) {
        Ok(value) => Some(value),
        Err(_) => {
            assert!(
                std::env::var_os(marker).is_none(),
                "{name} must be set when {marker} is enabled"
            );
            None
        }
    }
}

#[cfg(feature = "postgres")]
#[test]
fn postgres_invalid_configuration_is_rejected() {
    for bad in ["not a url", "postgres://user:pass@127.0.0.1:notaport/db"] {
        assert!(matches!(
            PostgresRepository::new(bad),
            Err(Error::Storage(_))
        ));
        assert!(matches!(
            crate::escrow::PostgresEscrowSink::new(bad),
            Err(Error::Storage(_))
        ));
        let connector = native_tls::TlsConnector::builder().build().unwrap();
        assert!(matches!(
            PostgresRepository::with_tls_connector(bad, connector),
            Err(Error::Storage(_))
        ));
    }
}

#[cfg(feature = "postgres")]
fn reset_postgres(url: &str) {
    let mut client = postgres::Client::connect(url, postgres::NoTls).unwrap();
    client
        .batch_execute("DROP TABLE IF EXISTS dp_keys; DROP TABLE IF EXISTS dp_escrow")
        .unwrap();
}

/// Needs a server: DP_POSTGRES_URL=postgres://postgres:postgres@127.0.0.1:5432/postgres
#[cfg(feature = "postgres")]
#[test]
fn postgres_escrow() {
    let Some(url) = postgres_env("DP_POSTGRES_URL", "DP_TEST_REQUIRE_POSTGRES") else {
        return;
    };
    let _guard = POSTGRES_TEST_LOCK
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    reset_postgres(&url);
    let sink = Arc::new(crate::escrow::PostgresEscrowSink::new(&url).unwrap());
    let provider = DataProtectionProvider::builder(
        PostgresRepository::new(&url).unwrap(),
        KekEncryptor::new([26; 32]),
    )
    .application_name("rustdp-postgres-escrow-test")
    .add_escrow_sink(sink.clone())
    .disable_automatic_key_generation()
    .build()
    .unwrap();
    let now = SystemTime::now();
    let id = provider
        .key_manager()
        .create_key(now - Duration::from_secs(60), now + DAY * 30)
        .unwrap();
    let id_text = id.to_guid_string();
    let mut client = postgres::Client::connect(&url, postgres::NoTls).unwrap();
    let row = client
        .query_one(
            "SELECT id, algorithm, secret FROM dp_escrow WHERE id = $1",
            &[&id_text],
        )
        .unwrap();
    let stored_id: String = row.get(0);
    let algorithm: String = row.get(1);
    let secret: Vec<u8> = row.get(2);
    assert_eq!(stored_id, id_text);
    assert_eq!(
        algorithm,
        serde_json::to_string(&Algorithm::Aes256Gcm).unwrap()
    );
    assert_eq!(secret.len(), 32);
    let info = provider
        .key_manager()
        .keys()
        .unwrap()
        .into_iter()
        .find(|k| k.id == id)
        .unwrap();
    let duplicate = EscrowedKey {
        id,
        created: info.created,
        activates: info.activates,
        expires: info.expires,
        algorithm: &info.algorithm,
        secret: &secret,
    };
    assert!(matches!(sink.store(&duplicate), Err(Error::Storage(_))));
    drop(client);
    drop(provider);
    drop(sink);
    reset_postgres(&url);
}

/// Needs TLS-enabled server and CA: DP_POSTGRES_TLS_URL, DP_POSTGRES_TLS_CA
#[cfg(feature = "postgres")]
#[test]
fn postgres_tls_escrow() {
    let Some(url) = postgres_env("DP_POSTGRES_TLS_URL", "DP_TEST_REQUIRE_POSTGRES_TLS") else {
        return;
    };
    let Some(ca) = postgres_env("DP_POSTGRES_TLS_CA", "DP_TEST_REQUIRE_POSTGRES_TLS") else {
        return;
    };
    let cert = native_tls::Certificate::from_pem(&std::fs::read(&ca).unwrap()).unwrap();
    let connector = native_tls::TlsConnector::builder()
        .add_root_certificate(cert)
        .build()
        .unwrap();
    let sink = crate::escrow::PostgresEscrowSink::with_tls_connector(&url, connector).unwrap();
    let id: KeyId = random();
    let now = SystemTime::now();
    let secret = [9u8; 32];
    let key = EscrowedKey {
        id,
        created: now - Duration::from_secs(60),
        activates: now - Duration::from_secs(60),
        expires: now + DAY * 30,
        algorithm: &Algorithm::Aes256Gcm,
        secret: &secret,
    };
    sink.store(&key).unwrap();
    assert!(matches!(sink.store(&key), Err(Error::Storage(_))));

    // Without the private CA the server certificate is rejected.
    let no_ca = native_tls::TlsConnector::builder().build().unwrap();
    assert!(crate::escrow::PostgresEscrowSink::with_tls_connector(&url, no_ca).is_err());
}

#[test]
fn revocation_dates_and_revoke_all_before() {
    let now = Arc::new(AtomicU64::new(1_000_000));
    let clock = now.clone();
    let repo = Arc::new(MemoryRepository::default());
    let make = |repo: Arc<MemoryRepository>, clock: Arc<AtomicU64>| {
        let mut b = DataProtectionProvider::builder(repo, KekEncryptor::new([23; 32]))
            .disable_automatic_key_generation();
        b.clock = Arc::new(move || clock.load(SeqCst));
        b.build().unwrap()
    };
    let p = make(repo.clone(), clock.clone());
    let km = p.key_manager();
    let at = |secs: u64| UNIX_EPOCH + Duration::from_secs(secs);
    let base = 1_000_000u64;

    let k1 = km.create_key(at(base), at(base + 10_000)).unwrap(); // created at base
    now.store(base + 100, SeqCst);
    let k2 = km.create_key(at(base + 100), at(base + 10_100)).unwrap(); // created at base + 100
    now.store(base + 200, SeqCst);
    let k3 = km.create_key(at(base + 200), at(base + 10_200)).unwrap(); // created at base + 200

    // Strictly before: k1 and k2 are revoked at the given date, k3 stays active.
    km.revoke_all_before(at(base + 200), "old").unwrap();
    let keys = km.keys().unwrap();
    let get = |id| keys.iter().find(|k| k.id == id).unwrap();
    assert_eq!(get(k1).status, KeyStatus::Revoked);
    assert_eq!(get(k1).revoked_at, Some(at(base + 200)));
    assert_eq!(get(k1).revocation_reason.as_deref(), Some("old"));
    assert_eq!(get(k2).status, KeyStatus::Revoked);
    assert_eq!(get(k2).revoked_at, Some(at(base + 200)));
    assert_eq!(get(k3).status, KeyStatus::Active);
    assert_eq!(get(k3).revoked_at, None);

    // Revocation dates survive restart.
    let p2 = make(repo.clone(), clock.clone());
    let keys2 = p2.key_manager().keys().unwrap();
    let get2 = |id| keys2.iter().find(|k| k.id == id).unwrap();
    assert_eq!(get2(k1).status, KeyStatus::Revoked);
    assert_eq!(get2(k1).revoked_at, Some(at(base + 200)));
    assert_eq!(get2(k3).status, KeyStatus::Active);

    now.store(base + 500, SeqCst);
    p2.key_manager().revoke_key(k3, "leak").unwrap();
    let keys3 = p2.key_manager().keys().unwrap();
    let k3_info = keys3.iter().find(|k| k.id == k3).unwrap();
    assert_eq!(k3_info.status, KeyStatus::Revoked);
    assert_eq!(k3_info.revoked_at, Some(at(base + 500)));
    assert_eq!(k3_info.revocation_reason.as_deref(), Some("leak"));

    // revoke_all still revokes keys created in the same second.
    assert!(matches!(
        p2.key_manager()
            .revoke_all_before(UNIX_EPOCH - Duration::from_secs(1), "before epoch"),
        Err(Error::Config(_))
    ));

    now.store(base + 600, SeqCst);
    let k4 = p2
        .key_manager()
        .create_key(at(base + 600), at(base + 10_600))
        .unwrap();
    p2.key_manager().revoke_all("now").unwrap();
    let keys4 = p2.key_manager().keys().unwrap();
    assert_eq!(
        keys4.iter().find(|k| k.id == k4).unwrap().status,
        KeyStatus::Revoked
    );
    assert_eq!(
        keys4.iter().find(|k| k.id == k4).unwrap().revoked_at,
        Some(at(base + 600))
    );

    // An empty revocation reason is accepted and persisted for parity with callers
    // that do not supply a reason.
    now.store(base + 700, SeqCst);
    let k5 = p2
        .key_manager()
        .create_key(at(base + 700), at(base + 10_700))
        .unwrap();
    p2.key_manager().revoke_key(k5, "").unwrap();
    let keys5 = p2.key_manager().keys().unwrap();
    let k5_info = keys5.iter().find(|k| k.id == k5).unwrap();
    assert_eq!(k5_info.status, KeyStatus::Revoked);
    assert_eq!(k5_info.revocation_reason.as_deref(), Some(""));
}

#[test]
fn key_ring_revision_and_wait_for_change() {
    let repo = Arc::new(MemoryRepository::default());
    let p = DataProtectionProvider::builder(repo.clone(), KekEncryptor::new([24; 32]))
        .build()
        .unwrap();
    let km = p.key_manager();
    let since = km.revision();
    assert_eq!(km.wait_for_change(since, Duration::from_millis(20)), since);

    let waiter = km.clone();
    let handle = thread::spawn(move || waiter.wait_for_change(since, Duration::from_secs(5)));
    thread::sleep(Duration::from_millis(50));
    let now = SystemTime::now();
    km.create_key(now, now + DAY * 30).unwrap();
    let after_create = handle.join().unwrap();
    assert!(after_create > since);

    let id = km.keys().unwrap()[0].id;
    let before_revoke = km.revision();
    km.revoke_key(id, "x").unwrap();
    assert!(km.revision() > before_revoke);

    // Another instance's change is picked up by an explicit refresh.
    let other = DataProtectionProvider::builder(repo.clone(), KekEncryptor::new([24; 32]))
        .build()
        .unwrap();
    let other_km = other.key_manager();
    let before = other_km.revision();
    let now = SystemTime::now();
    km.create_key(now, now + DAY * 30).unwrap();
    assert_eq!(other_km.revision(), before);
    other_km.refresh().unwrap();
    assert!(other_km.revision() > before);
}

#[test]
fn cookie_options_attributes_and_injection_validation() {
    let p = DataProtectionProvider::ephemeral().unwrap();
    let opts = CookieOptions {
        path: "/app".into(),
        domain: Some("example.com".into()),
        secure: false,
        http_only: false,
        same_site: SameSite::Strict,
        max_age: Some(Duration::from_secs(120)),
    };
    let c = ProtectedCookie::with_options(&p, "prefs", opts).unwrap();
    let set = c.set_cookie("dark", DAY).unwrap();
    assert_eq!(set.len(), 1);
    assert!(set[0].starts_with("prefs="));
    assert!(
        set[0].ends_with("; Max-Age=120; Path=/app; SameSite=Strict; Domain=example.com"),
        "{}",
        set[0]
    );
    assert!(!set[0].contains("HttpOnly"));
    assert!(!set[0].contains("Secure"));
    assert_eq!(
        c.delete_cookie(set[0].split(';').next().unwrap()),
        vec!["prefs=; Max-Age=0; Path=/app; SameSite=Strict; Domain=example.com".to_string()]
    );

    let c2 = ProtectedCookie::with_options(
        &p,
        "s",
        CookieOptions {
            same_site: SameSite::None,
            ..Default::default()
        },
    )
    .unwrap();
    let set2 = c2.set_cookie("v", Duration::from_secs(5)).unwrap();
    assert!(set2[0].ends_with("; Max-Age=5; Path=/; HttpOnly; Secure; SameSite=None"));

    let value = "x".repeat(10_000);
    let large = c.set_cookie(&value, DAY).unwrap();
    assert!(large.len() > 2);
    for line in &large {
        assert!(line.ends_with("; Max-Age=120; Path=/app; SameSite=Strict; Domain=example.com"));
    }
    let header: String = large
        .iter()
        .map(|l| l.split(';').next().unwrap())
        .collect::<Vec<_>>()
        .join("; ");
    assert_eq!(c.read(&header).unwrap(), Some(value));
    let deleted = c.delete_cookie(&header);
    assert_eq!(deleted.len(), large.len());
    for line in &deleted {
        assert!(line.ends_with("=; Max-Age=0; Path=/app; SameSite=Strict; Domain=example.com"));
    }

    for bad_path in ["", "relative", "/a;b", "/a,b", "/a\r\nX: y", "/a b"] {
        let opts = CookieOptions {
            path: bad_path.into(),
            ..Default::default()
        };
        assert!(
            matches!(
                ProtectedCookie::with_options(&p, "c", opts),
                Err(Error::Config(_))
            ),
            "path {bad_path:?}"
        );
    }
    for bad_domain in [
        "",
        "bad;domain",
        "exa mple.com",
        "evil.com\r\nX: y",
        "example/com",
        "-",
        ".",
    ] {
        let opts = CookieOptions {
            domain: Some(bad_domain.into()),
            ..Default::default()
        };
        assert!(
            matches!(
                ProtectedCookie::with_options(&p, "c", opts),
                Err(Error::Config(_))
            ),
            "domain {bad_domain:?}"
        );
    }
    for good_domain in [".example.com", "sub-1.example.com"] {
        let opts = CookieOptions {
            domain: Some(good_domain.into()),
            ..Default::default()
        };
        assert!(
            ProtectedCookie::with_options(&p, "c", opts).is_ok(),
            "domain {good_domain:?}"
        );
    }
}

#[cfg(feature = "certificate")]
#[test]
fn certificate_pkcs12_and_file_helpers() {
    use crate::encryptor::CertificateEncryptor;

    let pfx = include_bytes!("../tests/test-cert.pfx");
    let enc = CertificateEncryptor::from_pkcs12(pfx, "test").unwrap();
    let blob = enc.encrypt(&[9; 32], b"meta").unwrap();
    assert_eq!(*enc.decrypt(&blob, b"meta").unwrap(), vec![9; 32]);
    assert!(enc.decrypt(&blob, b"other").is_err());
    assert!(CertificateEncryptor::from_pkcs12(pfx, "wrong").is_err());
    assert!(CertificateEncryptor::from_pkcs12(b"garbage", "test").is_err());

    let d = dir();
    std::fs::create_dir_all(&d).unwrap();
    let pfx_path = d.join("test.pfx");
    std::fs::write(&pfx_path, pfx).unwrap();
    let from_file = CertificateEncryptor::from_pkcs12_file(&pfx_path, "test").unwrap();
    let blob = from_file.encrypt(&[8; 32], b"meta").unwrap();
    assert_eq!(*from_file.decrypt(&blob, b"meta").unwrap(), vec![8; 32]);

    let from_pem_files =
        CertificateEncryptor::from_pem_file("tests/test-cert.pem", "tests/test-key.pem").unwrap();
    let blob = from_pem_files.encrypt(&[7; 32], b"meta").unwrap();
    assert_eq!(
        *from_pem_files.decrypt(&blob, b"meta").unwrap(),
        vec![7; 32]
    );

    let repo = Arc::new(MemoryRepository::default());
    let make = || {
        DataProtectionProvider::builder(
            repo.clone(),
            CertificateEncryptor::from_pkcs12(pfx, "test").unwrap(),
        )
        .build()
        .unwrap()
        .create_protector("p")
    };
    let token = make().protect(b"pfx").unwrap();
    assert_eq!(make().unprotect(&token).unwrap(), b"pfx");
    std::fs::remove_dir_all(d).unwrap();
}

#[cfg(all(windows, feature = "dpapi-ng"))]
#[test]
fn dpapi_ng_protect_unprotect() {
    use crate::encryptor::{DpapiNgEncryptor, KeyEncryptor};

    for descriptor in ["LOCAL=user", "LOCAL=machine"] {
        let e = DpapiNgEncryptor::new(descriptor);
        let blob = e.encrypt(&[9; 32], b"meta").unwrap();
        assert!(!blob.windows(32).any(|w| w == [9; 32]));
        assert_eq!(*e.decrypt(&blob, b"meta").unwrap(), vec![9; 32]);
        assert!(e.decrypt(&blob, b"other").is_err());
        let mut bad = blob.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        assert!(e.decrypt(&bad, b"meta").is_err());

        let d = dir();
        let make = || {
            DataProtectionProvider::builder(
                FileRepository::new(&d).unwrap(),
                DpapiNgEncryptor::new(descriptor),
            )
            .integrity_key([6; 32])
            .build()
            .unwrap()
            .create_protector("p")
        };
        let token = make().protect(b"v").unwrap();
        assert_eq!(make().unprotect(&token).unwrap(), b"v");
        std::fs::remove_dir_all(d).unwrap();
    }
    assert!(
        DpapiNgEncryptor::new("NOT A VALID DESCRIPTOR ???")
            .encrypt(&[1; 32], b"meta")
            .is_err()
    );
}

#[cfg(windows)]
#[test]
fn file_repository_restricts_windows_acl() {
    use windows_sys::Win32::{
        Foundation::LocalFree,
        Security::{
            ACCESS_ALLOWED_ACE, ACL, ACL_SIZE_INFORMATION, AclSizeInformation,
            Authorization::{ConvertSidToStringSidW, GetNamedSecurityInfoW, SE_FILE_OBJECT},
            DACL_SECURITY_INFORMATION, GetAce, GetAclInformation, GetSecurityDescriptorControl,
            PSECURITY_DESCRIPTOR, PSID, SE_DACL_PROTECTED,
        },
    };

    fn inspect(path: &std::path::Path) -> (usize, bool, Vec<String>) {
        use std::os::windows::ffi::OsStrExt;
        let w: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        // SAFETY: path is null terminated; all buffers outlive the APIs; the
        // security descriptor and SID strings are freed once.
        unsafe {
            let mut dacl: *mut ACL = std::ptr::null_mut();
            let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
            let err = GetNamedSecurityInfoW(
                w.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut dacl,
                std::ptr::null_mut(),
                &mut sd,
            );
            assert_eq!(err, 0);
            assert!(!dacl.is_null());
            let mut control: u16 = 0;
            let mut revision: u32 = 0;
            assert_ne!(
                GetSecurityDescriptorControl(sd, &mut control, &mut revision),
                0
            );
            let protected = control & SE_DACL_PROTECTED != 0;
            let mut info: ACL_SIZE_INFORMATION = std::mem::zeroed();
            assert_ne!(
                GetAclInformation(
                    dacl,
                    (&mut info as *mut ACL_SIZE_INFORMATION).cast(),
                    std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
                    AclSizeInformation,
                ),
                0
            );
            let mut sids = Vec::new();
            for i in 0..info.AceCount {
                let mut ace_ptr: *mut core::ffi::c_void = std::ptr::null_mut();
                assert_ne!(GetAce(dacl, i, &mut ace_ptr), 0);
                let ace = &*(ace_ptr as *const ACCESS_ALLOWED_ACE);
                if ace.Header.AceType == 0 {
                    let sid: PSID = std::ptr::addr_of!(ace.SidStart).cast_mut().cast();
                    let mut sid_w: windows_sys::core::PWSTR = std::ptr::null_mut();
                    assert_ne!(ConvertSidToStringSidW(sid, &mut sid_w), 0);
                    let mut n = 0usize;
                    while *sid_w.add(n) != 0 {
                        n += 1;
                    }
                    let s = String::from_utf16_lossy(std::slice::from_raw_parts(sid_w, n));
                    LocalFree(sid_w.cast());
                    sids.push(s);
                }
            }
            LocalFree(sd.cast());
            (info.AceCount as usize, protected, sids)
        }
    }

    let expected_sid = crate::repository::current_user_sid().unwrap();
    let d = dir();
    std::fs::create_dir_all(&d).unwrap();
    // A record left by an older version with inherited permissions must be hardened too.
    std::fs::write(d.join("old.json"), "record").unwrap();
    let repo = FileRepository::new(&d).unwrap();
    repo.store("key-1", "record").unwrap();

    for path in [d.clone(), d.join("old.json"), d.join("key-1.json")] {
        let (count, protected, sids) = inspect(&path);
        assert_eq!(count, 1, "{}", path.display());
        assert!(protected, "{}", path.display());
        assert_eq!(sids, vec![expected_sid.clone()], "{}", path.display());
    }
    std::fs::remove_dir_all(d).unwrap();

    // Escrow directory and records (including pre-existing files) get the same ACL.
    let escrow_dir = dir();
    std::fs::create_dir_all(&escrow_dir).unwrap();
    std::fs::write(escrow_dir.join("old.json"), "record").unwrap();
    let sink = crate::escrow::FileEscrowSink::new(&escrow_dir).unwrap();
    let id: KeyId = random();
    let now = SystemTime::now();
    let secret = [3u8; 32];
    let key = EscrowedKey {
        id,
        created: now - Duration::from_secs(60),
        activates: now - Duration::from_secs(60),
        expires: now + DAY * 30,
        algorithm: &Algorithm::Aes256Gcm,
        secret: &secret,
    };
    sink.store(&key).unwrap();
    let escrow_file = escrow_dir.join(format!("escrow-{}.json", id.to_guid_string()));
    for path in [escrow_dir.clone(), escrow_dir.join("old.json"), escrow_file] {
        let (count, protected, sids) = inspect(&path);
        assert_eq!(count, 1, "{}", path.display());
        assert!(protected, "{}", path.display());
        assert_eq!(sids, vec![expected_sid.clone()], "{}", path.display());
    }
    std::fs::remove_dir_all(escrow_dir).unwrap();
}

#[test]
fn key_id_guid_format_matches_dotnet_byte_order() {
    let id = parse_key_id("00112233-4455-6677-8899-aabbccddeeff").unwrap();
    assert_eq!(
        id,
        [
            0x33, 0x22, 0x11, 0x00, 0x55, 0x44, 0x77, 0x66, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff
        ]
    );
    assert_eq!(id.to_guid_string(), "00112233-4455-6677-8899-aabbccddeeff");
    assert_eq!(format_key_id(&id), "00112233-4455-6677-8899-aabbccddeeff");
    for text in [
        "00112233445566778899aabbccddeeff",
        "{00112233-4455-6677-8899-AABBCCDDEEFF}",
        "(00112233-4455-6677-8899-aabbccddeeff)",
        " 00112233-4455-6677-8899-aabbccddeeff ",
    ] {
        assert_eq!(parse_key_id(text).unwrap(), id, "{text}");
    }
    for bad in [
        "",
        "short",
        "00112233-4455-6677-8899-aabbccddeefg",
        "{00112233445566778899aabbccddeeff}",
        "00112233-4455-6677-8899-aabbccddeeff0",
        "00112233_4455-6677-8899-aabbccddeeff",
    ] {
        assert!(parse_key_id(bad).is_err(), "{bad}");
    }
}

#[test]
fn new_key_ids_are_uuid_v4_and_persisted_as_guid() {
    let repo = Arc::new(MemoryRepository::default());
    let kek = [42u8; 32];
    let p = DataProtectionProvider::builder(repo.clone(), KekEncryptor::new(kek))
        .build()
        .unwrap();
    let token = p.create_protector("p").protect(b"v").unwrap();

    let id = p.key_manager().keys().unwrap()[0].id;
    let guid = id.to_guid_string();
    assert_eq!(parse_key_id(&guid).unwrap(), id);
    let bytes = guid.as_bytes();
    assert_eq!(bytes[8], b'-');
    assert_eq!(bytes[13], b'-');
    assert_eq!(bytes[18], b'-');
    assert_eq!(bytes[23], b'-');
    assert_eq!(bytes[14], b'4', "{guid}");
    assert!(matches!(bytes[19], b'8' | b'9' | b'a' | b'b'), "{guid}");

    let raw_records = repo.load().unwrap();
    assert_eq!(raw_records.len(), 1);
    let signed: serde_json::Value = serde_json::from_str(&raw_records[0]).unwrap();
    let body: serde_json::Value = serde_json::from_str(signed["body"].as_str().unwrap()).unwrap();
    assert_eq!(body["id"].as_str().unwrap(), guid);

    let again = DataProtectionProvider::builder(repo.clone(), KekEncryptor::new(kek))
        .build()
        .unwrap();
    assert_eq!(again.create_protector("p").unprotect(&token).unwrap(), b"v");
}

#[test]
fn legacy_base64_key_and_revocation_still_work() {
    let kek = [55u8; 32];
    let encryptor = KekEncryptor::new(kek);
    let legacy_hex = "00112233-4455-6677-8899-aabbccddeeff";
    let id = parse_key_id(legacy_hex).unwrap();
    let legacy_id = B64.encode(id);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let (created, activates, expires) = (now - 100, now - 100, now + DAY.as_secs() * 30);
    let algorithm = Algorithm::Aes256Gcm;
    let aad = format!("dp2|{legacy_id}|{created}|{activates}|{expires}|{algorithm:?}|kek");
    let master = [66u8; 32];
    let secret = B64.encode(encryptor.encrypt(&master, aad.as_bytes()).unwrap());
    let body = serde_json::to_string(&serde_json::json!({
        "type": "key",
        "id": legacy_id,
        "created": created,
        "activates": activates,
        "expires": expires,
        "algorithm": algorithm,
        "encryptor": "kek",
        "secret": secret,
    }))
    .unwrap();
    let integrity = encryptor.integrity_key().unwrap();
    let mut mac = Hmac::<Sha256>::new_from_slice(&*integrity).unwrap();
    mac.update(body.as_bytes());
    let record = serde_json::to_string(&serde_json::json!({
        "body": body,
        "mac": B64.encode(mac.finalize().into_bytes()),
    }))
    .unwrap();

    let repo = Arc::new(MemoryRepository::default());
    repo.store(&format!("key-{legacy_id}"), &record).unwrap();
    let p = DataProtectionProvider::builder(repo.clone(), KekEncryptor::new(kek))
        .build()
        .unwrap();
    let token = p.create_protector("legacy").protect(b"old").unwrap();
    let infos = p.key_manager().keys().unwrap();
    assert_eq!(infos.len(), 1);
    assert_eq!(infos[0].id, id);
    assert_eq!(infos[0].id.to_guid_string(), legacy_hex);

    p.key_manager().revoke_key(id, "test").unwrap();
    let records = repo.load().unwrap();
    assert!(
        records
            .iter()
            .any(|r| r.contains("revocation") && r.contains(legacy_hex))
    );
    let again = DataProtectionProvider::builder(repo.clone(), KekEncryptor::new(kek))
        .build()
        .unwrap();
    assert!(matches!(
        again.create_protector("legacy").unprotect(&token),
        Err(Error::Revoked)
    ));
}

#[test]
fn key_resolver_resolves_external_keys_without_caching() {
    let (token, id, resolved) = external_token([71; 32]);
    let calls = Arc::new(AtomicU64::new(0));
    let calls_seen = calls.clone();
    let resolver = Arc::new(FnResolver(move |requested: &KeyId| {
        calls_seen.fetch_add(1, SeqCst);
        if *requested != id {
            return Ok(None);
        }
        Ok(Some(ResolvedKey {
            created: resolved.created,
            activates: resolved.activates,
            expires: resolved.expires,
            algorithm: resolved.algorithm.clone(),
            secret: resolved.secret.clone(),
            revoked: resolved.revoked,
        }))
    }));
    let provider =
        DataProtectionProvider::builder(MemoryRepository::default(), KekEncryptor::new([72; 32]))
            .key_resolver(resolver)
            .build()
            .unwrap();
    let protector = provider.create_protector("p");
    assert_eq!(protector.unprotect(&token).unwrap(), b"external");
    assert_eq!(calls.load(SeqCst), 1);
    assert_eq!(protector.unprotect(&token).unwrap(), b"external");
    assert_eq!(calls.load(SeqCst), 2);

    let local = protector.protect(b"local").unwrap();
    assert_eq!(protector.unprotect(&local).unwrap(), b"local");
    assert_eq!(
        calls.load(SeqCst),
        2,
        "local keys must not call the resolver"
    );
}

#[test]
fn key_resolver_missing_error_revoked_and_invalid_keys() {
    let (token, id, resolved) = external_token([73; 32]);
    let make = |resolver: Box<dyn KeyResolver>| {
        DataProtectionProvider::builder(MemoryRepository::default(), KekEncryptor::new([74; 32]))
            .key_resolver(resolver)
            .build()
            .unwrap()
            .create_protector("p")
    };
    let clone_key = |revoked: bool| ResolvedKey {
        created: resolved.created,
        activates: resolved.activates,
        expires: resolved.expires,
        algorithm: resolved.algorithm.clone(),
        secret: resolved.secret.clone(),
        revoked,
    };

    let missing = make(Box::new(FnResolver(|_: &KeyId| Ok(None))));
    assert!(matches!(missing.unprotect(&token), Err(Error::Invalid)));

    let failing = make(Box::new(FnResolver(|_: &KeyId| {
        Err(Error::Resolver("external store unavailable".into()))
    })));
    assert!(matches!(
        failing.unprotect(&token),
        Err(Error::Resolver(message)) if message == "external store unavailable"
    ));

    let revoked_key = clone_key(true);
    let revoked = make(Box::new(FnResolver(move |requested: &KeyId| {
        Ok((*requested == id).then(|| ResolvedKey {
            created: revoked_key.created,
            activates: revoked_key.activates,
            expires: revoked_key.expires,
            algorithm: revoked_key.algorithm.clone(),
            secret: revoked_key.secret.clone(),
            revoked: true,
        }))
    })));
    assert!(matches!(revoked.unprotect(&token), Err(Error::Revoked)));
    assert!(matches!(
        revoked.dangerous_unprotect(&token, false),
        Err(Error::Revoked)
    ));
    let unprotected = revoked.dangerous_unprotect(&token, true).unwrap();
    assert_eq!(unprotected.data, b"external");
    assert!(unprotected.was_revoked);
    assert!(unprotected.requires_migration);

    let created = resolved.created;
    let activates = resolved.activates;
    let expires = resolved.expires;
    let empty_secret = make(Box::new(FnResolver(move |_: &KeyId| {
        Ok(Some(ResolvedKey::new(
            Vec::new(),
            Algorithm::Aes256Gcm,
            created,
            activates,
            expires,
        )))
    })));
    assert!(matches!(
        empty_secret.unprotect(&token),
        Err(Error::Resolver(_))
    ));

    let bad_dates = make(Box::new(FnResolver(move |_: &KeyId| {
        Ok(Some(ResolvedKey::new(
            vec![1; 32],
            Algorithm::Aes256Gcm,
            created,
            activates,
            activates,
        )))
    })));
    assert!(matches!(
        bad_dates.unprotect(&token),
        Err(Error::Resolver(_))
    ));

    let before_epoch = UNIX_EPOCH - Duration::from_secs(1);
    let bad_created = make(Box::new(FnResolver(move |_: &KeyId| {
        Ok(Some(ResolvedKey::new(
            vec![1; 32],
            Algorithm::Aes256Gcm,
            before_epoch,
            activates,
            expires,
        )))
    })));
    assert!(matches!(
        bad_created.unprotect(&token),
        Err(Error::Resolver(_))
    ));
}

#[test]
fn key_resolver_custom_algorithm_and_validity_windows() {
    let repo = Arc::new(MemoryRepository::default());
    let kek = [75u8; 32];
    let source = DataProtectionProvider::builder(repo.clone(), KekEncryptor::new(kek))
        .custom_algorithm(XorHmac)
        .algorithm(Algorithm::Custom("xor-hmac".into()))
        .build()
        .unwrap();
    let token = source
        .create_protector("p")
        .protect(b"custom-external")
        .unwrap();
    let (id, resolved) = extract_external(&repo, kek);
    assert_eq!(resolved.algorithm, Algorithm::Custom("xor-hmac".into()));

    let make = |with_custom: bool| {
        let created = resolved.created;
        let activates = resolved.activates;
        let expires = resolved.expires;
        let algorithm = resolved.algorithm.clone();
        let secret = resolved.secret.clone();
        let resolver = FnResolver(move |requested: &KeyId| {
            Ok((*requested == id).then(|| ResolvedKey {
                created,
                activates,
                expires,
                algorithm: algorithm.clone(),
                secret: secret.clone(),
                revoked: false,
            }))
        });
        let mut builder = DataProtectionProvider::builder(
            MemoryRepository::default(),
            KekEncryptor::new([76; 32]),
        )
        .key_resolver(resolver);
        if with_custom {
            builder = builder.custom_algorithm(XorHmac);
        }
        builder.build().unwrap().create_protector("p")
    };
    assert_eq!(make(true).unprotect(&token).unwrap(), b"custom-external");
    assert!(make(false).unprotect(&token).is_err());

    // Decryption only needs the key material; expired or not-yet-activated
    // resolved keys still decrypt existing payloads (same as local keys).
    let (token, id, resolved) = external_token([77u8; 32]);
    let now = SystemTime::now();
    for (created, activates, expires) in [
        (now - DAY * 3, now - DAY * 2, now - DAY),
        (now, now + DAY, now + DAY * 2),
    ] {
        let algorithm = resolved.algorithm.clone();
        let secret = resolved.secret.clone();
        let resolver = FnResolver(move |requested: &KeyId| {
            if *requested != id {
                return Ok(None);
            }
            Ok(Some(ResolvedKey {
                created,
                activates,
                expires,
                algorithm: algorithm.clone(),
                secret: secret.clone(),
                revoked: false,
            }))
        });
        let provider = DataProtectionProvider::builder(
            MemoryRepository::default(),
            KekEncryptor::new([78; 32]),
        )
        .key_resolver(resolver)
        .build()
        .unwrap()
        .create_protector("p");
        assert_eq!(provider.unprotect(&token).unwrap(), b"external");
    }
}

/// Needs a server: DP_POSTGRES_URL=postgres://postgres:postgres@127.0.0.1:5432/postgres
#[cfg(feature = "postgres")]
#[test]
fn postgres() {
    let Some(url) = postgres_env("DP_POSTGRES_URL", "DP_TEST_REQUIRE_POSTGRES") else {
        return;
    };
    let _guard = POSTGRES_TEST_LOCK
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    reset_postgres(&url);
    let make = || {
        DataProtectionProvider::builder(
            PostgresRepository::new(&url).unwrap(),
            KekEncryptor::new([12; 32]),
        )
        .application_name("rustdp-postgres-test")
        .build()
        .unwrap()
        .create_protector("p")
    };
    let token = make().protect(b"v").unwrap();
    assert_eq!(make().unprotect(&token).unwrap(), b"v");
    reset_postgres(&url);
}

/// Needs a TLS-enabled server and its CA certificate:
/// `DP_POSTGRES_TLS_URL=postgres://postgres:postgres@localhost:5433/postgres?sslmode=require`
/// `DP_POSTGRES_TLS_CA=/path/to/server.crt`
#[cfg(feature = "postgres")]
#[test]
fn postgres_tls() {
    let Some(url) = postgres_env("DP_POSTGRES_TLS_URL", "DP_TEST_REQUIRE_POSTGRES_TLS") else {
        return;
    };
    let Some(ca) = postgres_env("DP_POSTGRES_TLS_CA", "DP_TEST_REQUIRE_POSTGRES_TLS") else {
        return;
    };
    let make = || {
        let cert = native_tls::Certificate::from_pem(&std::fs::read(&ca).unwrap()).unwrap();
        let connector = native_tls::TlsConnector::builder()
            .add_root_certificate(cert)
            .build()
            .unwrap();
        DataProtectionProvider::builder(
            PostgresRepository::with_tls_connector(&url, connector).unwrap(),
            KekEncryptor::new([13; 32]),
        )
        .application_name("rustdp-postgres-tls-test")
        .build()
        .unwrap()
        .create_protector("p")
    };
    let token = make().protect(b"v").unwrap();
    assert_eq!(make().unprotect(&token).unwrap(), b"v");

    // The default trust store must reject the test CA's self-signed server.
    assert!(PostgresRepository::new(&url).is_err());
    let no_ca = native_tls::TlsConnector::builder().build().unwrap();
    assert!(PostgresRepository::with_tls_connector(&url, no_ca).is_err());
}
