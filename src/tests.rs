use std::{
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use zeroize::Zeroizing;

use crate::{
    encryptor::{KekEncryptor, KeyEncryptor},
    repository::*,
    web::*,
    *,
};

const DAY: Duration = Duration::from_secs(86_400);

fn dir() -> PathBuf {
    std::env::temp_dir().join(format!("dp-{:x}", u128::from_le_bytes(random())))
}

fn builder(d: &PathBuf, kek: u8) -> DataProtectionBuilder {
    DataProtectionProvider::builder(
        FileRepository::new(d).unwrap(),
        KekEncryptor::new([kek; 32]),
    )
    .miss_refresh_interval(Duration::ZERO)
}

#[test]
fn roundtrip_isolation_tamper_restart() {
    let d = dir();
    let p = DataProtectionProvider::new(&d, [7; 32]).unwrap();
    let a = p.create_protector("cookies");
    let token = a.protect_str("merhaba").unwrap();
    assert_eq!(a.unprotect_str(&token).unwrap(), "merhaba");
    assert!(p.create_protector("reset").unprotect_str(&token).is_err());
    assert!(a.create_protector("sub").unprotect_str(&token).is_err());

    let raw = a.protect(b"x").unwrap();
    for i in 0..raw.len() {
        let mut bad = raw.clone();
        bad[i] ^= 1;
        assert!(a.unprotect(&bad).is_err(), "byte {i}");
        assert!(a.unprotect(&raw[..i]).is_err());
    }

    let again = DataProtectionProvider::new(&d, [7; 32]).unwrap();
    assert_eq!(
        again
            .create_protector("cookies")
            .unprotect_str(&token)
            .unwrap(),
        "merhaba"
    );
    let other = builder(&d, 7).application_name("other").build().unwrap();
    assert!(
        other
            .create_protector("cookies")
            .unprotect_str(&token)
            .is_err()
    );
    assert!(DataProtectionProvider::new(&d, [8; 32]).is_err());
    // KEK rotation: new KEK first, old one still reads
    let rotated = builder(&d, 8)
        .add_decryptor(KekEncryptor::new([7; 32]))
        .build()
        .unwrap();
    assert_eq!(
        rotated
            .create_protector("cookies")
            .unprotect_str(&token)
            .unwrap(),
        "merhaba"
    );
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn time_limited() {
    let p = DataProtectionProvider::ephemeral().unwrap();
    let plain = p.create_protector("t");
    let t = plain.to_time_limited();
    let ok = t.protect_str("v", Duration::from_secs(60)).unwrap();
    assert_eq!(t.unprotect_str(&ok).unwrap(), "v");
    let old = t.protect(b"v", Duration::ZERO).unwrap();
    assert!(matches!(t.unprotect(&old), Err(Error::Expired)));
    assert!(plain.unprotect(&old).is_err());
    assert!(
        plain
            .create_protector("time-limited")
            .unprotect(&old)
            .is_err()
    );
    let until = t.protect_until(b"v", SystemTime::now() + DAY).unwrap();
    assert!(t.unprotect_with_expiry(&until).unwrap().1 > SystemTime::now());
}

#[test]
fn revocation() {
    let d = dir();
    let a = builder(&d, 1).build().unwrap();
    let b = builder(&d, 1).build().unwrap();
    let token = a.create_protector("p").protect(b"v").unwrap();
    assert_eq!(b.create_protector("p").unprotect(&token).unwrap(), b"v");
    a.key_manager().revoke_all("leak").unwrap();
    let pa = a.create_protector("p");
    assert!(matches!(pa.unprotect(&token), Err(Error::Revoked)));
    assert!(matches!(
        pa.dangerous_unprotect(&token, false),
        Err(Error::Revoked)
    ));
    let u = pa.dangerous_unprotect(&token, true).unwrap();
    assert!(u.was_revoked && u.requires_migration);
    b.key_manager().refresh().unwrap();
    assert!(matches!(
        b.create_protector("p").unprotect(&token),
        Err(Error::Revoked)
    ));
    let fresh = pa.protect(b"v").unwrap();
    assert!(
        !pa.dangerous_unprotect(&fresh, false)
            .unwrap()
            .requires_migration
    );
    assert_eq!(a.key_manager().keys().unwrap().len(), 2);
    assert!(matches!(
        a.key_manager().revoke_key([0; 16], "x"),
        Err(Error::UnknownKey)
    ));
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn rotation_with_fake_clock() {
    let now = Arc::new(AtomicU64::new(1_000_000));
    let clock = now.clone();
    let mut b =
        DataProtectionProvider::builder(MemoryRepository::default(), KekEncryptor::new([2; 32]))
            .key_lifetime(DAY * 10);
    b.clock = Arc::new(move || clock.load(Ordering::SeqCst));
    let p = b.build().unwrap();
    let s = p.create_protector("p");
    let first = s.protect(b"v").unwrap();

    now.fetch_add(86_400 * 9, Ordering::SeqCst); // inside the propagation window
    let second = s.protect(b"v").unwrap();
    assert_eq!(first[4..20], second[4..20]);
    let keys = p.key_manager().keys().unwrap();
    assert_eq!(keys.len(), 2);
    assert!(keys.iter().any(|k| k.status == KeyStatus::Pending));
    s.protect(b"v").unwrap();
    assert_eq!(p.key_manager().keys().unwrap().len(), 2);

    now.fetch_add(86_400 * 2, Ordering::SeqCst);
    let third = s.protect(b"v").unwrap();
    assert_ne!(first[4..20], third[4..20]);
    let old = s.dangerous_unprotect(&first, false).unwrap();
    assert!(old.requires_migration && !old.was_revoked);
}

#[test]
fn options() {
    let repo = MemoryRepository::default();
    let p = DataProtectionProvider::builder(repo, KekEncryptor::new([3; 32]))
        .disable_automatic_key_generation()
        .algorithm(Algorithm::ChaCha20Poly1305)
        .build()
        .unwrap();
    let s = p.create_protector("p");
    assert!(matches!(s.protect(b"v"), Err(Error::NoKey)));
    let now = SystemTime::now();
    p.key_manager().create_key(now, now + DAY * 30).unwrap();
    assert_eq!(s.unprotect(&s.protect(b"v").unwrap()).unwrap(), b"v");
    let short =
        DataProtectionProvider::builder(MemoryRepository::default(), KekEncryptor::new([3; 32]))
            .key_lifetime(DAY);
    assert!(short.build().is_err());
}

#[test]
fn cookies_and_antiforgery() {
    let p = DataProtectionProvider::ephemeral().unwrap();
    let c = ProtectedCookie::new(&p, "session").unwrap();
    for value in ["short".to_string(), "x".repeat(10_000)] {
        let set = c.set_cookie(&value, DAY).unwrap();
        assert!(set.iter().all(|l| l.len() <= 4096));
        let header: Vec<&str> = set.iter().map(|l| l.split(';').next().unwrap()).collect();
        let header = header.join("; ");
        assert_eq!(c.read(&header).unwrap(), Some(value));
        assert_eq!(c.delete_cookie(&header).len(), set.len());
    }
    assert_eq!(c.read("other=1").unwrap(), None);
    assert!(c.read("session=chunks-9999").is_err());

    let af = Antiforgery::new(&p);
    let t = af.issue(Some("ali"), DAY).unwrap();
    let t2 = af.issue(Some("ali"), DAY).unwrap();
    af.validate(&t.cookie, &t.request, Some("ali")).unwrap();
    assert!(af.validate(&t.cookie, &t.request, Some("veli")).is_err());
    assert!(af.validate(&t.cookie, &t.request, None).is_err());
    assert!(af.validate(&t.cookie, &t2.request, Some("ali")).is_err());
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite() {
    let path = dir();
    let make = || {
        DataProtectionProvider::builder(
            SqliteRepository::open(&path).unwrap(),
            KekEncryptor::new([4; 32]),
        )
        .build()
        .unwrap()
        .create_protector("p")
    };
    let token = make().protect(b"v").unwrap();
    assert_eq!(make().unprotect(&token).unwrap(), b"v");
    std::fs::remove_file(path).unwrap();
}

#[cfg(feature = "certificate")]
#[test]
fn certificate() {
    use crate::encryptor::CertificateEncryptor;
    let (cert, key) = (
        include_str!("../tests/test-cert.pem"),
        include_str!("../tests/test-key.pem"),
    );
    let d = dir();
    let make = || {
        DataProtectionProvider::builder(
            FileRepository::new(&d).unwrap(),
            CertificateEncryptor::from_pem(cert, key).unwrap(),
        )
        .build()
        .unwrap()
        .create_protector("p")
    };
    let token = make().protect(b"v").unwrap();
    assert_eq!(make().unprotect(&token).unwrap(), b"v");
    std::fs::remove_dir_all(d).unwrap();
}

/// Encryptor with no secret of its own, so only builder-provided integrity keys apply.
struct NoIntegrity;

impl KeyEncryptor for NoIntegrity {
    fn kind(&self) -> &str {
        "no-integrity"
    }
    fn encrypt(&self, key: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        Ok(key
            .iter()
            .zip(aad.iter().cycle())
            .map(|(k, a)| k ^ a)
            .collect())
    }
    fn decrypt(&self, blob: &[u8], aad: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        if blob.len() != 32 {
            return Err(Error::Invalid);
        }
        Ok(Zeroizing::new(
            blob.iter()
                .zip(aad.iter().cycle())
                .map(|(k, a)| k ^ a)
                .collect(),
        ))
    }
}

#[test]
fn integrity_key_rotation_signs_with_first_and_verifies_with_all() {
    let repo = Arc::new(MemoryRepository::default());
    let old = DataProtectionProvider::builder(repo.clone(), NoIntegrity)
        .integrity_key([7; 32])
        .build()
        .unwrap();
    let token = old.create_protector("p").protect(b"v").unwrap();
    let before = repo.load().unwrap();

    let rotated = DataProtectionProvider::builder(repo.clone(), NoIntegrity)
        .integrity_key([8; 32])
        .integrity_key([7; 32])
        .build()
        .unwrap();
    assert_eq!(
        rotated.create_protector("p").unprotect(&token).unwrap(),
        b"v"
    );

    let now = SystemTime::now();
    rotated
        .key_manager()
        .create_key(now, now + DAY * 30)
        .unwrap();
    let created: Vec<String> = repo
        .load()
        .unwrap()
        .into_iter()
        .filter(|r| !before.contains(r))
        .collect();
    assert_eq!(created.len(), 1, "new key record was written");

    // the new record is signed with the first (new) integrity key only
    let new_repo = MemoryRepository::default();
    new_repo.store("new", &created[0]).unwrap();
    assert!(
        DataProtectionProvider::builder(new_repo, NoIntegrity)
            .integrity_key([8; 32])
            .build()
            .is_ok()
    );
    let old_repo = MemoryRepository::default();
    old_repo.store("new", &created[0]).unwrap();
    assert!(
        DataProtectionProvider::builder(old_repo, NoIntegrity)
            .integrity_key([7; 32])
            .build()
            .is_err()
    );

    // without the old verifier the ring fails closed
    assert!(
        DataProtectionProvider::builder(repo.clone(), NoIntegrity)
            .integrity_key([8; 32])
            .build()
            .is_err()
    );
}

#[test]
fn signed_record_with_malformed_body_is_tampered() {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
    use hmac::{Hmac, KeyInit, Mac};
    use sha2::Sha256;

    let body = "{not valid json";
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&[3; 32]).unwrap();
    mac.update(body.as_bytes());
    let tag = B64.encode(mac.finalize().into_bytes());
    let repo = MemoryRepository::default();
    repo.store(
        "bad",
        &serde_json::json!({"body": body, "mac": tag}).to_string(),
    )
    .unwrap();
    let err = DataProtectionProvider::builder(repo, NoIntegrity)
        .integrity_key([3; 32])
        .build()
        .err()
        .unwrap();
    assert!(matches!(err, Error::Tampered));
}

#[test]
fn revoke_key_success_and_persists_across_restart() {
    let d = dir();
    let p = builder(&d, 9).build().unwrap();
    let s = p.create_protector("p");
    let token = s.protect(b"v").unwrap();
    let id = p.key_manager().keys().unwrap()[0].id;

    p.key_manager().revoke_key(id, "compromised").unwrap();
    assert!(matches!(s.unprotect(&token), Err(Error::Revoked)));
    let keys = p.key_manager().keys().unwrap();
    let key = keys.iter().find(|k| k.id == id).unwrap();
    assert_eq!(key.status, KeyStatus::Revoked);
    assert_eq!(key.revocation_reason.as_deref(), Some("compromised"));

    let restarted = builder(&d, 9).build().unwrap();
    assert!(matches!(
        restarted.create_protector("p").unprotect(&token),
        Err(Error::Revoked)
    ));
    let keys = restarted.key_manager().keys().unwrap();
    assert_eq!(
        keys.iter().find(|k| k.id == id).unwrap().status,
        KeyStatus::Revoked
    );
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn key_statuses_order_and_clock_skew() {
    let now = Arc::new(AtomicU64::new(1_000_000));
    let clock = now.clone();
    let mut b =
        DataProtectionProvider::builder(MemoryRepository::default(), KekEncryptor::new([11; 32]))
            .disable_automatic_key_generation();
    b.clock = Arc::new(move || clock.load(Ordering::SeqCst));
    let p = b.build().unwrap();
    let km = p.key_manager();
    let at = |secs: u64| UNIX_EPOCH + Duration::from_secs(secs);
    let base = 1_000_000u64;

    // 1. already expired; created at base
    let expired = km.create_key(at(base - 300), at(base - 100)).unwrap();
    now.fetch_add(1, Ordering::SeqCst);
    // 2. activates far in the future -> Pending; created at base + 1
    let pending = km.create_key(at(base + 1001), at(base + 10_001)).unwrap();
    now.fetch_add(1, Ordering::SeqCst);
    // 3. activates within CLOCK_SKEW (300s) -> Active; created at base + 2
    let skew = km.create_key(at(base + 252), at(base + 10_000)).unwrap();
    now.fetch_add(1, Ordering::SeqCst);
    // 4. active then revoked; created at base + 3
    let revoked = km.create_key(at(base - 10), at(base + 5_000)).unwrap();
    km.revoke_key(revoked, "rotated").unwrap();
    now.fetch_add(1, Ordering::SeqCst);
    // 5. normally active; created at base + 4
    let active = km.create_key(at(base - 10), at(base + 5_000)).unwrap();

    // final clock is base + 4
    let keys = km.keys().unwrap();
    let ids: Vec<_> = keys.iter().map(|k| k.id).collect();
    assert_eq!(ids, vec![expired, pending, skew, revoked, active]);
    assert_eq!(keys[0].status, KeyStatus::Expired);
    assert_eq!(keys[1].status, KeyStatus::Pending);
    assert_eq!(keys[2].status, KeyStatus::Active);
    assert_eq!(keys[3].status, KeyStatus::Revoked);
    assert_eq!(keys[3].revocation_reason.as_deref(), Some("rotated"));
    assert_eq!(keys[4].status, KeyStatus::Active);
}

#[test]
fn builder_validates_lifetime_and_integrity_key() {
    let with_days = |days: u64| {
        DataProtectionProvider::builder(MemoryRepository::default(), KekEncryptor::new([3; 32]))
            .key_lifetime(Duration::from_secs(days * 86_400))
            .build()
    };
    assert!(with_days(6).is_err());
    assert!(with_days(7).is_ok());
    assert!(with_days(36_500).is_ok());
    assert!(matches!(with_days(36_501), Err(Error::Config(_))));

    let missing = DataProtectionProvider::builder(MemoryRepository::default(), NoIntegrity).build();
    assert!(matches!(missing, Err(Error::Config(_))));
    assert!(
        DataProtectionProvider::builder(MemoryRepository::default(), NoIntegrity)
            .integrity_key([1; 32])
            .build()
            .is_ok()
    );
}

#[test]
fn add_decryptor_rotates_new_keys() {
    let repo = Arc::new(MemoryRepository::default());
    let old = DataProtectionProvider::builder(repo.clone(), KekEncryptor::new([7; 32]))
        .build()
        .unwrap();
    let old_protector = old.create_protector("p");
    let old_token = old_protector.protect(b"old").unwrap();

    let rotated = DataProtectionProvider::builder(repo.clone(), KekEncryptor::new([8; 32]))
        .add_decryptor(KekEncryptor::new([7; 32]))
        .build()
        .unwrap();
    let rp = rotated.create_protector("p");
    assert_eq!(rp.unprotect(&old_token).unwrap(), b"old");

    // force a new key so it is encrypted with the new KEK
    let now = SystemTime::now();
    rotated
        .key_manager()
        .create_key(
            now + Duration::from_secs(60),
            now + Duration::from_secs(86_400),
        )
        .unwrap();
    let new_token = rp.protect(b"new").unwrap();
    assert_ne!(old_token[4..20], new_token[4..20]);
    assert_eq!(rp.unprotect(&new_token).unwrap(), b"new");
    assert_eq!(rp.unprotect(&old_token).unwrap(), b"old");

    // the old provider cannot decrypt the new key record
    assert!(old_protector.unprotect(&new_token).is_err());

    let restarted = DataProtectionProvider::builder(repo.clone(), KekEncryptor::new([8; 32]))
        .add_decryptor(KekEncryptor::new([7; 32]))
        .build()
        .unwrap();
    let rs = restarted.create_protector("p");
    assert_eq!(rs.unprotect(&new_token).unwrap(), b"new");
    assert_eq!(rs.unprotect(&old_token).unwrap(), b"old");
    assert!(
        DataProtectionProvider::builder(repo.clone(), KekEncryptor::new([7; 32]))
            .build()
            .is_err()
    );
    assert!(
        DataProtectionProvider::builder(repo.clone(), KekEncryptor::new([8; 32]))
            .build()
            .is_err()
    );
}

#[test]
fn rolling_kek_rotation_works_when_every_instance_holds_both_keys() {
    let repo = Arc::new(MemoryRepository::default());
    let old = DataProtectionProvider::builder(repo.clone(), KekEncryptor::new([7; 32]))
        .build()
        .unwrap();
    let old_token = old.create_protector("p").protect(b"old").unwrap();

    // During the overlap every instance must hold both KEKs: one as primary and
    // the other as a decryptor, so it can verify both record signatures.
    let new = DataProtectionProvider::builder(repo.clone(), KekEncryptor::new([8; 32]))
        .add_decryptor(KekEncryptor::new([7; 32]))
        .build()
        .unwrap();
    let old_dual = DataProtectionProvider::builder(repo.clone(), KekEncryptor::new([7; 32]))
        .add_decryptor(KekEncryptor::new([8; 32]))
        .build()
        .unwrap();

    let now = SystemTime::now();
    new.key_manager().create_key(now, now + DAY * 30).unwrap();
    let new_token = new.create_protector("p").protect(b"new").unwrap();
    assert_eq!(
        old_dual
            .create_protector("p")
            .unprotect(&new_token)
            .unwrap(),
        b"new"
    );
    assert_eq!(
        old_dual
            .create_protector("p")
            .unprotect(&old_token)
            .unwrap(),
        b"old"
    );

    // The still-old primary signs with the old KEK; the new instance verifies it
    // through its old decryptor.
    let old_again = old_dual.create_protector("p").protect(b"old2").unwrap();
    assert_eq!(
        new.create_protector("p").unprotect(&old_again).unwrap(),
        b"old2"
    );
}

#[test]
fn create_key_validates_dates() {
    let p = DataProtectionProvider::ephemeral().unwrap();
    let km = p.key_manager();
    let now = SystemTime::now();
    assert!(matches!(
        km.create_key(now + DAY * 2, now + DAY),
        Err(Error::Config(_))
    ));
    assert!(matches!(
        km.create_key(now + DAY, now + DAY),
        Err(Error::Config(_))
    ));
    let before_epoch = UNIX_EPOCH - Duration::from_secs(1);
    assert!(matches!(
        km.create_key(before_epoch, now + DAY),
        Err(Error::Config(_))
    ));
    assert!(matches!(
        km.create_key(now + DAY, before_epoch),
        Err(Error::Config(_))
    ));
    assert!(km.keys().unwrap().is_empty());
}

#[test]
fn purpose_components_are_length_prefixed() {
    let p = DataProtectionProvider::ephemeral().unwrap();
    // ["ab", "c"] vs ["a", "bc"] would collide if purposes were plain concatenation
    let ab_c = p.create_protector("ab").create_protector("c");
    let a_bc = p.create_protector("a").create_protector("bc");
    let flat = p.create_protector("abc");
    let token = ab_c.protect_str("v").unwrap();
    assert_eq!(ab_c.unprotect_str(&token).unwrap(), "v");
    assert!(a_bc.unprotect_str(&token).is_err());
    assert!(flat.unprotect_str(&token).is_err());
    assert!(ab_c.unprotect_str(&a_bc.protect_str("v").unwrap()).is_err());
}

#[test]
fn time_limited_sub_purpose_isolation() {
    let p = DataProtectionProvider::ephemeral().unwrap();
    let base = p.create_protector("t").to_time_limited();
    let sub = base.create_protector("sub");
    let token = base.protect_str("v", Duration::from_secs(60)).unwrap();
    assert_eq!(base.unprotect_str(&token).unwrap(), "v");
    assert!(sub.unprotect_str(&token).is_err());
    let sub_token = sub.protect_str("v", Duration::from_secs(60)).unwrap();
    assert_eq!(sub.unprotect_str(&sub_token).unwrap(), "v");
    assert!(base.unprotect_str(&sub_token).is_err());
}

#[test]
fn time_limited_expiry_overflow_and_past_until() {
    let now = Arc::new(AtomicU64::new(1_000_000));
    let clock = now.clone();
    let mut b =
        DataProtectionProvider::builder(MemoryRepository::default(), KekEncryptor::new([15; 32]));
    b.clock = Arc::new(move || clock.load(Ordering::SeqCst));
    let p = b.build().unwrap();
    let t = p.create_protector("t").to_time_limited();

    let far = t.protect(b"v", Duration::from_secs(u64::MAX)).unwrap();
    assert!(matches!(t.unprotect(&far), Err(Error::Invalid)));
    assert!(matches!(t.unprotect_with_expiry(&far), Err(Error::Invalid)));

    let epoch = t.protect_until(b"v", UNIX_EPOCH).unwrap();
    assert!(matches!(t.unprotect(&epoch), Err(Error::Expired)));
    let past = t
        .protect_until(b"v", UNIX_EPOCH - Duration::from_secs(5))
        .unwrap();
    assert!(matches!(t.unprotect(&past), Err(Error::Expired)));
}

#[test]
fn kek_encryptor_rejects_bad_aad_and_tampered_blobs() {
    let e = KekEncryptor::new([12; 32]);
    let blob = e.encrypt(&[9; 32], b"meta").unwrap();
    assert_eq!(*e.decrypt(&blob, b"meta").unwrap(), vec![9; 32]);
    assert!(e.decrypt(&blob, b"other").is_err());
    for i in [0, 11, 12, blob.len() - 1] {
        let mut bad = blob.clone();
        bad[i] ^= 1;
        assert!(e.decrypt(&bad, b"meta").is_err(), "byte {i}");
    }
    assert!(e.decrypt(&blob[..11], b"meta").is_err());
    assert!(e.decrypt(&[], b"meta").is_err());
}

#[cfg(feature = "certificate")]
#[test]
fn certificate_encryptor_rejects_bad_inputs() {
    use crate::encryptor::CertificateEncryptor;
    use rsa::pkcs8::{EncodePrivateKey, LineEnding};
    let (cert, key) = (
        include_str!("../tests/test-cert.pem"),
        include_str!("../tests/test-key.pem"),
    );
    assert!(CertificateEncryptor::from_pem("not a cert", key).is_err());
    assert!(CertificateEncryptor::from_pem(cert, "not a key").is_err());

    let mut rng = rsa::rand_core::UnwrapErr(getrandom::SysRng);
    let other = rsa::PrivateKey::new(&mut rng, 2048).unwrap();
    let other_pem = other.to_pkcs8_pem(LineEnding::LF).unwrap();
    assert!(CertificateEncryptor::from_pem(cert, other_pem.as_str()).is_err());

    let e = CertificateEncryptor::from_pem(cert, key).unwrap();
    let blob = e.encrypt(&[9; 32], b"meta").unwrap();
    assert_eq!(*e.decrypt(&blob, b"meta").unwrap(), vec![9; 32]);
    assert!(e.decrypt(&blob, b"other").is_err());
    let mut bad = blob;
    bad[0] ^= 1;
    assert!(e.decrypt(&bad, b"meta").is_err());
}

#[test]
fn cookie_validation_attributes_and_chunk_errors() {
    let p = DataProtectionProvider::ephemeral().unwrap();
    for bad in ["", "a b", "a=b", "a/b", &"x".repeat(65)] {
        assert!(
            matches!(ProtectedCookie::new(&p, bad), Err(Error::Config(_))),
            "name {bad:?}"
        );
    }
    assert!(ProtectedCookie::new(&p, "ok.name_1-2").is_ok());

    let c = ProtectedCookie::new(&p, "session").unwrap();
    let small = c.set_cookie("short", DAY).unwrap();
    assert_eq!(small.len(), 1);
    assert!(small[0].starts_with("session="));
    assert!(small[0].ends_with("; Max-Age=86400; Path=/; HttpOnly; Secure; SameSite=Lax"));

    let large = c.set_cookie(&"x".repeat(10_000), DAY).unwrap();
    let chunks = large.len() - 1;
    assert!(chunks > 1);
    assert_eq!(
        large[0],
        format!("session=chunks-{chunks}; Max-Age=86400; Path=/; HttpOnly; Secure; SameSite=Lax")
    );
    for (i, line) in large[1..].iter().enumerate() {
        assert!(line.starts_with(&format!("sessionC{}=", i + 1)));
        assert!(line.ends_with("; Max-Age=86400; Path=/; HttpOnly; Secure; SameSite=Lax"));
    }
    assert!(matches!(
        c.set_cookie(&"x".repeat(50_000), DAY),
        Err(Error::Config(_))
    ));

    let value = "x".repeat(10_000);
    let header: String = large
        .iter()
        .map(|l| l.split(';').next().unwrap())
        .collect::<Vec<_>>()
        .join("; ");
    assert_eq!(c.read(&header).unwrap(), Some(value));

    let missing: String = large[..large.len() - 1]
        .iter()
        .map(|l| l.split(';').next().unwrap())
        .collect::<Vec<_>>()
        .join("; ");
    assert!(matches!(c.read(&missing), Err(Error::Invalid)));
    assert!(matches!(c.read("session=chunks-0"), Err(Error::Invalid)));
    assert!(matches!(c.read("session=chunks-17"), Err(Error::Invalid)));
    assert!(matches!(c.read("session=chunks-abc"), Err(Error::Invalid)));
    assert!(
        c.read("session=chunks-1; sessionC1=not-valid-token")
            .is_err()
    );

    let deleted = c.delete_cookie(
        "session=chunks-2; sessionC1=a; sessionC2=b; sessionC17=x; sessionCbad=y; otherC1=z; other=1",
    );
    let names: Vec<&str> = deleted
        .iter()
        .map(|l| l.split('=').next().unwrap())
        .collect();
    assert_eq!(names, vec!["session", "sessionC1", "sessionC2"]);
    assert!(
        deleted
            .iter()
            .all(|l| l.ends_with("=; Max-Age=0; Path=/; HttpOnly; Secure; SameSite=Lax"))
    );
}

#[test]
fn antiforgery_anonymous_and_expiry() {
    let p = DataProtectionProvider::ephemeral().unwrap();
    let af = Antiforgery::new(&p);
    let t = af.issue(None, DAY).unwrap();
    af.validate(&t.cookie, &t.request, None).unwrap();
    assert!(af.validate(&t.cookie, &t.request, Some("ali")).is_err());

    let named = af.issue(Some("ali"), DAY).unwrap();
    assert!(af.validate(&named.cookie, &named.request, None).is_err());

    let expired = af.issue(None, Duration::ZERO).unwrap();
    assert!(matches!(
        af.validate(&expired.cookie, &expired.request, None),
        Err(Error::Expired)
    ));
}

#[test]
fn web_tokens_reject_tampering_malformed_and_expired() {
    fn flip_base64(s: &str) -> String {
        let mut chars: Vec<char> = s.chars().collect();
        let i = chars.len() / 2;
        chars[i] = if chars[i] == 'A' { 'B' } else { 'A' };
        chars.into_iter().collect()
    }

    let p = DataProtectionProvider::ephemeral().unwrap();
    let c = ProtectedCookie::new(&p, "session").unwrap();
    let set = c.set_cookie("value", DAY).unwrap();
    let (name, token) = set[0].split(';').next().unwrap().split_once('=').unwrap();
    assert_eq!(name, "session");
    assert!(c.read(&format!("{name}={}", flip_base64(token))).is_err());
    assert!(c.read("session=not-base64!").is_err());
    assert!(matches!(
        c.read("session=chunks-1; sessionC1=not-base64!"),
        Err(Error::Invalid)
    ));
    let expired = c.set_cookie("value", Duration::ZERO).unwrap();
    let expired_line = expired[0].split(';').next().unwrap();
    assert!(matches!(c.read(expired_line), Err(Error::Expired)));

    let af = Antiforgery::new(&p);
    let t = af.issue(Some("ali"), DAY).unwrap();
    assert!(af.validate("not-base64!", &t.request, Some("ali")).is_err());
    assert!(af.validate(&t.cookie, "not-base64!", Some("ali")).is_err());
    assert!(
        af.validate(&flip_base64(&t.cookie), &t.request, Some("ali"))
            .is_err()
    );
    assert!(
        af.validate(&t.cookie, &flip_base64(&t.request), Some("ali"))
            .is_err()
    );
    let other_provider = DataProtectionProvider::ephemeral().unwrap();
    let other = Antiforgery::new(&other_provider);
    assert!(other.validate(&t.cookie, &t.request, Some("ali")).is_err());

    // A token protected under the wrong purpose subfield must fail even with the same key ring.
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
    let root = p.create_protector("dp.antiforgery");
    let cookie_protector = root.create_protector("cookie");
    let wrong_request = root
        .create_protector("request")
        .create_protector("wrong")
        .to_time_limited();
    let secret = cookie_protector
        .unprotect(&B64.decode(&t.cookie).unwrap())
        .unwrap();
    let mut payload = secret;
    payload.push(1);
    payload.extend_from_slice(b"ali");
    let forged = B64.encode(wrong_request.protect(&payload, DAY).unwrap());
    assert!(af.validate(&t.cookie, &forged, Some("ali")).is_err());
}

#[test]
fn file_repository_rejects_invalid_names_and_ignores_non_json() {
    let d = dir();
    let repo = FileRepository::new(&d).unwrap();
    assert!(d.is_dir());
    for bad in ["", "../evil", "a b", "a/b", "a\\b", "a.json"] {
        assert!(
            matches!(repo.store(bad, "{}"), Err(Error::Storage(_))),
            "name {bad:?}"
        );
    }
    std::fs::write(d.join("notes.txt"), "hello").unwrap();
    std::fs::write(d.join("blob.bin"), [0u8; 4]).unwrap();
    repo.store("good", "record").unwrap();
    assert_eq!(repo.load().unwrap(), vec!["record".to_string()]);

    fn store_via<R: KeyRepository>(r: &R, name: &str, record: &str) -> Result<()> {
        r.store(name, record)
    }
    let shared = Arc::new(MemoryRepository::default());
    store_via(&shared, "x", "r").unwrap();
    assert_eq!(shared.load().unwrap(), vec!["r".to_string()]);

    // An unreadable .json entry makes load fail instead of silently skipping it.
    std::fs::create_dir(d.join("bad.json")).unwrap();
    assert!(matches!(repo.load(), Err(Error::Io(_))));
    std::fs::remove_dir(d.join("bad.json")).unwrap();

    // Rename failure (target is a directory) is reported as an IO error and
    // leaves no temporary record behind.
    std::fs::create_dir(d.join("taken.json")).unwrap();
    assert!(matches!(repo.store("taken", "{}"), Err(Error::Io(_))));
    assert!(
        !std::fs::read_dir(&d).unwrap().any(|e| e
            .unwrap()
            .file_name()
            .to_string_lossy()
            .ends_with(".tmp")),
        "failed store must clean up its temp file"
    );
    std::fs::remove_dir(d.join("taken.json")).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&d).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }

    // Rotation lock is released even when the callback fails.
    let result = repo.with_rotation_lock(&mut || Err(Error::Storage("boom".into())));
    assert!(result.is_err());
    assert!(!d.join(".rotation-lock").exists());
    let ok = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let flag = ok.clone();
    repo.with_rotation_lock(&mut || {
        flag.store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(d.join(".rotation-lock").exists());
        Ok(())
    })
    .unwrap();
    assert!(ok.load(std::sync::atomic::Ordering::SeqCst));

    std::fs::remove_dir_all(&d).unwrap();
    assert!(matches!(repo.load(), Err(Error::Io(_))));
    assert!(matches!(repo.store("x", "{}"), Err(Error::Io(_))));
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_invalid_path_errors_are_storage() {
    let d = dir();
    std::fs::create_dir_all(&d).unwrap();
    assert!(matches!(SqliteRepository::open(&d), Err(Error::Storage(_))));
    let missing = d.join("missing").join("keys.db");
    assert!(matches!(
        SqliteRepository::open(&missing),
        Err(Error::Storage(_))
    ));
    std::fs::remove_dir_all(d).unwrap();
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_corrupt_and_locked_database_errors_are_storage() {
    let d = dir();
    std::fs::create_dir_all(&d).unwrap();

    let corrupt = d.join("corrupt.db");
    std::fs::write(&corrupt, b"not a sqlite database").unwrap();
    assert!(matches!(
        SqliteRepository::open(&corrupt),
        Err(Error::Storage(_))
    ));
    assert!(matches!(
        crate::escrow::SqliteEscrowSink::new(&corrupt),
        Err(Error::Storage(_))
    ));

    let locked = d.join("locked.db");
    let repo = SqliteRepository::open(&locked).unwrap();
    repo.store("k", "v").unwrap();
    let locker = rusqlite::Connection::open(&locked).unwrap();
    locker.execute_batch("BEGIN EXCLUSIVE").unwrap();
    assert!(matches!(repo.load(), Err(Error::Storage(_))));
    drop(locker);
    assert_eq!(repo.load().unwrap(), vec!["v".to_string()]);
    drop(repo);
    std::fs::remove_dir_all(d).unwrap();
}

#[cfg(all(windows, feature = "dpapi"))]
#[test]
fn dpapi() {
    use crate::encryptor::{DpapiEncryptor, KeyEncryptor};
    for machine in [false, true] {
        let e = DpapiEncryptor { machine };
        let blob = e.encrypt(&[9; 32], b"meta").unwrap();
        assert!(!blob.windows(32).any(|w| w == [9; 32]));
        assert_eq!(*e.decrypt(&blob, b"meta").unwrap(), vec![9; 32]);
        assert!(e.decrypt(&blob, b"other").is_err());
        let mut bad = blob.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert!(e.decrypt(&bad, b"meta").is_err());

        let d = dir();
        let make = || {
            DataProtectionProvider::builder(
                FileRepository::new(&d).unwrap(),
                DpapiEncryptor { machine },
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
}
