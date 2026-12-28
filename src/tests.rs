use std::{
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, SystemTime},
};

use crate::{encryptor::KekEncryptor, repository::*, web::*, *};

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

/// Needs a server: DP_REDIS_URL=redis://127.0.0.1:6390 cargo test --features redis
#[cfg(feature = "redis")]
#[test]
fn redis() {
    let Ok(url) = std::env::var("DP_REDIS_URL") else {
        return;
    };
    let hash = format!("dp-test-{:x}", u64::from_le_bytes(random()));
    let make = || {
        DataProtectionProvider::builder(
            RedisRepository::new(&url, &hash).unwrap(),
            KekEncryptor::new([5; 32]),
        )
        .build()
        .unwrap()
        .create_protector("p")
    };
    let token = make().protect(b"v").unwrap();
    assert_eq!(make().unprotect(&token).unwrap(), b"v");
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
