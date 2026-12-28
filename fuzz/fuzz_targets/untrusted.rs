#![no_main]
//! Everything an attacker controls: payloads, tokens, cookie headers and stored records.
use std::sync::LazyLock;

use dp::{DataProtectionProvider, encryptor::KekEncryptor, repository::*, web::*};
use libfuzzer_sys::fuzz_target;

static P: LazyLock<DataProtectionProvider> =
    LazyLock::new(|| DataProtectionProvider::ephemeral().unwrap());
static VALID: LazyLock<Vec<u8>> =
    LazyLock::new(|| P.create_protector("f").protect(b"seed").unwrap());

fuzz_target!(|data: &[u8]| {
    let s = P.create_protector("f");
    assert!(s.unprotect(data).is_err());
    assert!(s.to_time_limited().unprotect(data).is_err());
    // keep a real header so parsing gets past the key lookup
    let mut spliced = VALID[..20].to_vec();
    spliced.extend_from_slice(data);
    assert!(s.unprotect(&spliced).is_err());

    let text = String::from_utf8_lossy(data);
    let _ = s.unprotect_str(&text);
    let cookie = ProtectedCookie::new(&P, "s").unwrap();
    let _ = cookie.read(&text);
    let _ = cookie.delete_cookie(&text);
    assert!(Antiforgery::new(&P).validate(&text, &text, None).is_err());

    let repo = MemoryRepository::default();
    repo.store("x", &text).unwrap();
    assert!(
        DataProtectionProvider::builder(repo, KekEncryptor::new([1; 32]))
            .build()
            .is_err()
    );
});
