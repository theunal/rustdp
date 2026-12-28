//! Encryption of master keys at rest.

use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use zeroize::Zeroizing;

use crate::{Error, Result};

/// Implement this for Azure Key Vault, AWS KMS, an HSM and so on (equivalent of `IXmlEncryptor`).
/// `aad` is the key's metadata; `decrypt` must fail if it differs from what `encrypt` received.
pub trait KeyEncryptor: Send + Sync {
    /// Stored next to each key so the right decryptor is picked.
    fn kind(&self) -> &str;
    fn encrypt(&self, key: &[u8], aad: &[u8]) -> Result<Vec<u8>>;
    fn decrypt(&self, blob: &[u8], aad: &[u8]) -> Result<Zeroizing<Vec<u8>>>;
    /// A stable secret for authenticating records, if this encryptor holds one.
    fn integrity_key(&self) -> Option<Zeroizing<[u8; 32]>> {
        None
    }
}

fn derive_integrity(secret: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut out = Zeroizing::new([0u8; 32]);
    hkdf::Hkdf::<sha2::Sha256>::new(None, secret)
        .expand(b"dp record integrity v1", &mut *out)
        .expect("valid length");
    out
}

fn fail(e: impl std::fmt::Display) -> Error {
    Error::Encryptor(e.to_string())
}

/// AES-256-GCM with a key encryption key you supply.
pub struct KekEncryptor(Zeroizing<[u8; 32]>);

impl KekEncryptor {
    pub fn new(kek: [u8; 32]) -> Self {
        Self(Zeroizing::new(kek))
    }
    fn cipher(&self) -> Aes256Gcm {
        Aes256Gcm::new_from_slice(&*self.0).expect("32 byte key")
    }
}

impl KeyEncryptor for KekEncryptor {
    fn kind(&self) -> &str {
        "kek"
    }
    fn integrity_key(&self) -> Option<Zeroizing<[u8; 32]>> {
        Some(derive_integrity(&*self.0))
    }
    fn encrypt(&self, key: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        let nonce = crate::random::<12>();
        let ct = self
            .cipher()
            .encrypt(&Nonce::from(nonce), Payload { msg: key, aad })
            .map_err(|_| fail("encrypt failed"))?;
        Ok([&nonce[..], &ct].concat())
    }
    fn decrypt(&self, blob: &[u8], aad: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let (nonce, ct) = blob.split_first_chunk::<12>().ok_or(Error::Invalid)?;
        self.cipher()
            .decrypt(&Nonce::from(*nonce), Payload { msg: ct, aad })
            .map(Zeroizing::new)
            .map_err(|_| fail("wrong key or modified record"))
    }
}

/// RSA-OAEP-SHA256 with an X.509 certificate (PEM) and its PKCS#8 private key.
/// Certificate validity dates and trust chain are NOT checked.
#[cfg(feature = "certificate")]
pub struct CertificateEncryptor {
    public: rsa::PublicKey,
    private: rsa::PrivateKey,
}

#[cfg(feature = "certificate")]
fn rng() -> rsa::rand_core::UnwrapErr<getrandom::SysRng> {
    rsa::rand_core::UnwrapErr(getrandom::SysRng)
}

#[cfg(feature = "certificate")]
impl CertificateEncryptor {
    pub fn from_pem(certificate: &str, private_key: &str) -> Result<Self> {
        use rsa::pkcs8::{DecodePrivateKey, DecodePublicKey};
        use x509_cert::der::{DecodePem, Encode};
        let cert = x509_cert::Certificate::from_pem(certificate).map_err(fail)?;
        let spki = cert
            .tbs_certificate()
            .subject_public_key_info()
            .to_der()
            .map_err(fail)?;
        let public = rsa::PublicKey::from_public_key_der(&spki).map_err(fail)?;
        let private = rsa::PrivateKey::from_pkcs8_pem(private_key).map_err(fail)?;
        if private.to_public_key() != public {
            return Err(fail("private key does not match certificate"));
        }
        Ok(Self { public, private })
    }

    fn padding(aad: &[u8]) -> rsa::Oaep<rsa::sha2::Sha256> {
        rsa::Oaep::new_with_label(aad)
    }
}

#[cfg(feature = "certificate")]
impl KeyEncryptor for CertificateEncryptor {
    fn kind(&self) -> &str {
        "certificate"
    }
    fn integrity_key(&self) -> Option<Zeroizing<[u8; 32]>> {
        use rsa::traits::PrivateKeyParts;
        Some(derive_integrity(&Zeroizing::new(
            self.private.d().to_be_bytes(),
        )))
    }
    fn encrypt(&self, key: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        self.public
            .encrypt(&mut rng(), Self::padding(aad), key)
            .map_err(fail)
    }
    fn decrypt(&self, blob: &[u8], aad: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        self.private
            .decrypt_blinded(&mut rng(), Self::padding(aad), blob)
            .map(Zeroizing::new)
            .map_err(fail)
    }
}

/// Windows DPAPI. `machine: false` binds keys to the current user, `true` to the machine.
#[cfg(all(windows, feature = "dpapi"))]
pub struct DpapiEncryptor {
    pub machine: bool,
}

#[cfg(all(windows, feature = "dpapi"))]
impl DpapiEncryptor {
    fn run(&self, data: &[u8], entropy: &[u8], protect: bool) -> Result<Zeroizing<Vec<u8>>> {
        use windows_sys::Win32::{Foundation::LocalFree, Security::Cryptography::*};
        let blob = |b: &[u8]| CRYPT_INTEGER_BLOB {
            cbData: b.len() as u32,
            pbData: b.as_ptr() as *mut u8,
        };
        let (input, entropy) = (blob(data), blob(entropy));
        let mut out = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: std::ptr::null_mut(),
        };
        let mut flags = CRYPTPROTECT_UI_FORBIDDEN;
        if self.machine {
            flags |= CRYPTPROTECT_LOCAL_MACHINE;
        }
        // SAFETY: inputs outlive the call; the output is copied, wiped and freed once.
        unsafe {
            let ok = if protect {
                CryptProtectData(
                    &input,
                    std::ptr::null(),
                    &entropy,
                    std::ptr::null(),
                    std::ptr::null(),
                    flags,
                    &mut out,
                )
            } else {
                CryptUnprotectData(
                    &input,
                    std::ptr::null_mut(),
                    &entropy,
                    std::ptr::null(),
                    std::ptr::null(),
                    flags,
                    &mut out,
                )
            };
            if ok == 0 {
                return Err(fail(std::io::Error::last_os_error()));
            }
            let slice = std::slice::from_raw_parts_mut(out.pbData, out.cbData as usize);
            let result = Zeroizing::new(slice.to_vec());
            zeroize::Zeroize::zeroize(slice);
            LocalFree(out.pbData.cast());
            Ok(result)
        }
    }
}

#[cfg(all(windows, feature = "dpapi"))]
impl KeyEncryptor for DpapiEncryptor {
    fn kind(&self) -> &str {
        "dpapi"
    }
    fn encrypt(&self, key: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        Ok(self.run(key, aad, true)?.to_vec())
    }
    fn decrypt(&self, blob: &[u8], aad: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        self.run(blob, aad, false)
    }
}
