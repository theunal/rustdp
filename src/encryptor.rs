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

/// RSA-OAEP-SHA256 with an X.509 certificate (PEM or PKCS#12) and its private key.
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

    pub fn from_pem_file(
        certificate: impl AsRef<std::path::Path>,
        private_key: impl AsRef<std::path::Path>,
    ) -> Result<Self> {
        let cert = std::fs::read_to_string(certificate)?;
        let key = std::fs::read_to_string(private_key)?;
        Self::from_pem(&cert, &key)
    }

    fn from_der_parts(certificate_der: &[u8], private_key_der: &[u8]) -> Result<Self> {
        use rsa::pkcs8::{DecodePrivateKey, DecodePublicKey};
        use x509_cert::der::{Decode, Encode};
        let cert = x509_cert::Certificate::from_der(certificate_der).map_err(fail)?;
        let spki = cert
            .tbs_certificate()
            .subject_public_key_info()
            .to_der()
            .map_err(fail)?;
        let public = rsa::PublicKey::from_public_key_der(&spki).map_err(fail)?;
        let private = rsa::PrivateKey::from_pkcs8_der(private_key_der).map_err(fail)?;
        if private.to_public_key() != public {
            return Err(fail("private key does not match certificate"));
        }
        Ok(Self { public, private })
    }

    /// Loads a certificate and private key from a PKCS#12/PFX archive.
    /// Certificate validity dates and trust chain are NOT checked.
    pub fn from_pkcs12(bytes: &[u8], password: &str) -> Result<Self> {
        use p12_keystore::{KeyStore, Pkcs12ImportPolicy};
        let store =
            KeyStore::from_pkcs12(bytes, password, Pkcs12ImportPolicy::Strict).map_err(fail)?;
        let (_, chain) = store
            .private_key_chain()
            .ok_or_else(|| fail("PKCS#12 archive has no private key/certificate pair"))?;
        let cert = chain
            .certs()
            .first()
            .ok_or_else(|| fail("PKCS#12 archive has no certificate"))?;
        Self::from_der_parts(cert.as_der(), chain.key().as_der())
    }

    pub fn from_pkcs12_file(path: impl AsRef<std::path::Path>, password: &str) -> Result<Self> {
        let bytes = std::fs::read(path)?;
        Self::from_pkcs12(&bytes, password)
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

/// Windows CNG DPAPI-NG. `descriptor` is an SDDL-style protection descriptor such as
/// `LOCAL=user`, `LOCAL=machine`, or `SID=...`. AAD is stored with the blob and checked
/// on decrypt.
#[cfg(all(windows, feature = "dpapi-ng"))]
pub struct DpapiNgEncryptor {
    pub descriptor: String,
}

#[cfg(all(windows, feature = "dpapi-ng"))]
impl DpapiNgEncryptor {
    pub fn new(descriptor: impl Into<String>) -> Self {
        Self {
            descriptor: descriptor.into(),
        }
    }

    fn run(&self, payload: &[u8], protect: bool) -> Result<Zeroizing<Vec<u8>>> {
        use windows_sys::Win32::{
            Foundation::LocalFree,
            Security::{
                Cryptography::{
                    NCRYPT_SILENT_FLAG, NCryptCloseProtectionDescriptor,
                    NCryptCreateProtectionDescriptor, NCryptProtectSecret, NCryptUnprotectSecret,
                },
                NCRYPT_DESCRIPTOR_HANDLE,
            },
        };
        fn check(hr: i32, what: &str) -> Result<()> {
            if hr < 0 {
                Err(fail(format!("{what} failed: 0x{:08x}", hr as u32)))
            } else {
                Ok(())
            }
        }
        let mut data_ptr: *mut u8 = std::ptr::null_mut();
        let mut data_len: u32 = 0;
        let mut descriptor: NCRYPT_DESCRIPTOR_HANDLE = std::ptr::null_mut();
        // SAFETY: all pointers are valid for the duration of the call; output buffers
        // are copied, wiped and freed exactly once.
        unsafe {
            if protect {
                let w: Vec<u16> = self
                    .descriptor
                    .encode_utf16()
                    .chain(std::iter::once(0))
                    .collect();
                check(
                    NCryptCreateProtectionDescriptor(w.as_ptr(), 0, &mut descriptor),
                    "NCryptCreateProtectionDescriptor",
                )?;
                let hr = NCryptProtectSecret(
                    descriptor,
                    NCRYPT_SILENT_FLAG,
                    payload.as_ptr(),
                    payload.len() as u32,
                    std::ptr::null(),
                    std::ptr::null_mut(),
                    &mut data_ptr,
                    &mut data_len,
                );
                NCryptCloseProtectionDescriptor(descriptor);
                check(hr, "NCryptProtectSecret")?;
            } else {
                let hr = NCryptUnprotectSecret(
                    &mut descriptor,
                    NCRYPT_SILENT_FLAG,
                    payload.as_ptr(),
                    payload.len() as u32,
                    std::ptr::null(),
                    std::ptr::null_mut(),
                    &mut data_ptr,
                    &mut data_len,
                );
                if !descriptor.is_null() {
                    NCryptCloseProtectionDescriptor(descriptor);
                }
                check(hr, "NCryptUnprotectSecret")?;
            }
            let slice = std::slice::from_raw_parts_mut(data_ptr, data_len as usize);
            let out = Zeroizing::new(slice.to_vec());
            zeroize::Zeroize::zeroize(slice);
            LocalFree(data_ptr.cast());
            Ok(out)
        }
    }
}

#[cfg(all(windows, feature = "dpapi-ng"))]
impl KeyEncryptor for DpapiNgEncryptor {
    fn kind(&self) -> &str {
        "dpapi-ng"
    }
    fn encrypt(&self, key: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        if aad.len() > u32::MAX as usize {
            return Err(fail("aad too long"));
        }
        let mut payload = Vec::with_capacity(4 + aad.len() + key.len());
        payload.extend((aad.len() as u32).to_le_bytes());
        payload.extend_from_slice(aad);
        payload.extend_from_slice(key);
        Ok(self.run(&payload, true)?.to_vec())
    }
    fn decrypt(&self, blob: &[u8], aad: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let plain = self.run(blob, false)?;
        let (len, rest) = plain.split_first_chunk::<4>().ok_or(Error::Invalid)?;
        let len = u32::from_le_bytes(*len) as usize;
        if rest.len() < len || &rest[..len] != aad {
            return Err(fail("aad mismatch"));
        }
        Ok(Zeroizing::new(rest[len..].to_vec()))
    }
}
