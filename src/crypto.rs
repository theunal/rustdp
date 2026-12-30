//! Payload encryption algorithms (authenticated encryptors).

use aes_gcm::{
    Aes128Gcm, Aes256Gcm,
    aead::{Aead, KeyInit, Payload},
    aes::{
        Aes128, Aes192, Aes256,
        cipher::{Block, BlockCipherDecrypt, BlockCipherEncrypt},
    },
};
use chacha20poly1305::ChaCha20Poly1305;
use hmac::{Hmac, KeyInit as HmacKeyInit, Mac};
use sha2::{Sha256, Sha512};
use subtle::ConstantTimeEq;

use crate::{Algorithm, Error, Result};

type Aes192Gcm = aes_gcm::AesGcm<Aes192, aes_gcm::aead::consts::U12>;

/// Custom payload encryption for newly created keys.
///
/// The payload header (magic, key id, salt and 12-byte nonce) is fixed and passed
/// as `aad`. `seal` returns the body placed after the header; `open` receives that
/// same body. Implementations must authenticate `aad` and reject tampering.
pub trait AuthenticatedEncryptor: Send + Sync {
    fn kind(&self) -> &str;
    fn seal(&self, key: &[u8], nonce: &[u8], plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>>;
    fn open(&self, key: &[u8], nonce: &[u8], ciphertext: &[u8], aad: &[u8]) -> Result<Vec<u8>>;
}

pub(crate) fn subkey_len(algorithm: &Algorithm) -> usize {
    match algorithm {
        Algorithm::Aes128Gcm => 16,
        Algorithm::Aes192Gcm => 24,
        Algorithm::Aes256Gcm | Algorithm::ChaCha20Poly1305 | Algorithm::Custom(_) => 32,
        Algorithm::Aes128CbcHmacSha256 => 16 + 32,
        Algorithm::Aes192CbcHmacSha256 => 24 + 32,
        Algorithm::Aes256CbcHmacSha256 => 32 + 32,
        Algorithm::Aes128CbcHmacSha512 => 16 + 64,
        Algorithm::Aes192CbcHmacSha512 => 24 + 64,
        Algorithm::Aes256CbcHmacSha512 => 32 + 64,
    }
}

pub(crate) fn seal(
    algorithm: &Algorithm,
    custom: Option<&dyn AuthenticatedEncryptor>,
    key: &[u8],
    nonce: &[u8],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>> {
    if key.len() != subkey_len(algorithm) {
        return Err(Error::Invalid);
    }
    match algorithm {
        Algorithm::Aes128Gcm => aead_seal::<Aes128Gcm>(key, nonce, plaintext, aad),
        Algorithm::Aes192Gcm => aead_seal::<Aes192Gcm>(key, nonce, plaintext, aad),
        Algorithm::Aes256Gcm => aead_seal::<Aes256Gcm>(key, nonce, plaintext, aad),
        Algorithm::ChaCha20Poly1305 => aead_seal::<ChaCha20Poly1305>(key, nonce, plaintext, aad),
        Algorithm::Aes128CbcHmacSha256 => {
            cbc_seal::<Aes128>(key, 16, MacAlg::Sha256, plaintext, aad)
        }
        Algorithm::Aes192CbcHmacSha256 => {
            cbc_seal::<Aes192>(key, 24, MacAlg::Sha256, plaintext, aad)
        }
        Algorithm::Aes256CbcHmacSha256 => {
            cbc_seal::<Aes256>(key, 32, MacAlg::Sha256, plaintext, aad)
        }
        Algorithm::Aes128CbcHmacSha512 => {
            cbc_seal::<Aes128>(key, 16, MacAlg::Sha512, plaintext, aad)
        }
        Algorithm::Aes192CbcHmacSha512 => {
            cbc_seal::<Aes192>(key, 24, MacAlg::Sha512, plaintext, aad)
        }
        Algorithm::Aes256CbcHmacSha512 => {
            cbc_seal::<Aes256>(key, 32, MacAlg::Sha512, plaintext, aad)
        }
        Algorithm::Custom(_) => custom
            .ok_or(Error::Invalid)?
            .seal(key, nonce, plaintext, aad),
    }
}

pub(crate) fn open(
    algorithm: &Algorithm,
    custom: Option<&dyn AuthenticatedEncryptor>,
    key: &[u8],
    nonce: &[u8],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>> {
    if key.len() != subkey_len(algorithm) {
        return Err(Error::Invalid);
    }
    match algorithm {
        Algorithm::Aes128Gcm => aead_open::<Aes128Gcm>(key, nonce, ciphertext, aad),
        Algorithm::Aes192Gcm => aead_open::<Aes192Gcm>(key, nonce, ciphertext, aad),
        Algorithm::Aes256Gcm => aead_open::<Aes256Gcm>(key, nonce, ciphertext, aad),
        Algorithm::ChaCha20Poly1305 => aead_open::<ChaCha20Poly1305>(key, nonce, ciphertext, aad),
        Algorithm::Aes128CbcHmacSha256 => {
            cbc_open::<Aes128>(key, 16, MacAlg::Sha256, ciphertext, aad)
        }
        Algorithm::Aes192CbcHmacSha256 => {
            cbc_open::<Aes192>(key, 24, MacAlg::Sha256, ciphertext, aad)
        }
        Algorithm::Aes256CbcHmacSha256 => {
            cbc_open::<Aes256>(key, 32, MacAlg::Sha256, ciphertext, aad)
        }
        Algorithm::Aes128CbcHmacSha512 => {
            cbc_open::<Aes128>(key, 16, MacAlg::Sha512, ciphertext, aad)
        }
        Algorithm::Aes192CbcHmacSha512 => {
            cbc_open::<Aes192>(key, 24, MacAlg::Sha512, ciphertext, aad)
        }
        Algorithm::Aes256CbcHmacSha512 => {
            cbc_open::<Aes256>(key, 32, MacAlg::Sha512, ciphertext, aad)
        }
        Algorithm::Custom(_) => custom
            .ok_or(Error::Invalid)?
            .open(key, nonce, ciphertext, aad),
    }
}

fn aead_seal<C: Aead + KeyInit>(
    key: &[u8],
    nonce: &[u8],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>> {
    let nonce = aes_gcm::aead::Nonce::<C>::try_from(nonce).map_err(|_| Error::Invalid)?;
    C::new_from_slice(key)
        .map_err(|_| Error::Invalid)?
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| Error::Invalid)
}

fn aead_open<C: Aead + KeyInit>(
    key: &[u8],
    nonce: &[u8],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>> {
    let nonce = aes_gcm::aead::Nonce::<C>::try_from(nonce).map_err(|_| Error::Invalid)?;
    C::new_from_slice(key)
        .map_err(|_| Error::Invalid)?
        .decrypt(
            &nonce,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| Error::Invalid)
}

#[derive(Clone, Copy)]
enum MacAlg {
    Sha256,
    Sha512,
}

impl MacAlg {
    fn len(self) -> usize {
        match self {
            MacAlg::Sha256 => 32,
            MacAlg::Sha512 => 64,
        }
    }

    fn tag(self, key: &[u8], parts: &[&[u8]]) -> Result<Vec<u8>> {
        match self {
            MacAlg::Sha256 => {
                let mut m = <Hmac<Sha256> as HmacKeyInit>::new_from_slice(key)
                    .map_err(|_| Error::Invalid)?;
                for part in parts {
                    m.update(part);
                }
                Ok(m.finalize().into_bytes().to_vec())
            }
            MacAlg::Sha512 => {
                let mut m = <Hmac<Sha512> as HmacKeyInit>::new_from_slice(key)
                    .map_err(|_| Error::Invalid)?;
                for part in parts {
                    m.update(part);
                }
                Ok(m.finalize().into_bytes().to_vec())
            }
        }
    }

    fn verify(self, key: &[u8], parts: &[&[u8]], tag: &[u8]) -> bool {
        let expected = match self.tag(key, parts) {
            Ok(t) => t,
            Err(_) => return false,
        };
        expected.len() == tag.len() && bool::from(expected.ct_eq(tag))
    }
}

fn cbc_encrypt<C: BlockCipherEncrypt + BlockCipherDecrypt + KeyInit>(
    key: &[u8],
    iv: &[u8; 16],
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let cipher = C::new_from_slice(key).map_err(|_| Error::Invalid)?;
    let mut data = plaintext.to_vec();
    let pad = 16 - (data.len() % 16);
    data.resize(data.len() + pad, pad as u8);
    let mut prev = *iv;
    let mut out = Vec::with_capacity(data.len());
    for chunk in data.as_chunks::<16>().0 {
        let mut block = Block::<C>::default();
        for i in 0..16 {
            block[i] = chunk[i] ^ prev[i];
        }
        cipher.encrypt_block(&mut block);
        out.extend_from_slice(&block);
        prev.copy_from_slice(&block);
    }
    Ok(out)
}

fn cbc_decrypt<C: BlockCipherEncrypt + BlockCipherDecrypt + KeyInit>(
    key: &[u8],
    iv: &[u8; 16],
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    if ciphertext.is_empty() || !ciphertext.len().is_multiple_of(16) {
        return Err(Error::Invalid);
    }
    let cipher = C::new_from_slice(key).map_err(|_| Error::Invalid)?;
    let mut prev = *iv;
    let mut out = Vec::with_capacity(ciphertext.len());
    for chunk in ciphertext.as_chunks::<16>().0 {
        let mut block = Block::<C>::default();
        block.copy_from_slice(chunk);
        let ct = block.clone();
        cipher.decrypt_block(&mut block);
        for i in 0..16 {
            out.push(block[i] ^ prev[i]);
        }
        prev.copy_from_slice(&ct);
    }
    let pad = *out.last().ok_or(Error::Invalid)? as usize;
    if pad == 0 || pad > 16 || out.len() < pad {
        return Err(Error::Invalid);
    }
    if !out[out.len() - pad..].iter().all(|&b| b == pad as u8) {
        return Err(Error::Invalid);
    }
    out.truncate(out.len() - pad);
    Ok(out)
}

fn cbc_seal<C: BlockCipherEncrypt + BlockCipherDecrypt + KeyInit>(
    key: &[u8],
    enc_len: usize,
    mac_alg: MacAlg,
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>> {
    let (enc_key, mac_key) = key.split_at(enc_len);
    let iv = crate::random::<16>();
    let ct = cbc_encrypt::<C>(enc_key, &iv, plaintext)?;
    let tag = mac_alg.tag(mac_key, &[aad, &iv, &ct])?;
    let mut body = Vec::with_capacity(16 + ct.len() + tag.len());
    body.extend_from_slice(&iv);
    body.extend_from_slice(&ct);
    body.extend_from_slice(&tag);
    Ok(body)
}

fn cbc_open<C: BlockCipherEncrypt + BlockCipherDecrypt + KeyInit>(
    key: &[u8],
    enc_len: usize,
    mac_alg: MacAlg,
    body: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>> {
    let mac_len = mac_alg.len();
    if body.len() < 16 + 16 + mac_len {
        return Err(Error::Invalid);
    }
    let (enc_key, mac_key) = key.split_at(enc_len);
    let (iv, rest) = body.split_at(16);
    let (ct, tag) = rest.split_at(rest.len() - mac_len);
    if ct.is_empty() || !ct.len().is_multiple_of(16) {
        return Err(Error::Invalid);
    }
    if !mac_alg.verify(mac_key, &[aad, iv, ct], tag) {
        return Err(Error::Invalid);
    }
    let iv: [u8; 16] = iv.try_into().map_err(|_| Error::Invalid)?;
    cbc_decrypt::<C>(enc_key, &iv, ct)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        assert!(s.len().is_multiple_of(2));
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    const PLAINTEXT: &str = "6bc1bee22e409f96e93d7e117393172a\
        ae2d8a571e03ac9c9eb76fac45af8e51\
        30c81c46a35ce411e5fbc1191a0a52ef\
        f69f2445df4f9b17ad2b417be66c3710";
    const IV: &str = "000102030405060708090a0b0c0d0e0f";

    #[test]
    fn aes_cbc_known_answer_vectors() {
        let plain = hex(PLAINTEXT);
        let iv: [u8; 16] = hex(IV).try_into().unwrap();
        let cases: [(&str, Vec<u8>); 3] = [
            (
                "2b7e151628aed2a6abf7158809cf4f3c",
                hex("7649abac8119b246cee98e9b12e9197d\
                     5086cb9b507219ee95db113a917678b2\
                     73bed6b8e3c1743b7116e69e22229516\
                     3ff1caa1681fac09120eca307586e1a7"),
            ),
            (
                "8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b",
                hex("4f021db243bc633d7178183a9fa071e8\
                     b4d9ada9ad7dedf4e5e738763f69145a\
                     571b242012fb7ae07fa9baac3df102e0\
                     08b0e27988598881d920a9e64f5615cd"),
            ),
            (
                "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
                hex("f58c4c04d6e5f1ba779eabfb5f7bfbd6\
                     9cfc4e967edb808d679f777bc6702c7d\
                     39f23369a9d9bacfa530e26304231461\
                     b2eb05e2c39be9fcda6c19078c6a9d1b"),
            ),
        ];
        for (key_hex, expected) in cases {
            let key = hex(key_hex);
            let (ct, back) = if key.len() == 16 {
                let ct = cbc_encrypt::<Aes128>(&key, &iv, &plain).unwrap();
                let back = cbc_decrypt::<Aes128>(&key, &iv, &ct).unwrap();
                (ct, back)
            } else if key.len() == 24 {
                let ct = cbc_encrypt::<Aes192>(&key, &iv, &plain).unwrap();
                let back = cbc_decrypt::<Aes192>(&key, &iv, &ct).unwrap();
                (ct, back)
            } else {
                let ct = cbc_encrypt::<Aes256>(&key, &iv, &plain).unwrap();
                let back = cbc_decrypt::<Aes256>(&key, &iv, &ct).unwrap();
                (ct, back)
            };
            assert_eq!(ct[..expected.len()], expected[..], "key {}", key.len());
            assert!(ct.len() > expected.len(), "PKCS#7 adds a full block");
            assert_eq!(back, plain);
        }
    }

    #[test]
    fn cbc_hmac_binds_aad_and_detects_tampering() {
        let key: Vec<u8> = (0..64u8).collect();
        for mac in [MacAlg::Sha256, MacAlg::Sha512] {
            let mac_len = mac.len();
            let body = cbc_seal::<Aes256>(&key, 32, mac, b"message", b"aad").unwrap();
            assert_eq!(
                cbc_open::<Aes256>(&key, 32, mac, &body, b"aad").unwrap(),
                b"message"
            );
            assert!(cbc_open::<Aes256>(&key, 32, mac, &body, b"other").is_err());
            for i in 0..body.len() {
                let mut bad = body.clone();
                bad[i] ^= 1;
                assert!(cbc_open::<Aes256>(&key, 32, mac, &bad, b"aad").is_err());
            }
            assert!(cbc_open::<Aes256>(&key, 32, mac, &body[..body.len() - 1], b"aad").is_err());
            assert!(
                cbc_open::<Aes256>(&key, 32, mac, &body[..16 + 16 + mac_len - 1], b"aad").is_err()
            );
        }
    }
}
