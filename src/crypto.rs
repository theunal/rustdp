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
    fn aead_known_answer_vectors() {
        let plain = hex(PLAINTEXT);
        let nonce = hex("000102030405060708090a0b");
        let aad = b"dp-kat-aad-v1";
        let cases = [
            (
                Algorithm::Aes128Gcm,
                "000102030405060708090a0b0c0d0e0f",
                "f8ad192c485b68c2a2ef1f9b45306722\
                 1d0b90b14dee516a78969e8151eb2c3d\
                 b56cc7b157dc53f2a50fc8feda83857d\
                 3a0030b5dbc8ad6c836533a94c2021f4\
                 11954953ee75a700b57ba68cc83f8767",
            ),
            (
                Algorithm::Aes192Gcm,
                "000102030405060708090a0b0c0d0e0f1011121314151617",
                "8d389c79b7f95698390ea2938c3acb5a\
                 a0b2b95c26a2fa22e1e804948839af0d\
                 e7bceb37b900e91a165cd07d6e982e87\
                 8845fe21590e55fdef0f96d43ec24117\
                 920bf454d3c7853d7c5d84f192e66221",
            ),
            (
                Algorithm::Aes256Gcm,
                "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
                "2cc368f9eba55d8d647ce99ac27a6f47\
                 2dfb0d63ee78f3e0a6d08a2958c68ee3\
                 31d8b2ba0c9df689915fbef4928d7ad7\
                 18c644c8859938cd92bc6b62fe8fc2fe\
                 b1b833dfd7fa0a86024d16442bfc5fc4",
            ),
            (
                Algorithm::ChaCha20Poly1305,
                "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
                "e23ab6e207573ad65ebe41e2eb8e1949\
                 675d38b04f77012578204069306f286d\
                 dc4830b545425589d2c9b7c17f9eddcc\
                 881b8d312267238cbf93987c7623a9c6\
                 44705ae0476ed79f5d86cb10ab4d3368",
            ),
        ];
        for (alg, key_hex, ct_hex) in cases {
            let key = hex(key_hex);
            let expected = hex(ct_hex);
            let body = seal(&alg, None, &key, &nonce, &plain, aad).unwrap();
            assert_eq!(body, expected, "{alg:?}");
            assert_eq!(
                open(&alg, None, &key, &nonce, &body, aad).unwrap(),
                plain,
                "{alg:?}"
            );
            assert!(open(&alg, None, &key, &nonce, &body, b"other").is_err());
            let mut bad = body;
            bad[0] ^= 1;
            assert!(open(&alg, None, &key, &nonce, &bad, aad).is_err());
        }
    }

    #[test]
    fn cbc_hmac_known_answer_vectors() {
        let plain = hex(PLAINTEXT);
        let aad = b"dp-kat-aad-v1";
        let cases = [
            (
                Algorithm::Aes128CbcHmacSha256,
                "000102030405060708090a0b0c0d0e0f\
                 404142434445464748494a4b4c4d4e4f\
                 505152535455565758595a5b5c5d5e5f",
                "000102030405060708090a0b0c0d0e0f\
                 e4ef93eb8ef9a7424709f8eaa953450e\
                 e74718c9bf0a2a6dccc406d686f4fce8\
                 2cec404f561810eea21c9729bbcd9996\
                 9e80531c21910ec6e6e39041dc962e04\
                 2307c6d7dfd1f7c0596dae2b015450c7\
                 cb555d8cba13347a07e4d39640d1f2d1\
                 a331d3dd63109e66c3bc55ef4f9081eb",
            ),
            (
                Algorithm::Aes192CbcHmacSha256,
                "000102030405060708090a0b0c0d0e0f\
                 1011121314151617\
                 404142434445464748494a4b4c4d4e4f\
                 505152535455565758595a5b5c5d5e5f",
                "000102030405060708090a0b0c0d0e0f\
                 0a7dcc14ce84209df6bc5d260c117faf\
                 270663f7527e794f43d0e825051b3917\
                 fae443553ef8257e508212b66a3be112\
                 f8a796f687ee9c4f7c718db99217f120\
                 445903a7988ddb8da4d75412b9ed8838\
                 3c127a21c688af19965dc379c27f17b6\
                 b7da3b36f1f90d4178e5e218b026b781",
            ),
            (
                Algorithm::Aes256CbcHmacSha256,
                "000102030405060708090a0b0c0d0e0f\
                 101112131415161718191a1b1c1d1e1f\
                 404142434445464748494a4b4c4d4e4f\
                 505152535455565758595a5b5c5d5e5f",
                "000102030405060708090a0b0c0d0e0f\
                 e07836277c862d6e5be37b990bd2d641\
                 a1ec519933e6a93ae5cfd01d9d4f3148\
                 71a6d08e56dd29909ff96716daf06b06\
                 b4f1fa03c6431d52aea70ac1d5dee199\
                 d9274fe3d92a68434f3252e475513f09\
                 6aa3bed38318f42d3815c171d7499725\
                 012fb92b745bc9497525f5e353352815",
            ),
            (
                Algorithm::Aes128CbcHmacSha512,
                "000102030405060708090a0b0c0d0e0f\
                 808182838485868788898a8b8c8d8e8f\
                 909192939495969798999a9b9c9d9e9f\
                 a0a1a2a3a4a5a6a7a8a9aaabacadaeaf\
                 b0b1b2b3b4b5b6b7b8b9babbbcbdbebf",
                "000102030405060708090a0b0c0d0e0f\
                 e4ef93eb8ef9a7424709f8eaa953450e\
                 e74718c9bf0a2a6dccc406d686f4fce8\
                 2cec404f561810eea21c9729bbcd9996\
                 9e80531c21910ec6e6e39041dc962e04\
                 2307c6d7dfd1f7c0596dae2b015450c7\
                 cc15b64c40172e917b698eaf3af88eea\
                 881d8baa8188bb225e920e5aacc78e9b\
                 ebf370fd23e253141dcc0f743ab1b6fa\
                 d67e704ee3c3ca844878ff8dfbcc45ed",
            ),
            (
                Algorithm::Aes192CbcHmacSha512,
                "000102030405060708090a0b0c0d0e0f\
                 1011121314151617\
                 808182838485868788898a8b8c8d8e8f\
                 909192939495969798999a9b9c9d9e9f\
                 a0a1a2a3a4a5a6a7a8a9aaabacadaeaf\
                 b0b1b2b3b4b5b6b7b8b9babbbcbdbebf",
                "000102030405060708090a0b0c0d0e0f\
                 0a7dcc14ce84209df6bc5d260c117faf\
                 270663f7527e794f43d0e825051b3917\
                 fae443553ef8257e508212b66a3be112\
                 f8a796f687ee9c4f7c718db99217f120\
                 445903a7988ddb8da4d75412b9ed8838\
                 5cb3d71ca8dc19866e46b34198dcc9aa\
                 3569c02618d8f85bdf1bdfcfbc483621\
                 15b184b6ace83df8445fefe560d293e8\
                 133765dc784741209c510b355111ac07",
            ),
            (
                Algorithm::Aes256CbcHmacSha512,
                "000102030405060708090a0b0c0d0e0f\
                 101112131415161718191a1b1c1d1e1f\
                 808182838485868788898a8b8c8d8e8f\
                 909192939495969798999a9b9c9d9e9f\
                 a0a1a2a3a4a5a6a7a8a9aaabacadaeaf\
                 b0b1b2b3b4b5b6b7b8b9babbbcbdbebf",
                "000102030405060708090a0b0c0d0e0f\
                 e07836277c862d6e5be37b990bd2d641\
                 a1ec519933e6a93ae5cfd01d9d4f3148\
                 71a6d08e56dd29909ff96716daf06b06\
                 b4f1fa03c6431d52aea70ac1d5dee199\
                 d9274fe3d92a68434f3252e475513f09\
                 b2d1c63db405c92a8cf0827e0fd749ef\
                 18e8d1f9ac46648f7957e69b2dadaa5f\
                 3a34363f9f06d137d722681915cc7c94\
                 950ffc51c05189981830ce014fa91b27",
            ),
        ];
        for (alg, key_hex, body_hex) in cases {
            let key = hex(key_hex);
            let body = hex(body_hex);
            assert_eq!(
                open(&alg, None, &key, &[], &body, aad).unwrap(),
                plain,
                "{alg:?}"
            );
            assert!(open(&alg, None, &key, &[], &body, b"other").is_err());
            let sealed = seal(&alg, None, &key, &[], &plain, aad).unwrap();
            assert_eq!(open(&alg, None, &key, &[], &sealed, aad).unwrap(), plain);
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
