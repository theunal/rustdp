pub mod crypto;
pub mod encryptor;
mod error;
pub mod escrow;
mod keys;
mod protector;
pub mod repository;
pub mod web;

pub use crypto::AuthenticatedEncryptor;
pub use error::{Error, Result};
pub use escrow::{EscrowedKey, KeyEscrowSink};
pub use keys::{
    Algorithm, EncryptionAlgorithm, KeyId, KeyIdExt, KeyInfo, KeyManager, KeyResolver, KeyStatus,
    ResolvedKey, ValidationAlgorithm, format_key_id, parse_key_id,
};
pub use protector::{
    DataProtectionBuilder, DataProtectionProvider, DataProtector, TimeLimitedDataProtector,
    Unprotected,
};
pub use web::{CookieOptions, SameSite};

pub(crate) fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).expect("OS RNG unavailable");
    b
}

#[cfg(test)]
mod feature_tests;
#[cfg(test)]
mod hardening_tests;
#[cfg(all(test, feature = "redis"))]
mod redis_tests;
#[cfg(test)]
mod tests;
