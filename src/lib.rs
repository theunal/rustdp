pub mod encryptor;
mod error;
mod keys;
mod protector;
pub mod repository;
pub mod web;

pub use error::{Error, Result};
pub use keys::{Algorithm, KeyId, KeyInfo, KeyManager, KeyStatus};
pub use protector::{
    DataProtectionBuilder, DataProtectionProvider, DataProtector, TimeLimitedDataProtector,
    Unprotected,
};

pub(crate) fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).expect("OS RNG unavailable");
    b
}

#[cfg(test)]
mod hardening_tests;
#[cfg(test)]
mod tests;
