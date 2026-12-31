#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("key record: {0}")]
    Json(#[from] serde_json::Error),
    #[error("key storage: {0}")]
    Storage(String),
    #[error("key encryption: {0}")]
    Encryptor(String),
    #[error("key resolver: {0}")]
    Resolver(String),
    #[error("configuration: {0}")]
    Config(&'static str),
    #[error("payload is invalid or was tampered with")]
    Invalid,
    #[error("payload has expired")]
    Expired,
    #[error("the key that protected this payload has been revoked")]
    Revoked,
    #[error("no usable key and automatic key generation is disabled")]
    NoKey,
    #[error("a key record failed its integrity check")]
    Tampered,
    #[error("key ring is stale and cannot be refreshed")]
    Unavailable,
    #[error("unknown key id")]
    UnknownKey,
}

pub type Result<T> = std::result::Result<T, Error>;
