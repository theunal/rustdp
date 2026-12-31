//! Escrow sinks receive raw master keys before they are persisted.

use std::{
    fs,
    io::Write,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use serde::Serialize;
use zeroize::Zeroizing;

use crate::{
    Error, Result,
    keys::{Algorithm, KeyId, format_key_id},
};

/// Raw key material and metadata handed to escrow sinks before the key is persisted.
pub struct EscrowedKey<'a> {
    pub id: KeyId,
    pub created: SystemTime,
    pub activates: SystemTime,
    pub expires: SystemTime,
    pub algorithm: &'a Algorithm,
    pub secret: &'a [u8],
}

/// Equivalent of `IKeyEscrowSink`. An error prevents key creation.
pub trait KeyEscrowSink: Send + Sync {
    fn store(&self, key: &EscrowedKey<'_>) -> Result<()>;
}

impl<T: KeyEscrowSink + ?Sized> KeyEscrowSink for Arc<T> {
    fn store(&self, key: &EscrowedKey<'_>) -> Result<()> {
        (**self).store(key)
    }
}

fn secs(t: SystemTime) -> Result<u64> {
    t.duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| Error::Config("escrow date before 1970"))
}

#[cfg(feature = "postgres")]
fn secs_i64(t: SystemTime) -> Result<i64> {
    i64::try_from(secs(t)?).map_err(|_| Error::Config("escrow date out of range"))
}

#[cfg(any(feature = "sqlite", feature = "postgres"))]
fn db(e: impl std::fmt::Display) -> Error {
    Error::Storage(e.to_string())
}

struct EscrowMeta {
    id: String,
    created: u64,
    activates: u64,
    expires: u64,
}

impl EscrowMeta {
    fn from_key(key: &EscrowedKey<'_>) -> Result<Self> {
        Ok(Self {
            id: format_key_id(&key.id),
            created: secs(key.created)?,
            activates: secs(key.activates)?,
            expires: secs(key.expires)?,
        })
    }
}

#[derive(Serialize)]
struct EscrowRecord<'a> {
    id: String,
    created: u64,
    activates: u64,
    expires: u64,
    algorithm: Algorithm,
    secret: &'a str,
}

/// Writes one JSON file per key into a restricted directory.
///
/// The directory and files contain raw master keys; protect and back them up accordingly.
pub struct FileEscrowSink {
    dir: PathBuf,
    lock: Mutex<()>,
}

impl FileEscrowSink {
    pub fn new(dir: impl Into<PathBuf>) -> Result<Self> {
        let dir = dir.into();
        fs::create_dir_all(&dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
        }
        #[cfg(windows)]
        {
            crate::repository::restrict(&dir, true)?;
            for entry in fs::read_dir(&dir)? {
                let entry = entry?;
                let path = entry.path();
                if entry.file_type()?.is_file() && path.extension().is_some_and(|e| e == "json") {
                    crate::repository::restrict(&path, false)?;
                }
            }
        }
        Ok(Self {
            dir,
            lock: Mutex::new(()),
        })
    }
}

impl KeyEscrowSink for FileEscrowSink {
    fn store(&self, key: &EscrowedKey<'_>) -> Result<()> {
        let meta = EscrowMeta::from_key(key)?;
        let secret = Zeroizing::new(B64.encode(key.secret));
        let record = Zeroizing::new(serde_json::to_string(&EscrowRecord {
            id: meta.id.clone(),
            created: meta.created,
            activates: meta.activates,
            expires: meta.expires,
            algorithm: key.algorithm.clone(),
            secret: &secret,
        })?);
        let _guard = self.lock.lock().unwrap();
        let path = self.dir.join(format!("escrow-{}.json", meta.id));
        if path.exists() {
            return Err(Error::Storage(format!(
                "escrow record already exists for {}",
                meta.id
            )));
        }
        let suffix = u64::from_le_bytes(crate::random());
        let tmp = self.dir.join(format!("escrow-{}.{suffix:x}.tmp", meta.id));
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
        let mut file = opts.open(&tmp)?;
        #[cfg(windows)]
        if let Err(e) = crate::repository::restrict(&tmp, false) {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
        let written = (|| -> Result<()> {
            file.write_all(record.as_bytes())?;
            file.sync_all()?;
            Ok(())
        })();
        drop(file);
        if let Err(e) = written {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
        if let Err(e) = fs::rename(&tmp, &path) {
            let _ = fs::remove_file(&tmp);
            return Err(e.into());
        }
        #[cfg(unix)]
        fs::File::open(&self.dir)?.sync_all()?;
        Ok(())
    }
}

/// Stores each escrowed key as a raw row in a SQLite `dp_escrow` table.
#[cfg(feature = "sqlite")]
pub struct SqliteEscrowSink(Mutex<rusqlite::Connection>);

#[cfg(feature = "sqlite")]
impl SqliteEscrowSink {
    pub fn new(path: impl AsRef<std::path::Path>) -> Result<Self> {
        let conn = rusqlite::Connection::open(path).map_err(db)?;
        conn.busy_timeout(std::time::Duration::from_secs(5))
            .map_err(db)?;
        conn.execute(
            "CREATE TABLE IF NOT EXISTS dp_escrow (
                id TEXT PRIMARY KEY,
                created INTEGER NOT NULL,
                activates INTEGER NOT NULL,
                expires INTEGER NOT NULL,
                algorithm TEXT NOT NULL,
                secret BLOB NOT NULL
            )",
            [],
        )
        .map_err(db)?;
        Ok(Self(Mutex::new(conn)))
    }
}

#[cfg(feature = "sqlite")]
impl KeyEscrowSink for SqliteEscrowSink {
    fn store(&self, key: &EscrowedKey<'_>) -> Result<()> {
        let meta = EscrowMeta::from_key(key)?;
        let created = i64::try_from(meta.created)
            .map_err(|_| Error::Storage("escrow date out of range".into()))?;
        let activates = i64::try_from(meta.activates)
            .map_err(|_| Error::Storage("escrow date out of range".into()))?;
        let expires = i64::try_from(meta.expires)
            .map_err(|_| Error::Storage("escrow date out of range".into()))?;
        let algorithm = serde_json::to_string(key.algorithm)?;
        self.0
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO dp_escrow (id, created, activates, expires, algorithm, secret)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                rusqlite::params![meta.id, created, activates, expires, algorithm, key.secret],
            )
            .map_err(db)?;
        Ok(())
    }
}

/// Stores each escrowed key as a raw row in a PostgreSQL `dp_escrow` table.
#[cfg(feature = "postgres")]
pub struct PostgresEscrowSink(Mutex<postgres::Client>);

#[cfg(feature = "postgres")]
impl PostgresEscrowSink {
    pub fn new(url: &str) -> Result<Self> {
        let connector = native_tls::TlsConnector::builder().build().map_err(db)?;
        Self::with_tls_connector(url, connector)
    }

    /// Connects with a caller-supplied TLS configuration, e.g. for a private CA or
    /// client certificate. `sslmode=disable` still disables TLS.
    pub fn with_tls_connector(url: &str, connector: native_tls::TlsConnector) -> Result<Self> {
        let tls = postgres_native_tls::MakeTlsConnector::new(connector);
        let mut client = postgres::Client::connect(url, tls).map_err(db)?;
        client
            .batch_execute(
                "CREATE TABLE IF NOT EXISTS dp_escrow (
                    id TEXT PRIMARY KEY,
                    created BIGINT NOT NULL,
                    activates BIGINT NOT NULL,
                    expires BIGINT NOT NULL,
                    algorithm TEXT NOT NULL,
                    secret BYTEA NOT NULL
                )",
            )
            .map_err(db)?;
        Ok(Self(Mutex::new(client)))
    }
}

#[cfg(feature = "postgres")]
impl KeyEscrowSink for PostgresEscrowSink {
    fn store(&self, key: &EscrowedKey<'_>) -> Result<()> {
        let meta = EscrowMeta::from_key(key)?;
        let created = secs_i64(key.created)?;
        let activates = secs_i64(key.activates)?;
        let expires = secs_i64(key.expires)?;
        let algorithm = serde_json::to_string(key.algorithm)?;
        let secret = Zeroizing::new(key.secret.to_vec());
        self.0
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO dp_escrow (id, created, activates, expires, algorithm, secret)
                 VALUES ($1, $2, $3, $4, $5, $6)",
                &[
                    &meta.id, &created, &activates, &expires, &algorithm, &*secret,
                ],
            )
            .map_err(db)?;
        Ok(())
    }
}
