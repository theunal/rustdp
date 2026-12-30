//! Where key records live. Records are JSON; key material inside them is already encrypted.

use std::{collections::BTreeMap, fs, io::Write, path::PathBuf, sync::Mutex};

use crate::{Error, Result};

/// Implement this to store keys anywhere (equivalent of `IXmlRepository`).
pub trait KeyRepository: Send + Sync {
    fn load(&self) -> Result<Vec<String>>;
    /// Inserts or replaces the record called `name`.
    fn store(&self, name: &str, record: &str) -> Result<()>;
}

impl<T: KeyRepository + ?Sized> KeyRepository for std::sync::Arc<T> {
    fn load(&self) -> Result<Vec<String>> {
        (**self).load()
    }
    fn store(&self, name: &str, record: &str) -> Result<()> {
        (**self).store(name, record)
    }
}

pub struct FileRepository(PathBuf);

impl FileRepository {
    pub fn new(dir: impl Into<PathBuf>) -> Result<Self> {
        let dir = dir.into();
        fs::create_dir_all(&dir)?;
        Ok(Self(dir))
    }
}

impl KeyRepository for FileRepository {
    fn load(&self) -> Result<Vec<String>> {
        let mut out = Vec::new();
        for entry in fs::read_dir(&self.0)? {
            let path = entry?.path();
            if path.extension().is_some_and(|e| e == "json") {
                out.push(fs::read_to_string(path)?);
            }
        }
        Ok(out)
    }

    fn store(&self, name: &str, record: &str) -> Result<()> {
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(Error::Storage("invalid record name".into()));
        }
        // temp file then rename: readers never see half a record
        let suffix = u64::from_le_bytes(crate::random());
        let tmp = self.0.join(format!("{name}.{suffix:x}.tmp"));
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
        let mut file = opts.open(&tmp)?;
        file.write_all(record.as_bytes())?;
        file.sync_all()?;
        fs::rename(tmp, self.0.join(format!("{name}.json")))?;
        #[cfg(unix)]
        fs::File::open(&self.0)?.sync_all()?;
        Ok(())
    }
}

/// Keys are lost when the process exits.
#[derive(Default)]
pub struct MemoryRepository(Mutex<BTreeMap<String, String>>);

impl KeyRepository for MemoryRepository {
    fn load(&self) -> Result<Vec<String>> {
        Ok(self.0.lock().unwrap().values().cloned().collect())
    }
    fn store(&self, name: &str, record: &str) -> Result<()> {
        self.0.lock().unwrap().insert(name.into(), record.into());
        Ok(())
    }
}

#[cfg(feature = "sqlite")]
pub struct SqliteRepository(Mutex<rusqlite::Connection>);

#[cfg(feature = "sqlite")]
fn db(e: impl std::fmt::Display) -> Error {
    Error::Storage(e.to_string())
}

#[cfg(feature = "sqlite")]
impl SqliteRepository {
    pub fn open(path: impl AsRef<std::path::Path>) -> Result<Self> {
        let conn = rusqlite::Connection::open(path).map_err(db)?;
        conn.busy_timeout(std::time::Duration::from_secs(5))
            .map_err(db)?;
        conn.execute(
            "CREATE TABLE IF NOT EXISTS dp_keys (name TEXT PRIMARY KEY, record TEXT NOT NULL)",
            [],
        )
        .map_err(db)?;
        Ok(Self(Mutex::new(conn)))
    }
}

#[cfg(feature = "sqlite")]
impl KeyRepository for SqliteRepository {
    fn load(&self) -> Result<Vec<String>> {
        let conn = self.0.lock().unwrap();
        let mut stmt = conn.prepare("SELECT record FROM dp_keys").map_err(db)?;
        let rows = stmt.query_map([], |r| r.get(0)).map_err(db)?;
        rows.collect::<std::result::Result<_, _>>().map_err(db)
    }
    fn store(&self, name: &str, record: &str) -> Result<()> {
        self.0
            .lock()
            .unwrap()
            .execute(
                "INSERT OR REPLACE INTO dp_keys (name, record) VALUES (?1, ?2)",
                [name, record],
            )
            .map_err(db)?;
        Ok(())
    }
}

/// All records live in one Redis hash. Enable Redis persistence, or keys (and data) can be lost.
#[cfg(feature = "redis")]
pub struct RedisRepository {
    client: redis::Client,
    hash: String,
}

#[cfg(feature = "redis")]
impl RedisRepository {
    pub fn new(url: &str, hash: impl Into<String>) -> Result<Self> {
        let client = redis::Client::open(url).map_err(|e| Error::Storage(e.to_string()))?;
        Ok(Self {
            client,
            hash: hash.into(),
        })
    }

    fn connect(&self) -> Result<redis::Connection> {
        let t = std::time::Duration::from_secs(5);
        let c = self
            .client
            .get_connection_with_timeout(t)
            .map_err(|e| Error::Storage(e.to_string()))?;
        c.set_read_timeout(Some(t))
            .map_err(|e| Error::Storage(e.to_string()))?;
        c.set_write_timeout(Some(t))
            .map_err(|e| Error::Storage(e.to_string()))?;
        Ok(c)
    }
}

#[cfg(feature = "redis")]
impl KeyRepository for RedisRepository {
    fn load(&self) -> Result<Vec<String>> {
        redis::cmd("HVALS")
            .arg(&self.hash)
            .query(&mut self.connect()?)
            .map_err(|e| Error::Storage(e.to_string()))
    }
    fn store(&self, name: &str, record: &str) -> Result<()> {
        redis::cmd("HSET")
            .arg(&self.hash)
            .arg(name)
            .arg(record)
            .query(&mut self.connect()?)
            .map_err(|e| Error::Storage(e.to_string()))
    }
}
