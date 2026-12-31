//! Where key records live. Records are JSON; key material inside them is already encrypted.

use std::{collections::BTreeMap, fs, io::Write, path::PathBuf, sync::Mutex};

use crate::{Error, Result};

/// Implement this to store keys anywhere (equivalent of `IXmlRepository`).
pub trait KeyRepository: Send + Sync {
    fn load(&self) -> Result<Vec<String>>;
    /// Inserts or replaces the record called `name`.
    fn store(&self, name: &str, record: &str) -> Result<()>;
    /// Runs `f` while holding a storage-wide rotation lock when supported, so
    /// concurrent instances do not create duplicate successor keys. The default
    /// implementation just runs `f`; SQLite and PostgreSQL repositories currently
    /// use that default, so run a single writer (or keep key rotations sequenced)
    /// when several processes share them.
    fn with_rotation_lock(&self, f: &mut dyn FnMut() -> Result<()>) -> Result<()> {
        f()
    }
}

impl<T: KeyRepository + ?Sized> KeyRepository for std::sync::Arc<T> {
    fn load(&self) -> Result<Vec<String>> {
        (**self).load()
    }
    fn store(&self, name: &str, record: &str) -> Result<()> {
        (**self).store(name, record)
    }
    fn with_rotation_lock(&self, f: &mut dyn FnMut() -> Result<()>) -> Result<()> {
        (**self).with_rotation_lock(f)
    }
}

pub struct FileRepository(PathBuf);

#[cfg(windows)]
pub(crate) fn current_user_sid() -> Result<String> {
    use windows_sys::Win32::{
        Foundation::{CloseHandle, HANDLE, LocalFree},
        Security::{
            Authorization::ConvertSidToStringSidW, GetTokenInformation, TOKEN_QUERY, TOKEN_USER,
            TokenUser,
        },
        System::Threading::{GetCurrentProcess, OpenProcessToken},
    };
    // SAFETY: handles and buffers are freed on every path; lengths are checked.
    // The buffer is allocated as `usize` words so it is aligned for `TOKEN_USER`.
    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return Err(Error::Io(std::io::Error::last_os_error()));
        }
        let mut len = 0u32;
        let _ = GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut len);
        let words = (len as usize).div_ceil(std::mem::size_of::<usize>()).max(1);
        let mut buf = vec![0usize; words];
        let ok = GetTokenInformation(token, TokenUser, buf.as_mut_ptr().cast(), len, &mut len);
        CloseHandle(token);
        if ok == 0 {
            return Err(Error::Io(std::io::Error::last_os_error()));
        }
        let user = &*(buf.as_ptr() as *const TOKEN_USER);
        let mut sid: windows_sys::core::PWSTR = std::ptr::null_mut();
        if ConvertSidToStringSidW(user.User.Sid, &mut sid) == 0 {
            return Err(Error::Io(std::io::Error::last_os_error()));
        }
        let mut n = 0usize;
        while *sid.add(n) != 0 {
            n += 1;
        }
        let s = String::from_utf16_lossy(std::slice::from_raw_parts(sid, n));
        LocalFree(sid.cast());
        Ok(s)
    }
}

#[cfg(windows)]
pub(crate) fn restrict(path: &std::path::Path, dir: bool) -> Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::{
        Foundation::LocalFree,
        Security::{
            ACL,
            Authorization::{
                ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
                SE_FILE_OBJECT, SetNamedSecurityInfoW,
            },
            DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl,
            PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
        },
    };
    let sid = current_user_sid()?;
    let sddl = if dir {
        format!("D:P(A;OICI;FA;;;{sid})")
    } else {
        format!("D:P(A;;FA;;;{sid})")
    };
    let sddl_w: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
    let path_w: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    // SAFETY: all buffers are null-terminated and outlive the calls; the descriptor
    // is freed once after SetNamedSecurityInfoW copies the DACL.
    unsafe {
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_w.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            std::ptr::null_mut(),
        ) == 0
        {
            return Err(Error::Io(std::io::Error::last_os_error()));
        }
        let mut present = 0;
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let mut defaulted = 0;
        if GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted) == 0
            || present == 0
        {
            LocalFree(sd);
            return Err(Error::Io(std::io::Error::last_os_error()));
        }
        let err = SetNamedSecurityInfoW(
            path_w.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            dacl,
            std::ptr::null_mut(),
        );
        LocalFree(sd);
        if err != 0 {
            return Err(Error::Io(std::io::Error::from_raw_os_error(err as i32)));
        }
    }
    Ok(())
}

impl FileRepository {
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
            restrict(&dir, true)?;
            // Records written by older versions may still have an inherited, broader DACL.
            for entry in fs::read_dir(&dir)? {
                let entry = entry?;
                let path = entry.path();
                if entry.file_type()?.is_file() && path.extension().is_some_and(|e| e == "json") {
                    restrict(&path, false)?;
                }
            }
        }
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
        #[cfg(windows)]
        if let Err(e) = restrict(&tmp, false) {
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
        if let Err(e) = fs::rename(&tmp, self.0.join(format!("{name}.json"))) {
            let _ = fs::remove_file(&tmp);
            return Err(e.into());
        }
        #[cfg(unix)]
        fs::File::open(&self.0)?.sync_all()?;
        Ok(())
    }

    fn with_rotation_lock(&self, f: &mut dyn FnMut() -> Result<()>) -> Result<()> {
        use std::time::{Duration, Instant};

        struct RemoveOnDrop<'a>(&'a std::path::Path);
        impl Drop for RemoveOnDrop<'_> {
            fn drop(&mut self) {
                let _ = fs::remove_file(self.0);
            }
        }

        let path = self.0.join(".rotation-lock");
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let mut opts = fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
            match opts.open(&path) {
                Ok(file) => {
                    drop(file);
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    let stale = fs::metadata(&path)
                        .and_then(|m| m.modified())
                        .ok()
                        .and_then(|t| t.elapsed().ok())
                        .is_some_and(|age| age > Duration::from_secs(60));
                    if stale {
                        let _ = fs::remove_file(&path);
                        continue;
                    }
                    if Instant::now() >= deadline {
                        // Another process is rotating; it will publish the successor.
                        return Ok(());
                    }
                    std::thread::sleep(Duration::from_millis(25));
                }
                Err(e) => return Err(e.into()),
            }
        }
        let _guard = RemoveOnDrop(&path);
        f()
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

#[cfg(any(feature = "sqlite", feature = "postgres", feature = "redis"))]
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

/// PostgreSQL repository. Records live in a `dp_keys(name, record)` table.
/// TLS is enabled according to the URL's `sslmode` setting using the operating
/// system trust store and certificate verification.
#[cfg(feature = "postgres")]
pub struct PostgresRepository(Mutex<postgres::Client>);

#[cfg(feature = "postgres")]
impl PostgresRepository {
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
                "CREATE TABLE IF NOT EXISTS dp_keys (name TEXT PRIMARY KEY, record TEXT NOT NULL)",
            )
            .map_err(db)?;
        Ok(Self(Mutex::new(client)))
    }
}

#[cfg(feature = "postgres")]
impl KeyRepository for PostgresRepository {
    fn load(&self) -> Result<Vec<String>> {
        let mut client = self.0.lock().unwrap();
        let rows = client
            .query("SELECT record FROM dp_keys", &[])
            .map_err(db)?;
        rows.into_iter()
            .map(|row| row.try_get(0).map_err(db))
            .collect()
    }
    fn store(&self, name: &str, record: &str) -> Result<()> {
        self.0
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO dp_keys (name, record) VALUES ($1, $2) \
                 ON CONFLICT (name) DO UPDATE SET record = EXCLUDED.record",
                &[&name, &record],
            )
            .map_err(db)?;
        Ok(())
    }
}

/// TLS certificate types accepted by [`RedisRepository::with_tls_certificates`].
#[cfg(feature = "redis")]
pub use redis::{ClientTlsConfig as RedisClientTlsConfig, TlsCertificates as RedisTlsCertificates};

/// All records live in one Redis hash. Enable Redis persistence, or keys (and data) can be lost.
/// `rediss://` URLs use TLS with the operating system trust store and certificate verification;
/// the `#insecure` URL fragment is rejected.
#[cfg(feature = "redis")]
pub struct RedisRepository {
    client: redis::Client,
    hash: String,
}

#[cfg(feature = "redis")]
fn validate_redis_url(url: &str) -> Result<()> {
    if url
        .split_once('#')
        .is_some_and(|(_, fragment)| fragment == "insecure")
    {
        return Err(Error::Config(
            "Redis URL fragments must not disable TLS certificate verification (#insecure)",
        ));
    }
    Ok(())
}

#[cfg(feature = "redis")]
impl RedisRepository {
    /// Opens a Redis repository. Supports `redis://` and `rediss://` URLs; `rediss://`
    /// verifies the server against the operating system trust store. URLs with the
    /// `#insecure` fragment are rejected.
    pub fn new(url: &str, hash: impl Into<String>) -> Result<Self> {
        validate_redis_url(url)?;
        let client = redis::Client::open(url).map_err(db)?;
        Ok(Self {
            client,
            hash: hash.into(),
        })
    }

    /// Opens a Redis repository with caller-supplied TLS certificates, e.g. for a
    /// private CA or client certificate/mTLS. The URL must use the `rediss://` scheme
    /// and must not contain the `#insecure` fragment. Supplying a root certificate
    /// replaces the operating system trust store.
    pub fn with_tls_certificates(
        url: &str,
        hash: impl Into<String>,
        certificates: RedisTlsCertificates,
    ) -> Result<Self> {
        validate_redis_url(url)?;
        let client = redis::Client::build_with_tls(url, certificates).map_err(db)?;
        Ok(Self {
            client,
            hash: hash.into(),
        })
    }

    fn connect(&self) -> Result<redis::Connection> {
        let t = std::time::Duration::from_secs(5);
        let c = self.client.get_connection_with_timeout(t).map_err(db)?;
        c.set_read_timeout(Some(t)).map_err(db)?;
        c.set_write_timeout(Some(t)).map_err(db)?;
        Ok(c)
    }
}

#[cfg(feature = "redis")]
impl KeyRepository for RedisRepository {
    fn load(&self) -> Result<Vec<String>> {
        redis::cmd("HVALS")
            .arg(&self.hash)
            .query(&mut self.connect()?)
            .map_err(db)
    }
    fn store(&self, name: &str, record: &str) -> Result<()> {
        redis::cmd("HSET")
            .arg(&self.hash)
            .arg(name)
            .arg(record)
            .query(&mut self.connect()?)
            .map_err(db)
    }

    fn with_rotation_lock(&self, f: &mut dyn FnMut() -> Result<()>) -> Result<()> {
        let lock_key = format!("{}:rotation-lock", self.hash);
        let token = format!("{:032x}", u128::from_le_bytes(crate::random()));
        let mut conn = self.connect()?;
        let acquired: Option<String> = redis::cmd("SET")
            .arg(&lock_key)
            .arg(&token)
            .arg("NX")
            .arg("PX")
            .arg(30_000)
            .query(&mut conn)
            .map_err(db)?;
        if acquired.is_none() {
            // Another instance is rotating; it will publish the successor.
            return Ok(());
        }
        let result = f();
        let _: std::result::Result<i64, redis::RedisError> = redis::Script::new(
            "if redis.call('GET', KEYS[1]) == ARGV[1] then \
             return redis.call('DEL', KEYS[1]) else return 0 end",
        )
        .key(&lock_key)
        .arg(&token)
        .invoke(&mut conn);
        result
    }
}
