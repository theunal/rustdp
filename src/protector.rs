use std::{
    collections::HashMap,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::{
    Algorithm, EncryptionAlgorithm, Error, KeyManager, Result, ValidationAlgorithm,
    crypto::{self, AuthenticatedEncryptor, subkey_len},
    encryptor::{KekEncryptor, KeyEncryptor},
    escrow::KeyEscrowSink,
    keys::{Clock, DAY, Key, KeyId, KeyResolver, Options, Ring, system_clock},
    repository::{FileRepository, KeyRepository, MemoryRepository},
};

const MAGIC: [u8; 4] = *b"RDP2";
const HEADER: usize = 4 + 16 + 32 + 12; // magic | key id | salt | nonce
const NORMAL: u8 = 0;
const TIME_LIMITED: u8 = 1;

pub struct DataProtectionBuilder {
    repo: Box<dyn KeyRepository>,
    encryptors: Vec<Box<dyn KeyEncryptor>>,
    escrow: Vec<Box<dyn KeyEscrowSink>>,
    resolver: Option<Box<dyn KeyResolver>>,
    custom: HashMap<String, Arc<dyn AuthenticatedEncryptor>>,
    options: Options,
    app: String,
    integrity: Vec<Zeroizing<[u8; 32]>>,
    pub(crate) clock: Clock,
}

impl DataProtectionBuilder {
    /// Payloads can only be read by providers with the same application name.
    pub fn application_name(mut self, name: impl Into<String>) -> Self {
        self.app = name.into();
        self
    }
    /// How long each key stays active after activation. Default 90 days, minimum 7.
    pub fn key_lifetime(mut self, lifetime: Duration) -> Self {
        self.options.lifetime = lifetime;
        self
    }
    /// Applies to newly created keys; old keys keep their own algorithm.
    pub fn algorithm(mut self, algorithm: Algorithm) -> Self {
        self.options.algorithm = algorithm;
        self
    }
    /// Selects encryption and, for CBC modes, validation for newly created keys.
    pub fn cryptographic_algorithms(
        mut self,
        encryption: EncryptionAlgorithm,
        validation: ValidationAlgorithm,
    ) -> Self {
        self.options.algorithm = Algorithm::from_parts(encryption, validation);
        self
    }
    /// Registers a custom payload encryptor. Select it for new keys with
    /// `.algorithm(Algorithm::Custom(kind.into()))`.
    pub fn custom_algorithm(mut self, encryptor: impl AuthenticatedEncryptor + 'static) -> Self {
        self.custom
            .insert(encryptor.kind().to_owned(), Arc::new(encryptor));
        self
    }
    /// Receives raw key material before a new key is persisted.
    pub fn add_escrow_sink(mut self, sink: impl KeyEscrowSink + 'static) -> Self {
        self.escrow.push(Box::new(sink));
        self
    }
    /// Equivalent of `IKeyResolver`: resolves key ids missing from the local key ring
    /// so existing payloads can still be unprotected. Replaces any previous resolver.
    pub fn key_resolver(mut self, resolver: impl KeyResolver + 'static) -> Self {
        self.resolver = Some(Box::new(resolver));
        self
    }
    pub fn disable_automatic_key_generation(mut self) -> Self {
        self.options.auto_generate = false;
        self
    }
    /// How often the cached key ring is reloaded (default 5 min). Bounds revocation delay.
    pub fn refresh_interval(mut self, every: Duration) -> Self {
        self.options.refresh = every;
        self
    }
    /// Minimum gap between reloads caused by unknown key ids (default 5 s).
    pub fn miss_refresh_interval(mut self, every: Duration) -> Self {
        self.options.miss_refresh = every;
        self
    }
    /// How long past a due refresh the cache is still served if storage is down (default 15 min).
    /// Worst case revocation delay is `refresh_interval + max_stale`.
    pub fn max_stale(mut self, how_long: Duration) -> Self {
        self.options.max_stale = how_long;
        self
    }
    /// Minimum gap between attempts after a storage failure (default 5 s).
    pub fn retry_interval(mut self, every: Duration) -> Self {
        self.options.retry = every;
        self
    }
    /// Secret that authenticates stored records. Derived automatically for KEK and certificate;
    /// required for DPAPI. The first call signs, later calls only verify (for rotation).
    pub fn integrity_key(mut self, key: [u8; 32]) -> Self {
        self.integrity.push(Zeroizing::new(key));
        self
    }
    /// An old KEK or certificate, used only to read existing keys.
    pub fn add_decryptor(mut self, decryptor: impl KeyEncryptor + 'static) -> Self {
        self.encryptors.push(Box::new(decryptor));
        self
    }
    pub fn build(self) -> Result<DataProtectionProvider> {
        if self.options.lifetime < Duration::from_secs(7 * DAY)
            || self.options.lifetime > Duration::from_secs(36_500 * DAY)
        {
            return Err(Error::Config(
                "key lifetime must be between 7 days and 100 years",
            ));
        }
        if self.custom.keys().any(|kind| kind.is_empty()) {
            return Err(Error::Config("custom algorithm kind cannot be empty"));
        }
        if let Algorithm::Custom(kind) = &self.options.algorithm
            && !self.custom.contains_key(kind)
        {
            return Err(Error::Config("custom algorithm is not registered"));
        }
        let mut integrity = self.integrity;
        if integrity.is_empty() && self.encryptors[0].integrity_key().is_none() {
            return Err(Error::Config(
                "integrity_key is required with this encryptor",
            ));
        }
        integrity.extend(self.encryptors.iter().filter_map(|e| e.integrity_key()));
        let ring = Ring::open(
            self.repo,
            self.encryptors,
            integrity,
            self.escrow,
            self.resolver,
            self.custom,
            self.options,
            self.clock,
        )?;
        Ok(DataProtectionProvider {
            ring: Arc::new(ring),
            app: self.app.into(),
        })
    }
}

/// Equivalent of `IDataProtectionProvider`.
#[derive(Clone)]
pub struct DataProtectionProvider {
    ring: Arc<Ring>,
    app: Arc<str>,
}

impl DataProtectionProvider {
    pub fn builder(
        repo: impl KeyRepository + 'static,
        encryptor: impl KeyEncryptor + 'static,
    ) -> DataProtectionBuilder {
        DataProtectionBuilder {
            repo: Box::new(repo),
            encryptors: vec![Box::new(encryptor)],
            escrow: Vec::new(),
            resolver: None,
            custom: HashMap::new(),
            options: Options::default(),
            app: String::new(),
            integrity: Vec::new(),
            clock: system_clock(),
        }
    }

    /// Keys in `dir`, encrypted with `kek`, default settings.
    pub fn new(dir: impl Into<std::path::PathBuf>, kek: [u8; 32]) -> Result<Self> {
        Self::builder(FileRepository::new(dir)?, KekEncryptor::new(kek)).build()
    }

    /// In-memory keys with a random KEK. Nothing survives the process.
    pub fn ephemeral() -> Result<Self> {
        Self::builder(
            MemoryRepository::default(),
            KekEncryptor::new(crate::random()),
        )
        .build()
    }

    pub fn key_manager(&self) -> KeyManager {
        KeyManager(self.ring.clone())
    }

    pub fn create_protector(&self, purpose: &str) -> DataProtector {
        DataProtector {
            ring: self.ring.clone(),
            app: self.app.clone(),
            purposes: vec![purpose.to_owned()],
        }
    }
}

/// Result of [`DataProtector::dangerous_unprotect`].
#[derive(Debug)]
pub struct Unprotected {
    pub data: Vec<u8>,
    /// Not protected with the current key: protect it again.
    pub requires_migration: bool,
    pub was_revoked: bool,
}

/// Equivalent of `IDataProtector`.
#[derive(Clone)]
pub struct DataProtector {
    ring: Arc<Ring>,
    app: Arc<str>,
    purposes: Vec<String>,
}

impl DataProtector {
    pub fn create_protector(&self, sub: &str) -> Self {
        let mut p = self.clone();
        p.purposes.push(sub.to_owned());
        p
    }

    pub fn to_time_limited(&self) -> TimeLimitedDataProtector {
        TimeLimitedDataProtector(self.clone())
    }

    /// Per payload key. Length prefixes keep ["ab","c"] and ["a","bc"] different;
    /// `kind` keeps time-limited payloads out of reach of any purpose string.
    fn derive(&self, key: &Key, salt: &[u8], kind: u8) -> Result<Zeroizing<Vec<u8>>> {
        let mut info = MAGIC.to_vec();
        info.push(kind);
        for part in std::iter::once(&*self.app).chain(self.purposes.iter().map(String::as_str)) {
            info.extend((part.len() as u64).to_be_bytes());
            info.extend(part.as_bytes());
        }
        let mut out = Zeroizing::new(vec![0u8; subkey_len(&key.algorithm)]);
        Hkdf::<Sha256>::new(Some(salt), &key.secret)
            .expand(&info, &mut out[..])
            .map_err(|_| Error::Invalid)?;
        Ok(out)
    }

    fn seal(&self, plaintext: &[u8], kind: u8) -> Result<Vec<u8>> {
        let key = self.ring.default_key()?;
        let salt = crate::random::<32>();
        let nonce = crate::random::<12>();
        let mut out = Vec::with_capacity(HEADER + plaintext.len() + 16);
        out.extend(MAGIC);
        out.extend(key.id);
        out.extend(salt);
        out.extend(nonce);
        let sub = self.derive(&key, &salt, kind)?;
        let custom = match &key.algorithm {
            Algorithm::Custom(kind) => self.ring.custom_algorithm(kind),
            _ => None,
        };
        let body = crypto::seal(
            &key.algorithm,
            custom.as_deref(),
            &sub,
            &nonce,
            plaintext,
            &out,
        )?;
        out.extend(body);
        Ok(out)
    }

    fn unseal(
        &self,
        data: &[u8],
        kind: u8,
        ignore_revocation: bool,
    ) -> Result<(Vec<u8>, Arc<Key>)> {
        if data.len() <= HEADER || data[..4] != MAGIC {
            return Err(Error::Invalid);
        }
        let id: KeyId = data[4..20].try_into().map_err(|_| Error::Invalid)?;
        let key = self.ring.find(&id)?; // expired keys can still decrypt
        if key.revoked.is_some() && !ignore_revocation {
            return Err(Error::Revoked);
        }
        let sub = self.derive(&key, &data[20..52], kind)?;
        let (aad, body) = data.split_at(HEADER);
        let nonce = &data[52..HEADER];
        let custom = match &key.algorithm {
            Algorithm::Custom(kind) => self.ring.custom_algorithm(kind),
            _ => None,
        };
        let plain = crypto::open(&key.algorithm, custom.as_deref(), &sub, nonce, body, aad)?;
        Ok((plain, key))
    }

    pub fn protect(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
        self.seal(plaintext, NORMAL)
    }

    pub fn unprotect(&self, data: &[u8]) -> Result<Vec<u8>> {
        Ok(self.unseal(data, NORMAL, false)?.0)
    }

    /// Can read payloads of revoked keys. Treat such data as possibly forged:
    /// a leaked key lets an attacker create it.
    pub fn dangerous_unprotect(&self, data: &[u8], ignore_revocation: bool) -> Result<Unprotected> {
        let (data, key) = self.unseal(data, NORMAL, ignore_revocation)?;
        let was_revoked = key.revoked.is_some();
        let requires_migration = was_revoked || self.ring.current_id() != Some(key.id);
        Ok(Unprotected {
            data,
            requires_migration,
            was_revoked,
        })
    }

    pub fn protect_str(&self, s: &str) -> Result<String> {
        Ok(B64.encode(self.protect(s.as_bytes())?))
    }

    pub fn unprotect_str(&self, s: &str) -> Result<String> {
        let raw = B64.decode(s).map_err(|_| Error::Invalid)?;
        String::from_utf8(self.unprotect(&raw)?).map_err(|_| Error::Invalid)
    }
}

/// Equivalent of `ITimeLimitedDataProtector`. Expiry has one second precision.
#[derive(Clone)]
pub struct TimeLimitedDataProtector(DataProtector);

impl TimeLimitedDataProtector {
    pub fn create_protector(&self, sub: &str) -> Self {
        Self(self.0.create_protector(sub))
    }

    pub fn protect_until(&self, data: &[u8], expires: SystemTime) -> Result<Vec<u8>> {
        let secs = expires
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        self.protect_at(data, secs)
    }

    pub fn protect(&self, data: &[u8], ttl: Duration) -> Result<Vec<u8>> {
        self.protect_at(data, self.0.ring.now().saturating_add(ttl.as_secs()))
    }

    fn protect_at(&self, data: &[u8], expires: u64) -> Result<Vec<u8>> {
        let mut buf = Zeroizing::new(Vec::with_capacity(8 + data.len()));
        buf.extend(expires.to_be_bytes());
        buf.extend_from_slice(data);
        self.0.seal(&buf, TIME_LIMITED)
    }

    pub fn unprotect_with_expiry(&self, data: &[u8]) -> Result<(Vec<u8>, SystemTime)> {
        let buf = Zeroizing::new(self.0.unseal(data, TIME_LIMITED, false)?.0);
        let (exp, body) = buf.split_first_chunk::<8>().ok_or(Error::Invalid)?;
        let exp = u64::from_be_bytes(*exp);
        if self.0.ring.now() >= exp {
            return Err(Error::Expired);
        }
        let when = UNIX_EPOCH
            .checked_add(Duration::from_secs(exp))
            .ok_or(Error::Invalid)?;
        Ok((body.to_vec(), when))
    }

    pub fn unprotect(&self, data: &[u8]) -> Result<Vec<u8>> {
        Ok(self.unprotect_with_expiry(data)?.0)
    }

    pub fn protect_str(&self, s: &str, ttl: Duration) -> Result<String> {
        Ok(B64.encode(self.protect(s.as_bytes(), ttl)?))
    }

    pub fn unprotect_str(&self, s: &str) -> Result<String> {
        let raw = B64.decode(s).map_err(|_| Error::Invalid)?;
        String::from_utf8(self.unprotect(&raw)?).map_err(|_| Error::Invalid)
    }
}
