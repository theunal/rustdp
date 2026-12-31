//! Key ring: loading, caching, rotation and revocation.

use std::{
    collections::HashMap,
    sync::{Arc, Condvar, Mutex, RwLock},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use tracing::{error, info, warn};
use zeroize::Zeroizing;

use crate::{
    Error, Result, crypto::AuthenticatedEncryptor, encryptor::KeyEncryptor,
    repository::KeyRepository,
};

pub(crate) const DAY: u64 = 24 * 3600;
/// A successor is created this long before the current key expires, so all instances see it.
const PROPAGATION: u64 = 2 * DAY;
const CLOCK_SKEW: u64 = 300;

pub type KeyId = [u8; 16];

/// Formats and parses [`KeyId`] values as .NET-compatible GUIDs.
///
/// The 16 key-id bytes use the .NET `Guid.ToByteArray()` mixed-endian layout,
/// so `new Guid(key_id_bytes).ToString()` matches [`format_key_id`].
pub trait KeyIdExt {
    /// Formats the key id as a lowercase hyphenated .NET GUID (`D` format).
    fn to_guid_string(&self) -> String;
}

impl KeyIdExt for KeyId {
    fn to_guid_string(&self) -> String {
        format_key_id(self)
    }
}

/// Formats 16 key-id bytes as a lowercase hyphenated .NET GUID (`D` format).
pub fn format_key_id(id: &KeyId) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        id[3],
        id[2],
        id[1],
        id[0],
        id[5],
        id[4],
        id[7],
        id[6],
        id[8],
        id[9],
        id[10],
        id[11],
        id[12],
        id[13],
        id[14],
        id[15]
    )
}

/// Parses a .NET GUID (`D`, `N`, `B` or `P` format, case-insensitive) into key-id bytes.
pub fn parse_key_id(s: &str) -> Result<KeyId> {
    let s = s.trim();
    let (inner, wrapped) =
        if let Some(inner) = s.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
            (inner, true)
        } else if let Some(inner) = s.strip_prefix('(').and_then(|s| s.strip_suffix(')')) {
            (inner, true)
        } else {
            (s, false)
        };
    if wrapped && inner.len() != 36 {
        return Err(Error::Invalid);
    }

    let mut hex = [0u8; 32];
    match inner.len() {
        32 => {
            if !inner.is_ascii() {
                return Err(Error::Invalid);
            }
            hex.copy_from_slice(inner.as_bytes());
        }
        36 => {
            let bytes = inner.as_bytes();
            let mut j = 0;
            for (i, &b) in bytes.iter().enumerate() {
                if matches!(i, 8 | 13 | 18 | 23) {
                    if b != b'-' {
                        return Err(Error::Invalid);
                    }
                } else if j < hex.len() {
                    hex[j] = b;
                    j += 1;
                } else {
                    return Err(Error::Invalid);
                }
            }
            if j != hex.len() {
                return Err(Error::Invalid);
            }
        }
        _ => return Err(Error::Invalid),
    }
    if !hex.iter().all(u8::is_ascii_hexdigit) {
        return Err(Error::Invalid);
    }

    let mut logical = [0u8; 16];
    for (i, byte) in logical.iter_mut().enumerate() {
        let text = std::str::from_utf8(&hex[i * 2..i * 2 + 2]).map_err(|_| Error::Invalid)?;
        *byte = u8::from_str_radix(text, 16).map_err(|_| Error::Invalid)?;
    }

    Ok([
        logical[3],
        logical[2],
        logical[1],
        logical[0],
        logical[5],
        logical[4],
        logical[7],
        logical[6],
        logical[8],
        logical[9],
        logical[10],
        logical[11],
        logical[12],
        logical[13],
        logical[14],
        logical[15],
    ])
}

/// Generates a random UUID v4 in .NET `Guid.ToByteArray()` byte order.
fn new_key_id() -> KeyId {
    let mut id: KeyId = crate::random();
    // The version and variant fields live in canonical bytes 6 and 8, which map
    // to bytes 7 and 8 of the .NET little-endian layout.
    id[7] = (id[7] & 0x0f) | 0x40;
    id[8] = (id[8] & 0x3f) | 0x80;
    id
}

/// Cipher used for payload encryption.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum EncryptionAlgorithm {
    Aes128Cbc,
    Aes192Cbc,
    Aes256Cbc,
    Aes128Gcm,
    Aes192Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
}

/// MAC used when encryption is one of the CBC modes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ValidationAlgorithm {
    HmacSha256,
    HmacSha512,
}

/// Complete payload algorithm descriptor. Older records store `Aes256Gcm` and
/// `ChaCha20Poly1305`; those serialized values are unchanged.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Algorithm {
    #[default]
    Aes256Gcm,
    ChaCha20Poly1305,
    Aes128Gcm,
    Aes192Gcm,
    Aes128CbcHmacSha256,
    Aes192CbcHmacSha256,
    Aes256CbcHmacSha256,
    Aes128CbcHmacSha512,
    Aes192CbcHmacSha512,
    Aes256CbcHmacSha512,
    Custom(String),
}

impl Algorithm {
    pub fn from_parts(encryption: EncryptionAlgorithm, validation: ValidationAlgorithm) -> Self {
        use EncryptionAlgorithm as E;
        use ValidationAlgorithm as V;
        match (encryption, validation) {
            (E::Aes128Cbc, V::HmacSha256) => Algorithm::Aes128CbcHmacSha256,
            (E::Aes192Cbc, V::HmacSha256) => Algorithm::Aes192CbcHmacSha256,
            (E::Aes256Cbc, V::HmacSha256) => Algorithm::Aes256CbcHmacSha256,
            (E::Aes128Cbc, V::HmacSha512) => Algorithm::Aes128CbcHmacSha512,
            (E::Aes192Cbc, V::HmacSha512) => Algorithm::Aes192CbcHmacSha512,
            (E::Aes256Cbc, V::HmacSha512) => Algorithm::Aes256CbcHmacSha512,
            (E::Aes128Gcm, _) => Algorithm::Aes128Gcm,
            (E::Aes192Gcm, _) => Algorithm::Aes192Gcm,
            (E::Aes256Gcm, _) => Algorithm::Aes256Gcm,
            (E::ChaCha20Poly1305, _) => Algorithm::ChaCha20Poly1305,
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
enum Record {
    Key {
        id: String,
        created: u64,
        activates: u64,
        expires: u64,
        algorithm: Algorithm,
        encryptor: String,
        secret: String,
    },
    Revocation {
        key_id: String,
        revoked_at: u64,
        reason: String,
    },
}

/// What is actually stored: the record plus an HMAC over its exact bytes.
#[derive(Serialize, Deserialize)]
struct Signed {
    body: String,
    mac: String,
}

pub(crate) type IntegrityKey = Zeroizing<[u8; 32]>;
type Fetched = (HashMap<KeyId, Key>, Vec<(KeyId, String, u64)>);

fn mac(key: &IntegrityKey, body: &str) -> Hmac<Sha256> {
    let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(&**key).expect("any length");
    m.update(body.as_bytes());
    m
}

fn aad(id: &str, created: u64, activates: u64, expires: u64, alg: &Algorithm, enc: &str) -> String {
    format!("dp2|{id}|{created}|{activates}|{expires}|{alg:?}|{enc}")
}

pub(crate) struct Key {
    pub id: KeyId,
    pub created: u64,
    pub activates: u64,
    pub expires: u64,
    pub algorithm: Algorithm,
    pub encryptor: String,
    pub secret: Zeroizing<Vec<u8>>,
    pub revoked: Option<String>,
    pub revoked_at: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyStatus {
    Pending,
    Active,
    Expired,
    Revoked,
}

#[derive(Clone, Debug)]
pub struct KeyInfo {
    pub id: KeyId,
    pub created: SystemTime,
    pub activates: SystemTime,
    pub expires: SystemTime,
    pub algorithm: Algorithm,
    /// Kind of the encryptor protecting this key's material at rest.
    pub encryptor: String,
    pub status: KeyStatus,
    pub revocation_reason: Option<String>,
    pub revoked_at: Option<SystemTime>,
}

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

/// Raw key material and metadata returned by a [`KeyResolver`].
pub struct ResolvedKey {
    pub created: SystemTime,
    pub activates: SystemTime,
    pub expires: SystemTime,
    pub algorithm: Algorithm,
    pub secret: Vec<u8>,
    pub revoked: bool,
}

impl ResolvedKey {
    pub fn new(
        secret: impl Into<Vec<u8>>,
        algorithm: Algorithm,
        created: SystemTime,
        activates: SystemTime,
        expires: SystemTime,
    ) -> Self {
        Self {
            created,
            activates,
            expires,
            algorithm,
            secret: secret.into(),
            revoked: false,
        }
    }
}

/// Equivalent of `IKeyResolver`: resolves key ids missing from the local key ring.
///
/// The resolved key is used only to unprotect existing payloads; new payloads are
/// always protected with the local key ring. Results are not cached, so external
/// revocation and changes are observed on the next lookup. Return `Ok(None)` when
/// the key is unknown, or `Err(...)` when the external store could not be queried.
pub trait KeyResolver: Send + Sync {
    fn resolve(&self, id: &KeyId) -> Result<Option<ResolvedKey>>;
}

impl<T: KeyResolver + ?Sized> KeyResolver for Arc<T> {
    fn resolve(&self, id: &KeyId) -> Result<Option<ResolvedKey>> {
        (**self).resolve(id)
    }
}

impl<T: KeyResolver + ?Sized> KeyResolver for Box<T> {
    fn resolve(&self, id: &KeyId) -> Result<Option<ResolvedKey>> {
        (**self).resolve(id)
    }
}

struct State {
    keys: HashMap<KeyId, Arc<Key>>,
    /// Only grows: deleting a revocation record does not un-revoke in a running instance.
    revoked: HashMap<KeyId, (String, u64)>,
    /// Last successful load.
    loaded: Instant,
    /// Last finished attempt, successful or not.
    attempted: Instant,
    /// A record failed verification; the cache must not be used.
    broken: bool,
    last_miss: Option<Instant>,
}

pub(crate) struct Options {
    pub lifetime: Duration,
    pub algorithm: Algorithm,
    pub auto_generate: bool,
    pub refresh: Duration,
    pub miss_refresh: Duration,
    pub max_stale: Duration,
    pub retry: Duration,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            lifetime: Duration::from_secs(90 * DAY),
            algorithm: Algorithm::default(),
            auto_generate: true,
            refresh: Duration::from_secs(300),
            miss_refresh: Duration::from_secs(5),
            max_stale: Duration::from_secs(900),
            retry: Duration::from_secs(5),
        }
    }
}

pub(crate) type Clock = Arc<dyn Fn() -> u64 + Send + Sync>;

pub(crate) fn system_clock() -> Clock {
    Arc::new(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock before 1970")
            .as_secs()
    })
}

pub(crate) struct Ring {
    repo: Box<dyn KeyRepository>,
    /// The first one encrypts new keys; all of them may decrypt.
    encryptors: Vec<Box<dyn KeyEncryptor>>,
    /// The first one signs new records; all of them may verify.
    integrity: Vec<IntegrityKey>,
    escrow: Vec<Box<dyn KeyEscrowSink>>,
    resolver: Option<Box<dyn KeyResolver>>,
    custom: HashMap<String, Arc<dyn AuthenticatedEncryptor>>,
    options: Options,
    pub clock: Clock,
    state: RwLock<State>,
    /// Held while talking to storage for a reload. Never needed to read the cache.
    loader: Mutex<()>,
    writer: Mutex<()>,
    rotation_failed: Mutex<Option<Instant>>,
    revision: (Mutex<u64>, Condvar),
}

impl Ring {
    #[allow(clippy::too_many_arguments)]
    pub fn open(
        repo: Box<dyn KeyRepository>,
        encryptors: Vec<Box<dyn KeyEncryptor>>,
        integrity: Vec<IntegrityKey>,
        escrow: Vec<Box<dyn KeyEscrowSink>>,
        resolver: Option<Box<dyn KeyResolver>>,
        custom: HashMap<String, Arc<dyn AuthenticatedEncryptor>>,
        options: Options,
        clock: Clock,
    ) -> Result<Self> {
        let now = Instant::now();
        let state = State {
            keys: HashMap::new(),
            revoked: HashMap::new(),
            loaded: now,
            attempted: now,
            broken: false,
            last_miss: None,
        };
        let ring = Ring {
            repo,
            encryptors,
            integrity,
            escrow,
            resolver,
            custom,
            options,
            clock,
            state: state.into(),
            loader: Mutex::new(()),
            writer: Mutex::new(()),
            rotation_failed: Mutex::new(None),
            revision: (Mutex::new(0), Condvar::new()),
        };
        ring.reload()?;
        Ok(ring)
    }

    pub fn custom_algorithm(&self, kind: &str) -> Option<Arc<dyn AuthenticatedEncryptor>> {
        self.custom.get(kind).cloned()
    }

    fn bump(&self) {
        let (lock, cv) = &self.revision;
        let mut revision = lock.lock().unwrap();
        *revision = revision.wrapping_add(1);
        cv.notify_all();
    }

    pub fn now(&self) -> u64 {
        (self.clock)()
    }

    fn open_record(&self, raw: &str) -> Result<Record> {
        let signed: Signed = serde_json::from_str(raw).map_err(|_| Error::Tampered)?;
        let tag = B64.decode(&signed.mac).map_err(|_| Error::Tampered)?;
        if !self
            .integrity
            .iter()
            .any(|k| mac(k, &signed.body).verify_slice(&tag).is_ok())
        {
            return Err(Error::Tampered);
        }
        Ok(serde_json::from_str(&signed.body)?)
    }

    fn write_record(&self, name: &str, record: &Record) -> Result<()> {
        let body = serde_json::to_string(record)?;
        let tag = B64.encode(mac(&self.integrity[0], &body).finalize().into_bytes());
        self.repo
            .store(name, &serde_json::to_string(&Signed { body, mac: tag })?)
    }

    /// Reads and verifies the whole repository without touching the cache.
    fn fetch(&self) -> Result<Fetched> {
        let mut keys = HashMap::new();
        let mut revocations = Vec::new();
        for raw in self.repo.load()? {
            match self.open_record(&raw)? {
                Record::Key {
                    id,
                    created,
                    activates,
                    expires,
                    algorithm,
                    encryptor,
                    secret,
                } => {
                    let bytes: KeyId = decode_id(&id)?;
                    let blob = B64.decode(&secret).map_err(|_| Error::Invalid)?;
                    let aad = aad(&id, created, activates, expires, &algorithm, &encryptor);
                    let secret = self
                        .encryptors
                        .iter()
                        .filter(|e| e.kind() == encryptor)
                        .find_map(|e| e.decrypt(&blob, aad.as_bytes()).ok())
                        .ok_or_else(|| Error::Encryptor(format!("cannot decrypt key {id}")))?;
                    let key = Key {
                        id: bytes,
                        created,
                        activates,
                        expires,
                        algorithm,
                        encryptor,
                        secret,
                        revoked: None,
                        revoked_at: None,
                    };
                    keys.insert(bytes, key);
                }
                Record::Revocation {
                    key_id,
                    revoked_at,
                    reason,
                } => {
                    revocations.push((decode_id(&key_id)?, reason, revoked_at));
                }
            }
        }
        Ok((keys, revocations))
    }

    /// Caller holds `loader`, so an older load can never overwrite a newer one.
    fn reload_locked(&self) -> Result<()> {
        let fetched = self.fetch();
        let mut state = self.state.write().unwrap();
        state.attempted = Instant::now();
        match fetched {
            Ok((fetched_keys, revocations)) => {
                let was_broken = state.broken;
                let mut revocations_changed = false;
                for (id, reason, revoked_at) in revocations {
                    if let std::collections::hash_map::Entry::Vacant(entry) =
                        state.revoked.entry(id)
                    {
                        entry.insert((reason, revoked_at));
                        revocations_changed = true;
                    }
                }
                let mut changes = state.keys.len() != fetched_keys.len();
                let mut keys = HashMap::with_capacity(fetched_keys.len());
                for (id, mut k) in fetched_keys {
                    if let Some((reason, at)) = state.revoked.get(&id) {
                        k.revoked = Some(reason.clone());
                        k.revoked_at = Some(*at);
                    }
                    if let Some(old) = state.keys.get(&id) {
                        if old.revoked != k.revoked
                            || old.revoked_at != k.revoked_at
                            || old.created != k.created
                            || old.activates != k.activates
                            || old.expires != k.expires
                            || old.algorithm != k.algorithm
                            || old.encryptor != k.encryptor
                        {
                            changes = true;
                        }
                    } else {
                        changes = true;
                    }
                    keys.insert(id, Arc::new(k));
                }
                state.keys = keys;
                state.loaded = state.attempted;
                state.broken = false;
                drop(state);
                if changes || revocations_changed || was_broken {
                    self.bump();
                }
                Ok(())
            }
            Err(e @ (Error::Io(_) | Error::Storage(_))) => {
                warn!(error = %e, "key storage unavailable");
                Err(e)
            }
            Err(e) => {
                // not an outage: fail closed until a load succeeds
                state.broken = true;
                error!(error = %e, "key ring verification failed");
                Err(e)
            }
        }
    }

    fn reload(&self) -> Result<()> {
        let _l = self.loader.lock().unwrap();
        self.reload_locked()
    }

    fn is_fresh(&self) -> bool {
        let s = self.state.read().unwrap();
        !s.broken && s.loaded.elapsed() < self.options.refresh
    }

    /// (cache may still be served, a failed attempt was too recent to try again)
    fn staleness(&self) -> (bool, bool) {
        let s = self.state.read().unwrap();
        let limit = self.options.refresh.saturating_add(self.options.max_stale);
        let failed = s.broken || s.attempted > s.loaded;
        (
            !s.broken && s.loaded.elapsed() < limit,
            failed && s.attempted.elapsed() < self.options.retry,
        )
    }

    /// One thread refreshes; the others keep using the cache while it is within `max_stale`.
    fn ensure_fresh(&self) -> Result<()> {
        if self.is_fresh() {
            return Ok(());
        }
        let (usable, backoff) = self.staleness();
        if usable {
            if !backoff
                && let Ok(_l) = self.loader.try_lock()
                && !self.is_fresh()
            {
                return match self.reload_locked() {
                    Err(Error::Io(_) | Error::Storage(_)) if self.staleness().0 => Ok(()),
                    other => other,
                };
            }
            return Ok(());
        }
        let _l = self.loader.lock().unwrap();
        if self.is_fresh() {
            return Ok(()); // loaded while we waited
        }
        if self.staleness().1 {
            return Err(Error::Unavailable); // do not queue every caller behind a dead store
        }
        self.reload_locked()
    }

    fn pick(&self) -> Option<Arc<Key>> {
        let now = self.now();
        self.state
            .read()
            .unwrap()
            .keys
            .values()
            .filter(|k| k.revoked.is_none() && k.activates <= now + CLOCK_SKEW && now < k.expires)
            .max_by_key(|k| (k.activates, k.id))
            .cloned()
    }

    fn needs_successor(&self, current: &Key) -> bool {
        current.expires <= self.now() + PROPAGATION
            && !self.state.read().unwrap().keys.values().any(|k| {
                k.revoked.is_none() && k.activates <= current.expires && k.expires > current.expires
            })
    }

    /// Best effort: the current key is still good, so failures are only logged.
    fn rotate(&self, current: &Key) {
        let Ok(_guard) = self.writer.try_lock() else {
            return;
        };
        let mut failed = self.rotation_failed.lock().unwrap();
        if failed.is_some_and(|t| t.elapsed() < self.options.retry) {
            return;
        }
        let result = self.reload().and_then(|()| {
            if self.needs_successor(current) {
                self.create(
                    current.expires,
                    self.now() + self.options.lifetime.as_secs(),
                )?;
            }
            Ok(())
        });
        *failed = result.err().map(|e| {
            warn!(error = %e, "key rotation failed, will retry");
            Instant::now()
        });
    }

    /// The key that new payloads are protected with, rotating if necessary.
    pub fn default_key(&self) -> Result<Arc<Key>> {
        self.ensure_fresh()?;
        if let Some(k) = self.pick() {
            if self.options.auto_generate && self.needs_successor(&k) {
                self.rotate(&k);
            }
            return Ok(k);
        }
        let _guard = self.writer.lock().unwrap();
        if let Some(k) = self.pick() {
            return Ok(k); // created while we waited
        }
        self.reload()?; // another instance may have created one
        match self.pick() {
            Some(k) => Ok(k),
            None if self.options.auto_generate => {
                let now = self.now();
                self.create(now, now + self.options.lifetime.as_secs())?;
                self.pick().ok_or(Error::NoKey)
            }
            None => Err(Error::NoKey),
        }
    }

    pub fn current_id(&self) -> Option<KeyId> {
        self.pick().map(|k| k.id)
    }

    pub fn find(&self, id: &KeyId) -> Result<Arc<Key>> {
        self.ensure_fresh()?;
        let cached = || self.state.read().unwrap().keys.get(id).cloned();
        if let Some(k) = cached() {
            return Ok(k);
        }
        {
            // wait for a load in progress, then reload at most once per `miss_refresh`
            let _l = self.loader.lock().unwrap();
            if let Some(k) = cached() {
                return Ok(k);
            }
            let due = {
                let s = self.state.read().unwrap();
                s.last_miss
                    .is_none_or(|t| t.elapsed() >= self.options.miss_refresh)
            };
            if due {
                self.state.write().unwrap().last_miss = Some(Instant::now());
                self.reload_locked()?;
            }
            if let Some(k) = cached() {
                return Ok(k);
            }
        }
        if let Some(k) = self.resolve(id)? {
            return Ok(k);
        }
        Err(Error::Invalid)
    }

    fn resolve(&self, id: &KeyId) -> Result<Option<Arc<Key>>> {
        let Some(resolver) = &self.resolver else {
            return Ok(None);
        };
        let Some(resolved) = resolver.resolve(id)? else {
            return Ok(None);
        };
        let ResolvedKey {
            created,
            activates,
            expires,
            algorithm,
            secret,
            revoked,
        } = resolved;
        let secret = Zeroizing::new(secret);
        if secret.is_empty() {
            return Err(Error::Resolver(
                "resolved key secret cannot be empty".into(),
            ));
        }
        let invalid_date = || Error::Resolver("resolved key has a date before 1970".into());
        let created = secs(created).map_err(|_| invalid_date())?;
        let activates = secs(activates).map_err(|_| invalid_date())?;
        let expires = secs(expires).map_err(|_| invalid_date())?;
        if expires <= activates {
            return Err(Error::Resolver(
                "resolved key must expire after it activates".into(),
            ));
        }
        Ok(Some(Arc::new(Key {
            id: *id,
            created,
            activates,
            expires,
            algorithm,
            encryptor: "resolver".into(),
            secret,
            revoked_at: revoked.then(|| self.now()),
            revoked: revoked.then(|| "resolved key is revoked".into()),
        })))
    }

    fn create(&self, activates: u64, expires: u64) -> Result<KeyId> {
        let id_bytes = new_key_id();
        let id = format_key_id(&id_bytes);
        let created = self.now();
        let algorithm = self.options.algorithm.clone();
        let enc = &self.encryptors[0];
        let master = Zeroizing::new(crate::random::<32>());
        for sink in &self.escrow {
            let key = EscrowedKey {
                id: id_bytes,
                created: time(created),
                activates: time(activates),
                expires: time(expires),
                algorithm: &algorithm,
                secret: &master[..],
            };
            sink.store(&key)?;
        }
        let aad = aad(&id, created, activates, expires, &algorithm, enc.kind());
        let secret = B64.encode(enc.encrypt(&*master, aad.as_bytes())?);
        let name = format!("key-{id}");
        let record = Record::Key {
            id: id.clone(),
            created,
            activates,
            expires,
            algorithm,
            secret,
            encryptor: enc.kind().to_owned(),
        };
        self.write_record(&name, &record)?;
        info!(key = %id, activates, expires, "key created");
        self.reload()?;
        Ok(id_bytes)
    }

    fn revoke(&self, id: &KeyId, reason: &str, revoked_at: u64) -> Result<()> {
        let key_id = format_key_id(id);
        let name = format!("revocation-{key_id}");
        let record = Record::Revocation {
            key_id: key_id.clone(),
            revoked_at,
            reason: reason.into(),
        };
        self.write_record(&name, &record)?;
        warn!(key = %key_id, reason, "key revoked");
        // effective here at once, even if the next reload fails
        let mut state = self.state.write().unwrap();
        state.revoked.insert(*id, (reason.into(), revoked_at));
        if let Some(old) = state.keys.get(id) {
            let revoked = Key {
                id: old.id,
                created: old.created,
                activates: old.activates,
                expires: old.expires,
                algorithm: old.algorithm.clone(),
                encryptor: old.encryptor.clone(),
                secret: old.secret.clone(),
                revoked: Some(reason.into()),
                revoked_at: Some(revoked_at),
            };
            state.keys.insert(*id, Arc::new(revoked));
        }
        drop(state);
        self.bump();
        Ok(())
    }
}

fn decode_id(s: &str) -> Result<KeyId> {
    parse_key_id(s).or_else(|_| {
        B64.decode(s)
            .ok()
            .and_then(|v| v.try_into().ok())
            .ok_or(Error::Invalid)
    })
}

fn time(secs: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(secs)
}

fn secs(t: SystemTime) -> Result<u64> {
    t.duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| Error::Config("date before 1970"))
}

/// Equivalent of `IKeyManager`.
#[derive(Clone)]
pub struct KeyManager(pub(crate) Arc<Ring>);

impl KeyManager {
    /// Reloads now, e.g. after another instance revoked a key.
    pub fn refresh(&self) -> Result<()> {
        self.0.reload()
    }

    /// Monotonic local revision, increased whenever the key ring changes.
    pub fn revision(&self) -> u64 {
        *self.0.revision.0.lock().unwrap()
    }

    /// Waits until the revision differs from `since` or `timeout` passes.
    /// Returns the current revision. Only local changes wake waiters; call
    /// [`Self::refresh`] to pick up changes made by another instance.
    pub fn wait_for_change(&self, since: u64, timeout: Duration) -> u64 {
        let (lock, cv) = &self.0.revision;
        let guard = lock.lock().unwrap();
        let (guard, _) = cv
            .wait_timeout_while(guard, timeout, |revision| *revision == since)
            .unwrap();
        *guard
    }

    pub fn keys(&self) -> Result<Vec<KeyInfo>> {
        self.0.reload()?;
        let now = self.0.now();
        let mut out: Vec<_> = self
            .0
            .state
            .read()
            .unwrap()
            .keys
            .values()
            .map(|k| KeyInfo {
                id: k.id,
                created: time(k.created),
                activates: time(k.activates),
                expires: time(k.expires),
                algorithm: k.algorithm.clone(),
                encryptor: k.encryptor.clone(),
                status: if k.revoked.is_some() {
                    KeyStatus::Revoked
                } else if now >= k.expires {
                    KeyStatus::Expired
                } else if now + CLOCK_SKEW < k.activates {
                    KeyStatus::Pending
                } else {
                    KeyStatus::Active
                },
                revocation_reason: k.revoked.clone(),
                revoked_at: k.revoked_at.map(time),
            })
            .collect();
        out.sort_by_key(|k| (k.created, k.id));
        Ok(out)
    }

    pub fn create_key(&self, activates: SystemTime, expires: SystemTime) -> Result<KeyId> {
        let (a, e) = (secs(activates)?, secs(expires)?);
        if e <= a {
            return Err(Error::Config("key must expire after it activates"));
        }
        let _guard = self.0.writer.lock().unwrap();
        self.0.create(a, e)
    }

    pub fn revoke_key(&self, id: KeyId, reason: &str) -> Result<()> {
        let _guard = self.0.writer.lock().unwrap();
        self.0.reload()?;
        if !self.0.state.read().unwrap().keys.contains_key(&id) {
            return Err(Error::UnknownKey);
        }
        let now = self.0.now();
        self.0.revoke(&id, reason, now)?;
        self.0.reload()
    }

    /// Revokes every key that exists in storage right now.
    pub fn revoke_all(&self, reason: &str) -> Result<()> {
        let _guard = self.0.writer.lock().unwrap();
        self.0.reload()?;
        let ids: Vec<KeyId> = self.0.state.read().unwrap().keys.keys().copied().collect();
        let now = self.0.now();
        for id in ids {
            self.0.revoke(&id, reason, now)?;
        }
        self.0.reload()
    }

    /// Revokes keys created strictly before `revocation_date`.
    pub fn revoke_all_before(&self, revocation_date: SystemTime, reason: &str) -> Result<()> {
        let at = secs(revocation_date)?;
        let _guard = self.0.writer.lock().unwrap();
        self.0.reload()?;
        let ids: Vec<KeyId> = self
            .0
            .state
            .read()
            .unwrap()
            .keys
            .values()
            .filter(|k| k.created < at)
            .map(|k| k.id)
            .collect();
        for id in ids {
            self.0.revoke(&id, reason, at)?;
        }
        self.0.reload()
    }
}
