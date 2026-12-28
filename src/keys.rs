//! Key ring: loading, caching, rotation and revocation.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex, RwLock},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use tracing::{error, info, warn};
use zeroize::Zeroizing;

use crate::{Error, Result, encryptor::KeyEncryptor, repository::KeyRepository};

pub(crate) const DAY: u64 = 24 * 3600;
/// A successor is created this long before the current key expires, so all instances see it.
const PROPAGATION: u64 = 2 * DAY;
const CLOCK_SKEW: u64 = 300;

pub type KeyId = [u8; 16];

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Algorithm {
    #[default]
    Aes256Gcm,
    ChaCha20Poly1305,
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
type Fetched = (HashMap<KeyId, Key>, Vec<(KeyId, String)>);

fn mac(key: &IntegrityKey, body: &str) -> Hmac<Sha256> {
    let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(&**key).expect("any length");
    m.update(body.as_bytes());
    m
}

fn aad(id: &str, created: u64, activates: u64, expires: u64, alg: Algorithm, enc: &str) -> String {
    format!("dp2|{id}|{created}|{activates}|{expires}|{alg:?}|{enc}")
}

pub(crate) struct Key {
    pub id: KeyId,
    pub created: u64,
    pub activates: u64,
    pub expires: u64,
    pub algorithm: Algorithm,
    pub secret: Zeroizing<Vec<u8>>,
    pub revoked: Option<String>,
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
    pub status: KeyStatus,
    pub revocation_reason: Option<String>,
}

struct State {
    keys: HashMap<KeyId, Arc<Key>>,
    /// Only grows: deleting a revocation record does not un-revoke in a running instance.
    revoked: HashMap<KeyId, String>,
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
    options: Options,
    pub clock: Clock,
    state: RwLock<State>,
    /// Held while talking to storage for a reload. Never needed to read the cache.
    loader: Mutex<()>,
    writer: Mutex<()>,
    rotation_failed: Mutex<Option<Instant>>,
}

impl Ring {
    pub fn open(
        repo: Box<dyn KeyRepository>,
        encryptors: Vec<Box<dyn KeyEncryptor>>,
        integrity: Vec<IntegrityKey>,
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
            options,
            clock,
            state: state.into(),
            loader: Mutex::new(()),
            writer: Mutex::new(()),
            rotation_failed: Mutex::new(None),
        };
        ring.reload()?;
        Ok(ring)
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
                    let aad = aad(&id, created, activates, expires, algorithm, &encryptor);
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
                        secret,
                        revoked: None,
                    };
                    keys.insert(bytes, key);
                }
                Record::Revocation { key_id, reason, .. } => {
                    revocations.push((decode_id(&key_id)?, reason));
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
            Ok((mut keys, revocations)) => {
                state.revoked.extend(revocations);
                for (id, reason) in &state.revoked {
                    if let Some(k) = keys.get_mut(id) {
                        k.revoked = Some(reason.clone());
                    }
                }
                state.keys = keys.into_iter().map(|(id, k)| (id, Arc::new(k))).collect();
                state.loaded = state.attempted;
                state.broken = false;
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
        cached().ok_or(Error::Invalid)
    }

    fn create(&self, activates: u64, expires: u64) -> Result<KeyId> {
        let id_bytes: KeyId = crate::random();
        let id = B64.encode(id_bytes);
        let created = self.now();
        let algorithm = self.options.algorithm;
        let enc = &self.encryptors[0];
        let aad = aad(&id, created, activates, expires, algorithm, enc.kind());
        let master = Zeroizing::new(crate::random::<32>());
        let secret = B64.encode(enc.encrypt(&*master, aad.as_bytes())?);
        let name = format!("key-{id}");
        let record = Record::Key {
            id,
            created,
            activates,
            expires,
            algorithm,
            secret,
            encryptor: enc.kind().to_owned(),
        };
        self.write_record(&name, &record)?;
        info!(key = %B64.encode(id_bytes), activates, expires, "key created");
        self.reload()?;
        Ok(id_bytes)
    }

    fn revoke(&self, id: &KeyId, reason: &str) -> Result<()> {
        let key_id = B64.encode(id);
        let name = format!("revocation-{key_id}");
        let record = Record::Revocation {
            key_id,
            revoked_at: self.now(),
            reason: reason.into(),
        };
        self.write_record(&name, &record)?;
        warn!(key = %B64.encode(id), reason, "key revoked");
        // effective here at once, even if the next reload fails
        let mut state = self.state.write().unwrap();
        state.revoked.insert(*id, reason.into());
        if let Some(old) = state.keys.get(id) {
            let revoked = Key {
                secret: old.secret.clone(),
                revoked: Some(reason.into()),
                ..**old
            };
            state.keys.insert(*id, Arc::new(revoked));
        }
        Ok(())
    }
}

fn decode_id(s: &str) -> Result<KeyId> {
    B64.decode(s)
        .ok()
        .and_then(|v| v.try_into().ok())
        .ok_or(Error::Invalid)
}

fn time(secs: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(secs)
}

/// Equivalent of `IKeyManager`.
#[derive(Clone)]
pub struct KeyManager(pub(crate) Arc<Ring>);

impl KeyManager {
    /// Reloads now, e.g. after another instance revoked a key.
    pub fn refresh(&self) -> Result<()> {
        self.0.reload()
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
                algorithm: k.algorithm,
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
            })
            .collect();
        out.sort_by_key(|k| (k.created, k.id));
        Ok(out)
    }

    pub fn create_key(&self, activates: SystemTime, expires: SystemTime) -> Result<KeyId> {
        let secs = |t: SystemTime| {
            t.duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .map_err(|_| Error::Config("date before 1970"))
        };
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
        self.0.revoke(&id, reason)?;
        self.0.reload()
    }

    /// Revokes every key that exists in storage right now.
    pub fn revoke_all(&self, reason: &str) -> Result<()> {
        let _guard = self.0.writer.lock().unwrap();
        self.0.reload()?;
        let ids: Vec<KeyId> = self.0.state.read().unwrap().keys.keys().copied().collect();
        for id in ids {
            self.0.revoke(&id, reason)?;
        }
        self.0.reload()
    }
}
