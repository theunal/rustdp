# rustdp

```rust
use std::time::Duration;
use rustdp::{DataProtectionProvider, encryptor::KekEncryptor, repository::FileRepository};

let provider = DataProtectionProvider::builder(FileRepository::new("keys")?, KekEncryptor::new(kek))
    .application_name("store")
    .key_lifetime(Duration::from_secs(30 * 86400))
    .build()?;

let p = provider.create_protector("password-reset");
let token = p.to_time_limited().protect_str("user-42", Duration::from_secs(3600))?;
let user = p.to_time_limited().unprotect_str(&token)?;

provider.key_manager().revoke_all("key compromised")?;
```

## Features

- **Encryption algorithms:** `Aes128/192/256-GCM`, `ChaCha20Poly1305`, and
  `Aes128/192/256-CBC + HMAC-SHA256/SHA512` (encrypt-then-MAC, PKCS#7).
  Use `builder.cryptographic_algorithms(encryption, validation)` or `.algorithm(Algorithm::...)`.
  The default is `Aes256Gcm`; existing records and the token format remain unchanged.
- **Custom algorithms:** Implement the `AuthenticatedEncryptor` trait and register it with
  `.custom_algorithm(...)`, then select it for new keys with
  `.algorithm(Algorithm::Custom("name".into()))`. Undefined algorithms are never used to
  create or open records (fail closed).
- **Key escrow:** Implement `KeyEscrowSink` and add it with `.add_escrow_sink(...)`.
  Raw key material is delivered to all sinks before being written to disk; if any sink
  returns an error, the key is not created. Built-in sinks:
  `escrow::FileEscrowSink`, `escrow::SqliteEscrowSink` (`sqlite` feature), and
  `escrow::PostgresEscrowSink` (`postgres` feature; TLS via `sslmode` in the URL or
  `with_tls_connector`). Cloud KMS escrow sinks belong in separate companion crates
  so provider SDKs stay out of the core crate.
- **External key resolution:** Implement `KeyResolver` (the .NET `IKeyResolver`
  equivalent) and register it with `.key_resolver(...)`. It is consulted only when a key
  id is missing from the local key ring and is used only for `unprotect`; new payloads
  always use the local ring. Results are not cached, local keys take precedence, and a
  resolver returning `Some(ResolvedKey { revoked: true, ... })` is rejected by normal
  `unprotect` while remaining available to `dangerous_unprotect`.
- **Key IDs:** `KeyId` uses the 16-byte .NET `Guid.ToByteArray()` layout. Use
  `id.to_guid_string()` / `format_key_id(&id)` for lowercase hyphenated GUIDs and
  `parse_key_id(...)` for `D`, `N`, `B`, or `P` GUID input. New keys use random UUID v4
  IDs stored as GUID strings; legacy Base64URL ID records remain readable.
- **Revocation and change tracking:** `KeyInfo.revoked_at`, revocation records with a
  `revoked_at` field, `KeyManager::revoke_all_before(date, reason)`,
  `KeyManager::revision()`, and `KeyManager::wait_for_change(revision, timeout)`.
- **Key encryptors:** `KekEncryptor`, `CertificateEncryptor`
  (PEM and `.from_pkcs12` / `.from_pkcs12_file`), Windows DPAPI (`DpapiEncryptor`),
  and Windows DPAPI-NG (`DpapiNgEncryptor`, `dpapi-ng` feature).
- **Repositories:** `MemoryRepository`, `FileRepository` (on Windows, the directory,
  new record files, and pre-existing record files are protected with a current-user-only ACL;
  on Unix the directory is `0700` and records are `0600`), `SqliteRepository`,
  `RedisRepository` (`rediss://` uses the operating system trust store;
  use `RedisRepository::with_tls_certificates` for a custom CA or mTLS), and
  `PostgresRepository` (TLS via `sslmode` in the URL; use
  `PostgresRepository::with_tls_connector` for a custom CA or mTLS).
  `FileRepository` and `RedisRepository` hold a storage-wide rotation lock so concurrent
  processes do not create duplicate successor keys; `SqliteRepository` and
  `PostgresRepository` use the default no-op lock, so sequence rotations or use a single
  writer with them. Heavy cloud SDKs can be implemented in separate crates as
  `KeyRepository` / `KeyEncryptor`.
- **Web helpers:** `ProtectedCookie` and `ProtectedCookie::with_options`
  (`SameSite`, `Secure`, `HttpOnly`, `Path`, `Domain`, `Max-Age`); `Path` and
  `Domain` are validated against header injection. Default attributes are unchanged.
  The antiforgery API remains the same.

Feature flags: `sqlite`, `redis`, `postgres`, `certificate`,
`dpapi` (Windows only), `dpapi-ng` (Windows only).

### Redis TLS

All key records live in one Redis hash. Enable Redis persistence (AOF/RDB), or keys and
data can be lost when Redis restarts.

With the `redis` feature, a `rediss://` URL uses TLS and verifies the server against the
operating system trust store:

```rust
use rustdp::repository::RedisRepository;

let repo = RedisRepository::new("rediss://redis.example:6379", "dp-keys")?;
```

For a private CA or mutual TLS, pass `RedisTlsCertificates` to
`RedisRepository::with_tls_certificates`:

```rust
use rustdp::repository::{RedisClientTlsConfig, RedisRepository, RedisTlsCertificates};

let repo = RedisRepository::with_tls_certificates(
    "rediss://redis.example:6379",
    "dp-keys",
    RedisTlsCertificates {
        root_cert: Some(std::fs::read("ca.pem")?),
        client_tls: Some(RedisClientTlsConfig {
            client_cert: std::fs::read("client.pem")?,
            client_key: std::fs::read("client-key.pem")?,
        }),
    },
)?;
```

Set `client_tls: None` for a private CA without client authentication. Supplying
`root_cert` replaces the operating system trust store rather than adding to it; server
certificate verification is always enabled, and URLs containing the `#insecure`
fragment are rejected.

## Escrow sinks

```rust
use rustdp::escrow::{FileEscrowSink, SqliteEscrowSink};
use rustdp::{DataProtectionProvider, encryptor::KekEncryptor, repository::FileRepository};

let provider = DataProtectionProvider::builder(
    FileRepository::new("keys")?,
    KekEncryptor::new(kek),
)
.add_escrow_sink(FileEscrowSink::new("escrow")?)
.build()?;

// With the `sqlite` feature:
let sqlite = SqliteEscrowSink::new("escrow.db")?;

// With the `postgres` feature:
let postgres = rustdp::escrow::PostgresEscrowSink::new(&database_url)?;
// Or use PostgresEscrowSink::with_tls_connector(&url, connector) for a custom CA/mTLS.
```

Escrow files and rows contain **raw master keys**. Store them in an access-controlled,
backed-up location separate from the key repository, and protect them at rest with
appropriate OS/DB/KMS controls. Temporary secret buffers in the built-in sinks are
zeroized on drop. The file sink creates `escrow-<key-guid>.json` records atomically,
restricts permissions to the current user/owner, and rejects duplicate key ids; SQLite
and PostgreSQL sinks reject duplicate rows and fail key creation on write errors.

## Things to know
- Key records from versions before 0.1 and 0.2 cannot be read (records are HMAC-signed).
- Revocation delay: normally at most `refresh_interval` (5 minutes), and during a
  storage outage at most `refresh_interval + max_stale` (20 minutes). For immediate
  revocation, call `refresh()` on each instance.
  Changes made by another instance do not wake up a local `wait_for_change`;
  they require `refresh()`.
- A single corrupt or unsigned record halts all operations (intentional, fail closed).
- When rotating a KEK or certificate, keep the old one with `add_decryptor` while
  records written with it still exist. With several live instances, every instance must
  hold both keys during the overlap (the old key as primary and the new key as
  `add_decryptor`, or vice versa); records are signed with the primary key, so an
  instance that only knows one key rejects records written with the other (`Error::Tampered`
  or `Error::Encryptor`). Alternatively, configure a shared explicit `integrity_key` on
  every instance. Finish updating all instances before removing the old decryptor.
  DPAPI and DPAPI-NG require an `integrity_key`.
- The signature cannot detect a deleted revocation record. A running instance remembers
  the revocation, but a newly started instance cannot.
- Logs are written via `tracing`; configure a subscriber in your application. Secrets are
  never logged.
- Unknown keys trigger a reload at most once every 5 seconds.
- `tests/test-key.pem` and `tests/test-cert.pfx` are test-only fixtures and are
  excluded from the published crate.

## Commands
```
cargo test --features sqlite,redis,certificate,postgres,dpapi,dpapi-ng
# For Redis use DP_REDIS_URL; for PostgreSQL use DP_POSTGRES_URL.
# Integration tests skip when their server URL is unset; CI sets
# DP_TEST_REQUIRE_REDIS / DP_TEST_REQUIRE_POSTGRES (and *_TLS) so a missing
# variable is a failure instead of a silent skip.
# For Redis TLS/mTLS use DP_REDIS_TLS_URL, DP_REDIS_TLS_CA and
# DP_REDIS_MTLS_URL, DP_REDIS_MTLS_CERT, DP_REDIS_MTLS_KEY
# For the PostgreSQL TLS test use DP_POSTGRES_TLS_URL and DP_POSTGRES_TLS_CA
cargo bench
cargo audit
cargo deny check
cargo machete
cargo +nightly fuzz run untrusted
```
