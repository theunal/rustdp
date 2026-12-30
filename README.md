# rustdp

```rust
use std::time::Duration;
use rustdp::{DataProtectionProvider, encryptor::KekEncryptor, repository::FileRepository};

let provider = DataProtectionProvider::builder(FileRepository::new("keys")?, KekEncryptor::new(kek))
    .application_name("magaza")
    .key_lifetime(Duration::from_secs(30 * 86400))
    .build()?;

let p = provider.create_protector("sifre-sifirlama");
let token = p.to_time_limited().protect_str("kullanici-42", Duration::from_secs(3600))?;
let user = p.to_time_limited().unprotect_str(&token)?;

provider.key_manager().revoke_all("anahtar sizdi")?;
```

## Özellikler

- **Şifreleme algoritmaları:** `Aes128/192/256-GCM`, `ChaCha20Poly1305` ve
  `Aes128/192/256-CBC + HMAC-SHA256/SHA512` (encrypt-then-MAC, PKCS#7).
  `builder.cryptographic_algorithms(encryption, validation)` veya `.algorithm(Algorithm::...)`.
  Varsayılan `Aes256Gcm`'dir; eski kayıtlar ve token biçimi değişmez.
- **Özel algoritmalar:** `AuthenticatedEncryptor` trait'ini uygulayıp
  `.custom_algorithm(...)` ile kaydedin, yeni anahtarlar için
  `.algorithm(Algorithm::Custom("ad".into()))` seçin. Tanımsız algoritma kayıt/token
  açılmaz (fail closed).
- **Anahtar escrow:** `KeyEscrowSink` uygulayıp `.add_escrow_sink(...)` ekleyin.
  Ham anahtar diske yazılmadan önce tüm sink'lere verilir; bir sink hata dönerse
  anahtar oluşturulmaz.
- **İptal ve değişiklik takibi:** `KeyInfo.revoked_at`, `revoked_at` alanlı iptal
  kayıtları, `KeyManager::revoke_all_before(tarih, neden)`,
  `KeyManager::revision()` ve `KeyManager::wait_for_change(surum, zaman_asimi)`.
- **Anahtar şifreleyiciler:** `KekEncryptor`, `CertificateEncryptor`
  (PEM ve `.from_pkcs12` / `.from_pkcs12_file`), Windows DPAPI (`DpapiEncryptor`),
  Windows DPAPI-NG (`DpapiNgEncryptor`, `dpapi-ng` özelliği).
- **Depolar:** `MemoryRepository`, `FileRepository` (Windows'ta dizin, yeni ve
  önceden var olan kayıt dosyaları geçerli kullanıcıya özel ACL ile korunur),
  `SqliteRepository`, `RedisRepository`, `PostgresRepository` (URL'deki
  `sslmode` ile TLS; özel CA/mTLS için `PostgresRepository::with_tls_connector`).
  Ağır bulut SDK'ları ayrı crate'lerde `KeyRepository` / `KeyEncryptor` olarak
  uygulanabilir.
- **Web yardımcıları:** `ProtectedCookie` ve `ProtectedCookie::with_options`
  (`SameSite`, `Secure`, `HttpOnly`, `Path`, `Domain`, `Max-Age`); `Path` ve
  `Domain` başlık enjeksiyonuna karşı doğrulanır. Varsayılan öznitelikler
  değişmedi. Antiforgery API'si aynı kaldı.

Özellik bayrakları: `sqlite`, `redis`, `postgres`, `certificate`,
`dpapi` (yalnızca Windows), `dpapi-ng` (yalnızca Windows).

## Bilinmesi gerekenler
- 0.1 ve 0.2 öncesi anahtar kayıtları okunamaz (kayıtlar HMAC ile imzalı).
- İptal gecikmesi: normalde en çok `refresh_interval` (5 dk), depo kesintisinde en çok
  `refresh_interval + max_stale` (20 dk). Acilse her örnekte `refresh()` çağırın.
  Başka bir örneğin yaptığı değişiklikler yerel `wait_for_change` uyandırmaz;
  `refresh()` gerektirir.
- Bozuk ya da imzasız tek bir kayıt tüm işlemleri durdurur (bilinçli, fail closed).
- KEK / sertifika değiştirirken eskisini, onunla yazılmış kayıtlar durduğu sürece
  `add_decryptor` ile tutun. DPAPI ve DPAPI-NG `integrity_key` ister.
- İmza, silinen iptal kaydını yakalayamaz. Çalışan örnek iptali hatırlar, yeni başlayan bilemez.
- Loglar `tracing` ile yazılır; uygulamanızda bir subscriber kurun. Sırlar loglanmaz.
- Bilinmeyen anahtar için yeniden yükleme 5 saniyede bir yapılır.
- `tests/test-key.pem` ve `tests/test-cert.pfx` yalnızca test içindir.

## Komutlar
```
cargo test --features sqlite,redis,certificate,postgres,dpapi,dpapi-ng
# redis için DP_REDIS_URL, PostgreSQL için DP_POSTGRES_URL
# PostgreSQL TLS testi için DP_POSTGRES_TLS_URL ve DP_POSTGRES_TLS_CA
cargo bench
cargo audit
cargo +nightly fuzz run untrusted
```
