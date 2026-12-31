# rustdp ↔ ASP.NET Core Data Protection özellik karşılaştırma listesi

Durumlar: `[x]` tamam, `[~]` kısmi / bilinçli sınırlı, `[ ]` yok, `[–]` kapsam dışı (bilinçli olarak yapılmayacak).

> Not: Amaç işlevsel özellik eşdeğerliğidir. .NET XML anahtar halkası, `RDP2` token biçimi ve
> kriptografik wire format uyumluluğu hedeflenmedi.

## 1. Temel veri koruma API'leri

- [x] `IDataProtectionProvider` → `DataProtectionProvider`
  - `builder(...)`, `new(...)`, `ephemeral()`, `key_manager()`, `create_protector(...)`
- [x] `IDataProtector` → `DataProtector`
  - `protect`, `unprotect`, `protect_str`, `unprotect_str`
- [x] Amaç zinciri (purpose chaining) → `create_protector(sub)`
- [x] Uygulama adı / application discriminator → `.application_name(...)`
- [x] Amaç bileşenlerinin length-prefixed ayrıştırılması (çakışma koruması)
- [x] `ITimeLimitedDataProtector` → `TimeLimitedDataProtector`
  - `protect`, `protect_until`, `unprotect_with_expiry`, `protect_str`, `unprotect_str`
- [x] `IPersistedDataProtector` / `DangerousUnprotect`
  - `dangerous_unprotect(data, ignore_revocation)` → `Unprotected { data, requires_migration, was_revoked }`
- [x] İptal edilmiş anahtarla okumayı reddetme (`Error::Revoked`)
- [x] Süresi dolmuş anahtarla eski veriyi okuyabilme
- [x] `protect_str` / `unprotect_str` Base64 kolaylıkları
- [–] .NET `IServiceCollection` / DI / `IOptions` entegrasyonu (Rust crate'i framework bağımsız)

## 2. Kriptografik algoritmalar

- [x] AES-256-GCM
- [x] AES-192-GCM
- [x] AES-128-GCM
- [x] ChaCha20Poly1305
- [x] AES-128/192/256-CBC + HMAC-SHA256 (encrypt-then-MAC, PKCS#7)
- [x] AES-128/192/256-CBC + HMAC-SHA512 (encrypt-then-MAC, PKCS#7)
- [x] `.cryptographic_algorithms(encryption, validation)` (`.NET UseCryptographicAlgorithms`)
- [x] `.algorithm(Algorithm::...)` doğrudan seçim
- [x] Varsayılan yeni anahtar algoritması: `Aes256Gcm` (kullanıcı kararı)
- [x] Algoritma seçimi yalnızca yeni anahtarlara uygulanır; eski anahtarlar kendi algoritmasını korur
- [x] AEAD header/AAD bağlaması (magic + key id + salt + nonce)
- [x] CBC modunda IV + ciphertext + MAC düzeni, AAD + IV + ciphertext MAC kapsamı
- [x] Sabit zamanlı MAC doğrulama, hatalı padding/truncation/tamper reddi
- [x] `AuthenticatedEncryptor` trait'i ve `.custom_algorithm(...)`
- [x] `Algorithm::Custom(String)`; kayıtlı olmayan özel algoritmada fail-closed
- [~] KDF: HKDF-SHA256; .NET'in kendi türetme/format yapısından farklı (wire uyumu yok)
- [~] Varsayılan algoritma .NET varsayılanından farklı olabilir (bu projede bilinçli olarak AES-256-GCM)
- [–] .NET token/anahtar XML wire formatı ile karşılıklı okuma/yazma

## 3. Anahtar halkası (key ring) ve yaşam döngüsü

- [x] Anahtar oluşturma / rotasyon / aktivasyon / son kullanma
- [x] Otomatik yeni anahtar üretimi (varsayılan açık)
- [x] `.disable_automatic_key_generation()`
- [x] Anahtar ömrü ayarı ve doğrulaması (7 gün – 100 yıl)
- [x] Süre dolmadan önce successor anahtar oluşturma (`PROPAGATION = 2 gün`)
- [x] Saat sapması toleransı (`CLOCK_SKEW = 300 sn`)
- [x] Key status: `Pending`, `Active`, `Expired`, `Revoked`
- [x] `KeyManager::keys()` → `KeyInfo` listesi (tarihler, algoritma, encryptor, durum, iptal nedeni)
- [x] `KeyManager::create_key(activates, expires)`
- [x] `KeyManager::revoke_key(id, reason)`
- [x] `KeyManager::revoke_all(reason)`
- [x] `KeyManager::revoke_all_before(date, reason)` → .NET `RevokeAllKeys(revocationDate, reason)` karşılığı
- [x] `KeyInfo.revoked_at` ve iptal tarihinin kalıcı kaydı
- [x] `KeyManager::refresh()`
- [x] `KeyManager::revision()` (yerel monoton sürüm)
- [x] `KeyManager::wait_for_change(since, timeout)` (Condvar ile uyandırma)
- [x] Birden çok örnek arasında oluşturma/rotasyon yarışına karşı yazıcı kilidi (süreç içi kilit tüm depolarda; depolama geneli rotasyon kilidi `FileRepository` ve `RedisRepository`'de; SQLite/PostgreSQL varsayılan kilitsiz — tek yazıcı/ sıralı rotasyon dokümante edildi)
- [x] Depo kesintisinde `max_stale` süresine kadar cache servisi
- [x] Başarısız depo erişiminde `retry_interval` geri çekilmesi
- [x] Bilinmeyen key id için `miss_refresh_interval` ile sınırlı yeniden yükleme
- [x] Bozuk/imzasız kayıtta fail-closed davranış (geçerli imzalı ama bozuk JSON gövde de `Error::Tampered` döner; test edildi)
- [x] Yeniden yüklemede tek uçuş (single-flight) ve eski yüklemenin yenisini ezmemesi
- [x] `reload` sırasında gerçek değişiklikte revision artışı
- [x] `.NET Guid` uyumlu key id: 16 byte, `Guid.ToByteArray()` mixed-endian düzeni; `to_guid_string` / `format_key_id` ve `parse_key_id` (`D`/`N`/`B`/`P`)
- [x] Yeni key id'leri UUID v4 rastgele; yeni kayıtlar GUID string ile yazılır, eski Base64URL id'li kayıtlar okunmaya devam eder
- [x] Dış `KeyResolver` arayüzü (.NET `IKeyResolver` karşılığı; `.key_resolver(...)`, yalnızca unprotect, cache yok, yerel anahtar öncelikli, revoked/geçersiz anahtar doğrulaması)
- [–] .NET key ring XML dosya biçimi / `KeyRingProvider` iç yapısıyla birebir eşleşme

## 4. Anahtarın diskte/DB'de korunması (KeyEncryptor)

- [x] `KeyEncryptor` trait'i (kind, encrypt, decrypt, integrity_key)
- [x] KEK tabanlı AES-256-GCM şifreleyici → `KekEncryptor`
- [x] Sertifika ile RSA-OAEP-SHA256 → `CertificateEncryptor`
  - PEM metin / dosya
  - PKCS#12/PFX metin / dosya (`from_pkcs12`, `from_pkcs12_file`)
  - Sertifika-geçerlilik ve güven zinciri kontrolü bilinçli olarak yapılmaz
- [x] Windows DPAPI → `DpapiEncryptor` (`machine` / kullanıcı kapsamı)
- [x] Windows DPAPI-NG → `DpapiNgEncryptor` (`LOCAL=user`, `LOCAL=machine`, SID vb.)
- [x] DPAPI-NG'de AAD'nin blob içine uzunluk önekli eklenmesi ve açarken doğrulanması
- [x] Eski encryptor ile okuma / yeni encryptor ile yazma → `.add_decryptor(...)`
- [x] Çok örnekli rolling KEK/sertifika rotasyonu: tüm örnekler geçiş boyunca her iki anahtarı da taşımalı (biri primary, diğeri `add_decryptor`) veya ortak açık `integrity_key` kullanmalı; README ve test ile doğrulandı (tek anahtarlı eski örnek yeni kayıtlarda fail-closed kalır)
- [x] `integrity_key` ile kayıt bütünlüğü imzası; ilk anahtar imzalar, diğerleri doğrular
- [x] Kayıt HMAC-SHA256 ile imzalanır, encryptor kind kayda yazılır
- [x] DPAPI/DPAPI-NG için `integrity_key` zorunluluğu
- [x] Custom `KeyEncryptor` arayüzü ile HSM/cloud KMS entegrasyonuna açık yapı
- [ ] Hazır Azure Key Vault / AWS KMS / GCP KMS / HSM encryptor'ları
- [~] `NullXmlEncryptor` benzeri şifresiz saklama bilinçli olarak yok

## 5. Anahtar depoları (KeyRepository)

- [x] `KeyRepository` trait'i (`load`, `store`)
- [x] `MemoryRepository`
- [x] `FileRepository` (atomik yazma, geçersiz isim reddi, hata yolunda geçici dosya temizliği, Unix'te `0700` dizin / `0600` kayıt izni, depolama geneli `.rotation-lock` rotasyon kilidi)
- [x] `FileRepository` Windows ACL sertleştirmesi (dizin, yeni ve mevcut kayıt dosyaları; protected DACL ve geçerli kullanıcı SID testi)
- [x] `SqliteRepository` (`sqlite` özelliği)
- [x] `RedisRepository` (`redis` özelliği, TLS/`rediss://`, özel CA/mTLS için `with_tls_certificates`, `DP_REDIS_URL` ve TLS testleri, Windows CI'da gerçek Redis sunucusu)
- [x] `PostgresRepository` (`postgres` özelliği, `dp_keys` tablosu, CI servisi, `sslmode` TLS ve `with_tls_connector`)
- [ ] Windows Registry deposu (`RegistryXmlRepository` karşılığı)
- [ ] EF Core / SQL Server deposu
- [ ] Azure Blob/Table Storage depoları
- [ ] AWS S3 / GCP Storage gibi bulut depoları
- [~] Bulut SDK'ları ayrı companion crate politikası gereği bu crate'e dahil edilmedi

## 6. Key escrow

- [x] `KeyEscrowSink` trait'i + `EscrowedKey` (id, tarihler, algoritma, ham secret)
- [x] `.add_escrow_sink(...)` ile çoklu sink
- [x] Escrow'un anahtar kalıcı yazılmadan **önce** çağrılması
- [x] Sink hatasında anahtar oluşturmanın iptali (fail-closed)
- [x] `Arc<T>` sink desteği
- [x] Hazır dosya/DB escrow sink'leri: `FileEscrowSink`, `SqliteEscrowSink` (`sqlite`), `PostgresEscrowSink` (`postgres`, TLS/`with_tls_connector`); atomik dosya yazımı, kısıtlı izinler/ACL, duplicate reddi, geçici base64/JSON/DB kopyalarında `Zeroizing`
- [~] KMS escrow sink'leri ağır bulut SDK'ları için ayrı companion crate politikasına bırakıldı; core crate'e dahil edilmedi

## 7. Revocation / iptal

- [x] Tekil anahtar iptali (`revoke_key`)
- [x] Tüm anahtarları iptal (`revoke_all`)
- [x] Tarihe göre toplu iptal (`revoke_all_before`)
- [x] İptal kaydında tarih ve neden
- [x] İptal kayıtlarının yeniden yüklemede kalıcı olması
- [x] Çalışan örnekte silinen iptal kaydının hatırlanması
- [x] İptal edilmiş anahtarla normal `unprotect` reddi
- [x] `dangerous_unprotect(..., true)` ile iptal edilmiş anahtarla kontrollü okuma
- [x] `requires_migration` / `was_revoked` bilgisi
- [x] `refresh_interval` + `max_stale` ile iptal yayılım gecikmesi sınırı
- [~] İmza silinen eski iptal kaydını tek başına yakalayamaz (dokümante edilmiş sınır)

## 8. Web / cookie / antiforgery

- [x] `ProtectedCookie` ile şifreli, süreli cookie
- [x] Büyük değerler için parçalı cookie (`chunks-N` / `nameC1...`)
- [x] `delete_cookie` (parçalar dahil)
- [x] `SameSite` (`Strict`, `Lax`, `None`)
- [x] `CookieOptions`: `Path`, `Domain`, `Secure`, `HttpOnly`, `SameSite`, `Max-Age`
- [x] `ProtectedCookie::with_options(...)`
- [x] Varsayılan cookie özniteliklerinin geriye dönük korunması
- [x] `Path` ve `Domain` için header injection doğrulaması
- [x] Basit antiforgery token çifti (`Antiforgery::issue`, `validate`)
- [~] Antiforgery kapsamı basit tutuldu; karmaşık/çoklu token ve ASP.NET Core web parity ayrı crate'e planlandı
- [–] Cookie authentication / session / TempData / MVC filtreleri / middleware entegrasyonu
- [–] Cookie consent / policy / `IsEssential` gibi ASP.NET Core cookie modelinin tamamı

## 9. Hata yönetimi, gözlemlenebilirlik, güvenlik

- [x] Tipli hata enum'u (`Error`: Invalid, Tampered, Revoked, Expired, NoKey, UnknownKey, Encryptor, Io, Storage, Config, Unavailable, ...)
- [x] `Result<T>` alias'ı
- [x] `tracing` ile anahtar oluşturma/iptal/rotasyon/depo hataları loglama
- [x] Sırların loglanmaması
- [x] Hassas anahtarlarda `Zeroizing`
- [x] Rastgelelik için OS RNG (`getrandom`)
- [x] Fail-closed kayıt doğrulama ve bilinmeyen algoritma davranışı
- [x] Windows'ta DPAPI/DPAPI-NG ve dosya ACL testleri (CI'da `windows-latest` job'u); `current_user_sid` token tamponu `TOKEN_USER` hizasına uygun `usize` kelimeleriyle ayrılır
- [x] Fuzz hedefi (`fuzz/fuzz_targets/untrusted.rs`), derlenebilir `fuzz` manifest'i ve CI'da nightly + `cargo-fuzz` ile 30 saniyelik fuzz smoke job'u
- [x] Kapsamlı birim/entegrasyon/dayanıklılık testleri (75 test, tüm özelliklerle; 48 test varsayılan özelliklerle)
- [x] CI: pull request ve `main` push'larında test/kalite job'ları, `v*` tag push'unda ek olarak verify-release ve publish çalışır; fmt, clippy `-D warnings`, testler (tüm, varsayılan ve tek/çoklu özellik kombinasyonları), benchmark smoke (`cargo bench -- --test`), MSRV, Windows testleri (gerçek Redis sunucusuyla), Redis + PostgreSQL servisleri, TLS'li Redis (özel CA + mTLS) ve PostgreSQL job'ları, fuzz smoke, tedarik zinciri job'u; sunucu testleri CI'da eksik ortam değişkeninde sessizce atlanmaz
- [x] Tedarik zinciri otomasyonu: CI'da `cargo audit`, `cargo deny check` (`deny.toml`: advisory, lisans, ban, kaynak politikaları; Linux x64/arm64 + Windows hedefleri, tüm özellikler) ve `cargo machete`; `verify-release` bu job'a bağlı

## 10. Paketleme ve yayın

- [x] Crate metadatası: `description`, `repository`, `documentation`, `readme`, `license`, `keywords`, `categories`
- [x] `LICENSE-MIT` ve `LICENSE-APACHE` dosyaları (`MIT OR Apache-2.0`)
- [x] Test özel anahtarı fixture'ları (`tests/test-key.pem`, `tests/test-cert.pfx`) paketlenen crate'ten `exclude` ile çıkarıldı (`cargo package --list` yalnızca herkese açık `tests/test-cert.pem` içerir)
- [x] `verify-release` job'u: tag sürümü ile `Cargo.toml` sürümünün eşleşmesi ve `cargo package --locked` doğrulaması
- [x] `publish` job'u: `CARGO_REGISTRY_TOKEN` ile crates.io yayını
- [x] `v0.2.0` yayınlandı (tag push → testler → verify-release → publish başarılı)
- [x] `v0.3.0` yayınlandı (GUID key id, dış `KeyResolver`, dosya/DB escrow sink'leri, tedarik zinciri kontrolleri)
- [x] `v0.4.0` yayınlandı (Redis TLS/özel CA/mTLS, Windows Redis CI, Redis TLS job'u ve genişletilmiş Redis test kapsamı)
- [x] `v0.4.1` tag'i oluşturuldu (Redis `#insecure` reddi, kapsamlı test/CI genişletmesi, özellik matrisi, benchmark/fuzz smoke ve Redis test temizliği); fuzz CI adımındaki hedef hatası nedeniyle yayınlanmadı
- [x] `v0.4.2` hazırlandı (fuzz CI adımı `x86_64-unknown-linux-gnu` hedefiyle sabitlendi)
- [x] `v0.4.4` yayınlandı; sürümü `0.4.2` kalan hatalı `v0.4.3` tag'i kaldırıldı
- [x] `v0.4.5` hazırlandı (çok örnekli rolling rotasyon dokümantasyonu ve testi, PR/main CI tetikleyicileri, `FileRepository` hata sonrası `.tmp` temizliği / Unix `0700` / dosya rotasyon kilidi, escrow `Zeroizing`, bozuk gövdeli imzalı kayıtta `Error::Tampered`, Windows `TOKEN_USER` hizalaması, paketten test özel anahtarı çıkarılması)
- [x] CI pull request ve `main` push'larında testleri çalıştırır; `verify-release` ve `publish` yalnızca `v*` tag push'una bağlıdır

## 11. Test ve doğrulama özeti

- [x] Tüm yerleşik algoritmaların roundtrip + tamper/truncation testleri
- [x] Bağımsız bilinen cevap vektörleri: AES-CBC (NIST), AES-128/192/256-GCM, ChaCha20-Poly1305 ve CBC-HMAC-SHA256/SHA512 (tüm anahtar boyları)
- [x] CBC-HMAC AAD bağlaması ve tek bit hata testleri
- [x] Custom algoritma kayıt/restart/missing fail-closed testleri
- [x] Escrow içeriği, ham anahtar eşleşmesi ve hata davranışı testleri
- [x] Dosya/SQLite escrow sink testleri (JSON/satır içeriği, ham secret, duplicate reddi, geçersiz yol ve 1970 öncesi tarih reddi); PostgreSQL escrow ve TLS testleri (ortam değişkeni varsa; CI'da çalışır)
- [x] Revocation tarihleri, restart kalıcılığı, `revoke_all_before` testleri (1970 öncesi tarih reddi dahil)
- [x] Revision / `wait_for_change` / başka örnekten `refresh` testleri
- [x] Cookie seçenekleri, injection doğrulaması, parçalı cookie testleri; bozuk/tamper edilmiş/süresi dolmuş cookie ve antiforgery token hata testleri, yanlış purpose/alt alan ve yanlış anahtar halkası reddi
- [x] PFX/PEM sertifika ve dosya yardımcıları testleri
- [x] DPAPI-NG ve Windows ACL testleri (Windows)
- [x] Redis ve PostgreSQL entegrasyon testleri (yerelde ortam değişkeni yoksa erken dönüp başarılı görünür; CI `DP_TEST_REQUIRE_*` ile eksik değişkeni hata yapar ve gerçek Redis/PostgreSQL servisleriyle çalıştırır)
- [x] Redis kapsam testleri: roundtrip/izolasyon/fail-closed, depo store/load/üzerine yazma/hata dönüşümü, iptal yayılımı ve kalıcılığı, rotasyon/refresh/`wait_for_change`, eşzamanlı örneklerle rotasyon; test hash'leri panic dahil RAII (`Drop`) temizliğiyle silinir ve temizlik hatası sessizce yutulmaz
- [x] Redis TLS bağlantı testleri: özel CA, sistem güven deposunun self-signed sertifikayı reddi, geçersiz PEM, `#insecure` reddi, `redis://` şemasının TLS sertifikalarıyla reddi ve mTLS istemci sertifikası (CI'da kendinden imzalı sertifikalı Redis container'larıyla çalışır)
- [x] PostgreSQL TLS bağlantı testi ve negatif TLS testleri: özel CA ile bağlantı, sistem güven deposu/CA'sız bağlantının self-signed sunucuyu reddi, geçersiz URL yapılandırması (CI'da kendinden imzalı sertifikalı PostgreSQL container'ıyla çalışır)
- [x] Depolama hata yolları: `FileRepository` eksik dizin/okunamayan kayıt/rename IO hataları ve hata sonrası `.tmp` temizliği, dosya rotasyon kilidinin bırakılması, Unix dizin izni `0700`; `SqliteRepository` ve `SqliteEscrowSink` geçersiz yol/bozuk DB/kilitli DB hataları; Windows'ta escrow dizini ve dosyalarının ACL sertleştirmesi
- [x] Özellik matrisi: `--no-default-features`, tek özellikler (`sqlite`, `redis`, `certificate`, `postgres`, `dpapi`+`dpapi-ng`) ve kombinasyonlar (`sqlite`+`redis`, `postgres`+`certificate`) CI'da test/derleme ile doğrulanır; varsayılan özellik testi ayrı adımda çalışır
- [x] Benchmark smoke: `benches/protect.rs` CI'da `cargo bench --bench protect -- --test` ile derlenip bir kez çalıştırılır
- [x] Fuzz smoke: `untrusted` hedefi CI'da nightly toolchain ve `cargo-fuzz` ile 30 saniye çalıştırılır
- [x] Dayanıklılık: kesinti, stale cache, eşzamanlı rotasyon, bozuk kayıt, iptal yayılımı
- [x] .NET GUID byte düzeni/formatlama testleri, yeni UUID v4 kimlikler ve eski Base64 key/revocation uyumluluğu
- [x] Harici `KeyResolver` testleri (token çözme, cache yok, yerel öncelik, eksik/hatalı/revoked/geçersiz anahtar, 1970 öncesi tarih reddi, custom algoritma aktarımı, expired/henüz aktif olmayan anahtar pencere davranışı, `dangerous_unprotect(false)` reddi)
- [x] Tedarik zinciri doğrulaması: `cargo audit`, `cargo deny check` ve `cargo machete` yerel olarak temiz; `Cargo.lock` repoya dahil edildi

## Özet

**Tamamlanan çekirdek parite:** veri koruyucu API'leri, amaç izolasyonu, süreli koruma, genişletilmiş algoritma seti, custom algoritma, anahtar yaşam döngüsü, otomatik rotasyon, revizyon/uyandırma, escrow (dosya/SQLite/PostgreSQL sink'leri), dış `KeyResolver`, iptal tarihleri, dosya/SQLite/Redis/PostgreSQL depoları, KEK/sertifika/DPAPI/DPAPI-NG encryptor'ları, temel cookie seçenekleri ve antiforgery. Paketleme, lisans metadatası, PR/main ve tag CI'ı, özellik matrisi, benchmark/fuzz smoke ve crates.io yayın akışı tamamlandı; `v0.4.4` yayınlandı, `v0.4.5` tag'lendi.

**Bilinçli olarak eksik bırakılanlar:** .NET wire/XML format uyumu, bulut SDK'ları, tam ASP.NET Core web/middleware paritesi, DI/IOptions entegrasyonu.

**Sonraki mantıklı adımlar:** Hazır bulut deposu/encryptor/KMS escrow companion crate'leri, cookie consent/policy katmanı ve genişletilmiş antiforgery crate'i.
