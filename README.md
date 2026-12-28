# rustdp

```rust
use std::time::Duration;
use dp::{DataProtectionProvider, encryptor::KekEncryptor, repository::FileRepository};

let provider = DataProtectionProvider::builder(FileRepository::new("keys")?, KekEncryptor::new(kek))
    .application_name("magaza")
    .key_lifetime(Duration::from_secs(30 * 86400))
    .build()?;

let p = provider.create_protector("sifre-sifirlama");
let token = p.to_time_limited().protect_str("kullanici-42", Duration::from_secs(3600))?;
let user = p.to_time_limited().unprotect_str(&token)?;

provider.key_manager().revoke_all("anahtar sizdi")?;
```

Özellik bayrakları: `sqlite`, `redis`, `certificate`, `dpapi` (yalnızca Windows).

## Bilinmesi gerekenler
- 0.1 ve 0.2 sürümlerinin anahtar kayıtları okunamaz (kayıtlar artık HMAC ile imzalı).
- İptal gecikmesi: normalde en çok `refresh_interval` (5 dk), depo kesintisinde en çok
  `refresh_interval + max_stale` (20 dk). Acilse her örnekte `refresh()` çağırın.
- Bozuk ya da imzasız tek bir kayıt tüm işlemleri durdurur (bilinçli, fail closed).
- KEK / sertifika değiştirirken eskisini, onunla yazılmış kayıtlar durduğu sürece
  `add_decryptor` ile tutun. DPAPI `integrity_key` ister.
- İmza, silinen iptal kaydını yakalayamaz. Çalışan örnek iptali hatırlar, yeni başlayan bilemez.
- Loglar `tracing` ile yazılır; uygulamanızda bir subscriber kurun. Sırlar loglanmaz.
- Bilinmeyen anahtar için yeniden yükleme 5 saniyede bir yapılır.
- `tests/test-key.pem` yalnızca test içindir.

## Komutlar
```
cargo test --features sqlite,redis,certificate   # redis için DP_REDIS_URL
cargo bench
cargo audit
cargo +nightly fuzz run untrusted
```
