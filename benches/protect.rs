use std::hint::black_box;

use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use rustdp::{
    Algorithm, DataProtectionProvider, encryptor::KekEncryptor, repository::MemoryRepository,
};

fn bench(c: &mut Criterion) {
    for alg in [Algorithm::Aes256Gcm, Algorithm::ChaCha20Poly1305] {
        let s = DataProtectionProvider::builder(
            MemoryRepository::default(),
            KekEncryptor::new([1; 32]),
        )
        .algorithm(alg.clone())
        .build()
        .unwrap()
        .create_protector("bench");
        let mut g = c.benchmark_group(format!("{alg:?}"));
        for size in [64, 1024, 65536] {
            let data = vec![7u8; size];
            let token = s.protect(&data).unwrap();
            g.throughput(Throughput::Bytes(size as u64));
            g.bench_function(BenchmarkId::new("protect", size), |b| {
                b.iter(|| s.protect(black_box(&data)).unwrap())
            });
            g.bench_function(BenchmarkId::new("unprotect", size), |b| {
                b.iter(|| s.unprotect(black_box(&token)).unwrap())
            });
        }
        g.finish();
    }
}

criterion_group!(benches, bench);
criterion_main!(benches);
