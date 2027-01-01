//! Unlock cost: Argon2id with the production parameters (`KdfParams::V1`).

use criterion::{Criterion, criterion_group, criterion_main};
use rs_pass_crypto::{KdfParams, Salt, SecretKey, derive_kek};
use secrecy::SecretString;

fn kdf(c: &mut Criterion) {
    let password = SecretString::from(rs_pass_bench::PASSWORD);
    let key = SecretKey::generate().expect("secret key");
    let salt = Salt::generate().expect("salt");
    let mut group = c.benchmark_group("kdf");
    group.sample_size(10);
    group.bench_function("argon2id_v1", |b| {
        b.iter(|| derive_kek(&password, &key, &salt, &KdfParams::V1).expect("kek"));
    });
    group.finish();
}

criterion_group!(benches, kdf);
criterion_main!(benches);
