//! ML-DSA-65 signing and verifying from the encoded key (decoded on every call) against the key
//! decoded once (`citadel_pqcrypto::PreparedSigningKey` / `PreparedVerifyingKey`). Both run in
//! one binary, minutes apart, so the pair compares like with like.
use citadel_pqcrypto::{PreparedSigningKey, PreparedVerifyingKey};
use citadel_types::crypto::SigAlgorithm;
use criterion::{black_box, criterion_group, criterion_main, Criterion};

const ALG: SigAlgorithm = SigAlgorithm::MlDsa65;
/// The hybrid module signs a SHA3-256 digest, and treekem a short frame; 32 bytes stands for both.
const MESSAGE: [u8; 32] = [0x5A; 32];

fn bench_signatures(c: &mut Criterion) {
    let (pk, sk) = citadel_pqcrypto::ml_dsa65_keypair_from_seed(&[7u8; 32]);
    let signer = PreparedSigningKey::from_encoded(&sk, ALG).unwrap();
    let verifier = PreparedVerifyingKey::from_encoded(&pk, ALG).unwrap();
    let signature = signer.sign(&MESSAGE).unwrap();

    let mut group = c.benchmark_group("ml_dsa65");
    group.bench_function("sign/encoded", |b| {
        b.iter(|| citadel_pqcrypto::signature_sign(black_box(&MESSAGE), &sk, ALG).unwrap())
    });
    group.bench_function("sign/prepared", |b| {
        b.iter(|| signer.sign(black_box(&MESSAGE)).unwrap())
    });
    group.bench_function("verify/encoded", |b| {
        b.iter(|| {
            citadel_pqcrypto::signature_verify(black_box(&MESSAGE), &signature, &pk, ALG).unwrap()
        })
    });
    group.bench_function("verify/prepared", |b| {
        b.iter(|| verifier.verify(black_box(&MESSAGE), &signature).unwrap())
    });
    group.finish();
}

criterion_group!(benches, bench_signatures);
criterion_main!(benches);
