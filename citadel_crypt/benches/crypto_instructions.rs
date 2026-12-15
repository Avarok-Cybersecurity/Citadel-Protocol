//! B1: the crypto hot paths as instruction counts (gungraun on Valgrind's Callgrind), the
//! regression gate every pull request runs. Instruction counts do not move with load, clock or
//! thermals, so a shared runner can gate on a small threshold where wall-clock criterion cannot.
//!
//! Only the benchmark body is counted: each `setup` (ratchet construction, sealing the packet a
//! validate bench opens, key generation) runs outside the measurement.
//!
//! Linux only (Valgrind). Needs `gungraun-runner` at the same version as the `gungraun` dev-dependency,
//! and a build that keeps the benchmark functions as symbols (no LTO, symbols not stripped), or
//! Callgrind finds nothing to count:
//! `CARGO_PROFILE_BENCH_LTO=off CARGO_PROFILE_BENCH_STRIP=false CARGO_PROFILE_BENCH_DEBUG=true \
//!  cargo bench -p citadel_crypt --bench crypto_instructions -- --callgrind-limits='ir=3%'`.
//! CI: .github/workflows/bench.yml (merge-base saved as a baseline, then the head compared to it).

#[cfg(target_os = "linux")]
#[path = "common/mod.rs"]
mod common;

#[cfg(target_os = "linux")]
mod imp {
    use super::common::make_ratchets;
    use bytes::{BufMut, BytesMut};
    use citadel_crypt::ratchets::stacked::StackedRatchet;
    use citadel_crypt::ratchets::Ratchet;
    use citadel_crypt::scramble::crypt_splitter::{par_scramble_encrypt_group, WaveBinding};
    use citadel_pqcrypto::libcrux_kem;
    #[cfg(target_arch = "x86_64")]
    use citadel_types::crypto::SigAlgorithm;
    use citadel_types::crypto::{EncryptionAlgorithm, KemAlgorithm, SecurityLevel};
    use citadel_types::proto::{ObjectId, TransferType};
    use gungraun::{library_benchmark, library_benchmark_group};
    use std::hint::black_box;

    const HEADER_LEN: usize = 50;
    const SEC: SecurityLevel = SecurityLevel::Standard;
    const AES: EncryptionAlgorithm = EncryptionAlgorithm::AES_GCM_256;
    const CHACHA: EncryptionAlgorithm = EncryptionAlgorithm::ChaCha20Poly_1305;
    const ASCON: EncryptionAlgorithm = EncryptionAlgorithm::Ascon80pq;

    fn plaintext_packet(msg_len: usize) -> BytesMut {
        let mut p = BytesMut::with_capacity(HEADER_LEN + msg_len + 256);
        for x in 0..HEADER_LEN {
            p.put_u8(x as u8);
        }
        p.put_bytes(0xAB, msg_len);
        p
    }

    fn sealer(enc: EncryptionAlgorithm, msg_len: usize) -> (StackedRatchet, BytesMut) {
        (make_ratchets(enc, SEC).0, plaintext_packet(msg_len))
    }

    /// The receiver and one packet sealed for it, split as the validate path receives it.
    fn opener(enc: EncryptionAlgorithm, msg_len: usize) -> (StackedRatchet, BytesMut, BytesMut) {
        let (alice, bob) = make_ratchets(enc, SEC);
        let mut p = plaintext_packet(msg_len);
        alice
            .protect_message_packet(Some(SEC), HEADER_LEN, &mut p)
            .unwrap();
        let header = p.split_to(HEADER_LEN);
        (bob, header, p)
    }

    #[library_benchmark]
    #[benches::aead(
        args = [(AES, 256), (AES, 1000), (AES, 16384), (CHACHA, 256), (CHACHA, 1000),
                (CHACHA, 16384), (ASCON, 256), (ASCON, 1000), (ASCON, 16384)],
        setup = sealer
    )]
    fn seal_message_packet(input: (StackedRatchet, BytesMut)) -> BytesMut {
        let (ratchet, mut packet) = input;
        ratchet
            .protect_message_packet(Some(SEC), HEADER_LEN, &mut packet)
            .unwrap();
        black_box(packet)
    }

    #[library_benchmark]
    #[benches::aead(
        args = [(AES, 256), (AES, 1000), (AES, 16384), (CHACHA, 256), (CHACHA, 1000),
                (CHACHA, 16384), (ASCON, 256), (ASCON, 1000), (ASCON, 16384)],
        setup = opener
    )]
    fn open_message_packet(input: (StackedRatchet, BytesMut, BytesMut)) -> BytesMut {
        let (ratchet, header, mut payload) = input;
        ratchet
            .validate_message_packet(Some(SEC), &header[..], &mut payload)
            .unwrap();
        black_box(payload)
    }

    /// The scrambler splits work across rayon's pool, and Callgrind counts only the thread that
    /// entered the benchmark: a one-thread pool on this thread keeps every chunk on it.
    fn scramble_input(size: usize) -> (StackedRatchet, Vec<u8>) {
        rayon::ThreadPoolBuilder::new()
            .num_threads(1)
            .use_current_thread()
            .build_global()
            .expect("the first and only global pool of this process");
        (make_ratchets(AES, SEC).0, vec![0xCD; size])
    }

    #[library_benchmark]
    #[bench::one_mib(args = (1024 * 1024), setup = scramble_input)]
    fn scramble_group(input: (StackedRatchet, Vec<u8>)) -> usize {
        let (ratchet, data) = input;
        let dev = par_scramble_encrypt_group::<_, _, _, HEADER_LEN>(
            &data[..],
            SEC,
            &ratchet,
            None,
            HEADER_LEN,
            0,
            ObjectId::zero(),
            0,
            TransferType::FileTransfer,
            WaveBinding::Bound,
            |_v, _e, _o, _c, buf: &mut BytesMut| buf.put_bytes(0, HEADER_LEN),
        )
        .unwrap();
        black_box(dev).packets_in_ram.len()
    }

    const KEM: KemAlgorithm = KemAlgorithm::MlKem768Fips203;

    fn kem_public_key() -> Vec<u8> {
        libcrux_kem::keypair_from_seed(KEM, &[7; 64]).unwrap().0
    }

    fn kem_ciphertext() -> (Vec<u8>, Vec<u8>) {
        let (pk, sk) = libcrux_kem::keypair_from_seed(KEM, &[7; 64]).unwrap();
        let (ct, _) = libcrux_kem::encapsulate(KEM, &pk).unwrap();
        (ct, sk)
    }

    #[library_benchmark]
    #[bench::ml_kem_768(setup = kem_public_key)]
    fn kem_encapsulate(pk: Vec<u8>) -> (Vec<u8>, Vec<u8>) {
        black_box(libcrux_kem::encapsulate(KEM, &pk).unwrap())
    }

    #[library_benchmark]
    #[bench::ml_kem_768(setup = kem_ciphertext)]
    fn kem_decapsulate(input: (Vec<u8>, Vec<u8>)) -> Vec<u8> {
        black_box(libcrux_kem::decapsulate(KEM, &input.0, &input.1).unwrap())
    }

    // ML-DSA runs on x86-64 only: on aarch64 its Keccak takes the ARMv8 SHA3 instructions the host
    // reports, which Valgrind cannot execute (SIGILL). The CI runner is x86-64.
    #[cfg(target_arch = "x86_64")]
    const MESSAGE: &[u8] = &[0x5A; 1000];

    #[cfg(target_arch = "x86_64")]
    fn signing_key() -> Vec<u8> {
        citadel_pqcrypto::ml_dsa65_keypair_from_seed(&[9; 32])
            .1
            .to_vec()
    }

    #[cfg(target_arch = "x86_64")]
    fn signed() -> (Vec<u8>, Vec<u8>) {
        let (pk, sk) = citadel_pqcrypto::ml_dsa65_keypair_from_seed(&[9; 32]);
        let sig = citadel_pqcrypto::signature_sign(MESSAGE, &*sk, SigAlgorithm::MlDsa65).unwrap();
        (pk, sig)
    }

    #[cfg(target_arch = "x86_64")]
    #[library_benchmark]
    #[bench::ml_dsa_65(setup = signing_key)]
    fn dsa_sign(sk: Vec<u8>) -> Vec<u8> {
        black_box(citadel_pqcrypto::signature_sign(MESSAGE, &sk, SigAlgorithm::MlDsa65).unwrap())
    }

    #[cfg(target_arch = "x86_64")]
    #[library_benchmark]
    #[bench::ml_dsa_65(setup = signed)]
    fn dsa_verify(input: (Vec<u8>, Vec<u8>)) {
        citadel_pqcrypto::signature_verify(MESSAGE, &input.1, &input.0, SigAlgorithm::MlDsa65)
            .unwrap();
    }

    library_benchmark_group!(
        name = aead,
        benchmarks = [seal_message_packet, open_message_packet, scramble_group]
    );
    #[cfg(target_arch = "x86_64")]
    library_benchmark_group!(
        name = pq,
        benchmarks = [kem_encapsulate, kem_decapsulate, dsa_sign, dsa_verify]
    );
    #[cfg(not(target_arch = "x86_64"))]
    library_benchmark_group!(name = pq, benchmarks = [kem_encapsulate, kem_decapsulate]);
}

#[cfg(target_os = "linux")]
use imp::{aead, pq};

#[cfg(target_os = "linux")]
gungraun::main!(library_benchmark_groups = aead, pq);

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("crypto_instructions counts instructions under Valgrind, which runs on Linux only");
}
