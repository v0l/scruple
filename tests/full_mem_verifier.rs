use std::time::Instant;

use scruple::pow::SharedVerifier;
use scruple::types::BlockHeader;

fn header(nonce: u64) -> BlockHeader {
    BlockHeader {
        version: 1,
        prev_hash: [1u8; 32],
        merkle_root: [2u8; 32],
        timestamp: 1_700_000_000,
        target_bits: 0x207f_ffff,
        nonce,
    }
}

#[test]
#[ignore = "needs about 2.3 GB of RAM"]
fn a_prepared_dataset_hashes_like_the_light_cache_and_other_seeds_stay_light() {
    let seed = [9u8; 32];
    let other = [7u8; 32];
    let light = SharedVerifier::new();
    let full = SharedVerifier::new();
    assert_eq!(full.dataset_seed(), None);

    let started = Instant::now();
    full.prepare_dataset(seed).unwrap();
    println!("dataset built in {:?}", started.elapsed());
    assert_eq!(full.dataset_seed(), Some(seed));

    for (name, verifier) in [("light", &light), ("full", &full)] {
        let started = Instant::now();
        for nonce in 0..64 {
            verifier.hash_header(seed, &header(nonce)).unwrap();
        }
        println!("{name}: {:?} per hash", started.elapsed() / 64);
    }
    for nonce in 0..8 {
        assert_eq!(full.hash_header(seed, &header(nonce)).unwrap(), light.hash_header(seed, &header(nonce)).unwrap());
        assert_eq!(full.hash_header(other, &header(nonce)).unwrap(), light.hash_header(other, &header(nonce)).unwrap());
    }
    assert_eq!(full.dataset_seed(), Some(seed));
}
