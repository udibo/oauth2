use sha2::{Digest, Sha256};

pub(super) fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

#[expect(
    clippy::expect_used,
    reason = "no caller can continue safely without random bytes; see crypto::random_bytes"
)]
pub(super) fn fill_random(bytes: &mut [u8]) {
    getrandom::fill(bytes).expect("the operating system's random number generator failed");
}
