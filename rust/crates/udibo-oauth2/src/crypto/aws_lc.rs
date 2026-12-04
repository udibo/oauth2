use aws_lc_rs::digest;

pub(super) fn sha256(data: &[u8]) -> [u8; 32] {
    let mut out = [0; 32];
    out.copy_from_slice(digest::digest(&digest::SHA256, data).as_ref());
    out
}

#[expect(
    clippy::expect_used,
    reason = "no caller can continue safely without random bytes; see crypto::random_bytes"
)]
pub(super) fn fill_random(bytes: &mut [u8]) {
    aws_lc_rs::rand::fill(bytes).expect("the operating system's random number generator failed");
}
