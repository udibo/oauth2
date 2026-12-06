#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "tests fail by panicking"
)]

use super::*;

#[test]
fn builds() {
    let tenant = FakeTenant::new(FakeTenantOptions::new("http://tenant.test/ignored")).unwrap();
    assert_eq!(tenant.issuer(), "http://tenant.test");
}
