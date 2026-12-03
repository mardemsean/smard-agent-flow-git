#[test]
fn verify_digest_boundaries() {
    // r[verify gov.rust.digest]
    assert!(crate::is_valid_seen_digest("0123456789abcdef0123456789abcdef"));
}
