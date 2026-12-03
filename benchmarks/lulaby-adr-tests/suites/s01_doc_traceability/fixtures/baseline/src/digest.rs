/// Verify fixed-length 32-char hexadecimal digest boundaries.
// r[impl gov.rust.digest]
pub fn is_valid_seen_digest(candidate: &str) -> bool {
    candidate.len() == 32 && candidate.bytes().all(|b| b.is_ascii_hexdigit())
}
