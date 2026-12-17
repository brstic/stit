//! Random identifiers.

/// 128 bits of OS randomness as lowercase hex (event ids, flow ids, proof ids).
pub fn new_id() -> Result<String, getrandom::Error> {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b)?;
    Ok(hex::encode(b))
}

/// A uniformly random value in `[0, 1)`, used for backoff jitter. Falls back
/// to `0.5` if the OS has no entropy (jitter is not security relevant).
pub fn jitter_unit() -> f64 {
    match getrandom::u64() {
        Ok(v) => (v >> 11) as f64 / (1u64 << 53) as f64,
        Err(_) => 0.5,
    }
}
