//! Prefixed integer format shared by HPACK and QPACK.

use super::Error;

/// Reads a prefixed integer. The prefix width must be in `1..=8`.
/// Bounds continuation bytes and checks arithmetic before shifting or adding.
///
/// # Panics
/// Panics if the prefix width is outside `1..=8`.
pub fn decode(input: &mut &[u8], prefix: u8) -> Result<usize, Error> {
    assert!((1..=8).contains(&prefix));
    let (&first, rest) = input.split_first().ok_or(Error::Truncated)?;
    *input = rest;
    let mask = usize::from(u8::MAX >> (8 - prefix));
    let mut value = usize::from(first) & mask;
    if value < mask {
        return Ok(value);
    }
    let mut shift = 0;
    loop {
        let (&byte, rest) = input.split_first().ok_or(Error::Truncated)?;
        *input = rest;
        let low = usize::from(byte & 127);
        if shift >= usize::BITS || low > (usize::MAX >> shift) {
            return Err(Error::IntegerOverflow);
        }
        value = value
            .checked_add(low << shift)
            .ok_or(Error::IntegerOverflow)?;
        if byte & 128 == 0 {
            return Ok(value);
        }
        shift += 7;
    }
}

/// Appends a prefixed integer. Supply only flag bits outside the integer prefix.
///
/// # Panics
/// Panics if the prefix width or flag bits are invalid.
pub fn encode(out: &mut Vec<u8>, mut value: usize, prefix: u8, high: u8) {
    assert!((1..=8).contains(&prefix));
    assert_eq!(high & (u8::MAX >> (8 - prefix)), 0);
    let mask = usize::from(u8::MAX >> (8 - prefix));
    if value < mask {
        out.push(high | value as u8);
        return;
    }
    out.push(high | mask as u8);
    value -= mask;
    while value >= 128 {
        out.push((value as u8 & 127) | 128);
        value >>= 7;
    }
    out.push(value as u8);
}

/// Returns the encoded length in bytes, including the prefixed first byte.
///
/// # Panics
/// Panics if the prefix width is outside `1..=8`.
pub fn encoded_len(value: usize, prefix: u8) -> usize {
    assert!((1..=8).contains(&prefix));
    let mask = usize::from(u8::MAX >> (8 - prefix));
    match value.checked_sub(mask) {
        None => 1,
        Some(rest) => {
            1 + ((usize::BITS - rest.leading_zeros()) as usize)
                .div_ceil(7)
                .max(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizing_matches_encoded_width_at_prefix_boundaries() {
        for prefix in 1..=8 {
            let mask = usize::from(u8::MAX >> (8 - prefix));
            let flags = !(mask as u8);
            for value in [
                0,
                mask - 1,
                mask,
                mask + 1,
                mask + 127,
                mask + 128,
                usize::MAX,
            ] {
                let mut wire = Vec::new();
                encode(&mut wire, value, prefix, flags);
                assert_eq!(encoded_len(value, prefix), wire.len());
                assert_eq!(wire[0] & flags, flags);
                let mut input = wire.as_slice();
                assert_eq!(decode(&mut input, prefix), Ok(value));
                assert!(input.is_empty());
            }
        }
    }
}
