use crate::Error;

// Prefix width is internal and always in 1..=8. Bound the number of
// continuation bytes and check arithmetic before shifting or adding.
pub(super) fn decode(input: &mut &[u8], prefix: u8) -> Result<usize, Error> {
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

pub(super) fn encode(out: &mut Vec<u8>, mut value: usize, prefix: u8, high: u8) {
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
