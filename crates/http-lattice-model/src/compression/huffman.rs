//! Fixed Huffman code from RFC 7541.

use super::Error;

mod table;
use table::CODES;

#[derive(Clone, Copy)]
struct Node {
    child: [u16; 2],
    symbol: u16,
}

const EMPTY: Node = Node {
    child: [0; 2],
    symbol: 0,
};

const fn build() -> [Node; 513] {
    let mut nodes = [EMPTY; 513];
    let mut used = 1;
    let mut symbol = 0;
    while symbol < CODES.len() {
        let (code, mut bits) = CODES[symbol];
        let mut node = 0;
        while bits > 0 {
            bits -= 1;
            let bit = ((code >> bits) & 1) as usize;
            assert!(nodes[node].symbol == 0);
            if nodes[node].child[bit] == 0 {
                nodes[node].child[bit] = used as u16;
                used += 1;
            }
            node = nodes[node].child[bit] as usize;
        }
        assert!(nodes[node].symbol == 0 && nodes[node].child[0] == 0 && nodes[node].child[1] == 0);
        nodes[node].symbol = symbol as u16 + 1;
        symbol += 1;
    }
    assert!(used == 513);
    nodes
}

static TREE: [Node; 513] = build();

/// Decodes a complete string without exceeding the decoded limit.
/// Rejects EOS in the data, non-EOS padding and padding longer than seven bits.
pub fn decode(input: &[u8], limit: usize) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    let mut node = 0;
    let mut pending = 0;
    let mut ones = true;
    for &byte in input {
        for shift in (0..8).rev() {
            let bit = usize::from((byte >> shift) & 1);
            pending += 1;
            ones &= bit == 1;
            node = usize::from(TREE[node].child[bit]);
            if node == 0 {
                return Err(Error::InvalidHuffman);
            }
            let symbol = TREE[node].symbol;
            if symbol == 257 {
                return Err(Error::InvalidHuffman);
            }
            if symbol != 0 {
                if out.len() == limit {
                    return Err(Error::Limit);
                }
                out.push((symbol - 1) as u8);
                node = 0;
                pending = 0;
                ones = true;
            }
        }
    }
    if pending > 7 || !ones {
        return Err(Error::InvalidHuffman);
    }
    Ok(out)
}

/// Calculates encoded byte length without allocating.
pub fn encoded_len(input: &[u8]) -> Result<usize, Error> {
    let bits = input.iter().try_fold(0usize, |bits, &byte| {
        bits.checked_add(usize::from(CODES[usize::from(byte)].1))
            .ok_or(Error::Limit)
    })?;
    Ok(bits.div_ceil(8))
}

/// Encodes a string, rejecting output larger than the requested bound.
pub fn encode(input: &[u8], limit: usize) -> Result<Vec<u8>, Error> {
    let length = encoded_len(input)?;
    if length > limit {
        return Err(Error::Limit);
    }
    let mut out = Vec::with_capacity(length);
    append(&mut out, input);
    Ok(out)
}

/// Appends encoded bytes. The caller must enforce its own output budget.
pub fn append(out: &mut Vec<u8>, input: &[u8]) {
    let mut bits = 0u8;
    let mut pending = 0u64;
    for &byte in input {
        let (code, length) = CODES[usize::from(byte)];
        pending = (pending << length) | u64::from(code);
        bits += length;
        while bits >= 8 {
            bits -= 8;
            out.push((pending >> bits) as u8);
        }
        pending &= (1u64 << bits) - 1;
    }
    if bits != 0 {
        let padding = 8 - bits;
        out.push(((pending << padding) | ((1 << padding) - 1)) as u8);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc_vector_and_all_octets() {
        let wire = [
            0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff,
        ];
        assert_eq!(encode(b"www.example.com", 12).unwrap(), wire);
        assert_eq!(decode(&wire, 15).unwrap(), b"www.example.com");
        let all: Vec<u8> = (0..=255).collect();
        let compressed = encode(&all, 1024).unwrap();
        assert_eq!(decode(&compressed, 256).unwrap(), all);
        assert_eq!(decode(&compressed, 255), Err(Error::Limit));
        assert_eq!(encode(&all, 1), Err(Error::Limit));
    }

    #[test]
    fn rejects_eos_and_invalid_padding() {
        for input in [&[0xff][..], &[0xff, 0xff, 0xff, 0xff][..], &[0x18][..]] {
            assert_eq!(decode(input, 100), Err(Error::InvalidHuffman));
        }
        assert_eq!(decode(&[], 0).unwrap(), b"");
        assert_eq!(decode(&[0x1f], 1).unwrap(), b"a");
    }
}
