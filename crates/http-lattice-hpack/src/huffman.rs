//! Fixed Huffman code from RFC 7541.

use crate::Error;
use http_lattice_model::compression::huffman;

pub(super) use huffman::append;

/// Decodes a complete string without exceeding the decoded limit.
pub fn decode(input: &[u8], limit: usize) -> Result<Vec<u8>, Error> {
    Ok(huffman::decode(input, limit)?)
}

/// Calculates encoded byte length without allocating.
pub fn encoded_len(input: &[u8]) -> Result<usize, Error> {
    Ok(huffman::encoded_len(input)?)
}

/// Encodes a string, rejecting output larger than the requested bound.
pub fn encode(input: &[u8], limit: usize) -> Result<Vec<u8>, Error> {
    Ok(huffman::encode(input, limit)?)
}
