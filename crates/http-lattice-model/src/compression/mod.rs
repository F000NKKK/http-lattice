//! Shared HPACK and QPACK wire primitives. Tables and state remain in each codec.

pub mod huffman;
pub mod integer;

/// Failure shared by the prefixed integer and fixed Huffman codecs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Input ended inside an integer.
    Truncated,
    /// Integer exceeds implementation bounds.
    IntegerOverflow,
    /// A caller-provided length bound was reached.
    Limit,
    /// Invalid Huffman code, EOS symbol or terminal padding.
    InvalidHuffman,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "HTTP field compression: {self:?}")
    }
}

impl std::error::Error for Error {}
