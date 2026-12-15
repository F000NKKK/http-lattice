//! Bounded HPACK primitives independent of network I/O.
//!
//! Indexed and literal fields, table updates, raw and Huffman strings.
//! An error poisons the decoder context.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod huffman;
use http_lattice_model::compression::{Error as CompressionError, integer};
mod static_table;

use std::{borrow::Cow, collections::VecDeque, fmt};

use static_table::TABLE;

/// Header compression failure; the HTTP/2 connection must be retired.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Incomplete encoding.
    Truncated,
    /// Integer exceeds implementation bounds.
    IntegerOverflow,
    /// Zero or unavailable table index.
    InvalidIndex,
    /// Invalid dynamic table size update.
    InvalidTableSize,
    /// Configured block or decoded field-list bound exceeded.
    Limit,
    /// Invalid Huffman code, EOS symbol or terminal padding.
    InvalidHuffman,
    /// Previous decoding failed, so compression state is unusable.
    Poisoned,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "HPACK {self:?}")
    }
}

impl std::error::Error for Error {}

impl From<CompressionError> for Error {
    fn from(error: CompressionError) -> Self {
        match error {
            CompressionError::Truncated => Self::Truncated,
            CompressionError::IntegerOverflow => Self::IntegerOverflow,
            CompressionError::Limit => Self::Limit,
            CompressionError::InvalidHuffman => Self::InvalidHuffman,
        }
    }
}

/// One decoded field. HTTP/2 pseudo-header and semantic validation belongs
/// to the connection layer, not the compression table.
#[derive(Debug, PartialEq, Eq)]
pub struct Field {
    /// Opaque field name.
    pub name: Vec<u8>,
    /// Opaque field value.
    pub value: Vec<u8>,
    /// Sensitive representation that must not be reindexed by intermediaries.
    pub never_index: bool,
}

/// Borrowed field for allocation-free input to the encoder.
#[derive(Debug, Clone, Copy)]
pub struct FieldRef<'a> {
    /// Opaque field name.
    pub name: &'a [u8],
    /// Opaque field value.
    pub value: &'a [u8],
    /// Requests the never-indexed representation.
    pub never_index: bool,
}

impl Field {
    /// Borrows an owned field for encoding.
    pub fn as_ref(&self) -> FieldRef<'_> {
        FieldRef {
            name: &self.name,
            value: &self.value,
            never_index: self.never_index,
        }
    }

    fn size(&self) -> Result<usize, Error> {
        field_size(&self.name, &self.value)
    }
}

fn field_size(name: &[u8], value: &[u8]) -> Result<usize, Error> {
    name.len()
        .checked_add(value.len())
        .and_then(|size| size.checked_add(32))
        .ok_or(Error::Limit)
}

/// A connection's HPACK decoder, including its bounded dynamic table.
/// Each invocation consumes one complete field block in wire order.
pub struct Decoder {
    entries: VecDeque<Field>,
    size: usize,
    capacity: usize,
    allowed: usize,
    max_block: usize,
    max_list: usize,
    poisoned: bool,
}

impl Decoder {
    /// Sets the advertised table limit and independent encoded/decoded
    /// size bounds. A field's decoded accounting includes 32 octets.
    /// The initial dynamic capacity is at most the default 4096.
    pub fn new(max_table: usize, max_block: usize, max_list: usize) -> Self {
        Self {
            entries: VecDeque::new(),
            size: 0,
            capacity: max_table.min(4096),
            allowed: max_table,
            max_block,
            max_list,
            poisoned: false,
        }
    }

    /// Current dynamic table size in HPACK accounting units.
    pub const fn table_size(&self) -> usize {
        self.size
    }

    /// Number of retained dynamic entries.
    pub fn table_entries(&self) -> usize {
        self.entries.len()
    }

    fn lookup(&self, index: usize) -> Result<(&[u8], &[u8]), Error> {
        if index == 0 {
            return Err(Error::InvalidIndex);
        }
        if index <= TABLE.len() {
            return Ok(TABLE[index - 1]);
        }
        self.entries
            .get(index - TABLE.len() - 1)
            .map(|field| (field.name.as_slice(), field.value.as_slice()))
            .ok_or(Error::InvalidIndex)
    }

    fn evict_to(&mut self, target: usize) {
        while self.size > target {
            let field = self.entries.pop_back().expect("table size invariant");
            self.size -= field.size().expect("validated table entry");
        }
    }

    fn insert(&mut self, field: &Field, size: usize) {
        if size > self.capacity {
            self.evict_to(0);
            return;
        }
        self.evict_to(self.capacity - size);
        // The returned field list and compression context have independent
        // lifetimes, so indexed literals retain a separate bounded copy.
        self.entries.push_front(Field {
            name: field.name.clone(),
            value: field.value.clone(),
            never_index: false,
        });
        self.size += size;
    }

    /// Decodes one complete block. On any failure, including size overflow,
    /// the decoder cannot be reused, because its dynamic table may have
    /// been partially changed by the rejected block.
    pub fn decode(&mut self, block: &[u8]) -> Result<Vec<Field>, Error> {
        if self.poisoned {
            return Err(Error::Poisoned);
        }
        let result = self.decode_inner(block);
        if result.is_err() {
            self.poisoned = true;
        }
        result
    }

    fn decode_inner(&mut self, mut input: &[u8]) -> Result<Vec<Field>, Error> {
        if input.len() > self.max_block {
            return Err(Error::Limit);
        }
        let mut output = Vec::new();
        let mut remaining = self.max_list;
        while let Some(&first) = input.first() {
            if first & 0xe0 == 0x20 {
                if !output.is_empty() {
                    return Err(Error::InvalidTableSize);
                }
                let capacity = integer::decode(&mut input, 5)?;
                if capacity > self.allowed {
                    return Err(Error::InvalidTableSize);
                }
                self.capacity = capacity;
                self.evict_to(capacity);
                continue;
            }

            let indexed = first & 0x80 != 0;
            let insert = first & 0xc0 == 0x40;
            let never_index = first & 0xf0 == 0x10;
            let payload_limit = remaining.checked_sub(32).ok_or(Error::Limit)?;
            let (name, value) = if indexed {
                let index = integer::decode(&mut input, 7)?;
                let (name, value) = self.lookup(index)?;
                (Cow::Borrowed(name), Cow::Borrowed(value))
            } else {
                let prefix = if insert { 6 } else { 4 };
                let index = integer::decode(&mut input, prefix)?;
                let name = if index == 0 {
                    string(&mut input, payload_limit)?
                } else {
                    Cow::Borrowed(self.lookup(index)?.0)
                };
                let value_limit = payload_limit.checked_sub(name.len()).ok_or(Error::Limit)?;
                (name, string(&mut input, value_limit)?)
            };
            let size = field_size(&name, &value)?;
            remaining = remaining.checked_sub(size).ok_or(Error::Limit)?;
            let field = Field {
                name: name.into_owned(),
                value: value.into_owned(),
                never_index,
            };
            if insert {
                self.insert(&field, size);
            }
            output.push(field);
        }
        Ok(output)
    }
}

fn string<'a>(input: &mut &'a [u8], limit: usize) -> Result<Cow<'a, [u8]>, Error> {
    let compressed = input.first().ok_or(Error::Truncated)? & 128 != 0;
    let length = integer::decode(input, 7)?;
    let (value, rest) = input.split_at_checked(length).ok_or(Error::Truncated)?;
    *input = rest;
    if compressed {
        Ok(Cow::Owned(huffman::decode(value, limit)?))
    } else if length > limit {
        Err(Error::Limit)
    } else {
        Ok(Cow::Borrowed(value))
    }
}

/// Encodes a field list without dynamic indexing, using Huffman when shorter.
/// Exact non-sensitive static entries are indexed. Sensitive fields are
/// emitted with the never-indexed representation. The output is bounded
/// before copying each string; partial output is discarded on error.
pub fn encode(fields: &[Field], max_block: usize) -> Result<Vec<u8>, Error> {
    encode_fields(fields.iter().map(Field::as_ref), max_block)
}

/// Encodes borrowed fields without copying them into an intermediate list.
pub fn encode_fields<'a>(
    fields: impl IntoIterator<Item = FieldRef<'a>>,
    max_block: usize,
) -> Result<Vec<u8>, Error> {
    let mut output = Vec::new();
    for field in fields {
        let sensitive = field.never_index
            || matches!(
                field.name,
                b"authorization" | b"proxy-authorization" | b"cookie" | b"set-cookie"
            );
        if !sensitive
            && let Some(index) = TABLE
                .iter()
                .position(|&(name, value)| name == field.name && value == field.value)
        {
            integer::encode(&mut output, index + 1, 7, 0x80);
            if output.len() > max_block {
                return Err(Error::Limit);
            }
            continue;
        }
        let index = TABLE
            .iter()
            .position(|&(name, _)| name == field.name)
            .map_or(0, |index| index + 1);
        integer::encode(&mut output, index, 4, if sensitive { 0x10 } else { 0 });
        if index == 0 {
            encode_string(&mut output, field.name, max_block)?;
        }
        encode_string(&mut output, field.value, max_block)?;
    }
    Ok(output)
}

fn encode_string(out: &mut Vec<u8>, bytes: &[u8], max: usize) -> Result<(), Error> {
    let compressed = huffman::encoded_len(bytes)?;
    let use_huffman = compressed < bytes.len();
    let length = if use_huffman { compressed } else { bytes.len() };
    integer::encode(out, length, 7, if use_huffman { 128 } else { 0 });
    if out.len() > max || length > max - out.len() {
        return Err(Error::Limit);
    }
    if use_huffman {
        huffman::append(out, bytes);
    } else {
        out.extend_from_slice(bytes);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
