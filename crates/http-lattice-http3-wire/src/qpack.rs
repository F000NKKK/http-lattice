//! QPACK field sections with zero dynamic table capacity (RFC 9204 §4.5).
//!
//! This codec preserves field order and the never-index flag. Validation of
//! HTTP semantics, including pseudo-fields, belongs to the request layer.

use std::{borrow::Cow, fmt};

use http_lattice_model::compression::{Error as CompressionError, huffman, integer};

use crate::qpack_table::TABLE;

/// Limits applied independently to each field section.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Limits {
    /// Maximum encoded field-section bytes, including the prefix.
    pub encoded: usize,
    /// Maximum sum of each decoded name and value length plus 32 bytes per field.
    pub decoded: usize,
}

/// Failure to encode or decode a zero-capacity field section.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// A complete field section ended inside a representation.
    Truncated,
    /// A shared integer or Huffman primitive rejected input.
    Compression(CompressionError),
    /// An encoded or decoded section limit was exceeded.
    Limit,
    /// The field section refers to state unavailable at zero dynamic capacity.
    DynamicReference,
    /// The section prefix implies a negative Base.
    InvalidBase,
    /// A static table index is out of range.
    InvalidIndex,
}

impl From<CompressionError> for Error {
    fn from(error: CompressionError) -> Self {
        match error {
            CompressionError::Truncated => Self::Truncated,
            CompressionError::Limit => Self::Limit,
            other => Self::Compression(other),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "QPACK {self:?}")
    }
}

impl std::error::Error for Error {}

/// One field line. Static entries and raw literals borrow their storage.
#[derive(Debug, Eq, PartialEq)]
pub struct Field<'a> {
    /// Field name bytes.
    pub name: Cow<'a, [u8]>,
    /// Field value bytes.
    pub value: Cow<'a, [u8]>,
    /// Whether intermediaries must retain the never-index requirement.
    pub never_index: bool,
}

impl<'a> Field<'a> {
    /// Borrows an outgoing name/value pair.
    pub fn new(name: &'a [u8], value: &'a [u8], never_index: bool) -> Self {
        Self {
            name: Cow::Borrowed(name),
            value: Cow::Borrowed(value),
            never_index,
        }
    }
}

const FIELD_OVERHEAD: usize = 32;

/// Decodes one complete HEADERS payload. Only Huffman strings are copied.
pub fn decode(mut input: &[u8], limits: Limits) -> Result<Vec<Field<'_>>, Error> {
    if input.len() > limits.encoded {
        return Err(Error::Limit);
    }
    if integer::decode(&mut input, 8)? != 0 {
        return Err(Error::DynamicReference);
    }
    let negative = first(input)? & 0x80 != 0;
    integer::decode(&mut input, 7)?;
    if negative {
        return Err(Error::InvalidBase);
    }

    let mut remaining = limits.decoded;
    let mut fields = Vec::new();
    while let Some(&head) = input.first() {
        charge(&mut remaining, FIELD_OVERHEAD)?;
        let field = if head & 0x80 != 0 {
            if head & 0x40 == 0 {
                return Err(Error::DynamicReference);
            }
            let (name, value) = lookup(integer::decode(&mut input, 6)?)?;
            charge(&mut remaining, name.len())?;
            charge(&mut remaining, value.len())?;
            Field::new(name, value, false)
        } else if head & 0x40 != 0 {
            if head & 0x10 == 0 {
                return Err(Error::DynamicReference);
            }
            let (name, _) = lookup(integer::decode(&mut input, 4)?)?;
            charge(&mut remaining, name.len())?;
            let value = read_string(&mut input, 7, &mut remaining)?;
            Field {
                name: Cow::Borrowed(name),
                value,
                never_index: head & 0x20 != 0,
            }
        } else if head & 0x20 != 0 {
            let name = read_string(&mut input, 3, &mut remaining)?;
            let value = read_string(&mut input, 7, &mut remaining)?;
            Field {
                name,
                value,
                never_index: head & 0x10 != 0,
            }
        } else {
            return Err(Error::DynamicReference);
        };
        fields.push(field);
    }
    Ok(fields)
}

type StaticField = (&'static [u8], &'static [u8]);

fn lookup(index: usize) -> Result<StaticField, Error> {
    TABLE.get(index).copied().ok_or(Error::InvalidIndex)
}

fn first(input: &[u8]) -> Result<u8, Error> {
    input.first().copied().ok_or(Error::Truncated)
}

fn charge(remaining: &mut usize, amount: usize) -> Result<(), Error> {
    *remaining = remaining.checked_sub(amount).ok_or(Error::Limit)?;
    Ok(())
}

fn read_string<'a>(
    input: &mut &'a [u8],
    prefix: u8,
    remaining: &mut usize,
) -> Result<Cow<'a, [u8]>, Error> {
    let compressed = first(input)? & (1 << prefix) != 0;
    let length = integer::decode(input, prefix)?;
    let (bytes, rest) = input.split_at_checked(length).ok_or(Error::Truncated)?;
    *input = rest;
    if compressed {
        let decoded = huffman::decode(bytes, *remaining)?;
        charge(remaining, decoded.len())?;
        Ok(Cow::Owned(decoded))
    } else {
        charge(remaining, length)?;
        Ok(Cow::Borrowed(bytes))
    }
}

/// Appends a complete field section, using the static table and raw or fixed
/// Huffman literals. On error no appended bytes remain in `out`.
pub fn encode(out: &mut Vec<u8>, fields: &[Field<'_>], limits: Limits) -> Result<(), Error> {
    encode_fields(out, fields.iter(), limits)
}

/// Appends a complete field section from borrowed field lines in wire order.
/// On error no appended bytes remain in `out`.
pub fn encode_fields<'a>(
    out: &mut Vec<u8>,
    fields: impl IntoIterator<Item = &'a Field<'a>>,
    limits: Limits,
) -> Result<(), Error> {
    let start = out.len();
    let result = encode_section(out, fields, limits);
    if result.is_err() {
        out.truncate(start);
    }
    result
}

fn encode_section<'a>(
    out: &mut Vec<u8>,
    fields: impl IntoIterator<Item = &'a Field<'a>>,
    limits: Limits,
) -> Result<(), Error> {
    let mut remaining = limits.encoded;
    let mut decoded = limits.decoded;
    charge(&mut remaining, 2)?;
    out.extend_from_slice(&[0, 0]);
    for field in fields {
        charge(&mut decoded, FIELD_OVERHEAD)?;
        charge(&mut decoded, field.name.len())?;
        charge(&mut decoded, field.value.len())?;

        let mut name_index = None;
        let mut exact_index = None;
        for (index, &(name, value)) in TABLE.iter().enumerate() {
            if name == field.name.as_ref() {
                name_index.get_or_insert(index);
                if !field.never_index && value == field.value.as_ref() {
                    exact_index = Some(index);
                    break;
                }
            }
        }

        if let Some(index) = exact_index {
            write_integer(out, index, 6, 0xc0, &mut remaining)?;
            continue;
        }
        if let Some(index) = name_index {
            let flags = if field.never_index { 0x70 } else { 0x50 };
            write_integer(out, index, 4, flags, &mut remaining)?;
        } else {
            let flags = if field.never_index { 0x30 } else { 0x20 };
            write_string(out, &field.name, 3, flags, &mut remaining)?;
        }
        write_string(out, &field.value, 7, 0, &mut remaining)?;
    }
    Ok(())
}

fn write_integer(
    out: &mut Vec<u8>,
    value: usize,
    prefix: u8,
    flags: u8,
    remaining: &mut usize,
) -> Result<(), Error> {
    charge(remaining, integer::encoded_len(value, prefix))?;
    integer::encode(out, value, prefix, flags);
    Ok(())
}

fn write_string(
    out: &mut Vec<u8>,
    bytes: &[u8],
    prefix: u8,
    flags: u8,
    remaining: &mut usize,
) -> Result<(), Error> {
    let compressed = huffman::encoded_len(bytes)?;
    let use_huffman = compressed < bytes.len();
    let (length, flags) = if use_huffman {
        (compressed, flags | (1 << prefix))
    } else {
        (bytes.len(), flags)
    };
    charge(remaining, length)?;
    write_integer(out, length, prefix, flags, remaining)?;
    if use_huffman {
        huffman::append(out, bytes);
    } else {
        out.extend_from_slice(bytes);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
