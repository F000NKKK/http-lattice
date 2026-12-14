use std::io;

use super::{invalid, token_byte};

/// A validated field name and opaque field value.
#[derive(Debug, PartialEq, Eq)]
pub struct Header {
    name: String,
    value: Vec<u8>,
}

impl Header {
    /// Validates the field, rejecting control bytes, CR/LF and invalid names.
    pub fn new(name: &str, value: impl Into<Vec<u8>>) -> io::Result<Self> {
        let value = value.into();
        Self::from_lowercase(name.to_ascii_lowercase(), value)
    }

    /// Transfers an already lowercase name and owned value without copying.
    /// Uppercase names are rejected rather than silently normalized.
    pub fn from_lowercase(name: String, value: Vec<u8>) -> io::Result<Self> {
        if name.is_empty()
            || !name
                .bytes()
                .all(|byte| token_byte(byte) && !byte.is_ascii_uppercase())
            || value.iter().any(|&b| b != b'\t' && (b < 32 || b == 127))
        {
            return Err(invalid());
        }
        Ok(Self { name, value })
    }

    /// Canonical lowercase name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Borrowed field bytes.
    pub fn value(&self) -> &[u8] {
        &self.value
    }
}

/// Ordered, duplicate-preserving header collection.
#[derive(Debug, Default)]
pub struct Headers(Vec<Header>);

impl Headers {
    /// Appends a validated field without merging repeated names.
    pub fn append(&mut self, field: Header) {
        self.0.push(field);
    }

    /// Validates and appends a field.
    pub fn insert(&mut self, name: &str, value: impl Into<Vec<u8>>) -> io::Result<()> {
        self.append(Header::new(name, value)?);
        Ok(())
    }

    /// Iterates all fields in wire order.
    pub fn iter(&self) -> impl Iterator<Item = &Header> {
        self.0.iter()
    }

    /// Iterates values of one field name.
    pub fn values<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a [u8]> + 'a {
        self.0
            .iter()
            .filter(move |field| field.name.eq_ignore_ascii_case(name))
            .map(Header::value)
    }

    /// Returns the first value, if present.
    pub fn get(&self, name: &str) -> Option<&[u8]> {
        self.0
            .iter()
            .find(|field| field.name.eq_ignore_ascii_case(name))
            .map(Header::value)
    }
}
