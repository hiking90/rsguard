// Copyright 2024 Jeff Kim <hiking90@gmail.com>
// SPDX-License-Identifier: Apache-2.0

//! Bounded byte-buffer reader used by the binary `file_contexts.bin`
//! parser (big-endian) and the `.bin.ra` reader (little-endian).
//! Every read is length-checked against the underlying slice; running
//! off the end returns [`crate::Error::NotEnoughData`] rather than
//! panicking.

use crate::errors::*;

pub struct Bytes<'a> {
    bytes: &'a [u8],
    cursor: usize,
}

impl<'a> Bytes<'a> {
    pub fn from(bytes: &'a [u8]) -> Self {
        Self { bytes, cursor: 0 }
    }

    /// The next `N` bytes.
    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        Ok(self
            .read_bytes(N)?
            .try_into()
            .expect("read_bytes returns N bytes"))
    }

    pub fn read_u8(&mut self) -> Result<u8> {
        self.array().map(u8::from_ne_bytes)
    }

    /// Big-endian readers — `file_contexts.bin` is written via
    /// `htobe{16,32,64}` regardless of host endianness.
    pub fn read_u16_be(&mut self) -> Result<u16> {
        self.array().map(u16::from_be_bytes)
    }

    pub fn read_u32_be(&mut self) -> Result<u32> {
        self.array().map(u32::from_be_bytes)
    }

    pub fn read_u64_be(&mut self) -> Result<u64> {
        self.array().map(u64::from_be_bytes)
    }

    /// Little-endian readers — used by the `.bin.ra` reader, which
    /// always serializes in canonical little-endian byte order so that
    /// cross-arch loads have one form to interpret.
    pub fn read_u16_le(&mut self) -> Result<u16> {
        self.array().map(u16::from_le_bytes)
    }

    pub fn read_u32_le(&mut self) -> Result<u32> {
        self.array().map(u32::from_le_bytes)
    }

    pub fn read_bytes(&mut self, len: usize) -> Result<&'a [u8]> {
        // `len` comes from untrusted file headers; use checked addition
        // so a hostile near-`usize::MAX` value can't wrap past the bound
        // check on a 32-bit target (e.g. armv7 Android).
        let end = self
            .cursor
            .checked_add(len)
            .ok_or_else(Error::not_enough_data)?;
        if end > self.bytes.len() {
            return Err(Error::not_enough_data());
        }

        let bytes = &self.bytes[self.cursor..end];
        self.cursor = end;
        Ok(bytes)
    }

    pub fn skip(&mut self, len: usize) -> Result<()> {
        self.read_bytes(len).map(drop)
    }

    /// Remaining bytes not yet consumed. Used for "must reach EOF"
    /// checks after parsing a sized payload.
    pub fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.cursor)
    }

    /// Current read offset from the start of the underlying slice.
    /// Used by the `.bin.ra` reader to compute alignment padding
    /// relative to the archive base.
    pub fn cursor(&self) -> usize {
        self.cursor
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A length near `usize::MAX` (as an untrusted file field could
    /// supply) must be rejected cleanly, not wrap past the bounds check.
    /// On a 32-bit target the pre-fix `cursor + len` overflowed and
    /// either bypassed the check or panicked on the slice; `checked_add`
    /// turns it into a `NotEnoughData` error on every target.
    #[test]
    fn read_bytes_rejects_overflowing_len() {
        let data = [1u8, 2, 3, 4];
        let mut r = Bytes::from(&data);
        // advance so cursor is non-zero — maximizes the wrap on 32-bit.
        r.read_u16_be().unwrap();
        assert!(r.read_bytes(usize::MAX).is_err());
        assert!(r.read_bytes(usize::MAX - 1).is_err());
        // cursor must be untouched after a rejected read.
        assert_eq!(r.cursor(), 2);
        // a normal in-bounds read still works afterwards.
        assert_eq!(r.read_bytes(2).unwrap(), &[3, 4]);
    }

    #[test]
    fn skip_rejects_overflowing_len() {
        let data = [0u8; 8];
        let mut r = Bytes::from(&data);
        r.skip(3).unwrap();
        assert!(r.skip(usize::MAX).is_err());
        assert_eq!(r.cursor(), 3, "rejected skip must not advance the cursor");
        r.skip(5).unwrap();
        assert_eq!(r.remaining(), 0);
    }
}
