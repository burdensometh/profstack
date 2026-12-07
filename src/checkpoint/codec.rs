//! Minimal deterministic little-endian binary codec for checkpoint records.
//!
//! The project has no third-party dependencies, so the checkpoint format uses
//! this small length-prefixed codec plus a CRC-32 integrity check. All maps are
//! encoded in sorted (`BTreeMap`) order and all vectors in replay order, which
//! makes encoded checkpoints deterministic.

use super::error::{CheckpointError, CheckpointResult};
use std::sync::OnceLock;

pub(crate) struct ByteWriter {
    buf: Vec<u8>,
}

impl ByteWriter {
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }

    pub fn finish(self) -> Vec<u8> {
        self.buf
    }

    pub fn write_u8(&mut self, value: u8) {
        self.buf.push(value);
    }

    pub fn write_bool(&mut self, value: bool) {
        self.write_u8(value as u8);
    }

    pub fn write_u16(&mut self, value: u16) {
        self.buf.extend_from_slice(&value.to_le_bytes());
    }

    pub fn write_u32(&mut self, value: u32) {
        self.buf.extend_from_slice(&value.to_le_bytes());
    }

    pub fn write_u64(&mut self, value: u64) {
        self.buf.extend_from_slice(&value.to_le_bytes());
    }

    pub fn write_u128(&mut self, value: u128) {
        self.buf.extend_from_slice(&value.to_le_bytes());
    }

    pub fn write_usize(&mut self, value: usize) {
        // The checkpoint format is 64-bit oriented; callers only encode sizes
        // that fit in u64 on every supported target.
        self.write_u64(value as u64);
    }

    pub fn write_bytes(&mut self, bytes: &[u8]) {
        self.write_u64(bytes.len() as u64);
        self.buf.extend_from_slice(bytes);
    }

    pub fn write_str(&mut self, value: &str) {
        self.write_bytes(value.as_bytes());
    }

    pub fn write_optional_u64(&mut self, value: Option<u64>) {
        self.write_bool(value.is_some());
        if let Some(value) = value {
            self.write_u64(value);
        }
    }

    pub fn write_optional_u32(&mut self, value: Option<u32>) {
        self.write_bool(value.is_some());
        if let Some(value) = value {
            self.write_u32(value);
        }
    }
}

pub(crate) struct ByteReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> ByteReader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn take(&mut self, len: usize) -> CheckpointResult<&'a [u8]> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| CheckpointError::Decode("length overflow".to_owned()))?;
        if end > self.buf.len() {
            return Err(CheckpointError::Decode(format!(
                "need {len} bytes at offset {}, only {} remain",
                self.pos,
                self.buf.len().saturating_sub(self.pos)
            )));
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    pub fn read_u8(&mut self) -> CheckpointResult<u8> {
        Ok(self.take(1)?[0])
    }

    pub fn read_bool(&mut self) -> CheckpointResult<bool> {
        match self.read_u8()? {
            0 => Ok(false),
            1 => Ok(true),
            other => Err(CheckpointError::Decode(format!(
                "invalid boolean tag {other}"
            ))),
        }
    }

    pub fn read_u16(&mut self) -> CheckpointResult<u16> {
        let bytes = self.take(2)?;
        Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
    }

    pub fn read_u32(&mut self) -> CheckpointResult<u32> {
        let bytes = self.take(4)?;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    pub fn read_u64(&mut self) -> CheckpointResult<u64> {
        let bytes = self.take(8)?;
        Ok(u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]))
    }

    pub fn read_u128(&mut self) -> CheckpointResult<u128> {
        let bytes = self.take(16)?;
        Ok(u128::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ]))
    }

    pub fn read_usize(&mut self) -> CheckpointResult<usize> {
        let value = self.read_u64()?;
        usize::try_from(value).map_err(|_| {
            CheckpointError::Decode(format!("usize value {value} does not fit this platform"))
        })
    }

    pub fn read_bytes(&mut self) -> CheckpointResult<&'a [u8]> {
        let len = self.read_usize()?;
        self.take(len)
    }

    pub fn read_string(&mut self) -> CheckpointResult<String> {
        let bytes = self.read_bytes()?;
        String::from_utf8(bytes.to_vec())
            .map_err(|error| CheckpointError::Decode(format!("invalid UTF-8 string: {error}")))
    }

    pub fn read_optional_u64(&mut self) -> CheckpointResult<Option<u64>> {
        Ok(if self.read_bool()? {
            Some(self.read_u64()?)
        } else {
            None
        })
    }

    pub fn read_optional_u32(&mut self) -> CheckpointResult<Option<u32>> {
        Ok(if self.read_bool()? {
            Some(self.read_u32()?)
        } else {
            None
        })
    }

    /// Require that every declared byte was consumed; rejects truncated and
    /// trailing-byte bodies.
    pub fn finish(self) -> CheckpointResult<()> {
        if self.pos == self.buf.len() {
            Ok(())
        } else {
            Err(CheckpointError::Decode(format!(
                "{} trailing bytes after record",
                self.buf.len() - self.pos
            )))
        }
    }
}

static CRC_TABLE: OnceLock<[u32; 256]> = OnceLock::new();

fn crc_table() -> &'static [u32; 256] {
    CRC_TABLE.get_or_init(|| {
        let mut table = [0u32; 256];
        let mut index = 0;
        while index < 256 {
            let mut crc = index as u32;
            let mut bit = 0;
            while bit < 8 {
                crc = if crc & 1 != 0 {
                    0xEDB8_8320 ^ (crc >> 1)
                } else {
                    crc >> 1
                };
                bit += 1;
            }
            table[index] = crc;
            index += 1;
        }
        table
    })
}

/// CRC-32/ISO-HDLC (the same variant used by ZIP and PNG).
pub fn crc32_iso(data: &[u8]) -> u32 {
    let table = crc_table();
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        let index = ((crc ^ u32::from(byte)) & 0xFF) as usize;
        crc = table[index] ^ (crc >> 8);
    }
    crc ^ 0xFFFF_FFFF
}

/// Deterministic FNV-1a 64-bit stream hash used for the trace binding.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Fnv1a64 {
    hash: u64,
}

impl Fnv1a64 {
    const OFFSET: u64 = 0xCBF2_9CE4_8422_2325;
    const PRIME: u64 = 0x0000_0100_0000_01B3;

    pub fn new() -> Self {
        Self { hash: Self::OFFSET }
    }

    pub fn write_bytes(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.hash ^= u64::from(byte);
            self.hash = self.hash.wrapping_mul(Self::PRIME);
        }
    }

    pub fn write_u8(&mut self, value: u8) {
        self.write_bytes(&[value]);
    }

    pub fn write_u64(&mut self, value: u64) {
        self.write_bytes(&value.to_le_bytes());
    }

    pub fn write_str(&mut self, value: &str) {
        self.write_bytes(value.as_bytes());
    }

    pub fn finish(self) -> u64 {
        self.hash
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32_matches_known_vectors() {
        assert_eq!(crc32_iso(b""), 0x0000_0000);
        assert_eq!(crc32_iso(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn writer_reader_round_trip_all_widths() {
        let mut writer = ByteWriter::new();
        writer.write_u8(0xAB);
        writer.write_bool(true);
        writer.write_u16(0x1234);
        writer.write_u32(0x1234_5678);
        writer.write_u64(0x0102_0304_0506_0708);
        writer.write_u128(u128::MAX);
        writer.write_str("stack;frames\nwith|pipes");
        writer.write_optional_u64(None);
        writer.write_optional_u64(Some(42));
        let bytes = writer.finish();

        let mut reader = ByteReader::new(&bytes);
        assert_eq!(reader.read_u8().unwrap(), 0xAB);
        assert!(reader.read_bool().unwrap());
        assert_eq!(reader.read_u16().unwrap(), 0x1234);
        assert_eq!(reader.read_u32().unwrap(), 0x1234_5678);
        assert_eq!(reader.read_u64().unwrap(), 0x0102_0304_0506_0708);
        assert_eq!(reader.read_u128().unwrap(), u128::MAX);
        assert_eq!(reader.read_string().unwrap(), "stack;frames\nwith|pipes");
        assert_eq!(reader.read_optional_u64().unwrap(), None);
        assert_eq!(reader.read_optional_u64().unwrap(), Some(42));
        reader.finish().unwrap();
    }

    #[test]
    fn truncated_reader_rejects() {
        let mut writer = ByteWriter::new();
        writer.write_u64(123);
        let bytes = writer.finish();
        let mut reader = ByteReader::new(&bytes[..4]);
        assert!(reader.read_u64().is_err());
    }
}
