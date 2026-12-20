// SPDX-License-Identifier: GPL-2.0-only
//! Stream OCI tar bytes into unpublished index storage within one import budget.
#![forbid(unsafe_code)]
use super::VerifiedImage;
use core::fmt;
use miniz_oxide::inflate::{
    core::{decompress, DecompressorOxide},
    TINFLStatus,
};
use serde::{
    de::{DeserializeSeed, Error, IgnoredAny, MapAccess, SeqAccess, Visitor},
    Deserializer,
};
use sha2::{Digest, Sha256};

pub use super::LayerError;

/// DEFLATE's maximum backward distance. Reuse this scratch space across layers.
const WINDOW_BYTES: usize = 32 * 1024;
pub struct LayerDecoder {
    state: DecompressorOxide,
    window: [u8; WINDOW_BYTES],
}

impl Default for LayerDecoder {
    fn default() -> Self {
        Self {
            state: DecompressorOxide::new(),
            window: [0; WINDOW_BYTES],
        }
    }
}

impl fmt::Debug for LayerDecoder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LayerDecoder").finish_non_exhaustive()
    }
}

impl LayerDecoder {
    /// Emit entries by layer into a private staging area. Publish only after
    /// success, as a layer checksum can fail after its last entry.
    pub fn visit_entries(
        &mut self,
        image: &VerifiedImage<'_>,
        budget: u64,
        pax_scratch: &mut [u8],
        mut stage: impl FnMut(usize, super::tar_entries::TarEvent<'_>) -> Result<(), LayerError>,
    ) -> Result<u64, LayerError> {
        use super::tar_entries::TarReader;
        let mut reader = TarReader::new(pax_scratch);
        let mut current = 0;
        let bytes = self.unpack(image, budget, |layer, chunk| {
            if layer != current {
                reader.finish()?;
                if layer != current + 1 {
                    return Err(LayerError::InvalidArchive);
                }
                reader.reset();
                current = layer;
            }
            reader.push(chunk, |event| stage(layer, event))
        })?;
        let count = image.layers().count();
        if count != 0 {
            if current + 1 != count {
                return Err(LayerError::InvalidArchive);
            }
            reader.finish()?;
        }
        Ok(bytes)
    }

    /// The sink must discard the entire staged index on any error. It receives
    /// (layer ordinal, tar chunk) in order and never sees compressed bytes.
    pub fn unpack(
        &mut self,
        image: &VerifiedImage<'_>,
        budget: u64,
        mut stage: impl FnMut(usize, &[u8]) -> Result<(), LayerError>,
    ) -> Result<u64, LayerError> {
        let mut remaining = budget;
        let mut layers = image.layers().enumerate();
        let mut failure = None;
        let mut visit = |id: &str| {
            let Some((index, bytes)) = layers.next() else {
                return false;
            };
            let result = self.decode(bytes, &mut remaining, id, |chunk| stage(index, chunk));
            failure = result.err();
            failure.is_none()
        };
        let mut json = serde_json_core::de::Deserializer::new(image.config(), None);
        let result = DiffIds {
            key: "rootfs",
            visit: &mut visit,
        }
        .deserialize(&mut json);
        if let Some(error) = failure {
            return Err(error);
        }
        if result.is_err() || json.end().is_err() || layers.next().is_some() {
            return Err(LayerError::InvalidRootfs);
        }
        Ok(budget - remaining)
    }

    fn decode(
        &mut self,
        data: &[u8],
        remaining: &mut u64,
        id: &str,
        mut stage: impl FnMut(&[u8]) -> Result<(), LayerError>,
    ) -> Result<(), LayerError> {
        let mut digest = Sha256::new();
        let emit = |chunk: &[u8]| {
            *remaining = remaining
                .checked_sub(chunk.len() as u64)
                .ok_or(LayerError::BudgetExceeded)?;
            digest.update(chunk);
            stage(chunk)
        };
        if data.starts_with(&[0x1f, 0x8b]) {
            self.inflate(data, emit)?;
        } else {
            data.chunks(WINDOW_BYTES).try_for_each(emit)?;
        }
        if !super::digest_equals(id, &digest.finalize().into()) {
            return Err(LayerError::DigestMismatch);
        }
        Ok(())
    }

    fn inflate(
        &mut self,
        data: &[u8],
        mut emit: impl FnMut(&[u8]) -> Result<(), LayerError>,
    ) -> Result<(), LayerError> {
        let mut input = gzip_payload(data).ok_or(LayerError::InvalidGzip)?;
        self.state.init();
        self.window.fill(0);
        let mut crc = crc32fast::Hasher::new();
        let mut size = 0u32;
        loop {
            let (status, read, written) =
                decompress(&mut self.state, input, &mut self.window, 0, 0);
            input = input.get(read..).ok_or(LayerError::InvalidGzip)?;
            let chunk = self.window.get(..written).ok_or(LayerError::InvalidGzip)?;
            if !chunk.is_empty() {
                size = size.wrapping_add(written as u32);
                crc.update(chunk);
                emit(chunk)?;
            }
            match status {
                TINFLStatus::HasMoreOutput if written == WINDOW_BYTES => continue,
                TINFLStatus::Done => break,
                TINFLStatus::FailedCannotMakeProgress | TINFLStatus::BadParam
                    | TINFLStatus::Adler32Mismatch | TINFLStatus::Failed
                    | TINFLStatus::NeedsMoreInput | TINFLStatus::HasMoreOutput => return Err(LayerError::InvalidGzip),
            }
        }
        if input.len() != 8
            || input[..4] != crc.finalize().to_le_bytes()
            || input[4..] != size.to_le_bytes()
        {
            return Err(LayerError::InvalidGzip);
        }
        Ok(())
    }
}

// RFC 1952 optional extra data, file name, comment and header checksum.
fn gzip_payload(data: &[u8]) -> Option<&[u8]> {
    let (header, mut tail) = data.split_first_chunk::<10>()?;
    let flags = header[3];
    if header[2] != 8 || flags & 0xe0 != 0 {
        return None;
    }
    if flags & 4 != 0 {
        let (len, rest) = tail.split_first_chunk::<2>()?;
        tail = rest.get(usize::from(u16::from_le_bytes(*len))..)?;
    }
    for bit in [8, 16] {
        if flags & bit != 0 {
            tail = tail.get(tail.iter().position(|b| *b == 0)? + 1..)?;
        }
    }
    if flags & 2 != 0 {
        let checksum = crc32fast::hash(&data[..data.len() - tail.len()]).to_le_bytes();
        tail = tail.strip_prefix(&checksum[..2])?;
    }
    Some(tail)
}

// Walk rootfs.diff_ids without allocating a descriptor array.
struct DiffIds<'a> {
    key: &'static str,
    visit: &'a mut dyn FnMut(&str) -> bool,
}

impl<'de> DeserializeSeed<'de> for DiffIds<'_> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, decoder: D) -> Result<(), D::Error> {
        if self.key.is_empty() {
            decoder.deserialize_seq(self)
        } else {
            decoder.deserialize_map(self)
        }
    }
}
impl<'de> Visitor<'de> for DiffIds<'_> {
    type Value = ();
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OCI rootfs diff IDs")
    }
    fn visit_map<M: MapAccess<'de>>(self, mut fields: M) -> Result<(), M::Error> {
        let mut found = false;
        let mut layered = false;
        while let Some(key) = fields.next_key::<&str>()? {
            if key == self.key {
                if found {
                    return Err(M::Error::duplicate_field(self.key));
                }
                found = true;
                let next = if key == "rootfs" { "diff_ids" } else { "" };
                fields.next_value_seed(DiffIds {
                    key: next,
                    visit: self.visit,
                })?;
            } else if self.key == "diff_ids" && key == "type" {
                if layered || fields.next_value::<&str>()? != "layers" {
                    return Err(M::Error::custom("invalid rootfs type"));
                }
                layered = true;
            } else {
                fields.next_value::<IgnoredAny>()?;
            }
        }
        if !found || self.key == "diff_ids" && !layered {
            return Err(M::Error::custom("incomplete rootfs"));
        }
        Ok(())
    }
    fn visit_seq<S: SeqAccess<'de>>(self, mut ids: S) -> Result<(), S::Error> {
        while let Some(id) = ids.next_element::<&str>()? {
            if !(self.visit)(id) {
                return Err(S::Error::custom("invalid layer"));
            }
        }
        Ok(())
    }
}
