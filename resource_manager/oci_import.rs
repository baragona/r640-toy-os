// SPDX-License-Identifier: GPL-2.0-only
//! Verify immutable OCI blobs before assigning any launch resources.
#![cfg_attr(not(test), deny(
    clippy::unwrap_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::cognitive_complexity,
    clippy::let_underscore_must_use,
    clippy::cast_sign_loss,
    clippy::cast_possible_wrap,
    clippy::cast_lossless,
    clippy::fn_to_numeric_cast_any,
    trivial_casts,
    unreachable_pub,
    unused_qualifications,
))]
#![no_std]
#![forbid(unsafe_code)]

#[derive(Debug, PartialEq, Eq)]
pub enum LayerError {
    InvalidRootfs,
    InvalidArchive,
    InvalidGzip,
    DigestMismatch,
    BudgetExceeded,
    StorageFull,
}

pub mod control_port;
pub mod image_index;
pub mod image_command;
pub mod prepared_image;
pub mod launch_request;
pub mod layer_decoder;
pub mod tar_entries;
use core::fmt;
use serde::{
    de::{DeserializeSeed, Error, IgnoredAny, MapAccess, SeqAccess, Visitor},
    Deserialize, Deserializer,
};
use sha2::{Digest, Sha256};

/// The caller retains immutable storage for the entire lifetime of the image.
#[derive(Debug)]
pub struct VerifiedImage<'a> {
    manifest: &'a [u8],
    config: &'a [u8],
    layers: &'a [u8],
}

impl<'a> VerifiedImage<'a> {
    pub fn manifest(&self) -> &'a [u8] {
        self.manifest
    }
    pub fn config(&self) -> &'a [u8] {
        self.config
    }
    pub fn layers(&self) -> impl Iterator<Item = &'a [u8]> {
        // Construction verified every length and the exact frame boundary.
        let mut rest = self.layers;
        core::iter::from_fn(move || take_blob(&mut rest))
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum ImportError {
    InvalidFrame,
    ManifestDigest,
    InvalidManifest,
    InvalidConfig,
    UnsupportedPlatform,
}

#[derive(Deserialize)]
struct BlobDescriptor<'a> {
    digest: &'a str,
    size: u64,
}

impl BlobDescriptor<'_> {
    fn matches(&self, data: &[u8]) -> bool {
        self.size == data.len() as u64 && matches_digest(self.digest, data)
    }
}

fn matches_digest(digest: &str, data: &[u8]) -> bool {
    digest_equals(digest, &Sha256::digest(data).into())
}

fn digest_equals(digest: &str, bytes: &[u8; 32]) -> bool {
    let Some(hex) = digest.strip_prefix("sha256:") else {
        return false;
    };
    const DIGITS: &[u8] = b"0123456789abcdef";
    hex.len() == 64
        && bytes
            .iter()
            .zip(hex.as_bytes().chunks_exact(2))
            .all(|(&byte, pair)| {
                pair == [
                    DIGITS[usize::from(byte >> 4)],
                    DIGITS[usize::from(byte & 15)],
                ]
            })
}

// Bound the guest stack used by recursive skipping of unknown JSON fields.
// This limit applies to nesting, independently of the number of layers.
fn bounded_json(data: &[u8]) -> bool {
    let mut depth = 0;
    let mut quoted = false;
    let mut escaped = false;
    for &byte in data {
        if escaped {
            escaped = false;
            continue;
        }
        match byte {
            b'\\' if quoted => escaped = true,
            b'"' => quoted = !quoted,
            b'{' | b'[' if !quoted => {
                depth += 1;
                if depth > 64 {
                    return false;
                }
            }
            b'}' | b']' if !quoted => {
                if depth == 0 {
                    return false;
                }
                depth -= 1;
            }
            _ => {}
        }
    }
    depth == 0 && !quoted
}

#[derive(Deserialize)]
struct ImagePlatform<'a> {
    os: &'a str,
    architecture: &'a str,
}

// Every record, including the outer frame, carries its byte size as a
// little-endian u64. Advance only after checking the complete extent.
fn take_blob<'a>(input: &mut &'a [u8]) -> Option<&'a [u8]> {
    use zerocopy::{byteorder::little_endian::U64, FromBytes};
    let (header, payload) = U64::ref_from_prefix(input).ok()?;
    let size = usize::try_from(header.get()).ok()?;
    let (data, remaining) = payload.split_at_checked(size)?;
    *input = remaining;
    Some(data)
}

/// The expected digest comes from the launch request, independently of
/// the image stream. The caller bounds the receive buffer by its budget.
pub fn import_image<'a>(
    digest: &str,
    mut input: &'a [u8],
) -> Result<VerifiedImage<'a>, ImportError> {
    let mut layers = take_blob(&mut input).ok_or(ImportError::InvalidFrame)?;
    if !input.is_empty() {
        return Err(ImportError::InvalidFrame);
    }
    let manifest = take_blob(&mut layers).ok_or(ImportError::InvalidFrame)?;
    let config = take_blob(&mut layers).ok_or(ImportError::InvalidFrame)?;
    if !matches_digest(digest, manifest) {
        return Err(ImportError::ManifestDigest);
    }
    if !bounded_json(manifest) {
        return Err(ImportError::InvalidManifest);
    }
    let mut decoder = serde_json_core::de::Deserializer::new(manifest, None);
    let descriptor = decoder
        .deserialize_map(ManifestVisitor(layers))
        .map_err(|_| ImportError::InvalidManifest)?;
    decoder.end().map_err(|_| ImportError::InvalidManifest)?;
    if !descriptor.matches(config) || !bounded_json(config) {
        return Err(ImportError::InvalidConfig);
    }
    let (platform, _) = serde_json_core::from_slice::<ImagePlatform>(config)
        .map_err(|_| ImportError::InvalidConfig)?;
    if (platform.os, platform.architecture) != ("linux", "amd64") {
        return Err(ImportError::UnsupportedPlatform);
    }
    Ok(VerifiedImage {
        manifest,
        config,
        layers,
    })
}

struct ManifestVisitor<'a>(&'a [u8]);
impl<'de> Visitor<'de> for ManifestVisitor<'_> {
    type Value = BlobDescriptor<'de>;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OCI image manifest")
    }
    fn visit_map<M: MapAccess<'de>>(self, mut fields: M) -> Result<Self::Value, M::Error> {
        let mut version = None;
        let mut config = None;
        let mut layers = false;
        while let Some(key) = fields.next_key::<&str>()? {
            match key {
                "schemaVersion" if version.is_none() => version = Some(fields.next_value::<u32>()?),
                "config" if config.is_none() => config = Some(fields.next_value()?),
                "layers" if !layers => {
                    fields.next_value_seed(LayerVisitor(self.0))?;
                    layers = true;
                }
                "schemaVersion" | "config" | "layers" => {
                    return Err(M::Error::custom("duplicate field"))
                }
                _ => {
                    fields.next_value::<IgnoredAny>()?;
                }
            }
        }
        if version != Some(2) || !layers {
            return Err(M::Error::custom("incomplete manifest"));
        }
        config.ok_or_else(|| M::Error::missing_field("config"))
    }
}

struct LayerVisitor<'a>(&'a [u8]);
impl<'de> DeserializeSeed<'de> for LayerVisitor<'_> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, decoder: D) -> Result<(), D::Error> {
        decoder.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for LayerVisitor<'_> {
    type Value = ();
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ordered layer descriptors")
    }
    fn visit_seq<S: SeqAccess<'de>>(self, mut descriptors: S) -> Result<(), S::Error> {
        let mut remaining = self.0;
        while !remaining.is_empty() {
            let layer = take_blob(&mut remaining).ok_or_else(|| S::Error::custom("short layer"))?;
            let descriptor = descriptors
                .next_element::<BlobDescriptor>()?
                .ok_or_else(|| S::Error::custom("extra layer"))?;
            if !descriptor.matches(layer) {
                return Err(S::Error::custom("invalid layer"));
            }
        }
        if descriptors.next_element::<IgnoredAny>()?.is_some() {
            return Err(S::Error::custom("missing layer"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod oci_import_tests;
