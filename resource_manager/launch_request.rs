// SPDX-License-Identifier: GPL-2.0-only
//! Decode deployment intent before allocating guest resources.
use crate::bounded_json;
use core::num::NonZeroU64;
use serde::Deserialize;

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LaunchBudget {
    pub memory_pages: NonZeroU64,
    pub writable_pages: u64,
    pub writable_files: Option<u64>,
    pub vcpus: NonZeroU64,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TemplateRef {
    pub id: u64,
    pub generation: NonZeroU64,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LaunchSource<'a> {
    Run(&'a str),
    FreezeWhenReady(&'a str),
    // The frozen domain owns its configuration. A clone cannot override it.
    Clone(TemplateRef),
}

#[derive(Debug, PartialEq, Eq)]
pub struct LaunchRequest<'a> {
    pub source: LaunchSource<'a>,
    pub budget: LaunchBudget,
    pub network: Option<PrivateLink>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RequestFields<'a> {
    #[serde(borrow)]
    source: LaunchSource<'a>,
    budget: LaunchBudget,
    #[serde(borrow)]
    network: Option<NetworkRequest<'a>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NetworkRequest<'a> {
    ipv4: &'a str,
    listen_port: Option<core::num::NonZeroU16>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct PrivateLink {
    pub ipv4: [u8; 4],
    pub listen_port: Option<core::num::NonZeroU16>,
}

fn manifest_digest(value: &str) -> Option<&str> {
    let hex = value.strip_prefix("sha256:")?;
    (hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
        .then_some(value)
}

/// Decoding issues no rights. Resolve the digest or live template generation
/// in the caller's namespace and reserve fresh grants before making a VM runnable.
pub fn decode_launch(bytes: &[u8]) -> Option<LaunchRequest<'_>> {
    if !bounded_json(bytes) {
        return None;
    }
    let (fields, used) = serde_json_core::from_slice::<RequestFields>(bytes).ok()?;
    if used != bytes.len() {
        return None;
    }
    if let LaunchSource::Run(id) | LaunchSource::FreezeWhenReady(id) = &fields.source {
        manifest_digest(id)?;
    }
    let network = if let Some(grant) = fields.network {
        let address: core::net::Ipv4Addr = grant.ipv4.parse().ok()?;
        if address.is_unspecified() || address.is_loopback() || address.is_multicast() || address.is_broadcast() {
            return None;
        }
        Some(PrivateLink { ipv4: address.octets(), listen_port: grant.listen_port })
    } else { None };
    Some(LaunchRequest {
        network,
        source: fields.source,
        budget: fields.budget,
    })
}
