// SPDX-License-Identifier: GPL-2.0-only
//! Convert OCI process defaults to the existing guest exec packet.
#![forbid(unsafe_code)]
use super::VerifiedImage;
use core::fmt;
use serde::{
    de::{Error, SeqAccess, Visitor},
    Deserialize, Deserializer,
};
use serde_json_core::str::{EscapedStr, EscapedStringFragment};
use toy_abi::launch_packet_limits::{EXEC_POINTERS, LAUNCH_BYTES, STRING_OFFSET};

#[derive(Debug)]
pub struct ImageCommand<'a> {
    pub packet: &'a [u8],
    pub cwd: &'a [u8],
}

impl ImageCommand<'_> {
    pub fn program(&self) -> Option<&[u8]> {
        self.packet
            .get(2..)?
            .split(|&b| b == 0)
            .next()
            .filter(|s| !s.is_empty())
    }
}

#[derive(Deserialize)]
struct ImageConfig<'a> {
    #[serde(borrow)]
    config: ProcessDefaults<'a>,
}

#[derive(Deserialize)]
struct ProcessDefaults<'a> {
    #[serde(borrow, rename = "Entrypoint")]
    entrypoint: Option<StringVector<'a>>,
    #[serde(borrow, rename = "Cmd")]
    cmd: Option<StringVector<'a>>,
    #[serde(borrow, rename = "Env")]
    env: Option<StringVector<'a>>,
    #[serde(rename = "WorkingDir")]
    cwd: Option<&'a str>,
}

// The existing exec packet encodes each count in one byte. Borrow raw
// strings until the complete config is available, regardless of key order.
struct StringVector<'a> {
    values: [&'a str; u8::MAX as usize],
    count: usize,
}
struct VectorVisitor;
impl<'a, 'de: 'a> Deserialize<'de> for StringVector<'a> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_seq(VectorVisitor)
    }
}
impl<'de> Visitor<'de> for VectorVisitor {
    type Value = StringVector<'de>;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OCI string array")
    }
    fn visit_seq<S: SeqAccess<'de>>(self, mut list: S) -> Result<Self::Value, S::Error> {
        let mut vector = StringVector {
            values: [""; u8::MAX as usize],
            count: 0,
        };
        while let Some(value) = list.next_element::<&str>()? {
            *vector
                .values
                .get_mut(vector.count)
                .ok_or_else(|| S::Error::custom("exec count overflow"))? = value;
            vector.count += 1;
        }
        Ok(vector)
    }
}

impl VerifiedImage<'_> {
    pub fn command<'a>(&self, output: &'a mut [u8]) -> Option<ImageCommand<'a>> {
        let (image, _) = serde_json_core::from_slice::<ImageConfig>(self.config()).ok()?;
        let config = image.config;
        let mut used = 2;
        let mut counts = [0u8; 2];
        for (count, vector) in [(0, &config.entrypoint), (0, &config.cmd), (1, &config.env)] {
            let Some(vector) = vector else { continue };
            for value in &vector.values[..vector.count] {
                counts[count] = counts[count].checked_add(1)?;
                append_string(output, &mut used, value)?;
                *output.get_mut(used)? = 0;
                used += 1;
            }
        }
        if counts[0] == 0
            || usize::from(counts[0]) + usize::from(counts[1]) > EXEC_POINTERS
            || used - 2 >= LAUNCH_BYTES - STRING_OFFSET
        {
            return None;
        }
        output[..2].copy_from_slice(&counts);
        let packet_end = used;
        let cwd = config.cwd.filter(|s| !s.is_empty()).unwrap_or("/");
        append_string(output, &mut used, cwd)?;
        let command = ImageCommand {
            packet: &output[..packet_end],
            cwd: &output[packet_end..used],
        };
        command.program()?;
        command.cwd.starts_with(b"/").then_some(command)
    }
}

fn append_string(out: &mut [u8], used: &mut usize, raw: &str) -> Option<()> {
    for fragment in EscapedStr(raw).fragments() {
        let mut utf8 = [0; 4];
        let bytes = match fragment.ok()? {
            EscapedStringFragment::NotEscaped(text) => text.as_bytes(),
            EscapedStringFragment::Escaped(ch) => ch.encode_utf8(&mut utf8).as_bytes(),
        };
        if bytes.contains(&0) {
            return None;
        }
        let end = used.checked_add(bytes.len())?;
        out.get_mut(*used..end)?.copy_from_slice(bytes);
        *used = end;
    }
    Some(())
}
