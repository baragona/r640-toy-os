// SPDX-License-Identifier: GPL-2.0-only
//! A manager publishes one compact snapshot. All lengths count bytes.
use crate::image_directory::{ImageDirectoryView, ImageEntry, ImageKind};

pub const HEADER_BYTES: usize = 12 * 8;

#[derive(Debug, Clone, Copy)]
pub struct ImageLimits {
    pub memory_pages: u64,
    pub writable_pages: u64,
    pub writable_files: u64,
    pub vcpus: u64,
    pub ipv4: [u8; 4],
    pub listen_port: Option<core::num::NonZeroU16>,
}

impl ImageLimits {
    pub fn header(self, lengths: [usize; 5]) -> Option<[u8; HEADER_BYTES]> {
        let total = lengths
            .iter()
            .try_fold(HEADER_BYTES, |n, &len| n.checked_add(len))?;
        let mut header = [0; HEADER_BYTES];
        let values = [
            total as u64,
            self.memory_pages,
            self.writable_pages,
            self.writable_files,
            self.vcpus,
            u64::from(u32::from_be_bytes(self.ipv4)),
            self.listen_port.map_or(0, |port| u64::from(port.get())),
        ];
        for (word, value) in header
            .chunks_exact_mut(8)
            .zip(values.into_iter().chain(lengths.map(|n| n as u64)))
        {
            word.copy_from_slice(&value.to_le_bytes());
        }
        Some(header)
    }
}

#[derive(Debug)]
#[must_use]
pub struct ImageHandoff<'a> {
    pub limits: ImageLimits,
    pub packet: &'a [u8],
    pub cwd: &'a [u8],
    pub directory: &'a [u8],
    pub payload: &'a [u8],
    pub path: &'a [u8],
    pub executable: &'a [u8],
}

impl<'a> ImageHandoff<'a> {
    pub fn parse(bytes: &'a [u8]) -> Option<Self> {
        let (header, mut data) = bytes.split_at_checked(HEADER_BYTES)?;
        let mut words = header.chunks_exact(8);
        let mut next = || Some(u64::from_le_bytes(words.next()?.try_into().ok()?));
        if usize::try_from(next()?).ok()? != bytes.len() {
            return None;
        }
        let limits = ImageLimits {
            memory_pages: next()?,
            writable_pages: next()?,
            writable_files: next()?,
            vcpus: next()?,
            ipv4: u32::try_from(next()?).ok()?.to_be_bytes(),
            listen_port: core::num::NonZeroU16::new(u16::try_from(next()?).ok()?),
        };
        if limits.listen_port.is_some() && limits.ipv4 == [0; 4] { return None; }
        if limits.memory_pages == 0 || limits.vcpus == 0 {
            return None;
        }
        let mut field = || {
            let (part, rest) = data.split_at_checked(usize::try_from(next()?).ok()?)?;
            data = rest;
            Some(part)
        };
        let packet = field()?;
        let cwd = field()?;
        let directory = field()?;
        let payload = field()?;
        let path = field()?;
        if !data.is_empty() || !cwd.starts_with(b"/") || cwd.contains(&0) {
            return None;
        }
        let view = ImageDirectoryView::parse(directory, payload.len() as u64)?;
        let entry = view.lookup(path.strip_prefix(b"/")?)?;
        let executable = Self::file_bytes(payload, entry)?;
        Some(Self {
            limits,
            packet,
            cwd,
            directory,
            payload,
            path,
            executable,
        })
    }

    pub fn resolve_executable(&self, path: &[u8]) -> Option<&'a [u8]> {
        let view = ImageDirectoryView::parse(self.directory, self.payload.len() as u64)?;
        let entry = view.resolve_regular(path, &mut [0; 4096])?;
        Self::file_bytes(self.payload, entry)
    }

    fn file_bytes(payload: &'a [u8], entry: ImageEntry<'_>) -> Option<&'a [u8]> {
        let ImageKind::Regular { offset, size } = entry.kind else {
            return None;
        };
        if entry.mode & 0o111 == 0 || size == 0 {
            return None;
        }
        payload
            .get(usize::try_from(offset).ok()?..usize::try_from(offset.checked_add(size)?).ok()?)
    }
}
