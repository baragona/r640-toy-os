// SPDX-License-Identifier: GPL-2.0-only
//! Read one OCI tar layer incrementally. Never resolve paths on the host.
#![forbid(unsafe_code)]
use super::LayerError;

const BLOCK: usize = 512;
const INVALID: LayerError = LayerError::InvalidArchive;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind<'a> {
    Regular,
    Directory,
    Symlink(&'a [u8]),
    HardLink(&'a [u8]),
    Fifo,
    Character { major: u64, minor: u64 },
    Block { major: u64, minor: u64 },
    Remove,
    Opaque,
}

#[derive(Debug)]
pub struct TarEntry<'a> {
    pub path: &'a [u8],
    pub kind: EntryKind<'a>,
    pub size: u64,
    pub mode: u64,
    pub uid: u64,
    pub gid: u64,
    pub mtime: u64,
    /// Original per-entry extended metadata, including fractional times and xattrs.
    pub pax: &'a [u8],
}

#[derive(Debug)]
pub enum TarEvent<'a> {
    Entry(TarEntry<'a>),
    Data(&'a [u8]),
}

fn field(bytes: &[u8]) -> &[u8] {
    bytes.split(|&byte| byte == 0).next().unwrap_or_default()
}

fn octal(bytes: &[u8]) -> Result<u64, LayerError> {
    let digits = field(bytes).trim_ascii();
    if digits.is_empty() {
        return Ok(0);
    }
    digits.iter().try_fold(0u64, |n, &digit| {
        let value = digit.checked_sub(b'0').filter(|&v| v < 8).ok_or(INVALID)?;
        n.checked_mul(8)
            .and_then(|n| n.checked_add(value.into()))
            .ok_or(INVALID)
    })
}

fn decimal(bytes: &[u8]) -> Result<u64, LayerError> {
    if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
        return Err(INVALID);
    }
    core::str::from_utf8(bytes)
        .map_err(|_| INVALID)?
        .parse()
        .map_err(|_| INVALID)
}

#[derive(Default)]
struct PaxFields<'a> {
    path: Option<&'a [u8]>,
    link: Option<&'a [u8]>,
    size: Option<u64>,
}

fn parse_pax(mut bytes: &[u8]) -> Result<PaxFields<'_>, LayerError> {
    let mut fields = PaxFields::default();
    while !bytes.is_empty() {
        let space = bytes.iter().position(|&b| b == b' ').ok_or(INVALID)?;
        let length = usize::try_from(decimal(&bytes[..space])?).map_err(|_| INVALID)?;
        let (record, rest) = bytes.split_at_checked(length).ok_or(INVALID)?;
        let body = record
            .get(space + 1..)
            .and_then(|r| r.strip_suffix(b"\n"))
            .ok_or(INVALID)?;
        let eq = body.iter().position(|&b| b == b'=').ok_or(INVALID)?;
        let value = &body[eq + 1..];
        match &body[..eq] {
            b"path" => fields.path = Some(value),
            b"linkpath" => fields.link = Some(value),
            b"size" => fields.size = Some(decimal(value)?),
            key if key.starts_with(b"GNU.sparse") => return Err(INVALID),
            _ => {}
        }
        bytes = rest;
    }
    Ok(fields)
}

fn relative(mut path: &[u8]) -> Result<&[u8], LayerError> {
    if path.starts_with(b"/") || path.contains(&0) {
        return Err(INVALID);
    }
    while let Some(rest) = path.strip_prefix(b"./") {
        path = rest;
    }
    let path = path.strip_suffix(b"/").unwrap_or(path);
    if path.is_empty() || path == b"." {
        return Ok(b"");
    }
    if path
        .split(|&b| b == b'/')
        .any(|part| matches!(part, b"" | b"." | b".."))
    {
        return Err(INVALID);
    }
    Ok(path)
}

fn classify<'a>(
    header: &[u8; BLOCK],
    path: &'a [u8],
    link: &'a [u8],
) -> Result<EntryKind<'a>, LayerError> {
    let name = path.rsplit(|&b| b == b'/').next().ok_or(INVALID)?;
    if name == b".wh..wh..opq" {
        return Ok(EntryKind::Opaque);
    }
    if let Some(target) = name.strip_prefix(b".wh.") {
        if matches!(target, b"" | b"." | b"..") {
            return Err(INVALID);
        }
        return Ok(EntryKind::Remove);
    }
    if link.contains(&0) {
        return Err(INVALID);
    }
    match header[156] {
        0 | b'0' => Ok(EntryKind::Regular),
        b'5' => Ok(EntryKind::Directory),
        b'1' if !relative(link)?.is_empty() => Ok(EntryKind::HardLink(relative(link)?)),
        b'2' if !link.is_empty() => Ok(EntryKind::Symlink(link)),
        b'6' => Ok(EntryKind::Fifo),
        kind @ (b'3' | b'4') => {
            let major = octal(&header[329..337])?;
            let minor = octal(&header[337..345])?;
            Ok(if kind == b'3' {
                EntryKind::Character { major, minor }
            } else {
                EntryKind::Block { major, minor }
            })
        }
        _ => Err(INVALID),
    }
}

#[derive(Debug)]
enum RecordState {
    Header,
    Extended(usize),
    File(u64),
    End,
}

#[derive(Debug)]
pub struct TarReader<'a> {
    state: RecordState,
    block: [u8; BLOCK],
    used: usize,
    zero_blocks: usize,
    pax: &'a mut [u8],
    pax_len: usize,
}

impl<'a> TarReader<'a> {
    pub fn new(scratch: &'a mut [u8]) -> Self {
        Self {
            state: RecordState::Header,
            block: [0; BLOCK],
            used: 0,
            zero_blocks: 0,
            pax: scratch,
            pax_len: 0,
        }
    }

    pub fn push(
        &mut self,
        mut input: &[u8],
        mut emit: impl FnMut(TarEvent<'_>) -> Result<(), LayerError>,
    ) -> Result<(), LayerError> {
        while !input.is_empty() {
            let count = input.len().min(BLOCK - self.used);
            self.block[self.used..self.used + count].copy_from_slice(&input[..count]);
            self.used += count;
            input = &input[count..];
            if self.used == BLOCK {
                self.used = 0;
                self.consume(&mut emit)?;
            }
        }
        Ok(())
    }

    pub(super) fn reset(&mut self) {
        self.zero_blocks = 0;
        self.state = RecordState::Header;
    }

    pub fn finish(&self) -> Result<(), LayerError> {
        if self.used != 0 || !matches!(self.state, RecordState::End) {
            return Err(INVALID);
        }
        Ok(())
    }

    fn consume(
        &mut self,
        emit: &mut impl FnMut(TarEvent<'_>) -> Result<(), LayerError>,
    ) -> Result<(), LayerError> {
        match self.state {
            RecordState::File(left) => {
                let n = left.min(BLOCK as u64);
                emit(TarEvent::Data(&self.block[..n as usize]))?;
                self.state = if n == left {
                    RecordState::Header
                } else {
                    RecordState::File(left - n)
                };
            }
            RecordState::Extended(left) => {
                let n = left.min(BLOCK);
                self.pax[self.pax_len..self.pax_len + n].copy_from_slice(&self.block[..n]);
                self.pax_len += n;
                self.state = if n == left {
                    RecordState::Header
                } else {
                    RecordState::Extended(left - n)
                };
            }
            RecordState::Header | RecordState::End if self.block == [0; BLOCK] => {
                if self.pax_len != 0 {
                    return Err(INVALID);
                }
                self.zero_blocks += 1;
                if self.zero_blocks >= 2 {
                    self.state = RecordState::End;
                }
            }
            RecordState::Header if self.zero_blocks == 0 => self.header(emit)?,
            RecordState::Header | RecordState::End => return Err(INVALID),
        }
        Ok(())
    }

    fn header(
        &mut self,
        emit: &mut impl FnMut(TarEvent<'_>) -> Result<(), LayerError>,
    ) -> Result<(), LayerError> {
        let h = &self.block;
        let checksum: u64 = h[..148]
            .iter()
            .chain(&h[156..])
            .map(|&b| u64::from(b))
            .sum();
        if octal(&h[148..156])? != checksum + 8 * u64::from(b' ') {
            return Err(INVALID);
        }
        let size = octal(&h[124..136])?;
        if h[156] == b'x' {
            if self.pax_len != 0 || size == 0 {
                return Err(INVALID);
            }
            if size > self.pax.len() as u64 {
                return Err(LayerError::StorageFull);
            }
            self.state = RecordState::Extended(size as usize);
            return Ok(());
        }
        let pax = &self.pax[..self.pax_len];
        let fields = parse_pax(pax)?;
        let mut joined = [0; 155 + 1 + 100];
        let name = field(&h[..100]);
        let prefix = field(&h[345..500]);
        let raw = if let Some(path) = fields.path {
            path
        } else if prefix.is_empty() {
            name
        } else {
            let end = prefix.len() + 1 + name.len();
            joined[..prefix.len()].copy_from_slice(prefix);
            joined[prefix.len()] = b'/';
            joined[prefix.len() + 1..end].copy_from_slice(name);
            &joined[..end]
        };
        let path = relative(raw)?;
        let link = fields.link.unwrap_or_else(|| field(&h[157..257]));
        let kind = classify(h, path, link)?;
        let size = fields.size.unwrap_or(size);
        if path.is_empty() && kind != EntryKind::Directory
            || size != 0 && kind != EntryKind::Regular
        {
            return Err(INVALID);
        }
        emit(TarEvent::Entry(TarEntry {
            path,
            kind,
            size,
            mode: octal(&h[100..108])?,
            uid: octal(&h[108..116])?,
            gid: octal(&h[116..124])?,
            mtime: octal(&h[136..148])?,
            pax,
        }))?;
        self.pax_len = 0;
        if size != 0 {
            self.state = RecordState::File(size);
        }
        Ok(())
    }
}
