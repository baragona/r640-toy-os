// SPDX-License-Identifier: GPL-2.0-only
//! Pointer-free directory for an immutable image mapping.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ImageKind {
    #[default]
    Directory,
    Regular {
        offset: u64,
        size: u64,
    },
    Symlink,
    Fifo,
    Character {
        major: u64,
        minor: u64,
    },
    Block {
        major: u64,
        minor: u64,
    },
}

#[derive(Debug, PartialEq, Eq)]
pub struct ImageEntry<'a> {
    pub path: &'a [u8],
    pub link: &'a [u8],
    pub pax: &'a [u8],
    pub inode: usize,
    pub kind: ImageKind,
    pub mode: u64,
    pub uid: u64,
    pub gid: u64,
    pub mtime: u64,
}

// A count followed by fixed-size rows and a packed variable-length tail.
// Every integer is little endian. The three variable fields share one start.
const ROW_BYTES: usize = 12 * 8;

impl ImageEntry<'_> {
    fn encode(&self, start: usize, row: &mut [u8]) {
        let (tag, a, b) = match self.kind {
            ImageKind::Directory => (0, 0, 0),
            ImageKind::Regular { offset, size } => (1, offset, size),
            ImageKind::Symlink => (2, 0, 0),
            ImageKind::Fifo => (3, 0, 0),
            ImageKind::Character { major, minor } => (4, major, minor),
            ImageKind::Block { major, minor } => (5, major, minor),
        };
        let fields = [
            start as u64,
            self.path.len() as u64,
            self.link.len() as u64,
            self.pax.len() as u64,
            self.inode as u64,
            self.mode,
            self.uid,
            self.gid,
            self.mtime,
            tag,
            a,
            b,
        ];
        for (dst, value) in row.chunks_exact_mut(8).zip(fields) {
            dst.copy_from_slice(&value.to_le_bytes());
        }
    }
}

/// Serialize only surviving entries. Never expose importer scratch space.
pub fn write_directory<'a>(
    entries: impl ExactSizeIterator<Item = ImageEntry<'a>>,
    out: &mut [u8],
) -> Option<usize> {
    let count = entries.len();
    let (header, body) = out.split_first_chunk_mut::<8>()?;
    let table_bytes = count.checked_mul(ROW_BYTES)?;
    let (rows, tail) = body.split_at_mut_checked(table_bytes)?;
    let mut used = 0usize;
    let mut rows = rows.chunks_exact_mut(ROW_BYTES);
    for entry in entries {
        entry.encode(used, rows.next()?);
        for bytes in [entry.path, entry.link, entry.pax] {
            let end = used.checked_add(bytes.len())?;
            tail.get_mut(used..end)?.copy_from_slice(bytes);
            used = end;
        }
    }
    if rows.next().is_some() {
        return None;
    }
    *header = (count as u64).to_le_bytes();
    Some(8 + table_bytes + used)
}

#[derive(Debug)]
pub struct ImageDirectoryView<'a> {
    rows: &'a [u8],
    tail: &'a [u8],
}

impl<'a> ImageDirectoryView<'a> {
    /// Validate once while holding the immutable mapping and its payload extent.
    pub fn parse(bytes: &'a [u8], payload_bytes: u64) -> Option<Self> {
        let (header, body) = bytes.split_first_chunk::<8>()?;
        let count = usize::try_from(u64::from_le_bytes(*header)).ok()?;
        let (rows, tail) = body.split_at_checked(count.checked_mul(ROW_BYTES)?)?;
        let view = Self { rows, tail };
        let mut previous = None;
        let mut used = 0usize;
        for i in 0..count {
            let (start, entry) = view.decode(i)?;
            if start != used
                || previous.is_some_and(|path| path >= entry.path)
                || !entry.valid(payload_bytes)
            {
                return None;
            }
            used += entry.path.len() + entry.link.len() + entry.pax.len();
            previous = Some(entry.path);
        }
        (used == tail.len()).then_some(view)
    }

    fn decode(&self, i: usize) -> Option<(usize, ImageEntry<'a>)> {
        let mut row = self.rows.get(i.checked_mul(ROW_BYTES)?..)?.chunks_exact(8);
        let mut word = || Some(u64::from_le_bytes(row.next()?.try_into().ok()?));
        let start = usize::try_from(word()?).ok()?;
        let mut tail = self.tail.get(start..)?;
        let mut take = |len: u64| {
            let (bytes, rest) = tail.split_at_checked(usize::try_from(len).ok()?)?;
            tail = rest;
            Some(bytes)
        };
        let path = take(word()?)?;
        let link = take(word()?)?;
        let pax = take(word()?)?;
        let inode = usize::try_from(word()?).ok()?;
        let (mode, uid, gid, mtime) = (word()?, word()?, word()?, word()?);
        let kind = match (word()?, word()?, word()?) {
            (0, 0, 0) => ImageKind::Directory,
            (1, offset, size) => ImageKind::Regular { offset, size },
            (2, 0, 0) => ImageKind::Symlink,
            (3, 0, 0) => ImageKind::Fifo,
            (4, major, minor) => ImageKind::Character { major, minor },
            (5, major, minor) => ImageKind::Block { major, minor },
            _ => return None,
        };
        Some((
            start,
            ImageEntry {
                path,
                link,
                pax,
                inode,
                mode,
                uid,
                gid,
                mtime,
                kind,
            },
        ))
    }

    pub fn entries(&self) -> impl Iterator<Item = ImageEntry<'a>> + '_ {
        (0..self.rows.len() / ROW_BYTES).map_while(|i| self.decode(i).map(|(_, e)| e))
    }

    pub fn lookup(&self, path: &[u8]) -> Option<ImageEntry<'a>> {
        let (mut lo, mut hi) = (0, self.rows.len() / ROW_BYTES);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let (_, entry) = self.decode(mid)?;
            match entry.path.cmp(path) {
                core::cmp::Ordering::Equal => return Some(entry),
                core::cmp::Ordering::Less => lo = mid + 1,
                core::cmp::Ordering::Greater => hi = mid,
            }
        }
        None
    }
}

impl ImageEntry<'_> {
    fn valid(&self, payload_bytes: u64) -> bool {
        if self.path.contains(&0)
            || self.link.contains(&0)
            || (self.kind == ImageKind::Symlink) == self.link.is_empty()
        {
            return false;
        }
        if self.path.is_empty() {
            return self.kind == ImageKind::Directory;
        }
        if let ImageKind::Regular { offset, size } = self.kind {
            if !offset
                .checked_add(size)
                .is_some_and(|end| end <= payload_bytes)
            {
                return false;
            }
        }
        !self
            .path
            .split(|&b| b == b'/')
            .any(|part| matches!(part, b"" | b"." | b".."))
    }
}

/// Position in this iterator is the file ID shared by the service and monitor.
/// Hard links have separate IDs but can borrow the same extent.
#[derive(Debug)]
pub struct RegularFile<'a> {
    pub path: &'a [u8],
    pub offset: u64,
    pub size: u64,
    pub executable: bool,
}

impl<'a> ImageDirectoryView<'a> {
    pub fn regular_files(&self) -> impl Iterator<Item = RegularFile<'a>> + '_ {
        self.entries().filter_map(|entry| {
            let ImageKind::Regular { offset, size } = entry.kind else { return None };
            Some(RegularFile {
                path: entry.path,
                offset,
                size,
                executable: entry.mode & 0o111 != 0,
            })
        })
    }
}

impl RegularFile<'_> {
    pub fn absolute_path<'a>(&self, paths: &mut &'a mut [u8]) -> Option<&'a str> {
        let (path, rest) = core::mem::take(paths).split_at_mut_checked(self.path.len().checked_add(1)?)?;
        *paths = rest;
        path[0] = b'/';
        path[1..].copy_from_slice(self.path);
        core::str::from_utf8(path).ok()
    }
}
