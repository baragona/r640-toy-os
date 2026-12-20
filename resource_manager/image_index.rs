// SPDX-License-Identifier: GPL-2.0-only
//! Merge verified OCI entries into a sorted, immutable image index.
#![forbid(unsafe_code)]
use super::{
    layer_decoder::LayerDecoder,
    tar_entries::{EntryKind, TarEntry, TarEvent},
    LayerError, VerifiedImage,
};
use LayerError::{InvalidArchive, StorageFull};

#[derive(Debug, Clone, Copy, Default)]
struct ByteSpan {
    start: usize,
    end: usize,
}
impl ByteSpan {
    fn read(self, bytes: &[u8]) -> &[u8] {
        &bytes[self.start..self.end]
    }
}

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

/// Offset-only records. A hard link keeps the original inode and payload
/// even if a subsequent layer removes or replaces its name.
#[derive(Debug, Clone, Copy, Default)]
pub struct ImageRecord {
    path: ByteSpan,
    link: ByteSpan,
    pax: ByteSpan,
    inode: usize,
    kind: ImageKind,
    mode: u64,
    uid: u64,
    gid: u64,
    mtime: u64,
    hidden: bool,
}

#[derive(Debug)]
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

impl ImageRecord {
    fn entry(self, names: &[u8]) -> ImageEntry<'_> {
        ImageEntry {
            path: self.path.read(names),
            link: self.link.read(names),
            pax: self.pax.read(names),
            inode: self.inode,
            kind: self.kind,
            mode: self.mode,
            uid: self.uid,
            gid: self.gid,
            mtime: self.mtime,
        }
    }
}

#[derive(Debug)]
pub struct ImageIndex<'a> {
    records: &'a [ImageRecord],
    names: &'a [u8],
    pub payload_bytes: u64,
}

impl<'a> ImageIndex<'a> {
    pub fn entries(&self) -> impl ExactSizeIterator<Item = ImageEntry<'a>> + '_ {
        self.records.iter().map(|record| record.entry(self.names))
    }

    /// Exact image-relative lookup. Resolve symlinks in the caller's mount namespace.
    pub fn lookup(&self, path: &[u8]) -> Option<ImageEntry<'a>> {
        let index = self
            .records
            .binary_search_by(|entry| entry.path.read(self.names).cmp(path))
            .ok()?;
        Some(self.records[index].entry(self.names))
    }
}

struct IndexBuilder<'a> {
    records: &'a mut [ImageRecord],
    names: &'a mut [u8],
    used: usize,
    count: usize,
    lower: usize,
    payload: u64,
}

/// Write file data sequentially into private staging storage. Discard the
/// staged bytes on error. Only the returned index authorizes publication.
pub fn build_index<'a>(
    image: &VerifiedImage<'_>,
    budget: u64,
    records: &'a mut [ImageRecord],
    names: &'a mut [u8],
    scratch: &mut [u8],
    mut append: impl FnMut(&[u8]) -> Result<(), LayerError>,
) -> Result<ImageIndex<'a>, LayerError> {
    let mut builder = IndexBuilder {
        records,
        names,
        used: 0,
        count: 0,
        lower: 0,
        payload: 0,
    };
    let mut current = 0;
    LayerDecoder::default().visit_entries(image, budget, scratch, |layer, event| {
        if current != layer {
            builder.merge();
            current = layer;
        }
        match event {
            TarEvent::Data(bytes) => append(bytes),
            TarEvent::Entry(entry) => builder.insert(entry),
        }
    })?;
    builder.merge();
    Ok(ImageIndex {
        records: &builder.records[..builder.count],
        names: &builder.names[..builder.used],
        payload_bytes: builder.payload,
    })
}

impl IndexBuilder<'_> {
    fn store(&mut self, value: &[u8]) -> Result<ByteSpan, LayerError> {
        let start = self.used;
        let end = start.checked_add(value.len()).ok_or(StorageFull)?;
        self.names
            .get_mut(start..end)
            .ok_or(StorageFull)?
            .copy_from_slice(value);
        self.used = end;
        Ok(ByteSpan { start, end })
    }

    fn insert(&mut self, entry: TarEntry<'_>) -> Result<(), LayerError> {
        if matches!(entry.kind, EntryKind::Remove | EntryKind::Opaque) {
            return self.whiteout(entry.path, entry.kind == EntryKind::Opaque);
        }
        let path = self.store(entry.path)?;
        // The root has an empty name but still needs a distinct identity.
        if entry.path.is_empty() {
            self.store(&[0])?;
        }
        let mut record = ImageRecord {
            path,
            inode: path.start,
            mode: entry.mode,
            uid: entry.uid,
            gid: entry.gid,
            mtime: entry.mtime,
            pax: self.store(entry.pax)?,
            ..ImageRecord::default()
        };
        record.kind = match entry.kind {
            EntryKind::HardLink(target) => {
                let original = self.records[..self.count]
                    .iter()
                    .rev()
                    .find(|r| !r.hidden && r.path.read(self.names) == target)
                    .ok_or(InvalidArchive)?;
                if original.kind == ImageKind::Directory {
                    return Err(InvalidArchive);
                }
                record = ImageRecord { path, ..*original };
                original.kind
            }
            EntryKind::Regular => {
                let offset = self.payload;
                self.payload = offset.checked_add(entry.size).ok_or(StorageFull)?;
                ImageKind::Regular {
                    offset,
                    size: entry.size,
                }
            }
            EntryKind::Directory => ImageKind::Directory,
            EntryKind::Symlink(target) => {
                record.link = self.store(target)?;
                ImageKind::Symlink
            }
            EntryKind::Fifo => ImageKind::Fifo,
            EntryKind::Character { major, minor } => ImageKind::Character { major, minor },
            EntryKind::Block { major, minor } => ImageKind::Block { major, minor },
            _ => return Err(InvalidArchive),
        };
        *self.records.get_mut(self.count).ok_or(StorageFull)? = record;
        self.count += 1;
        Ok(())
    }

    // Whiteouts only hide lower layers, regardless of tar member order.
    fn whiteout(&mut self, path: &[u8], opaque: bool) -> Result<(), LayerError> {
        let start = path.iter().rposition(|&b| b == b'/').map_or(0, |i| i + 1);
        let parent = &path[..start];
        let target = path[start..].strip_prefix(b".wh.").ok_or(InvalidArchive)?;
        for record in &mut self.records[..self.lower] {
            let Some(relative) = record.path.read(self.names).strip_prefix(parent) else {
                continue;
            };
            if opaque && !relative.is_empty()
                || !opaque
                    && (relative == target
                        || relative
                            .strip_prefix(target)
                            .is_some_and(|suffix| suffix.starts_with(b"/")))
            {
                record.hidden = true;
            }
        }
        Ok(())
    }

    fn merge(&mut self) {
        let names = &*self.names;
        let records = &mut self.records[..self.count];
        // Name offsets increase in archive order, so the last record wins.
        records.sort_unstable_by_key(|r| (r.path.read(names), r.path.start));
        let mut kept = 0;
        for i in 0..records.len() {
            let record = records[i];
            let path = record.path.read(names);
            if record.hidden
                || records
                    .get(i + 1)
                    .is_some_and(|next| next.path.read(names) == path)
            {
                continue;
            }
            records[kept] = record;
            kept += 1;
        }
        // Preserve sorted keys until every descendant has checked its ancestors.
        // An intermediate directory may be implicit in a tar archive.
        let records = &mut records[..kept];
        for i in 0..records.len() {
            let path = records[i].path.read(names);
            for (end, _) in path.iter().enumerate().rev().filter(|(_, b)| **b == b'/') {
                if let Ok(parent) =
                    records[..i].binary_search_by(|r| r.path.read(names).cmp(&path[..end]))
                {
                    records[i].hidden =
                        records[parent].hidden || records[parent].kind != ImageKind::Directory;
                    break;
                }
            }
        }
        self.count = 0;
        for i in 0..records.len() {
            if !records[i].hidden {
                records[self.count] = records[i];
                self.count += 1;
            }
        }
        self.lower = self.count;
    }
}
