// SPDX-License-Identifier: GPL-2.0-only
// Image filesystem index: a compact, sorted index of the read-only files packaged in the container image.
#![forbid(unsafe_code)]

// The part that spills out of .image_index competes with the service
// stack. Store cumulative UTF-8 ends and file sizes instead of fat pointers.
#[derive(Clone, Copy)]
pub struct IndexPart {
    paths: &'static str,
    records: &'static [(u32, u32)],
}

impl IndexPart {
    pub(crate) const EMPTY: Self = Self { paths: "", records: &[] };

    pub(crate) fn file(self, i: usize) -> Option<(&'static str, u64)> {
        let &(end, size) = self.records.get(i)?;
        let start = if i == 0 { 0 } else { self.records[i - 1].0 };
        Some((self.paths.get(start as usize..end as usize)?, u64::from(size)))
    }
}

#[cfg(any(test, service_index))]
#[repr(C)]
pub struct PackedIndex<const N: usize, const B: usize> {
    records: [crate::shared_memory_mappings::guest_memory_layout::IndexRecord; N],
    paths: [u8; B],
}

#[cfg(any(test, service_index))]
impl<const N: usize, const B: usize> PackedIndex<N, B> {
    pub const fn new(files: &[(&str, u64)]) -> Self {
        assert!(files.len() == N && B <= u32::MAX as usize);
        let mut index = Self { records: [(0, 0); N], paths: [0; B] };
        let mut rest = index.paths.as_mut_slice();
        let mut i = 0;
        while i < N {
            let (path, size) = files[i];
            assert!(size <= u32::MAX as u64);
            let (dest, tail) = rest.split_at_mut(path.len());
            dest.copy_from_slice(path.as_bytes());
            rest = tail;
            index.records[i] = ((B - rest.len()) as u32, size as u32);
            i += 1;
        }
        assert!(rest.is_empty());
        index
    }

    pub const fn view(&'static self) -> IndexPart {
        let Ok(paths) = core::str::from_utf8(&self.paths) else { panic!("invalid image paths") };
        IndexPart { paths, records: &self.records }
    }
}

#[derive(Clone, Copy)]
pub struct ImageDirectory {
    pub links: &'static [(&'static [u8], &'static [u8])],
    pub executables: &'static [&'static str],
    pub files: &'static [(&'static str, u64)],
    pub packed: [IndexPart; 2],
    pub empty_dirs: &'static [(usize, &'static str)],
    pub cwd: &'static [u8],
}

impl ImageDirectory {
    pub(crate) fn file_count(self) -> usize { self.files.len() + self.packed[0].records.len() + self.packed[1].records.len() }

    pub(crate) fn file(self, index: usize) -> Option<(&'static str, u64)> {
        if index < self.files.len() { self.files.get(index).copied() }
        else {
            let i = index - self.files.len();
            let [front, back] = self.packed;
            if i < front.records.len() { front.file(i) }
            else { back.file(i - front.records.len()) }
        }
    }

    fn partition(mut lo: usize, mut hi: usize, before: impl Fn(usize) -> bool) -> usize {
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if before(mid) { lo = mid + 1; } else { hi = mid; }
        }
        lo
    }

    // Descendants are contiguous in the merged listing. Include the slash
    // so similarly named siblings remain visible. Avoid a search for singletons.
    pub(crate) fn after_subtree(self, next: usize, prefix: &[u8]) -> usize {
        let is_descendant = |j| self.entry(j).is_some_and(|(p, _)| p.as_bytes().starts_with(prefix));
        if !is_descendant(next) { return next; }
        Self::partition(next + 1, self.file_count() + self.empty_dirs.len(), is_descendant)
    }

    // embed_workload_files.py sorts both lists by their UTF-8 paths.
    // A miss still locates the first possible descendant for stat.
    pub(crate) fn search_file(self, path: &[u8]) -> Result<usize, usize> {
        let index = Self::partition(0, self.file_count(), |i| self.file(i).is_some_and(|(name, _)| name.as_bytes() < path));
        if self.file(index).is_some_and(|(name, _)| name.as_bytes() == path) {
            Ok(index)
        } else {
            Err(index)
        }
    }

    pub(crate) fn first_child(self, directory: &[u8]) -> Option<usize> {
        self.first_child_from(directory, 0)
    }

    pub(crate) fn first_child_from(self, directory: &[u8], start: usize) -> Option<usize> {
        // Lower bound for "directory/" in the merged listing. A sibling
        // such as "lib-old" sorts before the slash and must be skipped.
        let before = |name: &str| {
            let bytes = name.as_bytes();
            match bytes.strip_prefix(directory) {
                Some(rest) => rest < b"/".as_slice(),
                None => bytes < directory,
            }
        };
        let earlier = |i| self.file(i).is_some_and(|(name, _)| before(name));
        let files = if earlier(start) {
            Self::partition(start + 1, self.file_count(), earlier)
        } else { start };
        let index = files + self.empty_dirs.partition_point(|(_, name)| before(name));
        let suffix = self.entry(index)?.0.as_bytes().strip_prefix(directory)?;
        suffix.starts_with(b"/").then_some(index)
    }

    // Empty directories have no payload. Store only their positions in the
    // merged listing so file descriptors keep indexing the original image.
    pub(crate) fn entry(self, index: usize) -> Option<(&'static str, usize)> {
        let before = self.empty_dirs.partition_point(|&(directory_index, _)| directory_index < index);
        if let Some(&(directory_index, path)) = self.empty_dirs.get(before) {
            if directory_index == index { return Some((path, 0)); }
        }
        let file = index.checked_sub(before)?;
        Some((self.file(file)?.0, file))
    }

    pub(crate) fn entries(self) -> impl Iterator<Item = (&'static str, usize)> {
        (0..self.file_count() + self.empty_dirs.len()).map_while(move |i| self.entry(i))
    }
}
