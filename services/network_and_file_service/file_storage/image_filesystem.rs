// SPDX-License-Identifier: GPL-2.0-only
// Image filesystem index: a compact, sorted index of the read-only files packaged in the container image.
#![forbid(unsafe_code)]

#[derive(Debug, Default, Clone, Copy)]
pub struct SpecialEntry {
    pub path: &'static [u8],
    pub inode: u64,
    pub mode: u32,
    pub device: u64,
}

#[derive(Clone, Copy)]
pub struct ImageDirectory {
    pub special: &'static [SpecialEntry],
    pub links: &'static [(&'static [u8], &'static [u8])],
    pub executables: &'static [&'static str],
    pub files: &'static [(&'static str, u64)],
    pub empty_dirs: &'static [(usize, &'static str)],
    pub cwd: &'static [u8],
}

impl ImageDirectory {
    pub(crate) fn file_count(self) -> usize { self.files.len() }

    pub(crate) fn file(self, index: usize) -> Option<(&'static str, u64)> {
        self.files.get(index).copied()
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

// One immutable directory per imported image, shared by its launches.
// The owner supplies storage for the mapping lifetime. Only regular files
// consume payload IDs, in path order, including separate names for hard links.
pub struct DirectoryStorage {
    pub special: &'static mut [SpecialEntry],
    pub paths: &'static mut [u8],
    pub files: &'static mut [(&'static str, u64)],
    pub directories: &'static mut [(usize, &'static str)],
    pub links: &'static mut [(&'static [u8], &'static [u8])],
    pub executables: &'static mut [&'static str],
    pub payloads: &'static mut [&'static [u8]],
}

impl DirectoryStorage {
    pub fn mount(self, directory: &toy_abi::image_directory::ImageDirectoryView<'static>,
                 payload: &'static [u8], cwd: &'static [u8])
        -> Option<(ImageDirectory, &'static [&'static [u8]])>
    {
        use toy_abi::image_directory::ImageKind;
        let mut paths = self.paths;
        let mut special = 0;
        let (mut files, mut dirs, mut links, mut programs) = (0, 0, 0, 0);
        for entry in directory.entries().filter(|entry| !entry.path.is_empty()) {
            let is_dir = entry.kind == ImageKind::Directory;
            let length = entry.path.len().checked_add(if is_dir { 2 } else { 1 })?;
            let (path, rest) = paths.split_at_mut_checked(length)?;
            paths = rest;
            path[0] = b'/';
            path[1..=entry.path.len()].copy_from_slice(entry.path);
            match entry.kind {
                ImageKind::Directory => {
                    path[length - 1] = b'/';
                    *self.directories.get_mut(dirs)? = (0, core::str::from_utf8(path).ok()?);
                    dirs += 1;
                }
                ImageKind::Regular { offset, size } => {
                    let name = core::str::from_utf8(path).ok()?;
                    let start = usize::try_from(offset).ok()?;
                    let end = usize::try_from(offset.checked_add(size)?).ok()?;
                    *self.payloads.get_mut(files)? = payload.get(start..end)?;
                    *self.files.get_mut(files)? = (name, size);
                    files += 1;
                    if entry.mode & 0o111 != 0 {
                        *self.executables.get_mut(programs)? = name;
                        programs += 1;
                    }
                }
                ImageKind::Symlink => {
                    *self.links.get_mut(links)? = (path, entry.link);
                    links += 1;
                }
                kind => {
                    // Metadata cannot grant access to a physical device.
                    let (file_type, major, minor) = match kind {
                        ImageKind::Fifo => (0o010000, 0, 0),
                        ImageKind::Character { major, minor } => (0o020000, major, minor),
                        ImageKind::Block { major, minor } => (0o060000, major, minor),
                        _ => return None,
                    };
                    if major > u32::MAX as u64 || minor > u32::MAX as u64 { return None; }
                    *self.special.get_mut(special)? = SpecialEntry {
                        path, inode: (1 << 62) | entry.inode as u64,
                        mode: file_type | (entry.mode & 0o7777) as u32,
                        device: (minor & 255) | ((major & 4095) << 8)
                            | ((minor & !255) << 12) | ((major & !4095) << 32),
                    };
                    special += 1;
                }
            }
        }
        let files = &self.files[..files];
        let directories = &mut self.directories[..dirs];
        // Appending '/' changes the sort order relative to names like lib-old.
        directories.sort_unstable_by_key(|&(_, path)| path);
        for (i, (position, path)) in directories.iter_mut().enumerate() {
            *position = i + files.partition_point(|&(name, _)| name < *path);
        }
        Some((ImageDirectory {
            special: &self.special[..special], files, empty_dirs: directories, links: &self.links[..links],
            executables: &self.executables[..programs], cwd,
        }, &self.payloads[..files.len()]))
    }
}
