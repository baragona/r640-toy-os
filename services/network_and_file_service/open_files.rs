#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-2.0-only
// Open files: Linux file calls served by the network and file service, over packaged image files, named pipes
// and private tmpfs files. Tracks working directories, cursors and locks per process.
// Each open has a cursor and lock shared by its duplicates and inherited handles.
use toy_ipc::service_request_encoding::{STAT_BYTES, STATFS_BYTES, STATX_BYTES};
use crate::shared_memory_mappings::guest_memory_layout::{LAUNCH, PRIVATE_SNAPSHOT};
pub(crate) use crate::file_storage::{package, ImageDirectory};
use crate::file_storage::{FileBacking, DIRECTORY_BYTES,
    tmpfs_file_storage, tmpfs::*};
mod record_locks;
mod named_pipe;
mod directory_rename;
const MAX_SYMLINKS: usize = 40; // Linux follows this many across the entire path.
const UNNAMED_FILE_BIT: u64 = 0o20000000;
const O_TMPFILE: u64 = UNNAMED_FILE_BIT | 0o200000; // Linux also requires O_DIRECTORY.
use tmpfs_file_storage::FifoState;
use crate::descriptor_layout::N as DESCRIPTOR_BUDGET;

// Reserve payloads for concurrent opens. Closed FIFOs cost only an inode.
const NAMED_PIPES: usize = if TEMP_FILES < DESCRIPTOR_BUDGET { TEMP_FILES } else { DESCRIPTOR_BUDGET };
const _: () = assert!(size_of::<named_pipe::NamedPipe>() <= toy_abi::guest_layout::NAMED_PIPE_BYTES);
struct WritableStorage {
    blocks: FileBacking<tmpfs_file_storage::TmpfsStorage<BACKING_BLOCKS>>,
}
impl WritableStorage {
    fn new() -> Self {
        #[cfg(not(test))]
        { Self { blocks: crate::file_storage_mappings::temporary_blocks() } }
        #[cfg(test)]
        { Self {
            blocks: Box::new(tmpfs_file_storage::TmpfsStorage::empty()),
        } }
    }
}
pub(crate) use crate::descriptor_layout::FILE_FD;

// Directory mutations need only the names occupied by local sockets.
pub(crate) trait SocketPaths {
    fn named_paths(&self) -> impl Iterator<Item = (usize, &[u8])>;
}
const AT_FDCWD: u32 = (-100i32) as u32;
const O_PATH: u32 = 0x200000;
const AT_EMPTY_PATH: u64 = 0x1000;
// The Linux guest kernel reports this identity for both effective user and group.
const TEMP_OWNER: u32 = 65534;
#[derive(Clone, Copy, PartialEq)]
enum FileNode {
    PackageDirectory(usize, usize),
    RuntimeDirectory(usize),
    Temporary(usize),
    Tmpfs(TmpfsRoot),
    Root,
    Proc,
    ProcFds,
    ProcessDirectory(u32),
    ProcessStat(u32, u32),
    Null,
    Urandom,
    Passwd,
}
fn decimal(mut value: usize, digits: &mut [u8; 20]) -> &[u8] {
    let mut start = digits.len();
    loop {
        start -= 1;
        digits[start] = b'0' + (value % 10) as u8;
        value /= 10;
        if value == 0 { return &digits[start..]; }
    }
}

// Readers index fields such as starttime (22) even without accounting.
// Preserve the Linux field positions and zero the unmodelled counters.
const STAT_ZERO_FIELDS: usize = 52 - 4;
const PROCESS_STAT_BYTES: usize = 20 + b" (app) R ".len() + 2 * STAT_ZERO_FIELDS + 1;
// Derive disjoint inode ranges from the same budgets as the backing arrays.
const FIRST_FILE_INODE: u64 = 32;
const FIRST_DIRECTORY_INODE: u64 = FIRST_FILE_INODE + TEMP_FILES as u64;
const FIRST_SOCKET_INODE: u64 = FIRST_DIRECTORY_INODE + TEMP_DIRS as u64;

pub(crate) fn socket_inode(index: usize) -> u64 {
    FIRST_SOCKET_INODE + index as u64
}

pub(crate) fn process_directory_inode(pid: u64) -> u64 {
    0x20000 + pid
}

fn process_stat(pid: u32, parent: u32, out: &mut [u8; PROCESS_STAT_BYTES]) -> &[u8] {
    let mut used = 0;
    for part in [decimal(pid as usize, &mut [0; 20]), b" (app) R ", decimal(parent as usize, &mut [0; 20])] {
        out[used..used + part.len()].copy_from_slice(part);
        used += part.len();
    }
    for _ in 0..STAT_ZERO_FIELDS {
        out[used..used + 2].copy_from_slice(b" 0");
        used += 2;
    }
    out[used] = b'\n';
    &out[..=used]
}

impl FileNode {
    fn lookup(path: &[u8]) -> Option<Self> {
        if path == b"/etc/passwd" { return Some(Self::Passwd); }
        if TEMP_FILES != 0 {
            if let Some(root) = TmpfsRoot::lookup(path) { return Some(Self::Tmpfs(root)); }
        }
        match path {
            b"/dev/urandom" => Some(Self::Urandom),
            b"/dev/null" => Some(Self::Null),
            b"/" => Some(Self::Root),
            b"/proc" | b"/proc/" => Some(Self::Proc),
            b"/proc/self/fd" | b"/proc/self/fd/" => Some(Self::ProcFds),
            _ => None,
        }
    }
    fn inode(self) -> u64 {
        match self {
            Self::Temporary(i) => FIRST_FILE_INODE + i as u64,
            Self::PackageDirectory(i, len) => ((i as u64 + 1) << 32) | len as u64,
            Self::RuntimeDirectory(i) => FIRST_DIRECTORY_INODE + i as u64,
            Self::Tmpfs(TmpfsRoot::Temporary) => 31,
            Self::Tmpfs(TmpfsRoot::SharedMemory) => 30,
            Self::Passwd => 15,
            Self::Root => 1,
            Self::Proc => 28,
            Self::ProcFds => 29,
            Self::ProcessDirectory(pid) => process_directory_inode(u64::from(pid)),
            Self::ProcessStat(pid, _) => (1 << 32) + u64::from(pid),
            Self::Null => 19,
            Self::Urandom => 27,
        }
    }
    fn contents(self) -> Option<&'static [u8]> {
        match self {
            Self::Passwd => Some(b"toy:x:65534:65534:Toy user:/tmp:/bin/sh\n"),
            Self::Null => Some(b""),
            Self::PackageDirectory(..) | Self::RuntimeDirectory(_)
                | Self::Temporary(_) | Self::Tmpfs(_) | Self::Root | Self::Proc
                | Self::ProcFds | Self::ProcessDirectory(_) | Self::ProcessStat(..)
                | Self::Urandom => None,
        }
    }
    fn mode(self) -> u32 {
        if matches!(self, Self::Tmpfs(_)) {
            0o41777
        } else if self == Self::Urandom {
            0o20444
        } else if self == Self::Null {
            0o20666
        } else if matches!(self, Self::ProcessStat(..)) || self.contents().is_some() {
            0o100444
        } else {
            0o40555
        }
    }
}

#[derive(Clone, Copy)]
struct OpenDescription {
    flock: u8,
    description: u16,
    node: FileNode,
    pos: usize,
    status_flags: u32,
}

impl OpenDescription {
    fn status_flags(flags: u64) -> u32 {
        let flags = flags as u32;
        if flags & O_PATH != 0 { return flags & (O_PATH | 0x30000); }
        // x86-64 open adds O_LARGEFILE. Creation and descriptor flags are separate.
        const RETAINED: u32 = 3 | 0x400 | 0x800 | 0x10000 | 0x20000; // access, NONBLOCK, DIRECTORY, NOFOLLOW
        (flags & RETAINED) | 0x8000
    }
    fn writable(self) -> bool { matches!(self.status_flags & 3, 1 | 2) }
}

#[derive(Clone, Copy)]
struct TemporaryDirectory {
    modified: [i64; 2],
    name: [u8; DIRECTORY_BYTES],
    length: usize,
    mode: u32,
}
impl TemporaryDirectory {
    fn matches(&self, name: &[u8]) -> bool {
        self.length != 0 && self.name[..self.length] == *name
    }
}

use crate::open_descriptions::{DescriptorClose, DescriptorPool, DescriptorFork, DescriptorEntry, DescriptorTables};
use crate::shared_memory_mappings::guest_memory_layout::PROCESS_TABLES;

const OPEN_FILES: usize = if crate::shared_memory_mappings::guest_memory_layout::CORE_THREADS > 1 || LAUNCH.container_tmpfs_path.is_some() { crate::shared_memory_mappings::guest_memory_layout::MOUNT_OPEN_FILES } else { 4 };
const _: () = assert!(FILE_FD + OPEN_FILES as u64 <= crate::shared_memory_mappings::guest_memory_layout::PACKAGE_FD);
const DESCRIPTION_CAPACITY: usize = u16::MAX as usize;
// Increasing the automatic inode budget must not multiply fd tables.
// Preserve larger explicit mount reservations up to the description ID limit.
const HIGH_HANDLES: usize = {
    let handles = crate::descriptor_layout::N.saturating_sub(OPEN_FILES);
    let requested = toy_abi::launch_config::budget(LAUNCH.container_tmpfs_files, 1024, usize::MAX);
    let capacity = DESCRIPTION_CAPACITY - OPEN_FILES;
    if LAUNCH.container_tmpfs_path.is_none() || handles >= requested { handles }
    else if requested > capacity { capacity }
    else { requested }
};
pub(crate) const HIGH_FILE_FDS: core::ops::Range<u64> = crate::descriptor_layout::SOCKET_END..crate::descriptor_layout::SOCKET_END + HIGH_HANDLES as u64;
const HANDLE_COUNT: usize = OPEN_FILES + HIGH_HANDLES + FILE_FD as usize; // Low slots are explicit dup targets.
// Allow a process to lock each open file. Small tables still need room
// for multiple disjoint byte ranges on the same file.
const LOCK_RANGES: usize = if HANDLE_COUNT > 128 { HANDLE_COUNT } else { 128 };
// The mounted service shares one pool across processes. More inodes do not
// require more simultaneous open descriptions.
const DESCRIPTIONS: usize = if LAUNCH.container_tmpfs_path.is_some() {
    let count = HIGH_HANDLES + OPEN_FILES * PROCESS_TABLES + TEMP_DIRS;
    if count > DESCRIPTION_CAPACITY { DESCRIPTION_CAPACITY } else { count }
} else { (OPEN_FILES + HIGH_HANDLES + 3) * PROCESS_TABLES };
const _: () = assert!(DESCRIPTIONS <= DESCRIPTION_CAPACITY);

pub(crate) fn strip_current_directory(mut path: &[u8]) -> &[u8] {
    while let Some(rest) = path.strip_prefix(b"./") {
        path = rest;
        while let Some(rest) = path.strip_prefix(b"/") { path = rest; }
    }
    path
}

#[derive(Clone, Copy, PartialEq)]
enum WorkingDirectory {
    Image(&'static [u8]),
    Temporary(usize),
    Detached { name: [u8; DIRECTORY_BYTES], length: usize },
}

pub(crate) struct OpenFiles {
    packages: Option<crate::shared_memory_mappings::guest_memory_layout::PackageDescriptorPool<'static>>,
    image: ImageDirectory,
    // Unlink hides a lower-layer name for this mount's lifetime. Existing
    // descriptors still refer to the original, immutable image index.
    whiteouts: [usize; TEMP_FILES],
    hidden: usize,
    temporary_directories: [TemporaryDirectory; TEMP_DIRS],
    handles: DescriptorTables<u16, HANDLE_COUNT>,
    descriptions: [Option<OpenDescription>; DESCRIPTIONS],
    references: [usize; DESCRIPTIONS],
    process: usize,
    pipes: [named_pipe::NamedPipe; NAMED_PIPES],
    writable_files: usize,
    // Only this prefix can contain names or unlinked open descriptions.
    // Keep inode numbers stable across holes and descriptor inheritance.
    inode_high_water: usize,
    temporary: [tmpfs_file_storage::TemporaryFile; TEMP_FILES],
    blocks: tmpfs_file_storage::TmpfsBlocks<BACKING_BLOCKS>,
    // umask affects the mode returned by stat. It never authorizes file access.
    masks: [u32; PROCESS_TABLES],
    directories: [WorkingDirectory; PROCESS_TABLES],
    locks: record_locks::RecordLocks<LOCK_RANGES>,
}
#[cfg(not(test))]
fn random_word() -> Option<[u8; 8]> {
    let sample = core::arch::x86_64::__cpuid_count(crate::shared_memory_mappings::guest_memory_layout::RANDOM_WORD_LEAF, 0);
    let word = (u64::from(sample.ecx) << 32) | u64::from(sample.ebx);
    (sample.eax == 1).then(|| word.to_le_bytes())
}

#[cfg(test)]
fn random_word() -> Option<[u8; 8]> {
    use std::io::Read;
    let mut word = [0; 8];
    std::fs::File::open("/dev/urandom").ok()?.read_exact(&mut word).ok()?;
    Some(word)
}

impl DescriptorPool for OpenFiles {
    fn descriptors(&self) -> impl Iterator<Item = u64> + 'static {
        (3..FILE_FD + OPEN_FILES as u64).chain(HIGH_FILE_FDS)
    }
    fn descriptor_flag(&self, fd: u64) -> Option<bool> {
        self.descriptor(fd).map(|descriptor| descriptor.cloexec)
    }
    fn release_descriptor(&mut self, fd: u64) { self.close(fd); }
}

struct DirectoryOutput<'a> {
    bytes: &'a mut [u8],
    used: usize,
    pos: usize,
}

impl DirectoryOutput<'_> {
    // Advance the directory cookie only after writing a complete Linux dirent64.
    fn push(&mut self, next: usize, name: &[u8], inode: u64, kind: u8) -> Result<bool, i64> {
        let len = (19 + name.len() + 1).next_multiple_of(8);
        let Some(entry) = self.bytes[self.used..].get_mut(..len) else {
            return if self.used == 0 { Err(-22) } else { Ok(false) };
        };
        entry.fill(0);
        entry[..8].copy_from_slice(&inode.to_ne_bytes());
        entry[8..16].copy_from_slice(&(next as i64).to_ne_bytes());
        entry[16..18].copy_from_slice(&(len as u16).to_ne_bytes());
        entry[18] = kind;
        entry[19..19 + name.len()].copy_from_slice(name);
        self.pos = next;
        self.used += len;
        Ok(true)
    }
}

impl OpenFiles {
    #[cfg(test)]
    pub fn with_test_entries(entries: &'static [(&'static str, u64)]) -> Self {
        let mut files = Self::new();
        files.image.links = &[];
        files.image.files = entries;
        files.image.empty_dirs = &[];
        files
    }

    #[cfg(test)]
    pub(crate) fn with_test_links(links: &'static [(&'static [u8], &'static [u8])]) -> Self {
        let mut files = Self::with_test_entries(&[]);
        files.image.links = links;
        files
    }

    pub(crate) fn new() -> Self {
        Self::for_image(ImageDirectory {
            special: &[], links: package::IMAGE_LINKS,
            executables: package::EXECUTABLES,
            files: package::PACKAGE_META,
            empty_dirs: package::EMPTY_DIRECTORIES, cwd: package::WORKING_DIRECTORY,
        }, WritableStorage::new())
    }

    pub(crate) fn with_packages(packages: crate::shared_memory_mappings::guest_memory_layout::PackageDescriptorPool<'static>) -> Self {
        #[cfg(not(test))]
        let mut files = match crate::file_storage_mappings::take_directory() {
            Some((image, pages, writable_files)) => {
                let mut files = Self::for_image(image, WritableStorage::new());
                files.blocks.limit_pages(pages).expect("invalid runtime storage grant");
                files.writable_files = writable_files;
                files
            }
            None => Self::new(),
        };
        #[cfg(test)]
        let mut files = Self::new();
        files.packages = Some(packages);
        files
    }

    fn for_image(image: ImageDirectory, storage: WritableStorage) -> Self {
        let mut directories = [TemporaryDirectory { modified: [0; 2], name: [0; DIRECTORY_BYTES], length: 0, mode: 0 }; TEMP_DIRS];
        if let Some(path) = extra_mount() {
            directories[0].name[..path.len()].copy_from_slice(path);
            directories[0].length = path.len();
            directories[0].mode = 0o777;
        }
        Self {
            packages: None,
            image,
            whiteouts: [0; TEMP_FILES],
            hidden: 0,
            temporary_directories: directories,
            handles: [[None; HANDLE_COUNT]; PROCESS_TABLES],
            descriptions: [None; DESCRIPTIONS],
            references: [0; DESCRIPTIONS],
            process: 0,
            blocks: tmpfs_file_storage::TmpfsBlocks::new(storage.blocks),
            pipes: [const { named_pipe::NamedPipe::new() }; NAMED_PIPES],
            writable_files: TEMP_FILES,
            inode_high_water: 0,
            temporary: [const { tmpfs_file_storage::TemporaryFile::empty() }; TEMP_FILES],
            masks: [0o022; PROCESS_TABLES],
            directories: [WorkingDirectory::Image(image.cwd); PROCESS_TABLES],
            locks: record_locks::RecordLocks::EMPTY,
        }
    }
    pub(crate) fn inherit(&mut self, fork: DescriptorFork) {
        let child_table = fork.child_table();
        self.release_process_locks(child_table);
        self.clear_handles(child_table);
        fork.copy(&mut self.handles);
        for descriptor in self.handles[child_table].iter().flatten() {
            self.references[usize::from(descriptor.description)] += 1;
        }
        fork.copy(&mut self.masks);
        fork.copy(&mut self.directories);
    }
    pub(crate) fn select_process(&mut self, process: usize) -> Option<()> {
        self.handles.get(process)?;
        self.process = process;
        Some(())
    }
    fn directory_path(&self, dir: WorkingDirectory) -> &[u8] {
        match dir {
            WorkingDirectory::Image(path) => path,
            WorkingDirectory::Detached { .. } => b"",
            WorkingDirectory::Temporary(i) => {
                let d = &self.temporary_directories[i];
                &d.name[..d.length]
            }
        }
    }

    pub(crate) fn cwd_link(&self, table: usize) -> Option<(&[u8], bool)> {
        match self.directories.get(table)? {
            WorkingDirectory::Detached { name, length } => Some((&name[..*length], true)),
            dir @ (WorkingDirectory::Image(_) | WorkingDirectory::Temporary(_)) => Some((self.directory_path(*dir), false)),
        }
    }

    pub(crate) fn process_directory(&self, table: usize) -> Option<&[u8]> {
        let path = self.directory_path(*self.directories.get(table)?);
        (!path.is_empty()).then_some(path)
    }

    pub(crate) fn directory(&self) -> &[u8] {
        self.directory_path(self.directories[self.process])
    }

    // Only the configured mount itself and mkdir's mounted children can
    // occupy these slots. Image imports need no scan of the writable tree.
    fn temporary_directory_index(&self, path: &[u8]) -> Option<usize> {
        self.temporary_directories.iter().position(|d| d.matches(path))
    }

    fn directory_named(&self, path: &[u8]) -> Result<WorkingDirectory, i64> {
        if let Some(i) = self.temporary_directory_index(path) {
            return Ok(WorkingDirectory::Temporary(i));
        }
        if self.temporary_index(path).is_some() { return Err(-20); }
        self.image_directory(path).map(WorkingDirectory::Image)
    }

    fn image_directory(&self, path: &[u8]) -> Result<&'static [u8], i64> {
        if let Some(root) = extra_mount() {
            // A declared mount also supplies its directory ancestors in a sparse image.
            if path == root || root.strip_prefix(path).is_some_and(|rest| rest.starts_with(b"/")) {
                return Ok(&root[..path.len()]);
            }
        }
        match FileNode::lookup(path) {
            Some(FileNode::Root) => Ok(b"/"),
            Some(FileNode::Tmpfs(root)) => Ok(root.path()),
            Some(_) => Err(-20), // ENOTDIR
            None => {
                if let Some(i) = self.visible_child(path) {
                    Ok(&self.image.entry(i).ok_or(-2)?.0.as_bytes()[..path.len()])
                } else if self.visible_file_index(path).is_some() {
                    Err(-20)
                } else { Err(-2) }
            }
        }
    }

    // Resolve components in order so missing/.. cannot bypass directory lookup.
    pub(crate) fn change_directory_fd(&mut self, fd: u64) -> i64 {
        match self.directory_from_fd(fd) {
            Ok(dir) => { self.directories[self.process] = dir; 0 }
            Err(e) => e,
        }
    }

    fn directory_from_fd(&self, fd: u64) -> Result<WorkingDirectory, i64> {
        Ok(match self.handle(fd)?.node {
            FileNode::RuntimeDirectory(i) if self.temporary_directories[i].length == 0 => return Err(-2),
            FileNode::RuntimeDirectory(i) => WorkingDirectory::Temporary(i),
            FileNode::PackageDirectory(i, len) => {
                let Some(path) = self.image.entry(i).and_then(|(p, _)| p.as_bytes().get(..len)) else { return Err(-2); };
                WorkingDirectory::Image(path)
            }
            FileNode::Root => WorkingDirectory::Image(b"/"),
            FileNode::Tmpfs(root) => WorkingDirectory::Image(root.path()),
            FileNode::Temporary(_) | FileNode::Proc | FileNode::ProcessDirectory(_) | FileNode::ProcFds
                | FileNode::ProcessStat(..)
                | FileNode::Null | FileNode::Urandom | FileNode::Passwd => return Err(-20),
        })
    }

    pub(crate) fn change_directory(&mut self, path: &[u8]) -> i64 {
        match self.walk_directory(path, None) {
            Ok(dir) => { self.directories[self.process] = dir; 0 }
            Err(errno) => errno,
        }
    }

    fn walk_directory(&self, path: &[u8], boundary: Option<&[u8]>) -> Result<WorkingDirectory, i64> {
        if path.is_empty() { return Err(-2); }
        let mut cwd = if path.starts_with(b"/") { WorkingDirectory::Image(b"/") } else { self.directories[self.process] };
        if matches!(cwd, WorkingDirectory::Detached { .. }) { return Err(-2); }
        let mut scratch = [0; 256];
        for name in path.split(|&byte| byte == b'/') {
            let dir = self.directory_path(cwd);
            match name {
                b"" | b"." => (),
                b".." => {
                    if Some(dir) == boundary { return Err(-2); }
                    let slash = dir.iter().rposition(|&b| b == b'/').unwrap_or(0);
                    cwd = self.directory_named(&dir[..slash.max(1)])?;
                }
                _ => {
                    let prefix = if dir == b"/" { 0 } else { dir.len() };
                    let end = prefix + 1 + name.len();
                    if end > scratch.len() { return Err(-36); }
                    scratch[..prefix].copy_from_slice(&dir[..prefix]);
                    scratch[prefix] = b'/';
                    scratch[prefix + 1..end].copy_from_slice(name);
                    cwd = self.directory_named(&scratch[..end])?;
                }
            }
        }
        Ok(cwd)
    }

    // stat may inspect a mount's parent. Never use the parent to resolve
    // a further component or to authorize a mutation outside the mount.
    pub(crate) fn metadata_path<'a>(&self, path: &'a [u8]) -> &'a [u8] {
        let Some(dir) = path.strip_suffix(b"/..") else { return path; };
        if TmpfsRoot::lookup(dir).is_none() && Some(dir) != extra_mount() { return path; }
        let end = dir.iter().rposition(|&byte| byte == b'/').unwrap_or(0);
        &dir[..end.max(1)]
    }

    // Resolve dot components before looking up a writable file. Check each
    // directory on the way so a missing prefix cannot be erased by "..".
    pub(crate) fn resolve_path<'a>(
        &self, path: &'a [u8], follow_final: bool,
        image: &'a mut [u8; 256], mounted: &'a mut [u8; 256],
    ) -> Result<(&'a [u8], usize), i64> {
        let (path, depth) = self.resolve_image_links(path, follow_final, image)?;
        Ok((self.mounted_path(path, mounted).map_err(|errno| -errno)?, depth))
    }

    fn mounted_path<'a>(&self, path: &'a [u8], out: &'a mut [u8; 256]) -> Result<&'a [u8], i64> {
        let Some(root) = mount_for_child(path) else { return Ok(path); };
        if !path.split(|&c| c == b'/').any(|part| matches!(part, b".." | b".")) { return Ok(path); }
        let slash = path.iter().rposition(|&c| c == b'/').ok_or(-2)?;
        let (parent, name) = match &path[slash + 1..] {
            b"." | b".." => (path, &[][..]),
            _ => (&path[..slash], &path[slash..]),
        };
        let dir = self.directory_path(self.walk_directory(parent, Some(root))?);
        let len = dir.len() + name.len();
        if len > out.len() { return Err(-36); }
        out[..dir.len()].copy_from_slice(dir);
        out[dir.len()..len].copy_from_slice(name);
        Ok(&out[..len])
    }

    fn index(fd: u64) -> usize {
        if fd < FILE_FD { OPEN_FILES + HIGH_HANDLES + fd as usize }
        else if HIGH_FILE_FDS.contains(&fd) { OPEN_FILES + (fd - HIGH_FILE_FDS.start) as usize }
        else if (FILE_FD..FILE_FD + OPEN_FILES as u64).contains(&fd) { (fd - FILE_FD) as usize }
        else { usize::MAX }
    }
    // Metadata for stat only. A process cannot change its peers' creation modes.
    fn creation_mode(&self, mode: u32) -> u32 {
        mode & !self.masks[self.process] & 0o777
    }

    pub(crate) fn umask(&mut self, value: u32) -> i64 {
        core::mem::replace(&mut self.masks[self.process], value & 0o777) as i64
    }

    fn available_fd(&self, minimum: u64, directory: bool) -> Option<u64> {
        let prefer_high = directory && crate::shared_memory_mappings::guest_memory_layout::CORE_THREADS > 1;
        let low = FILE_FD..FILE_FD + OPEN_FILES as u64;
        let ranges = if prefer_high { [HIGH_FILE_FDS, low] } else { [low, HIGH_FILE_FDS] };
        ranges.into_iter().flatten()
            .find(|&fd| fd >= minimum && self.handles[self.process][Self::index(fd)].is_none()
                && (!HIGH_FILE_FDS.contains(&fd) || self.packages.and_then(|pool| pool.table(self.process))
                    .is_none_or(|table| table.lookup(fd).is_none())))
    }

    fn free_description(&self) -> Option<u16> {
        self.descriptions.iter().position(Option::is_none).map(|i| i as u16)
    }
    fn install(&mut self, fd: u64, open: OpenDescription, flags: u64) {
        self.references[usize::from(open.description)] = 1;
        self.descriptions[usize::from(open.description)] = Some(open);
        self.handles[self.process][Self::index(fd)] = Some(DescriptorEntry {
            description: open.description, cloexec: flags & 0x80000 != 0,
        });
    }
    fn position(&mut self, description: u16, pos: usize) {
        if let Some(h) = &mut self.descriptions[usize::from(description)] { h.pos = pos; }
    }
    // Each installed descriptor and each queued right owns one reference.
    // Closing a file touches only its description, even with many processes.
    fn release_reference(&mut self, id: u16) {
        let i = usize::from(id);
        self.references[i] -= 1;
        if self.references[i] != 0 { return; }
        if let Some(OpenDescription { node: FileNode::Temporary(index), .. }) = self.descriptions[i].take() {
            self.reclaim_inode(index);
        }
    }
    fn clear_handles(&mut self, process: usize) {
        for i in 0..HANDLE_COUNT {
            if let Some(descriptor) = self.handles[process][i].take() {
                self.release_reference(descriptor.description);
            }
        }
    }
    // /var/run aliases /run in the workload image. Keep its files distinct from /tmp.
    fn writable_file_key<'a>(&self, path: &'a [u8]) -> Option<&'a [u8]> {
        if mount_for_child(path).is_some() { return Some(path); }
        if path.starts_with(b"/") && LAUNCH.linux_runtime_file.is_some_and(|allowed| path == allowed.as_bytes()) {
            return Some(path);
        }
        let path = if path.starts_with(b"/var/run/") { &path[4..] } else { path };
        if let Some(name) = path.strip_prefix(b"/run/") {
            // The runtime root always exists. Nested files follow the same
            // parent-directory checks as other private image writes.
            if !name.contains(&b'/') {
                return (!matches!(name, b"" | b"." | b"..") && !self.image_directory_exists(path))
                    .then_some(path);
            }
        }
        // Container writes use the service's private tmpfs. Never shadow
        // system namespaces, virtual nodes, image links or directories.
        let relative = path.strip_prefix(b"/")?;
        if matches!(relative.split(|&b| b == b'/').next()?, b"dev" | b"proc" | b"sys")
            || FileNode::lookup(path).is_some() || self.image_link(path).is_some()
            || self.image_directory_exists(path) { return None; }
        let end = path.iter().rposition(|&b| b == b'/')?;
        (end > 0 && (self.image_directory_exists(&path[..end])
            || self.temporary_directory_index(&path[..end]).is_some())).then_some(path)
    }

    fn temporary_index(&self, name: &[u8]) -> Option<usize> {
        if name.is_empty() { return None; }
        self.temporary.iter().take(self.inode_high_water).position(|file| file.name() == name)
    }

    fn has_open_description(&self, index: usize) -> bool {
        self.descriptions.iter().flatten().any(|h| h.node == FileNode::Temporary(index))
    }

    // Only unlink, replacement and the final release of an open description
    // can make this inode reclaimable. Independent opens still own it.
    fn reclaim_inode(&mut self, index: usize) {
        let Some(file) = self.temporary.get(index) else { return };
        if file.fifo.is_none() && !file.name().is_empty() { return; }
        if self.has_open_description(index) { return; }
        let Some(file) = self.temporary.get_mut(index) else { return };
        if let Some(FifoState::Open(pipe)) = file.fifo {
            self.pipes[pipe].clear();
            file.fifo = Some(FifoState::Closed);
        }
        if file.name().is_empty() { file.clear_contents(&mut self.blocks); }
    }

    fn temporary_parent_exists(&self, path: &[u8]) -> bool {
        let Some(index) = path.iter().rposition(|&b| b == b'/') else { return false; };
        let parent = &path[..index];
        mount_for_child(path) == Some(parent) || self.temporary_directory_index(parent).is_some()
            || mount_for_child(parent).is_some() && self.package_directory(parent).is_some()
    }

    fn fifo_peers(&self, inode: usize) -> [bool; 2] {
        let mut peers = [false; 2];
        for h in self.descriptions.iter().flatten().filter(|h| h.node == FileNode::Temporary(inode)) {
            if h.status_flags & 3 != 1 { peers[0] = true; }
            if h.writable() { peers[1] = true; }
        }
        peers
    }

    pub(crate) fn make_fifo(&mut self, dir: u64, path: &[u8], mode: u32) -> i64 {
        // Only a FIFO can be created. Device nodes have no guest representation.
        if mode & 0o170000 != 0o010000 { return -1; }
        if !path.starts_with(b"/tmp/") { return -30; }
        if self.temporary_index(path).is_some() { return -17; }
        let fd = self.create_temp(dir, path, 0xc1, mode).unwrap_or(-2);
        if fd < 0 { return fd; }
        self.close(fd as u64);
        let Some(inode) = self.temporary_index(path) else { return -2; };
        self.temporary[inode].fifo = Some(FifoState::Closed);
        0
    }

    // The position on a FIFO records the opposite end's open generation.
    fn open_fifo(&mut self, inode: usize, flags: u64) -> Result<usize, i64> {
        let Some(state) = self.temporary[inode].fifo else { return Ok(0); };
        let access = flags & 3;
        let peers = self.fifo_peers(inode);
        if access == 1 && flags & 0x800 != 0 && !peers[0] { return Err(-6); }
        let pipe = match state {
            FifoState::Open(pipe) => pipe,
            FifoState::Closed => {
                let pipe = self.pipes.iter_mut().position(named_pipe::NamedPipe::reserve).ok_or(-23i64)?;
                self.temporary[inode].fifo = Some(FifoState::Open(pipe));
                pipe
            }
        };
        let opened = &mut self.pipes[pipe].opened;
        let other = usize::from(access == 0);
        let pos = opened[other].wrapping_sub(u64::from(peers[other])) as usize;
        if access != 1 { opened[0] = opened[0].wrapping_add(1); }
        if access != 0 { opened[1] = opened[1].wrapping_add(1); }
        Ok(pos)
    }

    fn fifo_handle(&self, fd: u64) -> Option<(OpenDescription, usize, usize)> {
        let h = *self.handle(fd).ok()?;
        let FileNode::Temporary(inode) = h.node else { return None; };
        let FifoState::Open(pipe) = self.temporary[inode].fifo? else { return None; };
        Some((h, inode, pipe))
    }

    pub(crate) fn is_fifo(&self, fd: u64) -> bool { self.fifo_handle(fd).is_some() }

    pub(crate) fn blocking_fifo(&self, fd: u64) -> bool {
        self.fifo_handle(fd).is_some_and(|(h, _, _)| h.status_flags & 0x800 == 0)
    }

    pub(crate) fn fifo_readiness(&self, fd: u64) -> Option<u32> {
        let (h, inode, pipe) = self.fifo_handle(fd)?;
        let peers = self.fifo_peers(inode);
        let pipe = &self.pipes[pipe];
        let mut mask = 0;
        if h.status_flags & 3 != 1 {
            if pipe.readable() { mask |= 1; }
            if !peers[1] && pipe.opened[1] != h.pos as u64 { mask |= 16; }
        }
        if h.writable() {
            if pipe.writable() { mask |= 4; }
            if !peers[0] { mask |= 8; }
        }
        Some(mask)
    }

    pub(crate) fn fifo_open_ready(&self, fd: u64) -> bool {
        let Some((h, inode, pipe)) = self.fifo_handle(fd) else { return false; };
        let peer = usize::from(h.status_flags & 3 == 0);
        h.status_flags & 0x800 != 0 || h.status_flags & 3 == 2 ||
            self.fifo_peers(inode)[peer] || self.pipes[pipe].opened[peer] != h.pos as u64
    }

    fn free_inodes(&self) -> impl Iterator<Item = usize> + '_ {
        self.temporary.iter().take(self.inode_high_water).enumerate()
            .filter(|(i, file)| file.name().is_empty() && !self.has_open_description(*i))
            .map(|(i, _)| i)
            .chain(self.inode_high_water..self.writable_files)
    }

    fn reserve_inode(&mut self) -> Option<usize> {
        let index = self.free_inodes().next()?;
        self.inode_high_water = self.inode_high_water.max(index.checked_add(1)?);
        Some(index)
    }

    fn on_tmpfs(&self, fd: u64, path: &[u8]) -> bool {
        let key = if path.is_empty() {
            // Unlinked files and memfds have no path to look up.
            if self.handle(fd).is_ok_and(|h| matches!(h.node,
                FileNode::Temporary(_) | FileNode::RuntimeDirectory(_))) {
                return true;
            }
            let Some(name) = self.directory_name(fd) else { return false; };
            name
        } else {
            directory_key(path)
        };
        TmpfsRoot::lookup(key).is_some() || mount_for_child(key).is_some()
            || Some(key) == extra_mount() || Some(key) == runtime_directory()
            || self.temporary_directory_index(key).is_some()
            || self.writable_file_key(key).and_then(|name| self.temporary_index(name)).is_some()
    }

    // Called after stat resolves the path or validates the descriptor. All
    // writable mounts share one block grant and one table of file entries.
    pub(crate) fn statfs(&self, fd: u64, path: &[u8], out: &mut [u8]) -> Result<(), i64> {
        if !self.on_tmpfs(fd, path) { return Err(-95); }
        let (blocks, free) = self.blocks.space();
        let size = tmpfs_file_storage::BLOCK;
        // x86-64 statfs. The inode count describes allocatable file entries.
        let fields = [0x0102_1994, size, blocks, free, free, self.writable_files,
            self.free_inodes().count(), 0, 255, size, 0x20, 0, 0, 0, 0];
        const _: () = assert!(STATFS_BYTES == size_of::<[usize; 15]>());
        for (dst, value) in out.chunks_exact_mut(size_of::<usize>()).zip(fields) {
            dst.copy_from_slice(&value.to_ne_bytes());
        }
        Ok(())
    }

    fn open_unnamed(&mut self, path: &[u8], flags: u64, mode: u32) -> i64 {
        if flags & O_TMPFILE != O_TMPFILE || !matches!(flags & 3, 1 | 2)
            || flags & !(O_TMPFILE | 3 | 0x80 | 0x8000 | 0x80000) != 0 { return -22; }
        let directory = path.strip_suffix(b"/").unwrap_or(path);
        if TmpfsRoot::lookup(directory).is_none() && Some(directory) != extra_mount() {
            if mount_for_child(directory).is_none() { return -95; }
            if self.temporary_directory_index(directory).is_none()
                && self.package_directory(directory).is_none() { return -2; }
        }
        self.create_anonymous(flags, self.creation_mode(mode), None)
    }

    pub(crate) fn create_memfd(&mut self, name: &[u8], flags: u64) -> i64 {
        // Sealing and huge pages require semantics ordinary tmpfs cannot supply.
        if flags & !1 != 0 || name.len() > 249 || name.contains(&0) { return -22; }
        let open = if flags == 1 { 2 | 0x80000 } else { 2 };
        self.create_anonymous(open, 0o777, Some(name))
    }

    fn create_anonymous(&mut self, flags: u64, mode: u32, label: Option<&[u8]>) -> i64 {
        let Some(fd) = self.available_fd(0, false) else { return -24; };
        let Some(description) = self.free_description() else { return -24; };
        let Some(index) = self.reserve_inode() else { return -28; };
        let Some(file) = self.temporary.get_mut(index) else { return -28; };
        *file = tmpfs_file_storage::TemporaryFile::empty();
        file.mode = mode;
        if let Some(Err(e)) = label.map(|name| file.label_memfd(name)) { return e; }
        self.install(fd, OpenDescription {
            flock: 0, description, node: FileNode::Temporary(index), pos: 0,
            status_flags: OpenDescription::status_flags(flags) | if label.is_some() { 0 } else { UNNAMED_FILE_BIT as u32 },
        }, flags);
        fd as i64
    }

    pub(crate) fn create_temp(&mut self, dir: u64, path: &[u8], flags: u64, mode: u32) -> Option<i64> {
        if TEMP_FILES == 0 || dir as u32 != AT_FDCWD { return None; }
        // Legacy x86-64 open/openat ignores these unassigned bits. They
        // confer no access rights and must not survive in F_GETFL.
        let flags = flags & !0x28;
        if flags & UNNAMED_FILE_BIT != 0 { return Some(self.open_unnamed(path, flags, mode)); }
        let key = self.writable_file_key(path)?;
        let name = key.strip_prefix(b"/tmp/").or_else(|| key.strip_prefix(b"/run/")).unwrap_or(&key[1..]);
        if name.split(|&b| b == b'/').any(|part| matches!(part, b"" | b"." | b"..")) { return None; }
        const O_CREAT: u64 = 0x40;
        const O_EXCL: u64 = 0x80;
        const O_TRUNC: u64 = 0x200;
        const O_NOCTTY: u64 = 0x100; // A regular file cannot become a controlling terminal.
        const O_NONBLOCK: u64 = 0x800; // Retained by F_GETFL. Memory-backed file I/O is always ready.
        let existing = self.temporary_index(key);
        if existing.is_some_and(|i| self.temporary[i].symlink) { return Some(-40); }
        if flags & O_CREAT == 0 && existing.is_none() { return None; }
        let replace = self.visible_file_index(key);
        if replace.is_some() {
            if flags & O_EXCL != 0 { return Some(-17); }
            if flags & O_TRUNC == 0 { return Some(-13); }
            if self.hidden == self.whiteouts.len() { return Some(-28); }
        }
        if mount_for_child(key).is_some() && !self.temporary_parent_exists(path) { return Some(-2); }
        if self.temporary_directory_index(key).is_some() { return Some(-17); }
        if existing.is_some() && flags & (O_CREAT | O_EXCL) == O_CREAT | O_EXCL { return Some(-17); }
        if flags & !(O_CREAT | O_EXCL | O_TRUNC | O_NOCTTY | O_NONBLOCK | 0x400 | 0x80000 | 0x20000 | 0x8000 | 3) != 0
            || flags & 3 == 3 || flags & O_TRUNC != 0 && flags & 3 == 0 { return Some(-22); }
        let Some(fd) = self.available_fd(0, false) else { return Some(-24) };
        let Some(description) = self.free_description() else { return Some(-24); };
        let index = if let Some(i) = existing {
            if flags & O_TRUNC != 0 {
                if let Err(e) = self.temporary[i].resize(&mut self.blocks, 0) { return Some(e); }
            }
            i
        } else {
            let Some(i) = self.reserve_inode() else { return Some(-28) };
            let mode = self.creation_mode(mode);
            if let Err(e) = self.temporary[i].create(&mut self.blocks, key, mode) { return Some(e); }
            // Commit the replacement only after allocation succeeds. Existing
            // descriptions retain their immutable package index.
            if let Some(index) = replace {
                self.whiteouts[self.hidden] = index;
                self.hidden += 1;
            }
            i
        };
        let pos = match self.open_fifo(index, flags) {
            Ok(pos) => pos,
            Err(errno) => return Some(errno),
        };
        self.install(fd, OpenDescription {
            flock: 0,
            description, node: FileNode::Temporary(index), pos, status_flags: OpenDescription::status_flags(flags),
        }, flags);
        Some(fd as i64)
    }

    // Resolve a redirected descriptor in its owner's table without switching
    // the current process or granting access to the open description.
    pub(crate) fn descriptor_path(&self, table: usize, fd: u64) -> Option<(&[u8], bool)> {
        let descriptor = self.handles.get(table)?.get(Self::index(fd))?.as_ref()?;
        let open = self.descriptions.get(usize::from(descriptor.description))?.as_ref()?;
        match open.node {
            FileNode::Temporary(i) => self.temporary.get(i)?.proc_link(),
            FileNode::Null => Some((b"/dev/null", false)),
            FileNode::PackageDirectory(..) | FileNode::RuntimeDirectory(_)
                | FileNode::Tmpfs(_) | FileNode::Root | FileNode::Proc | FileNode::ProcessDirectory(_) | FileNode::ProcFds
                | FileNode::ProcessStat(..)
                | FileNode::Urandom | FileNode::Passwd => None,
        }
    }

    pub(crate) fn program_path(&self, program: u32) -> Option<&'static [u8]> {
        Some(self.image.executables.get(program.checked_sub(1)? as usize)?.as_bytes())
    }

    // Store the resolved pid in the open description. A fork inheriting
    // /proc/self must still address the original process, not the caller.
    pub(crate) fn relative_directory<'a>(&'a self, fd: u64, scratch: &'a mut [u8; 26]) -> Option<&'a [u8]> {
        if let FileNode::ProcessDirectory(pid) = self.handle(fd).ok()?.node {
            let (prefix, rest) = scratch.split_at_mut(b"/proc/".len());
            prefix.copy_from_slice(b"/proc/");
            let mut digits = [0; 20];
            let name = decimal(usize::try_from(pid).ok()?, &mut digits);
            rest.get_mut(..name.len())?.copy_from_slice(name);
            return scratch.get(..b"/proc/".len().checked_add(name.len())?);
        }
        self.directory_name(fd)
    }

    pub(crate) fn directory_name(&self, fd: u64) -> Option<&[u8]> {
        let h = self.handle(fd).ok()?;
        if h.node == FileNode::Root { return Some(b"/"); }
        if let FileNode::Tmpfs(root) = h.node { return Some(root.path()); }
        if h.node == FileNode::Proc { return Some(b"/proc"); }
        if h.node == FileNode::ProcFds { return Some(b"/proc/self/fd"); }
        if let FileNode::PackageDirectory(i, len) = h.node {
            return self.image.entry(i)?.0.as_bytes().get(..len);
        }
        let FileNode::RuntimeDirectory(i) = h.node else { return None; };
        let d = self.temporary_directories.get(i)?;
        (d.length != 0).then_some(&d.name[..d.length])
    }

    pub(crate) fn open(&mut self, dir: u64, path: &[u8], flags: u64) -> i64 {
        if dir as u32 != AT_FDCWD {
            return -2;
        }
        let mut scratch = [0; 256];
        let normalized = self.package_path(path, &mut scratch).unwrap_or(path);
        let runtime_dir = self.temporary_directory_index(directory_key(normalized)).map(FileNode::RuntimeDirectory);
        let Some(node) = runtime_dir.or_else(|| FileNode::lookup(path)).or_else(|| self.package_directory(normalized)) else {
            return -2;
        };
        self.open_node(node, flags)
    }
    pub(crate) fn open_process_directory(&mut self, pid: u32, flags: u64) -> i64 {
        self.open_node(FileNode::ProcessDirectory(pid), flags)
    }

    pub(crate) fn open_process_stat(&mut self, pid: u32, parent: u32, flags: u64) -> i64 {
        self.open_node(FileNode::ProcessStat(pid, parent), flags)
    }
    fn open_node(&mut self, node: FileNode, flags: u64) -> i64 {
        // These virtual files cannot become a controlling terminal, so O_NOCTTY is a no-op.
        const O_NOCTTY: u64 = 0x100;
        let writable = if node == FileNode::Null {
            3 | 0x40 | 0x200 | 0x400 // O_APPEND has no offset effect on /dev/null.
        } else if matches!(node, FileNode::ProcessDirectory(_)) {
            u64::from(O_PATH) | 0x20000
        } else if matches!(node, FileNode::RuntimeDirectory(_)) {
            0x20000 // O_NOFOLLOW on a directory we created.
        } else {
            0
        };
        if flags & !(writable | O_NOCTTY | 0x800 | 0x8000 | 0x10000 | 0x80000) != 0 {
            return -30;
        }
        if flags & 0x10000 != 0 && node.mode() & 0o170000 != 0o040000 {
            return -20;
        }
        let Some(fd) = self.available_fd(0, matches!(node, FileNode::RuntimeDirectory(_))) else { return -24; };
        let Some(description) = self.free_description() else { return -24; };
        self.install(fd, OpenDescription {
            flock: 0,
            description, node,
            status_flags: OpenDescription::status_flags(flags),
            pos: 0,
        }, flags);
        fd as i64
    }
    pub(crate) fn hold_file(&mut self, fd: u64) -> Option<u16> {
        let id = self.descriptor(fd)?.description;
        let count = &mut self.references[usize::from(id)];
        *count = count.checked_add(1)?;
        Some(id)
    }
    pub(crate) fn install_file(&mut self, id: u16, cloexec: bool) -> Option<u64> {
        let fd = self.available_fd(FILE_FD, false)?;
        self.handles[self.process][Self::index(fd)] = Some(DescriptorEntry { description: id, cloexec });
        // Transfer the queued reference to the receiver.
        Some(fd)
    }
    pub(crate) fn drop_file(&mut self, id: u16) {
        self.release_reference(id);
    }

    pub(crate) fn redirect_low(&mut self, source: u64, destination: u64, cloexec: bool) -> Option<i64> {
        if destination >= FILE_FD { return None; }
        let mut open = self.descriptor(source)?;
        if source != destination {
            self.close(destination);
            open.cloexec = cloexec;
            self.references[usize::from(open.description)] += 1;
            self.handles[self.process][Self::index(destination)] = Some(open);
        }
        Some(destination as i64)
    }
    pub(crate) fn close(&mut self, fd: u64) -> i64 {
        let Some(entry) = self.handles[self.process].get_mut(Self::index(fd)).and_then(Option::take) else {
            return -9;
        };
        let index = usize::from(entry.description);
        let Some(handle) = self.descriptions[index] else { return -9; };
        self.release_reference(entry.description);
        self.locks.release(self.process, Some(handle.node.inode()));
        0
    }
    fn descriptor(&self, fd: u64) -> Option<DescriptorEntry<u16>> {
        self.handles[self.process].get(Self::index(fd)).copied().flatten()
    }
    fn handle(&self, fd: u64) -> Result<&OpenDescription, i64> {
        let entry = self.descriptor(fd).ok_or(-9)?;
        self.descriptions[usize::from(entry.description)].as_ref().ok_or(-9)
    }
    // Linux flock locks belong to the open file description, including
    // references inherited across fork. Independent opens can conflict.
    pub(crate) fn flock(&mut self, fd: u64, operation: u64) -> (i64, bool) {
        let handle = match self.handle(fd) { Ok(h) => *h, Err(e) => return (e, false) };
        if !matches!(handle.node, FileNode::Temporary(_)) { return (-95, false); }
        let requested = match operation & !4 { 1 => 1, 2 => 2, 8 => 0, _ => return (-22, false) };
        if requested == handle.flock { return (0, false); }
        let conflict = requested != 0 && self.descriptions.iter().flatten().any(|h|
            h.node == handle.node && h.description != handle.description && h.flock != 0 &&
            (requested == 2 || h.flock == 2));
        // Converting a lock drops the old mode before acquiring the new one.
        if let Some(h) = &mut self.descriptions[usize::from(handle.description)] {
            h.flock = if conflict { 0 } else { requested };
        }
        (if conflict { -11 } else { 0 }, handle.flock != 0)
    }
    pub(crate) fn status_flags(&self, fd: u64) -> Option<u32> {
        Some(self.handle(fd).ok()?.status_flags)
    }
    pub(crate) fn cloexec(&mut self, fd: u64) -> Option<&mut bool> {
        Some(&mut self.handles[self.process].get_mut(Self::index(fd))?.as_mut()?.cloexec)
    }
    pub(crate) fn read(&mut self, fd: u64, out: &mut [u8]) -> Result<usize, i64> {
        let h = *self.handle(fd)?;
        if let Some((_, inode, pipe)) = self.fifo_handle(fd) {
            if h.status_flags & 3 == 1 { return Err(-9); }
            let writes = self.fifo_peers(inode)[1];
            return self.pipes[pipe].read(out, writes);
        }
        if h.node == FileNode::Urandom {
            let mut done = 0;
            for chunk in out.chunks_mut(8) {
                let Some(word) = random_word() else {
                    return if done == 0 { Err(-11) } else { Ok(done) };
                };
                chunk.copy_from_slice(&word[..chunk.len()]);
                done += chunk.len();
            }
            return Ok(done);
        }
        let n = self.pread(fd, h.pos as u64, out)?;
        self.position(h.description, h.pos + n);
        Ok(n)
    }
    pub(crate) fn write(&mut self, fd: u64, bytes: &[u8]) -> Result<usize, i64> {
        let h = *self.handle(fd)?;
        if !h.writable() {
            return Err(-9);
        }
        if let Some((_, inode, pipe)) = self.fifo_handle(fd) {
            let reads = self.fifo_peers(inode)[0];
            return self.pipes[pipe].write(bytes, reads);
        }
        if let FileNode::Temporary(i) = h.node {
            let pos = if h.status_flags & 0x400 != 0 { self.temporary[i].len() } else { h.pos };
            self.temporary[i].write(&mut self.blocks, pos, bytes)?;
            self.position(h.description, pos + bytes.len());
            return Ok(bytes.len());
        }
        if h.node == FileNode::Null {
            return Ok(bytes.len());
        }
        Err(-9)
    }
    pub(crate) fn regular_tmpfs_handle(&self, fd: u64) -> bool {
        self.handle(fd).is_ok_and(|h|
            matches!(h.node, FileNode::Temporary(i) if self.temporary[i].fifo.is_none()))
    }
    pub(crate) fn pread(&mut self, fd: u64, offset: u64, out: &mut [u8]) -> Result<usize, i64> {
        if self.fifo_handle(fd).is_some() { return Err(-29); }
        let handle = self.handle(fd)?;
        if handle.status_flags & 3 == 1 || handle.status_flags & O_PATH != 0 { return Err(-9); }
        let node = handle.node;
        if offset > i64::MAX as u64 {
            return Err(-22);
        }
        if let FileNode::Temporary(i) = node { return Ok(self.temporary[i].read(&self.blocks, offset as usize, out)); }
        let mut status = [0; PROCESS_STAT_BYTES];
        let bytes = if let FileNode::ProcessStat(pid, parent) = node {
            process_stat(pid, parent, &mut status)
        } else {
            node.contents().ok_or(-21)?
        };
        let rest = bytes.get(offset as usize..).unwrap_or_default();
        let n = out.len().min(rest.len());
        out[..n].copy_from_slice(&rest[..n]);
        Ok(n)
    }
    pub(crate) fn pwrite(&mut self, fd: u64, offset: u64, data: &[u8]) -> Result<usize, i64> {
        let h = self.handle(fd)?;
        if let FileNode::Temporary(index) = h.node {
            if !h.writable() { return Err(-9); }
            if offset > i64::MAX as u64 { return Err(-22); }
            self.temporary[index].write(&mut self.blocks, offset as usize, data)?;
            return Ok(data.len());
        }
        Err(-9)
    }
    pub(crate) fn unix_socket_mode(&self, path: &[u8]) -> Result<u32, i64> {
        let name = path.rsplit(|&b| b == b'/').next().ok_or(-2i64)?;
        if matches!(name, b"" | b"." | b"..") { return Err(-22); }
        if mount_for_child(path).is_some() && !self.temporary_parent_exists(path) { return Err(-2); }
        let path = self.writable_file_key(path).ok_or(-2i64)?;
        if self.visible_file_index(path).is_some() { return Err(-98); }
        if FileNode::lookup(path).is_some() || self.temporary_index(path).is_some()
            || self.temporary_directory_index(path).is_some() { return Err(-98); }
        Ok(self.creation_mode(0o777))
    }
    pub(crate) fn fchmod(&mut self, fd: u64, mode: u32) -> i64 {
        match self.handle(fd).map(|h| h.node) {
            Ok(FileNode::Temporary(i)) => { self.temporary[i].mode = mode & 0o777; 0 }
            Ok(_) => -30,
            Err(e) => e,
        }
    }
    // A directory created by the sole unprivileged guest identity can retain
    // its owner/group. An ownership transfer requires privileges.
    fn retain_owner(uid: u32, gid: u32) -> i64 {
        if [uid, gid].into_iter().all(|id| matches!(id, TEMP_OWNER | u32::MAX)) { 0 } else { -1 }
    }
    pub(crate) fn fchown(&mut self, fd: u64, uid: u32, gid: u32) -> i64 {
        match self.handle(fd).map(|h| h.node) {
            Ok(FileNode::Temporary(_) | FileNode::RuntimeDirectory(_)) => Self::retain_owner(uid, gid),
            Ok(_) => -30,
            Err(errno) => errno,
        }
    }
    pub(crate) fn chown_path(&self, path: &[u8], uid: u32, gid: u32) -> i64 {
        let path = directory_key(path);
        if self.temporary_directory_index(path).is_none()
            && self.writable_file_key(path).and_then(|key| self.temporary_index(key)).is_none()
        {
            return if mount_for_child(path).is_some() { -2 } else { -30 };
        }
        Self::retain_owner(uid, gid)
    }
    pub(crate) fn chmod_path(&mut self, path: &[u8], mode: u32) -> Option<i64> {
        if let Some(index) = self.temporary_directory_index(directory_key(path)) {
            self.temporary_directories[index].mode = mode & 0o777;
        } else {
            let index = self.temporary_index(self.writable_file_key(path)?)?;
            // The service has already followed links unless AT_SYMLINK_NOFOLLOW was set.
            if self.temporary[index].symlink { return Some(-95); }
            self.temporary[index].mode = mode & 0o777;
        }
        Some(0)
    }
    pub(crate) fn mkdir(&mut self, path: &[u8], mode: u32) -> i64 {
        let path = directory_key(path);
        if FileNode::lookup(path).is_some() || self.visible_child(path).is_some() { return -17; }
        if Some(path) == extra_mount() || self.visible_file_index(path).is_some()
            || self.image_link(path).is_some() { return -17; }
        let name = match mount_for_child(path) {
            Some(root) if self.temporary_parent_exists(path) => &path[root.len()+1..],
            Some(_) => return -2,
            None if self.writable_file_key(path) == Some(path) => &path[1..],
            None => return -30,
        };
        if name.is_empty() || matches!(name, b"." | b"..") { return -17; }
        if name.split(|&b| b == b'/').any(|part| matches!(part, b"" | b"." | b".."))
        { return -2; }
        if self.temporary_index(path).is_some() || self.temporary_directory_index(path).is_some() {
            return -17;
        }
        let Some(directory_index) = self.temporary_directories.iter().enumerate().position(|(i, d)| d.length == 0
            && !self.descriptions.iter().flatten().any(|h| h.node == FileNode::RuntimeDirectory(i))) else { return -28; };
        let mode = self.creation_mode(mode);
        let d = &mut self.temporary_directories[directory_index];
        let Some(dst) = d.name.get_mut(..path.len()) else { return -36; };
        dst.copy_from_slice(path);
        d.length = path.len();
        d.mode = mode;
        d.modified = [0; 2];
        0
    }
    fn image_link(&self, path: &[u8]) -> Option<(u64, &'static [u8])> {
        if TmpfsRoot::covers_image(path) { return None; }
        let links = self.image.links;
        let i = links.binary_search_by(|(name, _)| name.cmp(&path)).ok()?;
        if self.temporary_index(path).is_some() || self.temporary_directory_index(path).is_some()
            || self.image.search_file(path).is_ok_and(|n| self.whiteouts[..self.hidden].contains(&n)) {
            return None;
        }
        Some(((1 << 63) | i as u64, links[i].1))
    }

    // Expand one image component at a time so ".." following a directory
    // link applies to its target. Writable mounts have their own walker.
    pub(crate) fn resolve_image_links<'a>(
        &self, path: &'a [u8], follow_final: bool, out: &'a mut [u8; 256],
    ) -> Result<(&'a [u8], usize), i64> {
        if self.image.links.is_empty() || !path.starts_with(b"/") { return Ok((path, 0)); }
        if path.len() > out.len() { return Err(36); }
        let mut len = path.len();
        out[..len].copy_from_slice(path);
        let mut scratch = [0; 256];
        'expand: for depth in 0..=MAX_SYMLINKS {
            for end in 1..=len {
                if end == len && !follow_final { break; }
                if end < len && out[end] != b'/' { continue; }
                let Some(prefix) = self.package_path(&out[..end], &mut scratch) else { continue; };
                if mount_for_child(prefix).is_some() { break; }
                let Some((_, target)) = self.image_link(prefix) else { continue; };
                if depth == MAX_SYMLINKS { return Err(40); }
                if target.is_empty() { return Err(2); }
                let parent = if target.starts_with(b"/") { 0 } else {
                    prefix.iter().rposition(|&c| c == b'/').ok_or(2)? + 1
                };
                let next = parent + target.len();
                if next + (len - end) > out.len() { return Err(36); }
                // prefix can borrow out or the normalized scratch buffer.
                let normalized = parent != 0 && prefix[..parent] != out[..parent];
                out.copy_within(end..len, next);
                if normalized { out[..parent].copy_from_slice(&scratch[..parent]); }
                out[parent..next].copy_from_slice(target);
                len = next + (len - end);
                continue 'expand;
            }
            // Relative link targets can introduce '..' even when the caller's
            // path was canonical. Use the same key for lookups and new files.
            // Leave mounted paths to the mount's own directory walker.
            if depth != 0 && mount_for_child(&out[..len]).is_none() {
                if let Some(key) = self.package_path(&out[..len], &mut scratch) {
                    if key.len() != len {
                        len = key.len();
                        out[..len].copy_from_slice(&scratch[..len]);
                    }
                }
            }
            return Ok((&out[..len], depth));
        }
        Err(40)
    }

    pub(crate) fn follow_link<'a>(
        &mut self, path: &'a [u8], opening: bool, flags: u64, out: &'a mut [u8; 256], depth: usize,
    ) -> Result<&'a [u8], i64> {
        let root = mount_for_child(path);
        let mut target = [0; 256];
        let mut used = 0;
        for hop in depth..=MAX_SYMLINKS {
            let current = if hop == depth { path } else { out.get(..used).ok_or(36)? };
            let image = self.image_link(current).is_some();
            let link = if image { None } else { self.writable_link_target(current, &mut target) };
            if image || link.is_some() {
                if opening && flags & 0xc0 == 0xc0 { return Err(17); }
                if opening && flags & 0x20000 != 0 { return Err(40); }
            }
            let Some(n) = link else { break; };
            if hop == MAX_SYMLINKS { return Err(40); }
            let prefix = if target.starts_with(b"/") { 0 } else {
                current.iter().rposition(|&b| b == b'/').ok_or(2)? + 1
            };
            let len = prefix + n;
            if hop == depth {
                out.get_mut(..prefix).ok_or(36)?.copy_from_slice(path.get(..prefix).ok_or(36)?);
            }
            let key = out.get_mut(..len).ok_or(36)?;
            key.get_mut(prefix..).ok_or(36)?.copy_from_slice(target.get(..n).ok_or(36)?);
            if mount_for_child(key) != root || (root.is_none() && self.writable_file_key(key).is_none())
                || key.split(|&b| b == b'/').any(|p| p == b"..") {
                return Err(2);
            }
            used = len;
        }
        if used == 0 { Ok(path) } else { out.get(..used).ok_or(36) }
    }

    pub(crate) fn link_target(&mut self, path: &[u8], out: &mut [u8]) -> Option<usize> {
        let mut scratch = [0; 256];
        if let Some((_, target)) = self.package_path(path, &mut scratch).and_then(|p| self.image_link(p)) {
            let n = out.len().min(target.len());
            out[..n].copy_from_slice(&target[..n]);
            return Some(n);
        }
        self.writable_link_target(path, out)
    }

    fn writable_link_target(&mut self, path: &[u8], out: &mut [u8]) -> Option<usize> {
        let i = self.temporary_index(self.writable_file_key(path)?)?;
        let file = self.temporary.get_mut(i)?;
        file.symlink.then(|| file.read(&self.blocks, 0, out))
    }

    pub(crate) fn readlink(&self, path: &[u8]) -> i64 {
        // Once link lookup misses, only existing nodes return EINVAL.
        if self.temporary_index(path).is_some() || self.temporary_directory_index(path).is_some()
            || FileNode::lookup(path).is_some()
            || self.package_open(u64::from(AT_FDCWD), path, 0).is_some()
            || self.package_directory(path).is_some() {
            -22
        } else {
            -2
        }
    }
    pub(crate) fn record_lock(&mut self, fd: u64, query: bool, lock: &mut [u8; 32]) -> i64 {
        let Ok(h) = self.handle(fd).copied() else { return -9 };
        if !self.regular_tmpfs_handle(fd) { return -22; }
        if !query && lock[..2] == 1i16.to_ne_bytes() && !h.writable() { return -9; }
        self.locks.apply(h.node.inode(), self.process, query, lock)
    }
    pub(crate) fn sync(&mut self, fd: u64) -> i64 {
        match self.handle(fd).map(|h| h.node) {
            Ok(FileNode::Root | FileNode::Tmpfs(_) | FileNode::RuntimeDirectory(_)) => 0,
            // Regular tmpfs writes have already reached the mount's backing memory.
            Ok(FileNode::Temporary(i)) if self.temporary[i].fifo.is_none() => 0,
            Ok(_) => -22,
            Err(e) => e,
        }
    }
    #[cfg(any(test, linux_diagnostic))]
    pub(crate) fn locked_overwrite(&mut self, fd: u64, offset: u64, data: &[u8]) -> bool {
        let Ok(handle) = self.handle(fd) else { return false };
        if !self.locks.has_write_lock(self.process, handle.node.inode()) { return false; }
        let FileNode::Temporary(index) = handle.node else { return false };
        let Some(file) = self.temporary.get_mut(index) else { return false };
        let Ok(start) = usize::try_from(offset) else { return false };
        let mut old = [0; 512];
        let mut changed = false;
        let mut pos = start;
        for part in data.chunks(old.len()) {
            let Some(buf) = old.get_mut(..part.len()) else { return false };
            if file.read(&self.blocks, pos, buf) != part.len() { return false; }
            changed |= buf != part;
            let Some(next) = pos.checked_add(part.len()) else { return false };
            pos = next;
        }
        changed
    }
    // Redirected stdio has its own descriptor flags in the service.
    pub(crate) fn close_on_exec(&mut self) {
        self.close_descriptors(DescriptorClose::OnExec);
    }
    pub(crate) fn drop_process_files(&mut self) {
        self.clear_handles(self.process);
        self.release_process_locks(self.process);
    }
    pub(crate) fn reset_process(&mut self, process: usize) -> Option<()> {
        self.select_process(process)?;
        self.drop_process_files();
        self.masks[process] = 0o022;
        self.directories[process] = WorkingDirectory::Image(self.image.cwd);
        Some(())
    }
    fn release_process_locks(&mut self, process: usize) {
        self.locks.release(process, None);
    }
    pub(crate) fn allocate(&mut self, fd: u64, offset: i64, length: i64, mode: tmpfs_file_storage::AllocationMode) -> i64 {
        if offset < 0 || length <= 0 { return -22; }
        let h = match self.handle(fd) { Ok(h) => h, Err(e) => return e };
        if !h.writable() { return -9; }
        let FileNode::Temporary(i) = h.node else { return -95; };
        if self.temporary[i].fifo.is_some() { return -29; }
        self.temporary[i].allocate(&mut self.blocks, offset as usize, length as usize, mode).err().unwrap_or(0)
    }
    pub(crate) fn next_request(&mut self, wall_ms: u64, acknowledged: impl Fn(usize) -> bool) {
        self.blocks.release_replies(acknowledged);
        self.blocks.sample_clock(wall_ms);
    }
    pub(crate) fn map_file(&mut self, endpoint_index: usize, fd: u64, len: usize, prot: u64, pinned: impl Fn(usize) -> bool) -> i64 {
        let handle = match self.handle(fd) { Ok(h) => *h, Err(e) => return e };
        let FileNode::Temporary(index) = handle.node else { return -19 };
        let snapshot = prot == PRIVATE_SNAPSHOT;
        let access = handle.status_flags & 3;
        if !matches!((access, prot), (0 | 2, 1 | PRIVATE_SNAPSHOT) | (2, 3)) {
            return -13;
        }
        let map = |storage: &mut Self| {
            let file = storage.temporary.get_mut(index).ok_or(-9i64)?;
            if snapshot {
                file.snapshot(&mut storage.blocks, endpoint_index, len, &pinned)
            } else {
                file.map(&mut storage.blocks, endpoint_index, len, &pinned)
            }
        };
        let result = match map(self) {
            Err(-12) => {
                let Some(files) = self.temporary.get_mut(..self.inode_high_water) else { return -12; };
                if self.blocks.reclaim_window(files, len, &pinned).is_none() { return -12; }
                map(self)
            }
            result => result,
        };
        result.map_or_else(|e| e, |i| i64::try_from(i).unwrap_or(-12))
    }
    pub(crate) fn truncate(&mut self, fd: u64, len: u64) -> i64 {
        let h = match self.handle(fd) { Ok(h) => h, Err(e) => return e };
        if let FileNode::Temporary(index) = h.node {
            if !h.writable() { return -9; }
            if self.temporary[index].fifo.is_some() || (len as i64) < 0 { return -22; }
            return self.temporary[index].resize(&mut self.blocks, len as usize).err().unwrap_or(0);
        }
        -22
    }
    pub(crate) fn duplicate(&mut self, fd: u64, minimum: u64, cloexec: bool) -> i64 {
        let Some(mut open) = self.descriptor(fd) else { return -9; };
        if minimum >= HIGH_FILE_FDS.end { return -22; }
        let Some(dest) = self.available_fd(minimum, HIGH_FILE_FDS.contains(&fd)) else { return -24; };
        open.cloexec = cloexec;
        self.references[usize::from(open.description)] += 1;
        self.handles[self.process][Self::index(dest)] = Some(open);
        dest as i64
    }

    pub(crate) fn remove_directory(&mut self, path: &[u8], events: &impl SocketPaths) -> i64 {
        let path = directory_key(path);
        if TmpfsRoot::lookup(path).is_some() || Some(path) == extra_mount() { return -16; }
        let Some(index) = self.temporary_directory_index(path) else {
            if mount_for_child(path).is_none() { return -30; }
            return if self.temporary_index(path).is_some() { -20 } else { -2 };
        };
        let below = |path: &[u8], parent: &[u8]| path.strip_prefix(parent).is_some_and(|rest| rest.starts_with(b"/"));
        if self.temporary_directories.iter().any(|d| below(&d.name[..d.length], path))
            || self.temporary.iter().any(|f| below(f.name(), path))
            || events.named_paths().any(|(_, child_table)| below(child_table, path))
            || self.visible_child(path).is_some() { return -39; }
        // Unlink the name even when another process still holds the cwd.
        // Reusing either the name or the slot must never reattach that process.
        for cwd in &mut self.directories {
            if *cwd == WorkingDirectory::Temporary(index) {
                let d = &self.temporary_directories[index];
                *cwd = WorkingDirectory::Detached { name: d.name, length: d.length };
            }
        }
        self.temporary_directories[index].length = 0;
        0
    }

    pub(crate) fn rename(&mut self, packet: &[u8], events: &impl SocketPaths) -> i64 {
        self.two_paths(packet, events, None)
    }

    pub(crate) fn symlink(&mut self, dir: u64, packet: &[u8], events: &impl SocketPaths) -> i64 {
        self.two_paths(packet, events, Some(dir))
    }

    fn two_paths(&mut self, packet: &[u8], events: &impl SocketPaths, link_dir: Option<u64>) -> i64 {
        let Some(paths) = packet.strip_suffix(&[0]) else { return -22 };
        let Some(split) = paths.iter().position(|&b| b == 0) else { return -22 };
        let cwd = match link_dir {
            Some(fd) if fd as u32 != AT_FDCWD && !paths[split+1..].starts_with(b"/") => {
                match self.directory_from_fd(fd) {
                    Ok(dir) => self.directory_path(dir),
                    Err(e) => return e,
                }
            }
            _ => self.directory(),
        };
        fn resolve<'a>(cwd: &[u8], path: &'a [u8], scratch: &'a mut [u8; 256]) -> Result<&'a [u8], i64> {
            if path.is_empty() || path.contains(&0) { return Err(-2); }
            if path.starts_with(b"/") { return Ok(path); }
            if cwd.is_empty() { return Err(-2); }
            let path = strip_current_directory(path);
            let prefix = cwd.strip_suffix(b"/").unwrap_or(cwd);
            let len = prefix.len() + 1 + path.len();
            let out = scratch.get_mut(..len).ok_or(-36)?;
            out[..prefix.len()].copy_from_slice(prefix);
            out[prefix.len()] = b'/';
            out[prefix.len()+1..].copy_from_slice(path);
            Ok(out)
        }
        let mut source_buf = [0; 256];
        let mut dest_buf = [0; 256];
        let dest = match resolve(cwd, &paths[split+1..], &mut dest_buf) { Ok(p) => p, Err(e) => return e };
        let mount = mount_for_child(dest);
        let name = &dest[mount.map_or(1, |root| root.len() + 1)..];
        if name.split(|&b| b == b'/').any(|p| matches!(p, b"" | b"." | b"..")) { return -22; }
        if mount.is_some() {
            if !self.temporary_parent_exists(dest) { return -2; }
        } else if self.writable_file_key(dest) != Some(dest) {
            return -30;
        }
        if self.temporary_directory_index(dest).is_some() || self.package_directory(dest).is_some() { return -21; }
        let image = self.visible_file_index(dest);
        if image.is_some() && (mount.is_some() || link_dir.is_some())
            || events.named_paths().any(|(_, p)| p == dest) { return -30; }
        let replaced = self.temporary_index(dest);
        if link_dir.is_some() {
            let target = &paths[..split];
            if target.is_empty() { return -2; }
            if target.len() > 256 { return -36; }
            if replaced.is_some() { return -17; }
            let Some(i) = self.reserve_inode() else { return -28; };
            let file = &mut self.temporary[i];
            if let Err(e) = file.create(&mut self.blocks, dest, 0o777) { return e; }
            if let Err(e) = file.write(&mut self.blocks, 0, target) {
                file.unlink();
                file.clear_contents(&mut self.blocks);
                return e;
            }
            file.symlink = true;
            return 0;
        }
        let source = match resolve(cwd, &paths[..split], &mut source_buf) { Ok(p) => p, Err(e) => return e };
        if self.temporary_directory_index(source).is_some() {
            return self.rename_tree(source, dest, events);
        }
        let Some(index) = self.temporary_index(source) else { return -2 };
        if mount_for_child(source) != mount { return -18; }
        if replaced == Some(index) { return 0; }
        // Reserve the whiteout before publishing. An open image handle still
        // refers to its original bytes, even after the new name is removed.
        if image.is_some() && self.hidden == self.whiteouts.len() { return -28; }
        if let Err(e) = self.temporary[index].rename(dest) { return e; }
        if let Some(entry) = image {
            self.whiteouts[self.hidden] = entry;
            self.hidden += 1;
        }
        if let Some(i) = replaced {
            self.temporary[i].unlink();
            self.reclaim_inode(i);
        }
        0
    }
    fn visible_child(&self, directory: &[u8]) -> Option<usize> {
        if TmpfsRoot::covers_image(directory) { return None; }
        self.image.first_child(directory)
    }

    fn visible_file_index(&self, path: &[u8]) -> Option<usize> {
        self.search_visible_file(path).ok()
    }

    fn search_visible_file(&self, path: &[u8]) -> Result<usize, usize> {
        let i = self.image.search_file(path)?;
        // Runtime devices cover image placeholders for both open and stat.
        if TmpfsRoot::covers_image(path) || matches!(FileNode::lookup(path), Some(FileNode::Null | FileNode::Urandom))
            || self.whiteouts[..self.hidden].contains(&i)
        {
            return Err(i);
        }
        Ok(i)
    }

    pub(crate) fn unlink(&mut self, path: &[u8]) -> i64 {
        if let Some(i) = self.writable_file_key(path).and_then(|key| self.temporary_index(key)) {
            self.temporary[i].unlink();
            self.reclaim_inode(i);
            return 0;
        }
        if mount_for_child(path).is_some() {
            if let Some(index) = self.visible_file_index(path) {
                let Some(whiteout) = self.whiteouts.get_mut(self.hidden) else { return -28 };
                *whiteout = index;
                self.hidden += 1;
                return 0;
            }
        }
        if FileNode::lookup(path).is_some() { -30 } else { -2 }
    }
    pub(crate) fn update_file_time(&mut self, fd: u64, path: Option<&[u8]>, times: &[u8]) -> i64 {
        let node = if let Some(path) = path {
            if let Some(i) = self.temporary_directory_index(directory_key(path)) {
                FileNode::RuntimeDirectory(i)
            } else if let Some(i) = self.writable_file_key(path).and_then(|key| self.temporary_index(key)) {
                FileNode::Temporary(i)
            } else { return -2; }
        } else {
            let Ok(handle) = self.handle(fd) else { return -9 };
            handle.node
        };
        match node {
            FileNode::Temporary(i) => Self::set_modified(&mut self.temporary[i].modified, times),
            FileNode::RuntimeDirectory(i) => Self::set_modified(&mut self.temporary_directories[i].modified, times),
            FileNode::PackageDirectory(..) | FileNode::Tmpfs(_) | FileNode::Root
                | FileNode::Proc | FileNode::ProcessDirectory(_) | FileNode::ProcFds | FileNode::ProcessStat(..)
                | FileNode::Null
                | FileNode::Urandom | FileNode::Passwd => -95,
        }
    }

    pub(crate) fn set_modified(modified: &mut [i64; 2], times: &[u8]) -> i64 {
        let Ok(times) = <&[u8; 32]>::try_from(times) else { return -22 };
        let seconds = i64::from_ne_bytes(times[16..24].try_into().unwrap());
        let nanos = i64::from_ne_bytes(times[24..32].try_into().unwrap());
        if !(0..1_000_000_000).contains(&nanos) { return -22; }
        *modified = [seconds, nanos];
        0
    }

    pub(crate) fn seek(&mut self, fd: u64, offset: i64, whence: u64) -> i64 {
        let h = match self.handle(fd) { Ok(h) => *h, Err(e) => return e };
        if self.fifo_handle(fd).is_some() { return -29; }
        // rewinddir resets the position shared by every duplicate.
        if whence == 0 && offset == 0 && matches!(h.node, FileNode::Tmpfs(_) | FileNode::RuntimeDirectory(_) | FileNode::PackageDirectory(..)) {
            self.position(h.description, 0);
            return 0;
        }
        let length = match h.node {
            FileNode::Temporary(i) => self.temporary[i].len(),
            FileNode::ProcessStat(pid, parent) => process_stat(pid, parent, &mut [0; PROCESS_STAT_BYTES]).len(),
            other @ (FileNode::PackageDirectory(..) | FileNode::RuntimeDirectory(_)
                | FileNode::Tmpfs(_) | FileNode::Root | FileNode::Proc | FileNode::ProcessDirectory(_) | FileNode::ProcFds
                | FileNode::Null
                | FileNode::Urandom | FileNode::Passwd) => match other.contents() { Some(bytes) => bytes.len(), None => return -22 },
        };
        let base = match whence {
            0 => 0,
            1 => h.pos,
            2 => length,
            _ => return -22,
        };
        let Some(pos) = (base as i64).checked_add(offset).filter(|p| *p >= 0) else {
            return -22;
        };
        self.position(h.description, pos as usize);
        pos
    }
    pub(crate) fn entries(&mut self, fd: u64, out: &mut [u8]) -> Result<usize, i64> {
        self.directory_entries(fd, out, core::iter::empty(), core::iter::empty(), &[])
    }
    pub(crate) fn directory_entries<'a>(&mut self, fd: u64, out: &mut [u8], sockets: impl Iterator<Item=(usize, &'a [u8])>,
        descriptors: impl Iterator<Item=(u64, bool)>, pids: &[u32]) -> Result<usize, i64> {
        let h = *self.handle(fd)?;
        if h.status_flags & O_PATH != 0 { return Err(-9); }
        let mut output = DirectoryOutput { bytes: out, used: 0, pos: h.pos };
        let node = h.node;
        match node {
            FileNode::ProcessDirectory(pid) => {
                let entries = [(b".".as_slice(), node), (b"..", FileNode::Proc),
                    (b"stat", FileNode::ProcessStat(pid, 0))];
                for (i, (name, entry)) in entries.into_iter().enumerate().skip(output.pos) {
                    let kind = if entry.mode() & 0o040000 != 0 { 4 } else { 8 };
                    if !output.push(i.saturating_add(1), name, entry.inode(), kind)? { break; }
                }
            }
            FileNode::Proc | FileNode::ProcFds => {
                if self.list_process_entries(node, descriptors, pids, &mut output)? && node == FileNode::Proc {
                    self.list_image_entries(node, 2 + pids.len(), &mut output)?;
                }
            }
            FileNode::Tmpfs(_) | FileNode::RuntimeDirectory(_) => {
                self.list_writable_entries(node, sockets, &mut output)?;
            }
            node @ (FileNode::PackageDirectory(..) | FileNode::Temporary(_)
                | FileNode::Root | FileNode::ProcessStat(..)
                | FileNode::Null | FileNode::Urandom
                | FileNode::Passwd) => self.list_image_entries(node, 0, &mut output)?,
        }
        self.position(h.description, output.pos);
        Ok(output.used)
    }

    // Only /proc continues into the image after the live entries fit.
    fn list_process_entries(&self, node: FileNode, descriptors: impl Iterator<Item=(u64, bool)>,
        pids: &[u32], output: &mut DirectoryOutput<'_>) -> Result<bool, i64> {
        let proc = node == FileNode::Proc;
        // Use the descriptor number as the cursor so closing a lower fd
        // between calls cannot cause a later entry to be skipped.
        let live = descriptors.take(if proc { 0 } else { usize::MAX }).filter_map(|(fd, external)| {
            (external || self.descriptor_flag(fd).is_some()).then_some((fd as usize + 2, fd as usize))
        });
        // Table slots give stable offsets even when a child exits between reads.
        let processes = pids.iter().enumerate().filter_map(|(i, &pid)|
            (proc && pid != 0 && !pids[..i].contains(&pid)).then_some((i + 2, pid as usize)));
        for (entry_index, value) in [(0, 0), (1, 0)].into_iter().chain(live).chain(processes) {
            if entry_index < output.pos { continue; }
            let mut digits = [0; 20];
            let (name, inode, kind) = match entry_index {
                0 => (b".".as_slice(), node.inode(), 4),
                1 => (b"..".as_slice(), if proc { FileNode::Root } else { FileNode::Proc }.inode(), 4),
                _ => {
                    let name = decimal(value, &mut digits);
                    if proc { (name, process_directory_inode(value as u64), 4) }
                    else { (name, 0x10000 + value as u64, 10) }
                }
            };
            if !output.push(entry_index + 1, name, inode, kind)? { return Ok(false); }
        }
        Ok(true)
    }

    fn list_writable_entries<'a>(&self, node: FileNode, sockets: impl Iterator<Item=(usize, &'a [u8])>,
        output: &mut DirectoryOutput<'_>) -> Result<(), i64> {
        let (parent, parent_node) = match node {
            FileNode::Tmpfs(root) => {
                let parent = match root {
                    TmpfsRoot::Temporary => FileNode::Root,
                    TmpfsRoot::SharedMemory => self.package_directory(b"/dev").unwrap_or(FileNode::Root),
                };
                (root.path(), parent)
            }
            FileNode::RuntimeDirectory(index) => {
                let d = &self.temporary_directories[index];
                if d.length == 0 { return Ok(()); }
                let parent = &d.name[..d.length];
                let end = parent.iter().rposition(|&b| b == b'/').unwrap_or(0);
                let ancestor = &parent[..end];
                let parent_node = self.temporary_directory_index(ancestor)
                    .map(FileNode::RuntimeDirectory).or_else(|| FileNode::lookup(ancestor))
                    .or_else(|| self.package_directory(ancestor)).unwrap_or(FileNode::Root);
                (parent, parent_node)
            }
            FileNode::PackageDirectory(..) | FileNode::Temporary(_) | FileNode::Root
                | FileNode::Proc | FileNode::ProcessDirectory(_) | FileNode::ProcFds | FileNode::ProcessStat(..)
                | FileNode::Null
                | FileNode::Urandom | FileNode::Passwd => return Err(-95),
        };
        let dirs = self.temporary_directories.iter().enumerate().map(|(i, d)|
            (2 + i, &d.name[..d.length], FileNode::RuntimeDirectory(i).inode(), 4));
        let files = self.temporary.iter().enumerate().map(|(i, f)|
            (2 + TEMP_DIRS + i, f.name(), FileNode::Temporary(i).inode(), f.directory_type()));
        let sockets = sockets.map(|(i, name)|
            (2 + TEMP_DIRS + TEMP_FILES + i, name, socket_inode(i), 12));
        let dots = [(0, b".".as_slice(), node.inode(), 4), (1, b"..".as_slice(), parent_node.inode(), 4)];
        for (entry_index, name, inode, kind) in dots.into_iter().chain(dirs.chain(files).chain(sockets).filter_map(|(entry_index, path, ino, kind)| {
            let name = path.strip_prefix(parent)?.strip_prefix(b"/")?;
            (!name.is_empty() && !name.contains(&b'/')).then_some((entry_index, name, ino, kind))
        })) {
            if entry_index < output.pos { continue; }
            if !output.push(entry_index + 1, name, inode, kind)? { break; }
        }
        Ok(())
    }

    fn builtin_entries(node: FileNode, directory: Option<&[u8]>) -> Result<&'static [(FileNode, &'static [u8])], i64> {
        let children: &[(FileNode, &[u8])] = match node {
            FileNode::Root => &[(FileNode::Root, b"."), (FileNode::Root, b"..")],
            FileNode::PackageDirectory(..) if TEMP_FILES != 0 && directory == Some(b"/dev") =>
                &[(FileNode::Tmpfs(TmpfsRoot::SharedMemory), b"shm")],
            FileNode::PackageDirectory(..) | FileNode::Proc | FileNode::ProcessDirectory(_) | FileNode::ProcFds => &[],
            FileNode::Tmpfs(_) | FileNode::RuntimeDirectory(_) => return Err(-95),
            FileNode::Temporary(_) | FileNode::Null | FileNode::Urandom
            | FileNode::Passwd
            | FileNode::ProcessStat(..) => return Err(-20),
        };
        Ok(children)
    }

    fn directory_links<'a>(&'a self, directory: Option<&'a [u8]>, base: usize, pos: usize)
        -> impl Iterator<Item = (usize, &'static [u8], u64, u8)> + 'a
    {
        self.image.links.iter().enumerate().skip(pos.saturating_sub(base))
            .filter_map(move |(i, &(path, _))| {
                let name = path.strip_prefix(directory?)?.strip_prefix(b"/")?;
                if name.contains(&b'/') { return None; }
                let (inode, _) = self.image_link(path)?;
                Some((base + i + 1, name, inode, 10))
            })
    }

    fn list_image_entries(&self, node: FileNode, prefix: usize, output: &mut DirectoryOutput<'_>) -> Result<(), i64> {
        let directory: Option<&[u8]> = match node {
            FileNode::PackageDirectory(i, len) => Some(&self.image.entry(i).ok_or(-2)?.0.as_bytes()[..len]),
            FileNode::Proc => Some(b"/proc"), FileNode::Root => Some(b""),
            FileNode::RuntimeDirectory(_) | FileNode::Temporary(_) | FileNode::Tmpfs(_)
                | FileNode::ProcessDirectory(_) | FileNode::ProcFds | FileNode::ProcessStat(..)
                | FileNode::Null | FileNode::Urandom
                | FileNode::Passwd => None,
        };
        let children = Self::builtin_entries(node, directory)?;
        // After built-ins and dot entries, d_off indexes the sorted image.
        // Resume at the next raw entry even when a directory spans many files.
        let base = children.len() + prefix + if matches!(node, FileNode::PackageDirectory(..)) { 2 } else { 0 };
        let first = match node {
            FileNode::PackageDirectory(i, _) => i,
            FileNode::RuntimeDirectory(_) | FileNode::Temporary(_) | FileNode::Tmpfs(_)
                | FileNode::Root | FileNode::Proc | FileNode::ProcessDirectory(_) | FileNode::ProcFds
                | FileNode::ProcessStat(..)
                | FileNode::Null | FileNode::Urandom | FileNode::Passwd => directory.and_then(|path| self.visible_child(path)).unwrap_or(self.image.file_count() + self.image.empty_dirs.len()),
        };
        let start = first.max(output.pos.saturating_sub(base));
        let mut next = start;
        let packaged = core::iter::from_fn(|| {
            let i = next;
            let (path, file) = self.image.entry(i)?;
            let parent = directory?;
            let rest = path.as_bytes().strip_prefix(parent)?.strip_prefix(b"/")?;
            let name = rest.iter().position(|&b| b == b'/').map(|end| &rest[..end]);
            next = match name {
                Some(dir) => self.image.after_subtree(i + 1, &path.as_bytes()[..parent.len() + dir.len() + 2]),
                None => i + 1,
            };
            Some((i, next, rest, file, name))
        }).filter_map(|(i, next, rest, file_index, subdir)| {
            if rest.is_empty() { return None; }
            let (name, inode, kind) = if let Some(name) = subdir {
                (name, FileNode::PackageDirectory(i, directory?.len() + 1 + name.len()).inode(), 4)
            } else if self.whiteouts[..self.hidden].contains(&file_index) {
                // A recreated name keeps its directory position but has a new inode.
                let index = self.temporary_index(self.image.file(file_index)?.0.as_bytes())?;
                let file = &self.temporary[index];
                (rest, FileNode::Temporary(index).inode(), file.directory_type())
            } else { (rest, file_index as u64 + 1, 8) };
            if children.iter().any(|(_, n)| *n == name) { return None; }
            // Resolved aliases are listed once, alongside dangling links.
            if !self.image.links.is_empty() {
                let full = self.image.entry(i)?.0.as_bytes();
                if self.image_link(&full[..directory?.len() + 1 + name.len()]).is_some() {
                    return None;
                }
            }
            Some((base + next, name, inode, kind))
        });
        let dots = directory.into_iter().filter(|_| matches!(node, FileNode::PackageDirectory(..)))
            .flat_map(|path| {
                let parent = path.iter().rposition(|&b| b == b'/').and_then(|end| self.package_directory(&path[..end])).unwrap_or(FileNode::Root);
                [(b".".as_slice(), node.inode(), 4), (b"..".as_slice(), parent.inode(), 4)]
            });
        let entries = children.iter().map(|&(node, name)| (name, node.inode(),
            if node.mode() & 0o170000 == 0o040000 { 4 } else { 8 }));
        let fixed = dots.chain(entries).enumerate().skip(output.pos)
            .map(|(i, (name, inode, kind))| (i + 1, name, inode, kind));
        let link_base = base + self.image.file_count() + self.image.empty_dirs.len();
        let links = self.directory_links(directory, link_base, output.pos);
        for (next, name, inode, kind) in fixed.chain(packaged).chain(links) {
            if !output.push(next, name, inode, kind)? { return Ok(()); }
        }
        let special_base = link_base + self.image.links.len();
        for (i, entry) in self.image.special.iter().enumerate().skip(output.pos.saturating_sub(special_base)) {
            let Some(name) = directory.and_then(|parent| entry.path.strip_prefix(parent))
                .and_then(|rest| rest.strip_prefix(b"/")) else { continue; };
            if name.contains(&b'/') || children.iter().any(|(_, n)| *n == name)
                || self.temporary_index(entry.path).is_some() { continue; }
            if !output.push(special_base + i + 1, name, entry.inode, (entry.mode >> 12) as u8)? {
                return Ok(());
            }
        }
        let private_base = special_base + self.image.special.len();
        let private = self.temporary.iter().enumerate().skip(output.pos.saturating_sub(private_base))
            .filter_map(|(i, file)| {
                let path = file.name();
                let name = path.strip_prefix(directory?)?.strip_prefix(b"/")?;
                // Replaced entries already have a cookie in the image list.
                if name.is_empty() || name.contains(&b'/') || self.image.search_file(path).is_ok() {
                    return None;
                }
                Some((private_base + i + 1, name, FileNode::Temporary(i).inode(), file.directory_type()))
            });
        let dir_base = private_base + self.temporary.len();
        let dirs = self.temporary_directories.iter().enumerate().skip(output.pos.saturating_sub(dir_base))
            .filter_map(|(i, dir)| {
                let path = &dir.name[..dir.length];
                let name = path.strip_prefix(directory?)?.strip_prefix(b"/")?;
                if name.is_empty() || name.contains(&b'/') || Some(path) == extra_mount() { return None; }
                Some((dir_base + i + 1, name, FileNode::RuntimeDirectory(i).inode(), 4))
            });
        for (next, name, inode, kind) in private.chain(dirs) {
            if !output.push(next, name, inode, kind)? { break; }
        }
        Ok(())
    }

    fn package_directory(&self, path: &[u8]) -> Option<FileNode> {
        let directory = path.strip_suffix(b"/").unwrap_or(path);
        if directory.is_empty() { return None; }
        self.visible_child(directory).map(|i| FileNode::PackageDirectory(i, directory.len()))
    }

    // ELF libraries frequently use $ORIGIN/../lib. Walk only the immutable
    // package namespace; an absent component or regular file cannot be traversed.
    fn image_directory_exists(&self, path: &[u8]) -> bool {
        if TmpfsRoot::covers_image(path) { return TmpfsRoot::lookup(path).is_some(); }
        if self.image.first_child(path).is_some() { return true; }
        // A directory may contain only links, with no indexed payloads.
        let links = self.image.links;
        let i = links.partition_point(|(name, _)| {
            name.strip_prefix(path).map_or(*name < path, |rest| rest < b"/".as_slice())
        });
        links.get(i).is_some_and(|(name, _)| {
            name.strip_prefix(path).is_some_and(|rest| rest.starts_with(b"/"))
        })
    }

    fn package_path<'a>(&self, path: &'a [u8], scratch: &'a mut [u8; 256]) -> Option<&'a [u8]> {
        if !path.starts_with(b"/") || path.len() >= scratch.len() { return None; }
        if !path.windows(2).any(|w| matches!(w, b"/." | b"//")) { return Some(path); }
        let mut end = 0;
        for component in path.split(|&c| c == b'/').filter(|part| !part.is_empty()) {
            match component {
                b"." | b".." => {
                    if end != 0 && !self.image_directory_exists(&scratch[..end]) { return None; }
                    if component == b".." {
                        end = scratch[..end].iter().rposition(|&c| c == b'/').unwrap_or(0);
                    }
                }
                _ => {
                    scratch[end] = b'/';
                    end += 1;
                    scratch[end..end + component.len()].copy_from_slice(component);
                    end += component.len();
                }
            }
        }
        if end == 0 || path.ends_with(b"/") {
            scratch[end] = b'/';
            end += 1;
        }
        Some(&scratch[..end])
    }

    pub(crate) fn script_header(&mut self, path: &[u8], out: &mut [u8]) -> Result<usize, i64> {
        let i = self.temporary_index(path).ok_or(-2)?;
        let file = &mut self.temporary[i];
        if file.fifo.is_some() || file.symlink || file.mode & 0o111 == 0 { return Err(-13); }
        Ok(file.read(&self.blocks, 0, out))
    }

    #[cfg(test)]
    pub(crate) fn access(&self, dir: u64, path: &[u8], mode: u64) -> i64 {
        if mode & !7 != 0 { return -22; }
        let mut record = [0; 144];
        let result = self.stat(dir, path, 0, &mut record);
        Self::access_result(mode, result, &record)
    }

    pub(crate) fn access_result(mode: u64, result: i64, record: &[u8]) -> i64 {
        // Single identity. Only executable discovery needs mode bits.
        // Actual opens still enforce read-only images and mount boundaries.
        const X_OK: u64 = 1;
        if result != 0 || mode & X_OK == 0 { return result; }
        let bits = u32::from_ne_bytes(record[24..28].try_into().unwrap());
        if bits & 0o111 != 0 { 0 } else { -13 }
    }

    fn directory_stat(&self, i: usize, out: &mut [u8]) -> i64 {
        let dir = &self.temporary_directories[i];
        Self::modified_stat(out, FileNode::RuntimeDirectory(i).inode(), 0o040000 | dir.mode, 0, dir.modified)
    }

    pub(crate) fn modified_stat(out: &mut [u8], inode: u64, mode: u32, len: u64, modified: [i64; 2]) -> i64 {
        let result = Self::owned_stat(out, inode, mode, len);
        out[88..96].copy_from_slice(&modified[0].to_ne_bytes());
        out[96..104].copy_from_slice(&modified[1].to_ne_bytes());
        result
    }

    pub(crate) fn stat(&self, dir: u64, path: &[u8], flags: u64, out: &mut [u8]) -> i64 {
        let mut scratch = [0; 256];
        if let Some(path) = (dir as u32 == AT_FDCWD && matches!(flags, 0 | 0x100))
            .then(|| self.package_path(path, &mut scratch)).flatten() {
            if let Some(index) = self.temporary_directory_index(directory_key(path)) {
                return self.directory_stat(index, out);
            }
            if let Some((inode, target)) = self.image_link(path).filter(|_| flags == 0x100) {
                return Self::write_stat(out, 0, inode, 0o120777, target.len() as u64);
            }
            if let Ok(i) = self.image.special.binary_search_by_key(&path, |entry| entry.path) {
                if !TmpfsRoot::covers_image(path) && FileNode::lookup(path).is_none() && self.temporary_index(path).is_none() {
                    let entry = self.image.special[i];
                    let result = Self::write_stat(out, 2, entry.inode, entry.mode, 0);
                    out[40..48].copy_from_slice(&entry.device.to_ne_bytes());
                    return result;
                }
            }
            let start = match self.search_visible_file(path) {
                Ok(i) => return self.package_stat(i as u64, out),
                Err(i) => i,
            };
            let directory = path.strip_suffix(b"/").unwrap_or(path);
            if !directory.is_empty() && !TmpfsRoot::covers_image(directory) && FileNode::lookup(path).is_none() {
                if let Some(i) = self.image.first_child_from(directory, start) {
                    let node = FileNode::PackageDirectory(i, directory.len());
                    return Self::write_stat(out, 4, node.inode(), 0o40555, 0);
                }
            }
        }
        let (inode, mode, len) = if dir < 3 && self.handles[self.process][Self::index(dir)].is_none() && path.is_empty() && flags == AT_EMPTY_PATH {
            (4 + dir, 0o10600, 0)
        } else {
            let node = if path.is_empty() && flags == AT_EMPTY_PATH {
                let Ok(h) = self.handle(dir) else {
                    return -9;
                };
                h.node
            } else if dir as u32 == AT_FDCWD && matches!(flags, 0 | 0x100) {
                let Some(n) = self.writable_file_key(path).and_then(|key| self.temporary_index(key)).map(FileNode::Temporary).or_else(|| FileNode::lookup(path)) else {
                    return -2;
                };
                n
            } else {
                return -2;
            };
            if let FileNode::RuntimeDirectory(i) = node {
                return self.directory_stat(i, out);
            }
            if let FileNode::ProcessDirectory(_) = node {
                return Self::write_stat(out, 5, node.inode(), node.mode(), 0);
            }
            if let FileNode::PackageDirectory(..) = node {
                return Self::write_stat(out, 4, node.inode(), node.mode(), 0);
            }
            if let FileNode::Temporary(i) = node {
                let file = &self.temporary[i];
                let kind = if file.symlink { 0o120000 } else if file.fifo.is_some() { 0o010000 } else { 0o100000 };
                let result = Self::modified_stat(out, node.inode(), kind | file.mode, file.len() as u64, file.modified);
                if file.name().is_empty() { out[16..24].fill(0); }
                return result;
            }
            (
                node.inode(),
                node.mode(),
                node.contents().map_or(0, |v| v.len() as u64),
            )
        };
        Self::write_stat(out, 0, inode, mode, len)
    }

    pub(crate) fn package_open(&self, dir: u64, path: &[u8], flags: u64) -> Option<Result<u64, i64>> {
        if dir as u32 != AT_FDCWD { return None; }
        let mut scratch = [0; 256];
        let path = self.package_path(path, &mut scratch)?;
        if flags & 0x20000 != 0 && self.image_link(path).is_some() { return Some(Err(-40)); }
        let index = self.visible_file_index(path)?;
        // O_CREAT | O_TRUNC needs no copy of the old contents.
        if flags & 0x240 == 0x240 && self.writable_file_key(path).is_some() {
            if flags & 0x80 != 0 { return Some(Err(-17)); }
            return None;
        }
        const READ_ONLY_FLAGS: u64 = 0x80000 | 0x20000 | 0x8000 | 0x800; // CLOEXEC | NOFOLLOW | LARGEFILE | NONBLOCK
        Some(if flags & !READ_ONLY_FLAGS == 0 { Ok(index as u64) } else { Err(-13) })
    }

    pub(crate) fn package_seek_position(&self, index: usize, pos: u32, offset: i64, whence: u64) -> Result<u32, i64> {
        let base = match whence {
            0 => 0,
            1 => i64::from(pos),
            2 => i64::try_from(self.image.file(index).ok_or(-9)?.1).map_err(|_| -75)?,
            _ => return Err(-22),
        };
        let next = base.checked_add(offset).ok_or(-75)?;
        if next < 0 { return Err(-22); }
        u32::try_from(next).map_err(|_| -75)
    }

    pub(crate) fn pipe_stat(inode: u64, out: &mut [u8]) -> i64 {
        Self::write_stat(out, 3, inode, 0o010600, 0)
    }

    pub(crate) fn process_stat_metadata(pid: u32, parent: u32, out: &mut [u8]) -> i64 {
        let node = FileNode::ProcessStat(pid, parent);
        Self::write_stat(out, 0, node.inode(), node.mode(), 0)
    }

    pub(crate) fn process_maps_stat(out: &mut [u8]) -> i64 { Self::write_stat(out, 5, 1, 0o100444, 0) }

    pub(crate) fn package_stat(&self, index: u64, out: &mut [u8]) -> i64 {
        let Some((path, len)) = self.image.file(index as usize) else { return -9; };
        let executable = path.as_bytes() == package::EXECUTABLE_PATH
            || self.image.executables.contains(&path)
            || !crate::shared_memory_mappings::guest_memory_layout::LAUNCH.has_fork_pool() && crate::shared_memory_mappings::guest_memory_layout::FORK_VM_COUNT != 0
                && package::FORK_PROGRAMS.iter().any(|&(name, _)| name == path);
        Self::write_stat(out, 2, index + 1, if executable { 0o100555 } else { 0o100444 }, len)
    }

    pub(crate) fn owned_stat(out: &mut [u8], inode: u64, mode: u32, len: u64) -> i64 {
        let result = Self::write_stat(out, 0, inode, mode, len);
        out[28..32].copy_from_slice(&TEMP_OWNER.to_ne_bytes());
        out[32..36].copy_from_slice(&TEMP_OWNER.to_ne_bytes());
        result
    }

    pub(crate) fn write_stat(out: &mut [u8], device: u64, inode: u64, mode: u32, len: u64) -> i64 {
        out.fill(0);
        out[..8].copy_from_slice(&device.to_ne_bytes());
        out[8..16].copy_from_slice(&inode.to_ne_bytes());
        out[16..24].copy_from_slice(&1u64.to_ne_bytes());
        out[24..28].copy_from_slice(&mode.to_ne_bytes());
        out[48..56].copy_from_slice(&len.to_ne_bytes());
        out[56..64].copy_from_slice(&4096u64.to_ne_bytes());
        0
    }
}

pub(crate) fn statx(stat: &[u8; STAT_BYTES]) -> [u8; STATX_BYTES] {
    const MOUNT_ROOT: u64 = 0x2000;
    let inode = u64::from_le_bytes(stat[8..16].try_into().unwrap());
    let directory = stat[25] & 0xf0 == 0x40;
    // The configured tmpfs root owns the first runtime directory entry.
    let root = directory && ([FileNode::Root, FileNode::Tmpfs(TmpfsRoot::Temporary), FileNode::Tmpfs(TmpfsRoot::SharedMemory), FileNode::Proc]
        .iter().any(|node| inode == node.inode())
        || extra_mount().is_some() && inode == FileNode::RuntimeDirectory(0).inode());
    let mut out = [0; STATX_BYTES];
    out[56..64].copy_from_slice(&MOUNT_ROOT.to_le_bytes());
    if root { out[8..16].copy_from_slice(&MOUNT_ROOT.to_le_bytes()); }
    out[..4].copy_from_slice(&0x31fu32.to_le_bytes());
    for (dst, src, n) in [(4, 56, 4), (16, 16, 4), (20, 28, 8), (28, 24, 2), (32, 8, 8), (40, 48, 8)] {
        out[dst..dst+n].copy_from_slice(&stat[src..src+n]);
    }
    for (dst, src) in [(128, 40), (136, 0)] {
        let dev = u64::from_le_bytes(stat[src..src+8].try_into().unwrap());
        let major = (dev >> 8 & 0xfff) | (dev >> 32 & 0xfffff000);
        let minor = (dev & 255) | (dev >> 12 & 0xffffff00);
        out[dst..dst+8].copy_from_slice(&(major | minor << 32).to_le_bytes());
    }
    out
}

#[cfg(test)]
mod open_files_tests;
