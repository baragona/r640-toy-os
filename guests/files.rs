#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-2.0-only
// Each open has a cursor and lock shared by its duplicates and inherited handles.
#[path = "ram_file.rs"]
mod ram_file;
#[path = "temporary_file.rs"]
pub(crate) mod temporary_file;
#[path = "named_pipe.rs"]
mod named_pipe;
#[path = "directory_rename.rs"]
mod directory_rename;
const UNNAMED_FILE_BIT: u64 = 0o20000000;
const O_TMPFILE: u64 = UNNAMED_FILE_BIT | 0o200000; // Linux also requires O_DIRECTORY.
const NAMED_PIPES: usize = if crate::link::channel::WORKER_VMS == 0 { 0 } else { 2 };
// Inode metadata lives on the service stack. A mounted database used 188
// named files and four anonymous ones before most application tables existed.
// A small writable directory can use a smaller metadata budget without
// changing the byte quota or reserving database-sized tables on the stack.
const MOUNTED_FILES: usize = crate::link::channel::budget(option_env!("CONTAINER_TMPFS_SLOTS"), 192, 256);
const _: () = assert!(MOUNTED_FILES >= 32);
const IMAGE_TEMP_FILES: usize = if option_env!("CONTAINER_TMPFS_PATH").is_some() {
    if crate::link::channel::LARGE_KERNEL_STACK { 2 * MOUNTED_FILES } else { MOUNTED_FILES }
} else if crate::link::channel::CORE_THREADS > 1 {
    // Two overlapping Passenger worker handshakes, each with 72 temporary files.
    144
} else if crate::link::channel::PREFORK || crate::link::channel::CONTAINER_PROCESS { 24 }
else { 0 };
// File-operation tests need temporary files even for a read-only guest.
// Keep the image quotas unchanged for ELF layout and mapping checks.
const TEMP_FILES: usize = if cfg!(test) && IMAGE_TEMP_FILES == 0 { 24 } else { IMAGE_TEMP_FILES };
#[allow(dead_code)]
pub(crate) mod package { include!(env!("WORKLOAD_FILES")); }
// The builder passes a mount only to its owning service kernel.
fn extra_mount() -> Option<&'static [u8]> {
    option_env!("CONTAINER_TMPFS_PATH").map(str::as_bytes).filter(|p| !p.is_empty())
}
fn runtime_directory() -> Option<&'static [u8]> {
    option_env!("CONTAINER_RUNTIME_DIR").map(str::as_bytes).filter(|path| !path.is_empty())
}
fn directory_key(mut path: &[u8]) -> &[u8] {
    while path.len() > 1 && path.ends_with(b"/") { path = &path[..path.len() - 1]; }
    path
}
fn mount_for_child(path: &[u8]) -> Option<&'static [u8]> {
    [Some(b"/tmp".as_slice()), extra_mount(), runtime_directory()].into_iter().flatten()
        .find(|root| path.strip_prefix(*root).is_some_and(|tail| tail.starts_with(b"/")))
}
// A mounted tree can shard its files across many small cache directories.
const TEMP_DIRS: usize = if option_env!("CONTAINER_TMPFS_PATH").is_some() {
    let slots = crate::link::channel::budget(option_env!("CONTAINER_TMPFS_DIRS"), MOUNTED_FILES / 2, 512);
    assert!(slots >= 16);
    slots
} else if TEMP_FILES == 0 { 4 } else if crate::link::channel::CORE_THREADS > 1 { 40 } else { 16 };
#[cfg(large_tmpfs)]
pub(crate) const TEMP_BLOCKS: usize = match usize::from_str_radix(env!("CONTAINER_TMPFS_MIB"), 10) {
    Ok(mib) => mib * 256,
    Err(_) => panic!("invalid tmpfs quota"),
};
#[cfg(not(large_tmpfs))]
pub(crate) const TEMP_BLOCKS: usize = if crate::link::channel::CORE_THREADS > 1 { 192 } else if IMAGE_TEMP_FILES == 0 { 0 } else { 64 };
const BACKING_BLOCKS: usize = if cfg!(test) && TEMP_BLOCKS == 0 { 64 } else { TEMP_BLOCKS };
const SQLITE_FILES: bool = matches!(env!("LINUX_EXECUTABLE").as_bytes(), b"sqlite3")
    || matches!(option_env!("LINUX_SQLITE_FILE"), Some(flag) if matches!(flag.as_bytes(), b"1"));
const RAM_FILE_CAPACITY: usize = if SQLITE_FILES { 64 * 1024 } else { 0 };
pub(crate) type DatabaseFile = ram_file::Storage<RAM_FILE_CAPACITY>;
// Hardware backing is in the owning kernel VM's private zero-filled ELF
// segments. Host fixtures own allocations with the same layout.
#[cfg(not(test))]
pub(crate) type FileBacking<T> = &'static T;
#[cfg(test)]
pub(crate) type FileBacking<T> = Box<T>;

struct WritableStorage {
    blocks: FileBacking<temporary_file::Storage<BACKING_BLOCKS>>,
    databases: FileBacking<[DatabaseFile; 2]>,
}
impl WritableStorage {
    fn new() -> Self {
        #[cfg(not(test))]
        { Self { blocks: crate::link::temporary_blocks(), databases: &crate::link::DB_FILES } }
        #[cfg(test)]
        { Self {
            blocks: Box::new(temporary_file::Storage::empty()),
            databases: Box::new([const { DatabaseFile::new() }; 2]),
        } }
    }
}
const HELLO: &[u8] = include_bytes!("../workloads/python/www/hello.txt");
// Independent 4-byte words make skipped, reordered or duplicated chunks detectable.
const TRANSFER: &[u8] = &{
    const SIZE: usize = if matches!(env!("LINUX_EXECUTABLE").as_bytes(), b"nginx") || matches!(env!("LINUX_MODE").as_bytes(), b"tls-server") { 128 * 1024 } else { 0 };
    let mut bytes = [0; SIZE];
    let mut i = 0;
    while i < bytes.len() {
        let word = ((i / 4) as u32).wrapping_mul(0x9e3779b1).to_le_bytes();
        let mut j = 0;
        while j < 4 {
            bytes[i+j] = word[j];
            j += 1;
        }
        i += 4;
    }
    bytes
};
#[cfg(not(test))]
use crate::link::LIBRARY;
#[cfg(test)]
static LIBRARY: [u8; include_bytes!(env!("PYTHON_ZIP")).len()] =
    *include_bytes!(env!("PYTHON_ZIP"));
pub const FILE_FD: u64 = 16;
const AT_FDCWD: u32 = (-100i32) as u32;
const AT_EMPTY_PATH: u64 = 0x1000;
// The Linux shim reports this identity for both effective user and group.
const TEMP_OWNER: u32 = 65534;
#[derive(Clone, Copy, PartialEq)]
enum Node {
    PackageDirectory(usize, usize),
    RuntimeDirectory(usize),
    Temporary(usize),
    TmpDir,
    Root,
    Proc,
    ProcFds,
    ProcessStat(u32, u32),
    Database,
    Journal,
    ContentionScript,
    TlsIdentity,
    TlsCa,
    Null,
    Urandom,
    Www,
    Hello,
    Transfer,
    ProxyConfig,
    Library,
    Executable,
    NginxConfig,
    Pid,
    AuthDir,
    Authorized,
    Passwd,
    Shells,
    Host,
    TempHost,
    Lib,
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

// Only the first four fields are modeled. Two u32 IDs need at most 20 digits.
fn process_stat(pid: u32, parent: u32, out: &mut [u8; 32]) -> &[u8] {
    let mut used = 0;
    for part in [decimal(pid as usize, &mut [0; 20]), b" (app) R ", decimal(parent as usize, &mut [0; 20]), b"\n"] {
        out[used..used + part.len()].copy_from_slice(part);
        used += part.len();
    }
    &out[..used]
}

impl Node {
    fn lookup(path: &[u8]) -> Option<Self> {
        if path == b"/etc/passwd" { return Some(Self::Passwd); }
        if option_env!("LINUX_EXECUTABLE") == Some("dropbearmulti") {
            match path {
                b"/auth" => return Some(Self::AuthDir),
                b"/auth/authorized_keys" => return Some(Self::Authorized),
                b"/etc/shells" => return Some(Self::Shells),
                b"/usr/local/crosware/etc/dropbear/dropbear_ed25519_host_key" => {
                    return Some(Self::Host)
                }
                b"/usr/local/crosware/etc/dropbear/dropbear_ed25519_host_key.tmp1" => {
                    return Some(Self::TempHost)
                }
                _ => (),
            }
        }
        match path {
            b"/www/transfer.bin" if option_env!("LINUX_EXECUTABLE") == Some("nginx") => Some(Self::Transfer),
            b"/haproxy.cfg" if option_env!("LINUX_EXECUTABLE") == Some("haproxy") => Some(Self::ProxyConfig),
            b"/identity.pem" if option_env!("LINUX_MODE") == Some("tls-server") => Some(Self::TlsIdentity),
            b"/ca.pem" if option_env!("LINUX_EXECUTABLE") == Some("openssl") => Some(Self::TlsCa),
            b"transfer.bin" | b"/transfer.bin" if option_env!("LINUX_MODE") == Some("tls-server") => Some(Self::Transfer),
            b"/contend.sql" if option_env!("LINUX_MODE") == Some("sqlite-contention") => Some(Self::ContentionScript),
            b"/db" if SQLITE_FILES => Some(Self::Database),
            b"/db-journal" if SQLITE_FILES => Some(Self::Journal),
            b"/tmp" | b"/tmp/" if TEMP_FILES != 0 => Some(Self::TmpDir),
            b"/dev/urandom" => Some(Self::Urandom),
            b"/dev/null" => Some(Self::Null),
            b"/" => Some(Self::Root),
            b"/proc" | b"/proc/" => Some(Self::Proc),
            b"/proc/self/fd" | b"/proc/self/fd/" => Some(Self::ProcFds),
            b"/www" | b"/www/" => Some(Self::Www),
            b"/lib" | b"/lib/" if !LIBRARY.is_empty() => Some(Self::Lib),
            b"/lib/python312.zip" if !LIBRARY.is_empty() => Some(Self::Library),
            b"/node" if option_env!("LINUX_EXECUTABLE") == Some("node") => Some(Self::Executable),
            b"/nginx.conf" if option_env!("LINUX_EXECUTABLE") == Some("nginx") => {
                Some(Self::NginxConfig)
            }
            b"/nginx.pid" if option_env!("LINUX_EXECUTABLE") == Some("nginx") => Some(Self::Pid),
            b"/www/hello.txt" => Some(Self::Hello),
            _ => None,
        }
    }
    fn db_index(self) -> Option<usize> {
        match self { Self::Database => Some(0), Self::Journal => Some(1), _ => None }
    }
    fn inode(self) -> u64 {
        match self {
            Self::Temporary(i) => 32 + i as u64,
            Self::PackageDirectory(i, len) => ((i as u64 + 1) << 32) | len as u64,
            Self::RuntimeDirectory(i) => 0x400 + i as u64,
            Self::TmpDir => 31,
            Self::ContentionScript => 24,
            Self::TlsIdentity => 25,
            Self::TlsCa => 26,
            Self::Database => 22,
            Self::Journal => 23,
            Self::Executable => 10,
            Self::NginxConfig => 11,
            Self::Pid => 12,
            Self::AuthDir => 13,
            Self::Authorized => 14,
            Self::Passwd => 15,
            Self::Shells => 16,
            Self::Host => 17,
            Self::TempHost => 18,
            Self::Root => 1,
            Self::Proc => 28,
            Self::ProcFds => 29,
            Self::ProcessStat(pid, _) => (1 << 32) + u64::from(pid),
            Self::Null => 19,
            Self::Urandom => 27,
            Self::Www => 2,
            Self::Hello => 3,
            Self::Transfer => 20,
            Self::ProxyConfig => 21,
            Self::Library => 8,
            Self::Lib => 9,
        }
    }
    fn contents(self) -> Option<&'static [u8]> {
        match self {
            Self::TlsIdentity => Some(include_bytes!(env!("TLS_IDENTITY"))),
            Self::TlsCa => Some(include_bytes!(env!("TLS_CA"))),
            Self::ContentionScript => Some(include_bytes!("../workloads/server_binaries/contend.sql")),
            Self::Authorized => Some(include_bytes!(env!("AUTHORIZED_KEYS"))),
            Self::Shells => Some(b"/bin/bash\n"),
            Self::Passwd if option_env!("LINUX_EXECUTABLE") == Some("dropbearmulti") => Some(b"toy:x:65534:65534:Toy user:/auth:/bin/bash\n"),
            Self::Passwd => Some(b"toy:x:65534:65534:Toy user:/tmp:/bin/sh\n"),
            Self::Null => Some(b""),
            Self::Hello => Some(HELLO),
            Self::ProxyConfig => Some(include_bytes!("../workloads/server_binaries/haproxy.cfg")),
            Self::Transfer => Some(TRANSFER),
            Self::NginxConfig => Some(include_bytes!("../workloads/server_binaries/nginx.conf")),
            Self::Library => Some(&LIBRARY),
            _ => None,
        }
    }
    fn mode(self) -> u32 {
        if self == Self::TmpDir {
            0o41777
        } else if self == Self::Urandom {
            0o20444
        } else if self == Self::Null {
            0o20666
        } else if self.db_index().is_some() || matches!(self, Self::Pid | Self::Host | Self::TempHost) {
            0o100600
        } else if self == Self::Executable {
            0o100555
        } else if matches!(self, Self::ProcessStat(..)) || self.contents().is_some() {
            0o100444
        } else {
            0o40555
        }
    }
}

#[derive(Clone, Copy)]
struct Open {
    flock: u8,
    description: u16,
    node: Node,
    pos: usize,
    status_flags: u32,
}

impl Open {
    fn status_flags(flags: u64) -> u32 {
        // x86-64 open adds O_LARGEFILE. Creation and descriptor flags are separate.
        const RETAINED: u32 = 3 | 0x400 | 0x800 | 0x10000 | 0x20000; // access, NONBLOCK, DIRECTORY, NOFOLLOW
        (flags as u32 & RETAINED) | 0x8000
    }
    fn writable(self) -> bool { matches!(self.status_flags & 3, 1 | 2) }
}

// Store full paths up to the syscall copy limit. Smaller images keep their
// original per-entry allocations unless the workload requests longer paths.
const DIRECTORY_BYTES: usize = crate::link::channel::budget(
    option_env!("CONTAINER_TMPFS_PATH_BYTES"), 112, 256);
const _: () = assert!(DIRECTORY_BYTES >= 112);
const FILE_PATH_BYTES: usize = if DIRECTORY_BYTES > 192 { DIRECTORY_BYTES } else { 192 };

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

use crate::descriptors::{Close, DescriptorPool, Fork, Slot, Tables};
use crate::link::channel::PROCESS_TABLES;

// Record locks are per process. Size the bitmap to the descriptor tables
// instead of making a machine word the limit on concurrent children.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LockOwners([u8; PROCESS_TABLES.div_ceil(8)]);

impl LockOwners {
    const EMPTY: Self = Self([0; PROCESS_TABLES.div_ceil(8)]);

    fn set(&mut self, process: usize, held: bool) {
        let bit = 1 << (process % 8);
        let byte = &mut self.0[process / 8];
        if held { *byte |= bit; } else { *byte &= !bit; }
    }

    fn other(mut self, process: usize) -> Option<u32> {
        self.set(process, false);
        let i = self.0.iter().position(|&b| b != 0)?;
        Some(i as u32 * 8 + self.0[i].trailing_zeros())
    }
}
const WAL_LOCKS: usize = 9;
const OPEN_FILES: usize = if crate::link::channel::CORE_THREADS > 1 || option_env!("CONTAINER_TMPFS_PATH").is_some() { 8 } else { 4 };
const _: () = assert!(FILE_FD + OPEN_FILES as u64 <= crate::link::channel::PACKAGE_FD);
// Passenger keeps the spawn journey directories open across its worker handshake.
const HIGH_HANDLES: usize = if crate::link::channel::CORE_THREADS > 1 { 32 } else if option_env!("CONTAINER_TMPFS_PATH").is_some() { MOUNTED_FILES } else { 0 };
pub const HIGH_FILE_FDS: core::ops::Range<u64> = crate::events::SOCKET_END..crate::events::SOCKET_END + HIGH_HANDLES as u64;
const HANDLE_SLOTS: usize = OPEN_FILES + HIGH_HANDLES + FILE_FD as usize; // Low slots are explicit dup targets.
// The mounted service shares one pool across processes. More inodes do not
// require more simultaneous open descriptions.
const DESCRIPTIONS: usize = if option_env!("CONTAINER_TMPFS_PATH").is_some() {
    MOUNTED_FILES + TEMP_DIRS + OPEN_FILES * PROCESS_TABLES
} else { (OPEN_FILES + HIGH_HANDLES + 3) * PROCESS_TABLES };
const _: () = assert!(DESCRIPTIONS <= u16::MAX as usize);

// The part that spills out of .image_index competes with the service
// stack. Store cumulative UTF-8 ends and file sizes instead of fat pointers.
#[derive(Clone, Copy)]
pub struct IndexPart {
    paths: &'static str,
    records: &'static [(u32, u32)],
}

impl IndexPart {
    const EMPTY: Self = Self { paths: "", records: &[] };

    fn file(self, i: usize) -> Option<(&'static str, u64)> {
        let &(end, size) = self.records.get(i)?;
        let start = if i == 0 { 0 } else { self.records[i - 1].0 };
        Some((self.paths.get(start as usize..end as usize)?, u64::from(size)))
    }
}

#[cfg(any(test, kernel_index))]
#[repr(C)]
pub struct PackedIndex<const N: usize, const B: usize> {
    records: [crate::link::channel::IndexRecord; N],
    paths: [u8; B],
}

#[cfg(any(test, kernel_index))]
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
    pub executables: &'static [&'static str],
    pub files: &'static [(&'static str, u64)],
    pub packed: [IndexPart; 2],
    pub empty_dirs: &'static [(usize, &'static str)],
    pub cwd: &'static [u8],
}

impl ImageDirectory {
    fn file_count(self) -> usize { self.files.len() + self.packed[0].records.len() + self.packed[1].records.len() }

    fn file(self, index: usize) -> Option<(&'static str, u64)> {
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
    fn after_subtree(self, next: usize, prefix: &[u8]) -> usize {
        let child = |j| self.entry(j).is_some_and(|(p, _)| p.as_bytes().starts_with(prefix));
        if !child(next) { return next; }
        Self::partition(next + 1, self.file_count() + self.empty_dirs.len(), child)
    }

    // embed_workload_files.py sorts both lists by their UTF-8 paths.
    // A miss still locates the first possible descendant for stat.
    fn search_file(self, path: &[u8]) -> Result<usize, usize> {
        let index = Self::partition(0, self.file_count(), |i| self.file(i).is_some_and(|(name, _)| name.as_bytes() < path));
        if self.file(index).is_some_and(|(name, _)| name.as_bytes() == path) {
            Ok(index)
        } else {
            Err(index)
        }
    }

    fn first_child(self, directory: &[u8]) -> Option<usize> {
        self.first_child_from(directory, 0)
    }

    fn first_child_from(self, directory: &[u8], start: usize) -> Option<usize> {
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
    fn entry(self, index: usize) -> Option<(&'static str, usize)> {
        let before = self.empty_dirs.partition_point(|&(slot, _)| slot < index);
        if let Some(&(slot, path)) = self.empty_dirs.get(before) {
            if slot == index { return Some((path, 0)); }
        }
        let file = index.checked_sub(before)?;
        Some((self.file(file)?.0, file))
    }

    fn entries(self) -> impl Iterator<Item = (&'static str, usize)> {
        (0..self.file_count() + self.empty_dirs.len()).map_while(move |i| self.entry(i))
    }
}

pub fn strip_current_directory(mut path: &[u8]) -> &[u8] {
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

pub struct Files {
    packages: Option<crate::link::channel::PackageSlots<'static>>,
    image: ImageDirectory,
    // Unlink hides a lower-layer name for this mount's lifetime. Existing
    // descriptors still refer to the original, immutable image index.
    whiteouts: [usize; TEMP_FILES],
    hidden: usize,
    temporary_directories: [TemporaryDirectory; TEMP_DIRS],
    handles: Tables<u16, HANDLE_SLOTS>,
    descriptions: [Option<Open>; DESCRIPTIONS],
    references: [usize; DESCRIPTIONS],
    process: usize,
    pipes: [named_pipe::NamedPipe; NAMED_PIPES],
    temporary: [temporary_file::TemporaryFile; TEMP_FILES],
    blocks: temporary_file::Blocks<BACKING_BLOCKS>,
    // umask affects the mode returned by stat. It never authorizes file access.
    masks: [u32; PROCESS_TABLES],
    directories: [WorkingDirectory; PROCESS_TABLES],
    pid: [u8; 32],
    pid_len: usize,
    databases: FileBacking<[DatabaseFile; 2]>,
    db_lengths: [Option<usize>; 2],
    db_readers: [LockOwners; 512],
    db_writers: [LockOwners; 512],
    keys: [[u8; 256]; 2],
    key_lengths: [Option<usize>; 2],
}
#[cfg(not(test))]
fn random_word() -> Option<[u8; 8]> {
    let sample = core::arch::x86_64::__cpuid_count(crate::link::channel::RANDOM_WORD_LEAF, 0);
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

impl DescriptorPool for Files {
    fn descriptors(&self) -> impl Iterator<Item = u64> + 'static {
        (3..FILE_FD + OPEN_FILES as u64).chain(HIGH_FILE_FDS)
    }
    fn descriptor_flag(&self, fd: u64) -> Option<bool> {
        self.descriptor(fd).map(|slot| slot.cloexec)
    }
    fn release_descriptor(&mut self, fd: u64) { self.close(fd); }
}

impl Files {
    pub fn new() -> Self {
        Self::for_image(ImageDirectory {
            executables: package::EXECUTABLES,
            #[cfg(kernel_index)]
            files: &[],
            #[cfg(kernel_index)]
            packed: crate::link::INDEX,
            #[cfg(not(kernel_index))]
            packed: [IndexPart::EMPTY; 2],
            #[cfg(not(kernel_index))]
            files: package::PACKAGE_META,
            empty_dirs: package::EMPTY_DIRECTORIES, cwd: package::WORKING_DIRECTORY,
        }, WritableStorage::new())
    }

    pub fn with_packages(packages: crate::link::channel::PackageSlots<'static>) -> Self {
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
            handles: [[None; HANDLE_SLOTS]; PROCESS_TABLES],
            descriptions: [None; DESCRIPTIONS],
            references: [0; DESCRIPTIONS],
            process: 0,
            blocks: temporary_file::Blocks::new(storage.blocks),
            databases: storage.databases,
            pipes: [const { named_pipe::NamedPipe::new() }; NAMED_PIPES],
            temporary: [const { temporary_file::TemporaryFile::empty() }; TEMP_FILES],
            masks: [0o022; PROCESS_TABLES],
            directories: [WorkingDirectory::Image(image.cwd); PROCESS_TABLES],
            pid: [0; 32],
            pid_len: 0,
            db_lengths: [None; 2],
            db_readers: [LockOwners::EMPTY; 512],
            db_writers: [LockOwners::EMPTY; 512],
            keys: [[0; 256]; 2],
            key_lengths: [None; 2],
        }
    }
    pub fn inherit(&mut self, fork: Fork) {
        let child = fork.child();
        self.release_process_locks(child);
        self.clear_handles(child);
        fork.copy(&mut self.handles);
        for slot in self.handles[child].iter().flatten() {
            self.references[usize::from(slot.description)] += 1;
        }
        self.reclaim_unlinked();
        fork.copy(&mut self.masks);
        fork.copy(&mut self.directories);
    }
    pub fn select_process(&mut self, process: usize) -> Option<()> {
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

    pub fn cwd_link(&self, table: usize) -> Option<(&[u8], bool)> {
        match self.directories.get(table)? {
            WorkingDirectory::Detached { name, length } => Some((&name[..*length], true)),
            dir => Some((self.directory_path(*dir), false)),
        }
    }

    pub fn process_directory(&self, table: usize) -> Option<&[u8]> {
        let path = self.directory_path(*self.directories.get(table)?);
        (!path.is_empty()).then_some(path)
    }

    pub fn directory(&self) -> &[u8] {
        self.directory_path(self.directories[self.process])
    }

    // Only the configured mount itself and mkdir's mounted children can
    // occupy these slots. Image imports need no scan of the writable tree.
    fn temporary_directory_index(&self, path: &[u8]) -> Option<usize> {
        if Some(path) != extra_mount() { mount_for_child(path)?; }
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
        match Node::lookup(path) {
            Some(Node::Root) => Ok(b"/"),
            Some(Node::TmpDir) => Ok(b"/tmp"),
            Some(Node::Www) => Ok(b"/www"),
            Some(Node::AuthDir) => Ok(b"/auth"),
            Some(Node::Lib) => Ok(b"/lib"),
            Some(_) => Err(-20), // ENOTDIR
            None => {
                if let Some(i) = self.image.first_child(path) {
                    Ok(&self.image.entry(i).ok_or(-2)?.0.as_bytes()[..path.len()])
                } else if self.visible_file_index(path).is_some() {
                    Err(-20)
                } else { Err(-2) }
            }
        }
    }

    // Resolve components in order so missing/.. cannot bypass directory lookup.
    pub fn change_directory_fd(&mut self, fd: u64) -> i64 {
        let node = match self.handle(fd) { Ok(h) => h.node, Err(e) => return e };
        self.directories[self.process] = match node {
            Node::RuntimeDirectory(i) if self.temporary_directories[i].length == 0 => return -2,
            Node::RuntimeDirectory(i) => WorkingDirectory::Temporary(i),
            Node::PackageDirectory(i, len) => {
                let Some(path) = self.image.entry(i).and_then(|(p, _)| p.as_bytes().get(..len)) else { return -2; };
                WorkingDirectory::Image(path)
            }
            Node::Root => WorkingDirectory::Image(b"/"),
            Node::TmpDir => WorkingDirectory::Image(b"/tmp"),
            Node::Www => WorkingDirectory::Image(b"/www"),
            Node::Lib => WorkingDirectory::Image(b"/lib"),
            Node::AuthDir => WorkingDirectory::Image(b"/auth"),
            _ => return -20,
        };
        0
    }

    pub fn change_directory(&mut self, path: &[u8]) -> i64 {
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

    // Resolve dot components before looking up a writable file. Check each
    // directory on the way so a missing prefix cannot be erased by "..".
    pub fn mounted_path<'a>(&self, path: &'a [u8], out: &'a mut [u8; 256]) -> Result<&'a [u8], i64> {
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

    pub fn umask(&mut self, value: u32) -> i64 {
        core::mem::replace(&mut self.masks[self.process], value & 0o777) as i64
    }

    fn available_fd(&self, minimum: u64, directory: bool) -> Option<u64> {
        // Passenger reserves the upper range for directory handles. A standalone
        // tmpfs workload can use it for ordinary files once the low range fills.
        let directory_only = crate::link::channel::CORE_THREADS > 1;
        (FILE_FD..FILE_FD + OPEN_FILES as u64).filter(|_| !(directory_only && directory))
            .chain(HIGH_FILE_FDS.filter(|_| !directory_only || directory))
            .find(|&fd| fd >= minimum && self.handles[self.process][Self::index(fd)].is_none()
                && (!HIGH_FILE_FDS.contains(&fd) || self.packages.and_then(|pool| pool.table(self.process))
                    .is_none_or(|table| table.lookup(fd).is_none())))
    }

    fn free_description(&self) -> Option<u16> {
        self.descriptions.iter().position(Option::is_none).map(|i| i as u16)
    }
    fn install(&mut self, fd: u64, open: Open, flags: u64) {
        self.references[usize::from(open.description)] = 1;
        self.descriptions[usize::from(open.description)] = Some(open);
        self.handles[self.process][Self::index(fd)] = Some(Slot {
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
        if self.references[i] == 0 { self.descriptions[i] = None; }
    }
    fn clear_handles(&mut self, process: usize) {
        for i in 0..HANDLE_SLOTS {
            if let Some(slot) = self.handles[process][i].take() {
                self.release_reference(slot.description);
            }
        }
    }
    // /var/run aliases /run in the workload image. Keep its files distinct from /tmp.
    fn writable_file_key(path: &[u8]) -> Option<&[u8]> {
        if mount_for_child(path).is_some() { return Some(path); }
        if path.starts_with(b"/") && option_env!("LINUX_RUNTIME_FILE").is_some_and(|allowed| path == allowed.as_bytes()) {
            return Some(path);
        }
        let canonical = path.strip_prefix(b"/var").unwrap_or(path);
        let name = canonical.strip_prefix(b"/run/")?;
        (!matches!(name, b"" | b"." | b"..") && !name.contains(&b'/')).then_some(canonical)
    }

    fn temporary_index(&self, name: &[u8]) -> Option<usize> {
        if name.is_empty() { return None; }
        self.temporary.iter().position(|file| file.name() == name)
    }

    fn reclaim_unlinked(&mut self) {
        for (index, file) in self.temporary.iter_mut().enumerate() {
            if (file.fifo.is_some() || file.len() != 0 && file.name().is_empty()) &&
                !self.descriptions.iter().flatten().any(|h| h.node == Node::Temporary(index)) {
                if let Some(pipe) = file.fifo {
                    self.pipes[pipe].clear();
                    if file.name().is_empty() { file.fifo = None; }
                }
                if file.name().is_empty() { file.clear_contents(&mut self.blocks); }
            }
        }
    }
    fn temporary_parent_exists(&self, path: &[u8]) -> bool {
        let Some(index) = path.iter().rposition(|&b| b == b'/') else { return false; };
        let parent = &path[..index];
        mount_for_child(path) == Some(parent) || self.temporary_directory_index(parent).is_some()
            || mount_for_child(parent).is_some() && self.package_directory(parent).is_some()
    }

    fn fifo_peers(&self, inode: usize) -> [bool; 2] {
        let mut peers = [false; 2];
        for h in self.descriptions.iter().flatten().filter(|h| h.node == Node::Temporary(inode)) {
            if h.status_flags & 3 != 1 { peers[0] = true; }
            if h.writable() { peers[1] = true; }
        }
        peers
    }

    pub fn make_fifo(&mut self, dir: u64, path: &[u8], mode: u32) -> i64 {
        // Only a FIFO can be created. Device nodes have no guest representation.
        if mode & 0o170000 != 0o010000 { return -1; }
        if !path.starts_with(b"/tmp/") { return -30; }
        if self.temporary_index(path).is_some() { return -17; }
        let Some(pipe) = (0..NAMED_PIPES).find(|&pipe|
            !self.temporary.iter().enumerate().any(|(i, f)| f.fifo == Some(pipe)
                && (!f.name().is_empty() || self.fifo_peers(i) != [false; 2]))) else { return -28; };
        let fd = self.create_temp(dir, path, 0xc1, mode).unwrap_or(-2);
        if fd < 0 { return fd; }
        self.close(fd as u64);
        let Some(inode) = self.temporary_index(path) else { return -2; };
        self.temporary[inode].fifo = Some(pipe);
        self.pipes[pipe] = named_pipe::NamedPipe::new();
        0
    }

    fn fifo_handle(&self, fd: u64) -> Option<(Open, usize, usize)> {
        let h = *self.handle(fd).ok()?;
        let Node::Temporary(inode) = h.node else { return None; };
        Some((h, inode, self.temporary[inode].fifo?))
    }

    pub fn is_fifo(&self, fd: u64) -> bool { self.fifo_handle(fd).is_some() }

    pub fn blocking_fifo(&self, fd: u64) -> bool {
        self.fifo_handle(fd).is_some_and(|(h, _, _)| h.status_flags & 0x800 == 0)
    }

    pub fn fifo_readiness(&self, fd: u64) -> Option<u32> {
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

    pub fn fifo_open_ready(&self, fd: u64) -> bool {
        let Some((h, inode, pipe)) = self.fifo_handle(fd) else { return false; };
        let peer = usize::from(h.status_flags & 3 == 0);
        h.status_flags & 0x800 != 0 || h.status_flags & 3 == 2 ||
            self.fifo_peers(inode)[peer] || self.pipes[pipe].opened[peer] != h.pos as u64
    }

    fn free_inode(&self) -> Option<usize> {
        self.temporary.iter().enumerate().position(|(i, file)| file.name().is_empty()
            && !self.descriptions.iter().flatten().any(|h| h.node == Node::Temporary(i)))
    }

    fn open_unnamed(&mut self, path: &[u8], flags: u64, mode: u32) -> i64 {
        if flags & O_TMPFILE != O_TMPFILE || !matches!(flags & 3, 1 | 2)
            || flags & !(O_TMPFILE | 3 | 0x80 | 0x8000 | 0x80000) != 0 { return -22; }
        let directory = path.strip_suffix(b"/").unwrap_or(path);
        if directory != b"/tmp" && Some(directory) != extra_mount() {
            if mount_for_child(directory).is_none() { return -95; }
            if self.temporary_directory_index(directory).is_none()
                && self.package_directory(directory).is_none() { return -2; }
        }
        let Some(fd) = self.available_fd(0, false) else { return -24; };
        let Some(description) = self.free_description() else { return -24; };
        let Some(index) = self.free_inode() else { return -28; };
        self.temporary[index] = temporary_file::TemporaryFile::empty();
        self.temporary[index].mode = self.creation_mode(mode);
        self.install(fd, Open {
            flock: 0, description, node: Node::Temporary(index), pos: 0,
            status_flags: Open::status_flags(flags) | UNNAMED_FILE_BIT as u32,
        }, flags);
        fd as i64
    }

    pub fn create_temp(&mut self, dir: u64, path: &[u8], flags: u64, mode: u32) -> Option<i64> {
        if TEMP_FILES == 0 || dir as u32 != AT_FDCWD { return None; }
        // Legacy x86-64 open/openat ignores these unassigned bits. They
        // confer no access rights and must not survive in F_GETFL.
        let flags = flags & !0x28;
        if flags & UNNAMED_FILE_BIT != 0 { return Some(self.open_unnamed(path, flags, mode)); }
        let key = Self::writable_file_key(path)?;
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
        if mount_for_child(key).is_some() && !self.temporary_parent_exists(path) { return Some(-2); }
        if mount_for_child(key).is_some() && self.temporary_directory_index(key).is_some() { return Some(-17); }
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
            let Some(i) = self.free_inode() else { return Some(-28) };
            let mode = self.creation_mode(mode);
            if let Err(e) = self.temporary[i].create(&mut self.blocks, key, mode) { return Some(e); }
            i
        };
        let mut pos = 0;
        if let Some(pipe) = self.temporary[index].fifo {
            let access = flags & 3;
            let peers = self.fifo_peers(index);
            if access == 1 && flags & 0x800 != 0 && !peers[0] { return Some(-6); }
            let opened = &mut self.pipes[pipe].opened;
            let other = usize::from(access == 0);
            pos = opened[other].wrapping_sub(u64::from(peers[other])) as usize;
            if access != 1 { opened[0] = opened[0].wrapping_add(1); }
            if access != 0 { opened[1] = opened[1].wrapping_add(1); }
        }
        self.install(fd, Open {
            flock: 0,
            description, node: Node::Temporary(index), pos, status_flags: Open::status_flags(flags),
        }, flags);
        Some(fd as i64)
    }

    // Resolve a redirected descriptor in its owner's table without switching
    // the current process or granting access to the open description.
    pub fn descriptor_path(&self, table: usize, fd: u64) -> Option<(&[u8], bool)> {
        let slot = self.handles.get(table)?.get(Self::index(fd))?.as_ref()?;
        let open = self.descriptions.get(usize::from(slot.description))?.as_ref()?;
        match open.node {
            Node::Temporary(i) => self.temporary.get(i)?.proc_link(),
            Node::Null => Some((b"/dev/null", false)),
            _ => None,
        }
    }

    pub fn program_path(&self, program: u32) -> Option<&'static [u8]> {
        Some(self.image.executables.get(program.checked_sub(1)? as usize)?.as_bytes())
    }

    pub fn directory_name(&self, fd: u64) -> Option<&[u8]> {
        let h = self.handle(fd).ok()?;
        if h.node == Node::Proc { return Some(b"/proc"); }
        if h.node == Node::ProcFds { return Some(b"/proc/self/fd"); }
        if let Node::PackageDirectory(i, len) = h.node {
            return self.image.entry(i)?.0.as_bytes().get(..len);
        }
        let Node::RuntimeDirectory(i) = h.node else { return None; };
        let d = self.temporary_directories.get(i)?;
        (d.length != 0).then_some(&d.name[..d.length])
    }

    pub fn open(&mut self, dir: u64, path: &[u8], flags: u64) -> i64 {
        if dir as u32 != AT_FDCWD {
            return -2;
        }
        let mut scratch = [0; 256];
        let normalized = self.package_path(path, &mut scratch).unwrap_or(path);
        let runtime_dir = self.temporary_directory_index(directory_key(normalized)).map(Node::RuntimeDirectory);
        let Some(node) = runtime_dir.or_else(|| Node::lookup(path)).or_else(|| self.package_directory(normalized)) else {
            return -2;
        };
        self.open_node(node, flags)
    }
    pub fn open_process_stat(&mut self, pid: u32, parent: u32, flags: u64) -> i64 {
        self.open_node(Node::ProcessStat(pid, parent), flags)
    }
    fn open_node(&mut self, node: Node, flags: u64) -> i64 {
        // These virtual files cannot become a controlling terminal, so O_NOCTTY is a no-op.
        const O_NOCTTY: u64 = 0x100;
        let key = match node {
            Node::Host => Some(0),
            Node::TempHost => Some(1),
            _ => None,
        };
        if let Some(k) = key {
            match (self.key_lengths[k], flags & 0xc0) {
                (None, 0) => return -2,
                (Some(_), 0xc0) => return -17,
                _ => (),
            }
        }
        let writable = if let Some(k) = node.db_index() {
            match (self.db_lengths[k], flags & 0xc0) {
                (None, 0) => return -2,
                (Some(_), 0xc0) => return -17,
                _ => (),
            }
            3 | 0xc0 | 0x200 | 0x20000
        } else if node == Node::Null {
            3 | 0x40 | 0x200 | 0x400 // O_APPEND has no offset effect on /dev/null.
        } else if matches!(node, Node::RuntimeDirectory(_)) {
            0x20000 // O_NOFOLLOW on a directory we created.
        } else if key.is_some() {
            2 | 0xc0
        } else if node == Node::Pid {
            2 | 0x40 | 0x200
        } else {
            0
        };
        if flags & !(writable | O_NOCTTY | 0x800 | 0x8000 | 0x10000 | 0x80000) != 0 {
            return -30;
        }
        if flags & 0x10000 != 0 && node.mode() & 0o170000 != 0o040000 {
            return -20;
        }
        let Some(fd) = self.available_fd(0, matches!(node, Node::RuntimeDirectory(_))) else { return -24; };
        let Some(description) = self.free_description() else { return -24; };
        if node == Node::Pid && flags & 0x200 != 0 {
            self.pid_len = 0;
            self.pid.fill(0);
        }
        if let Some(k) = key {
            self.key_lengths[k].get_or_insert(0);
        }
        if let Some(k) = node.db_index() {
            let len = self.db_lengths[k].get_or_insert(0);
            if flags & 0x200 != 0 { *len = 0; }
        }
        self.install(fd, Open {
            flock: 0,
            description, node,
            status_flags: Open::status_flags(flags),
            pos: 0,
        }, flags);
        fd as i64
    }
    pub fn hold_file(&mut self, fd: u64) -> Option<u16> {
        let id = self.descriptor(fd)?.description;
        let count = &mut self.references[usize::from(id)];
        *count = count.checked_add(1)?;
        Some(id)
    }
    pub fn install_file(&mut self, id: u16, cloexec: bool) -> Option<u64> {
        let fd = self.available_fd(FILE_FD, false)?;
        self.handles[self.process][Self::index(fd)] = Some(Slot { description: id, cloexec });
        // Transfer the queued reference to the receiver.
        Some(fd)
    }
    pub fn drop_file(&mut self, id: u16) {
        self.release_reference(id);
        self.reclaim_unlinked();
    }

    pub fn redirect_low(&mut self, source: u64, destination: u64, cloexec: bool) -> Option<i64> {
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
    pub fn close(&mut self, fd: u64) -> i64 {
        let Some(entry) = self.handles[self.process].get_mut(Self::index(fd)).and_then(Option::take) else {
            return -9;
        };
        let index = usize::from(entry.description);
        let Some(handle) = self.descriptions[index] else { return -9; };
        self.release_reference(entry.description);
        if let Node::Temporary(index) = handle.node {
            let file = &mut self.temporary[index];
            Self::release_locks(self.process, &mut file.readers, &mut file.writers);
            self.reclaim_unlinked();
        }
        if handle.node == Node::Database {
            // POSIX record locks are released when this process closes any
            // descriptor referring to the inode.
            self.release_database_locks(self.process);
        }
        0
    }
    fn descriptor(&self, fd: u64) -> Option<Slot<u16>> {
        self.handles[self.process].get(Self::index(fd)).copied().flatten()
    }
    fn handle(&self, fd: u64) -> Result<&Open, i64> {
        let entry = self.descriptor(fd).ok_or(-9)?;
        self.descriptions[usize::from(entry.description)].as_ref().ok_or(-9)
    }
    // Linux flock locks belong to the open file description, including
    // references inherited across fork. Independent opens can conflict.
    pub fn flock(&mut self, fd: u64, operation: u64) -> (i64, bool) {
        let handle = match self.handle(fd) { Ok(h) => *h, Err(e) => return (e, false) };
        if !matches!(handle.node, Node::Temporary(_)) { return (-95, false); }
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
    pub fn status_flags(&self, fd: u64) -> Option<u32> {
        Some(self.handle(fd).ok()?.status_flags)
    }
    pub fn cloexec(&mut self, fd: u64) -> Option<&mut bool> {
        Some(&mut self.handles[self.process].get_mut(Self::index(fd))?.as_mut()?.cloexec)
    }
    pub fn read(&mut self, fd: u64, out: &mut [u8]) -> Result<usize, i64> {
        let h = *self.handle(fd)?;
        if let Some((_, inode, pipe)) = self.fifo_handle(fd) {
            if h.status_flags & 3 == 1 { return Err(-9); }
            let writes = self.fifo_peers(inode)[1];
            return self.pipes[pipe].read(out, writes);
        }
        if h.node == Node::Urandom {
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
    pub fn write(&mut self, fd: u64, bytes: &[u8]) -> Result<usize, i64> {
        let h = *self.handle(fd)?;
        if !h.writable() {
            return Err(-9);
        }
        if let Some((_, inode, pipe)) = self.fifo_handle(fd) {
            let reads = self.fifo_peers(inode)[0];
            return self.pipes[pipe].write(bytes, reads);
        }
        if let Node::Temporary(i) = h.node {
            let pos = if h.status_flags & 0x400 != 0 { self.temporary[i].len() } else { h.pos };
            self.temporary[i].write(&mut self.blocks, pos, bytes)?;
            self.position(h.description, pos + bytes.len());
            return Ok(bytes.len());
        }
        if h.node == Node::Null {
            return Ok(bytes.len());
        }
        let k = match h.node {
            Node::Host => 0,
            Node::TempHost => 1,
            _ => return Err(-9),
        };
        if !h.writable() {
            return Err(-9);
        }
        let end = h.pos.checked_add(bytes.len()).ok_or(-27)?;
        self.keys[k]
            .get_mut(h.pos..end)
            .ok_or(-27)?
            .copy_from_slice(bytes);
        self.key_lengths[k] = Some(self.key_lengths[k].unwrap_or(0).max(end));
        self.position(h.description, end);
        Ok(bytes.len())
    }
    pub fn regular_tmpfs_handle(&self, fd: u64) -> bool {
        self.handle(fd).is_ok_and(|h|
            matches!(h.node, Node::Temporary(i) if self.temporary[i].fifo.is_none()))
    }
    pub fn pread(&mut self, fd: u64, offset: u64, out: &mut [u8]) -> Result<usize, i64> {
        if self.fifo_handle(fd).is_some() { return Err(-29); }
        let handle = self.handle(fd)?;
        if handle.status_flags & 3 == 1 { return Err(-9); }
        let node = handle.node;
        if offset > i64::MAX as u64 {
            return Err(-22);
        }
        if let Some(k) = node.db_index() {
            return Ok(self.databases[k].read(self.db_lengths[k].ok_or(-2)?, offset as usize, out));
        }
        if let Node::Temporary(i) = node { return Ok(self.temporary[i].read(&self.blocks, offset as usize, out)); }
        let mut status = [0; 32];
        let bytes = if let Node::ProcessStat(pid, parent) = node {
            process_stat(pid, parent, &mut status)
        } else if matches!(node, Node::Host | Node::TempHost) {
            let k = usize::from(node == Node::TempHost);
            &self.keys[k][..self.key_lengths[k].ok_or(-2)?]
        } else if node == Node::Executable {
            return Err(-95);
        } else if node == Node::Pid {
            &self.pid[..self.pid_len]
        } else {
            node.contents().ok_or(-21)?
        };
        let rest = bytes.get(offset as usize..).unwrap_or_default();
        let n = out.len().min(rest.len());
        out[..n].copy_from_slice(&rest[..n]);
        Ok(n)
    }
    pub fn pwrite(&mut self, fd: u64, offset: u64, data: &[u8]) -> Result<usize, i64> {
        let h = self.handle(fd)?;
        if let Some(k) = h.node.db_index() {
            if !h.writable() { return Err(-9); }
            return self.databases[k].write(self.db_lengths[k].as_mut().ok_or(-2)?, offset as usize, data);
        }
        if let Node::Temporary(index) = h.node {
            if !h.writable() { return Err(-9); }
            if offset > i64::MAX as u64 { return Err(-22); }
            self.temporary[index].write(&mut self.blocks, offset as usize, data)?;
            return Ok(data.len());
        }
        if h.node != Node::Pid || !h.writable() {
            return Err(-9);
        }
        let start = offset as usize;
        let end = start.checked_add(data.len()).ok_or(-27)?;
        self.pid
            .get_mut(start..end)
            .ok_or(-27)?
            .copy_from_slice(data);
        self.pid_len = self.pid_len.max(end);
        Ok(data.len())
    }
    pub fn unix_socket_mode(&self, path: &[u8]) -> Result<u32, i64> {
        let name = path.rsplit(|&b| b == b'/').next().ok_or(-2i64)?;
        if matches!(name, b"" | b"." | b"..") { return Err(-22); }
        if !self.temporary_parent_exists(path) { return Err(-2); }
        mount_for_child(path).ok_or(-2i64)?;
        if Node::lookup(path).is_some() || self.temporary_index(path).is_some()
            || self.temporary_directory_index(path).is_some() { return Err(-98); }
        Ok(self.creation_mode(0o777))
    }
    pub fn fchmod(&mut self, fd: u64, mode: u32) -> i64 {
        match self.handle(fd).map(|h| h.node) {
            Ok(Node::Temporary(i)) => { self.temporary[i].mode = mode & 0o777; 0 }
            Ok(_) => -30,
            Err(e) => e,
        }
    }
    // A directory created by the sole unprivileged guest identity can retain
    // its owner/group. An ownership transfer requires privileges.
    fn retain_owner(uid: u32, gid: u32) -> i64 {
        if [uid, gid].into_iter().all(|id| matches!(id, TEMP_OWNER | u32::MAX)) { 0 } else { -1 }
    }
    pub fn fchown(&mut self, fd: u64, uid: u32, gid: u32) -> i64 {
        match self.handle(fd).map(|h| h.node) {
            Ok(Node::Temporary(_) | Node::RuntimeDirectory(_)) => Self::retain_owner(uid, gid),
            Ok(_) => -30,
            Err(errno) => errno,
        }
    }
    pub fn chown_directory(&self, path: &[u8], uid: u32, gid: u32) -> i64 {
        if mount_for_child(path).is_none() { return -30; }
        if self.temporary_index(path).is_none() && self.temporary_directory_index(path).is_none() { return -2; }
        Self::retain_owner(uid, gid)
    }
    pub fn chmod_path(&mut self, path: &[u8], mode: u32) -> Option<i64> {
        let key = Self::writable_file_key(path)?;
        if let Some(index) = self.temporary_index(key) {
            self.temporary[index].mode = mode & 0o777;
        } else {
            let index = self.temporary_directory_index(key)?;
            self.temporary_directories[index].mode = mode & 0o777;
        }
        Some(0)
    }
    pub fn mkdir(&mut self, path: &[u8], mode: u32) -> i64 {
        let path = directory_key(path);
        if Node::lookup(path).is_some() || self.image.first_child(path).is_some() { return -17; }
        if Some(path) == extra_mount() { return -17; }
        let Some(root) = mount_for_child(path) else { return -30; };
        let name = &path[root.len()+1..];
        if name.is_empty() || matches!(name, b"." | b"..") { return -17; }
        if name.split(|&b| b == b'/').any(|part| matches!(part, b"" | b"." | b".."))
            || !self.temporary_parent_exists(path) { return -2; }
        if self.temporary_index(path).is_some() || self.temporary_directory_index(path).is_some() {
            return -17;
        }
        let Some(slot) = self.temporary_directories.iter().enumerate().position(|(i, d)| d.length == 0
            && !self.descriptions.iter().flatten().any(|h| h.node == Node::RuntimeDirectory(i))) else { return -28; };
        let mode = self.creation_mode(mode);
        let d = &mut self.temporary_directories[slot];
        let Some(dst) = d.name.get_mut(..path.len()) else { return -36; };
        dst.copy_from_slice(path);
        d.length = path.len();
        d.mode = mode;
        d.modified = [0; 2];
        0
    }
    pub fn follow_link<'a>(&mut self, path: &'a [u8], opening: bool, flags: u64, out: &'a mut [u8; 256]) -> Result<&'a [u8], i64> {
        let Some(root) = mount_for_child(path) else { return Ok(path); };
        let Some(n) = self.link_target(path, out) else { return Ok(path); };
        if opening && flags & 0xc0 == 0xc0 { return Err(17); } // O_CREAT | O_EXCL
        if opening && flags & 0x20000 != 0 { return Err(40); } // O_NOFOLLOW
        let mut len = n;
        if !out.starts_with(b"/") {
            let prefix = path.iter().rposition(|&b| b == b'/').ok_or(2)? + 1;
            len += prefix;
            if len > out.len() { return Err(36); }
            out.copy_within(..n, prefix);
            out[..prefix].copy_from_slice(&path[..prefix]);
        }
        let next = &out[..len];
        if mount_for_child(next) != Some(root) || next.split(|&b| b == b'/').any(|p| p == b"..") {
            return Err(2);
        }
        if self.temporary_index(next).is_some_and(|i| self.temporary[i].symlink) { return Err(40); }
        Ok(next)
    }

    pub fn link_target(&mut self, path: &[u8], out: &mut [u8]) -> Option<usize> {
        let i = self.temporary_index(Self::writable_file_key(path)?)?;
        let file = &mut self.temporary[i];
        file.symlink.then(|| file.read(&self.blocks, 0, out))
    }

    pub fn readlink(&self, path: &[u8]) -> i64 {
        // A packaged executable is a regular file even when several names
        // refer to the same bytes. CPython checks this while resolving argv[0].
        if self.temporary_index(path).is_some() || self.temporary_directory_index(path).is_some()
            || path == b"/python" || Node::lookup(path).is_some()
            || self.package_open(u64::from(AT_FDCWD), path, 0).is_some()
            || self.package_directory(path).is_some() {
            -22
        } else {
            -2
        }
    }
    // SQLite's Unix VFS uses a pending byte, a reserved byte and 510 shared
    // lock bytes. Validate the complete requested interval before modifying it.
    pub fn record_lock(&mut self, fd: u64, query: bool, lock: &mut [u8; 32]) -> i64 {
        let Ok(h) = self.handle(fd).copied() else { return -9 };
        let kind = i16::from_ne_bytes([lock[0],lock[1]]);
        let start = i64::from_ne_bytes(lock[8..16].try_into().unwrap());
        let len = i64::from_ne_bytes(lock[16..24].try_into().unwrap());
        const LOCK_BASE: i64 = 0x40000000;
        const LOCK_END: i64 = LOCK_BASE + 512;
        if lock[2..4] != [0, 0] || !(0..=2).contains(&kind) || start < 0 || len < 0 {
            return -22;
        }
        // The WAL index uses eight lock bytes followed by the dead-man switch.
        const WAL: i64 = 120;
        const WAL_END: i64 = WAL + WAL_LOCKS as i64;
        let end = if len == 0 { i64::MAX } else if let Some(end) = start.checked_add(len) {
            end
        } else { return -22; };
        let db_range = start >= LOCK_BASE && end <= LOCK_END;
        let db_byte = |pos: i64| (pos.clamp(LOCK_BASE, LOCK_END) - LOCK_BASE) as usize;
        let (read, write, range): (&mut [LockOwners], &mut [LockOwners], _) = match h.node {
            Node::Database if db_range || kind == 2 =>
                (&mut self.db_readers, &mut self.db_writers, db_byte(start)..db_byte(end)),
            Node::Temporary(index) => {
                let file = &mut self.temporary[index];
                if file.fifo.is_some() { return -22; }
                if !query && kind == 1 && !h.writable() { return -9; }
                // Store WAL bytes individually, then pending, reserved and the
                // shared range. A whole-file unlock must cover both groups.
                if !db_range && kind != 2 && !(start == 0 && len == 0)
                    && !(start >= WAL && end <= WAL_END) { return -22; }
                let slot = |pos: i64| {
                    let wal = (pos.clamp(WAL, WAL_END) - WAL) as usize;
                    match db_byte(pos) {
                        0..=2 => Some(wal + db_byte(pos)),
                        512 => Some(wal + 3),
                        _ => None, // never widen a partial shared lock
                    }
                };
                let (Some(first), Some(last)) = (slot(start), slot(end)) else { return -22 };
                (&mut file.readers, &mut file.writers, first..last)
            }
            _ => return -22,
        };
        for i in range.clone() {
            if kind == 2 { break; }
            let writer = write[i].other(self.process);
            let conflict = writer.or_else(|| if kind == 1 { read[i].other(self.process) } else { None });
            if let Some(owner) = conflict {
                if !query { return -11; }
                lock[..2].copy_from_slice(&i16::from(writer.is_some()).to_ne_bytes());
                let (offset, length): (i64, i64) = match h.node {
                    Node::Temporary(_) if i < WAL_LOCKS => (WAL + i as i64, 1),
                    Node::Temporary(_) => (LOCK_BASE + (i - WAL_LOCKS) as i64, if i == WAL_LOCKS + 2 { 510 } else { 1 }),
                    _ => (LOCK_BASE + i as i64, 1),
                };
                lock[8..16].copy_from_slice(&offset.to_ne_bytes());
                lock[16..24].copy_from_slice(&length.to_ne_bytes());
                lock[24..28].copy_from_slice(&(owner + 1).to_ne_bytes());
                return 0;
            }
        }
        if query { lock[..2].copy_from_slice(&2i16.to_ne_bytes()); return 0; }
        for i in range {
            read[i].set(self.process, kind == 0);
            write[i].set(self.process, kind == 1);
        }
        0
    }
    pub fn sync(&mut self, fd: u64) -> i64 {
        match self.handle(fd).map(|h| h.node) {
            Ok(Node::Root | Node::TmpDir | Node::RuntimeDirectory(_)) => 0,
            Ok(node) if node.db_index().is_some() => 0,
            // Regular tmpfs writes have already reached the mount's backing memory.
            Ok(Node::Temporary(i)) if self.temporary[i].fifo.is_none() => 0,
            Ok(_) => -22,
            Err(e) => e,
        }
    }
    #[cfg(linux_diagnostic)]
    pub fn journaled_overwrite(&mut self, fd: u64, offset: u64, data: &[u8]) -> bool {
        if !self.handle(fd).is_ok_and(|h| h.node == Node::Database) { return false; }
        let Some(len) = self.db_lengths[0] else { return false };
        let Some(journal) = self.db_lengths[1] else { return false };
        let mut magic = [0; 8];
        self.databases[1].read(journal, 0, &mut magic);
        if magic != [0xd9,0xd5,0x05,0xf9,0x20,0xa1,0x63,0xd7] { return false; }
        let mut old = [0u8; 1024];
        let n = self.databases[0].read(len, offset as usize, &mut old[..data.len()]);
        n == data.len() && old[..n] != *data
    }
    // Redirected stdio has its own descriptor flags in the service.
    pub fn close_on_exec(&mut self) {
        self.close_descriptors(Close::OnExec);
    }
    pub fn drop_process_files(&mut self) {
        self.clear_handles(self.process);
        self.reclaim_unlinked();
        self.release_process_locks(self.process);
    }
    pub fn reset_process(&mut self, process: usize) -> Option<()> {
        self.select_process(process)?;
        self.drop_process_files();
        self.masks[process] = 0o022;
        self.directories[process] = WorkingDirectory::Image(self.image.cwd);
        Some(())
    }
    fn release_process_locks(&mut self, process: usize) {
        for file in &mut self.temporary {
            Self::release_locks(process, &mut file.readers, &mut file.writers);
        }
        self.release_database_locks(process);
    }
    fn release_database_locks(&mut self, process: usize) {
        Self::release_locks(process, &mut self.db_readers, &mut self.db_writers);
    }
    fn release_locks(process: usize, read: &mut [LockOwners], write: &mut [LockOwners]) {
        for (reader, writer) in read.iter_mut().zip(write) {
            reader.set(process, false);
            writer.set(process, false);
        }
    }
    pub fn allocate(&mut self, fd: u64, offset: i64, length: i64) -> i64 {
        if offset < 0 || length <= 0 { return -22; }
        let h = match self.handle(fd) { Ok(h) => h, Err(e) => return e };
        if !h.writable() { return -9; }
        let Node::Temporary(i) = h.node else { return -95; };
        if self.temporary[i].fifo.is_some() { return -29; }
        self.temporary[i].allocate(&mut self.blocks, offset as usize, length as usize).err().unwrap_or(0)
    }
    pub fn next_request(&mut self, slot: usize, wall_ms: u64) {
        self.blocks.received_next(slot);
        self.blocks.sample_clock(wall_ms);
    }
    pub fn map_file(&mut self, slot: usize, fd: u64, len: usize, prot: u64, pinned: impl Fn(usize) -> bool) -> i64 {
        let handle = match self.handle(fd) { Ok(h) => *h, Err(e) => return e };
        let Node::Temporary(index) = handle.node else { return -19 };
        if prot == crate::link::channel::PRIVATE_SNAPSHOT {
            if !matches!(handle.status_flags & 3, 0 | 2) { return -13; }
            return self.temporary[index].snapshot(&mut self.blocks, slot, len, pinned).map_or_else(|e| e, |i| i as i64);
        }
        if !matches!((handle.status_flags & 3, prot), (0, 1) | (2, 1 | 3)) { return -13; }
        self.temporary[index].map(&mut self.blocks, slot, len, pinned).map_or_else(|e| e, |i| i as i64)
    }
    pub fn truncate(&mut self, fd: u64, len: u64) -> i64 {
        let h = match self.handle(fd) { Ok(h) => h, Err(e) => return e };
        if let Node::Temporary(index) = h.node {
            if !h.writable() { return -9; }
            if self.temporary[index].fifo.is_some() || (len as i64) < 0 { return -22; }
            return self.temporary[index].resize(&mut self.blocks, len as usize).err().unwrap_or(0);
        }
        let Some(k) = h.node.db_index() else { return -22 };
        if !h.writable() { return -9; }
        let Some(length) = self.db_lengths[k].as_mut() else { return -2 };
        self.databases[k].resize(length, len as usize).err().unwrap_or(0)
    }
    pub fn duplicate(&mut self, fd: u64, minimum: u64, cloexec: bool) -> i64 {
        let Some(mut open) = self.descriptor(fd) else { return -9; };
        if minimum >= HIGH_FILE_FDS.end { return -22; }
        let Some(dest) = self.available_fd(minimum, HIGH_FILE_FDS.contains(&fd)) else { return -24; };
        open.cloexec = cloexec;
        self.references[usize::from(open.description)] += 1;
        self.handles[self.process][Self::index(dest)] = Some(open);
        dest as i64
    }

    pub fn remove_directory(&mut self, path: &[u8], events: &crate::events::Events) -> i64 {
        let path = directory_key(path);
        if Some(path) == extra_mount() { return -16; }
        if mount_for_child(path).is_none() { return -30; }
        let Some(index) = self.temporary_directory_index(path) else {
            return if self.temporary_index(path).is_some() { -20 } else { -2 };
        };
        let below = |child: &[u8], parent: &[u8]| child.strip_prefix(parent).is_some_and(|rest| rest.starts_with(b"/"));
        if self.temporary_directories.iter().any(|d| below(&d.name[..d.length], path))
            || self.temporary.iter().any(|f| below(f.name(), path))
            || events.named_paths().any(|(_, child)| below(child, path))
            || self.image.first_child(path).is_some() { return -39; }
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

    pub fn rename(&mut self, packet: &[u8], events: &crate::events::Events) -> i64 {
        self.two_paths(packet, events, false)
    }

    pub fn symlink(&mut self, packet: &[u8], events: &crate::events::Events) -> i64 {
        self.two_paths(packet, events, true)
    }

    fn two_paths(&mut self, packet: &[u8], events: &crate::events::Events, link: bool) -> i64 {
        let Some(paths) = packet.strip_suffix(&[0]) else { return -22 };
        let Some(split) = paths.iter().position(|&b| b == 0) else { return -22 };
        let cwd = self.directory();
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
        let Some(root) = mount_for_child(dest) else { return -30; };
        let name = &dest[root.len()+1..];
        if name.split(|&b| b == b'/').any(|p| matches!(p, b"" | b"." | b"..")) { return -22; }
        if !self.temporary_parent_exists(dest) { return -2; }
        if self.temporary_directory_index(dest).is_some() || self.package_directory(dest).is_some() { return -21; }
        if self.visible_file_index(dest).is_some() || events.named_paths().any(|(_, p)| p == dest) { return -30; }
        let replaced = self.temporary_index(dest);
        if link {
            let target = &paths[..split];
            if target.is_empty() { return -2; }
            if target.len() > 256 { return -36; }
            if replaced.is_some() { return -17; }
            let Some(i) = self.free_inode() else { return -28; };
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
        if mount_for_child(source) != Some(root) { return -18; }
        if replaced == Some(index) { return 0; }
        if let Err(e) = self.temporary[index].rename(dest) { return e; }
        if let Some(i) = replaced {
            self.temporary[i].unlink();
            self.reclaim_unlinked();
        }
        0
    }
    fn visible_file_index(&self, path: &[u8]) -> Option<usize> {
        self.search_visible_file(path).ok()
    }

    fn search_visible_file(&self, path: &[u8]) -> Result<usize, usize> {
        let i = self.image.search_file(path)?;
        if self.whiteouts[..self.hidden].contains(&i) { Err(i) } else { Ok(i) }
    }

    pub fn unlink(&mut self, path: &[u8]) -> i64 {
        if let Some(i) = Self::writable_file_key(path).and_then(|key| self.temporary_index(key)) {
            self.temporary[i].unlink();
            self.reclaim_unlinked();
            return 0;
        }
        if mount_for_child(path).is_some() {
            if let Some(index) = self.visible_file_index(path) {
                let Some(slot) = self.whiteouts.get_mut(self.hidden) else { return -28 };
                *slot = index;
                self.hidden += 1;
                return 0;
            }
        }
        let Some(node) = Node::lookup(path) else { return -2 };
        let Some(k) = node.db_index() else { return -30 };
        if self.descriptions.iter().flatten().any(|h| h.node == node) { return -16; }
        if self.db_lengths[k].take().is_some() { 0 } else { -2 }
    }
    pub fn update_file_time(&mut self, fd: u64, path: Option<&[u8]>, times: &[u8]) -> i64 {
        let Ok(times) = <&[u8; 32]>::try_from(times) else { return -22 };
        let node = if let Some(path) = path {
            if let Some(i) = self.temporary_directory_index(path) {
                Node::RuntimeDirectory(i)
            } else if let Some(i) = Self::writable_file_key(path).and_then(|key| self.temporary_index(key)) {
                Node::Temporary(i)
            } else { return -2; }
        } else {
            let Ok(handle) = self.handle(fd) else { return -9 };
            handle.node
        };
        let seconds = i64::from_ne_bytes(times[16..24].try_into().unwrap());
        let nanos = i64::from_ne_bytes(times[24..32].try_into().unwrap());
        if !(0..1_000_000_000).contains(&nanos) { return -22; }
        match node {
            Node::Temporary(i) => self.temporary[i].modified = [seconds, nanos],
            Node::RuntimeDirectory(i) => self.temporary_directories[i].modified = [seconds, nanos],
            _ => return -95,
        }
        0
    }

    pub fn seek(&mut self, fd: u64, offset: i64, whence: u64) -> i64 {
        let h = match self.handle(fd) { Ok(h) => *h, Err(e) => return e };
        if self.fifo_handle(fd).is_some() { return -29; }
        // rewinddir resets the position shared by every duplicate.
        if whence == 0 && offset == 0 && matches!(h.node, Node::TmpDir | Node::RuntimeDirectory(_) | Node::PackageDirectory(..)) {
            self.position(h.description, 0);
            return 0;
        }
        let length = match h.node {
            Node::Temporary(i) => self.temporary[i].len(),
            Node::ProcessStat(pid, parent) => process_stat(pid, parent, &mut [0; 32]).len(),
            other => match other.contents() { Some(bytes) => bytes.len(), None => return -22 },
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
    pub fn entries(&mut self, fd: u64, out: &mut [u8]) -> Result<usize, i64> {
        self.directory_entries(fd, out, core::iter::empty(), core::iter::empty(), &[])
    }
    pub fn directory_entries<'a>(&mut self, fd: u64, out: &mut [u8], sockets: impl Iterator<Item=(usize, &'a [u8])>,
        descriptors: impl Iterator<Item=(u64, bool)>, pids: &[u32]) -> Result<usize, i64> {
        let mut h = *self.handle(fd)?;
        let mut used = 0;
        let proc = h.node == Node::Proc;
        if proc || h.node == Node::ProcFds {
            // Use the descriptor number as the cursor so closing a lower fd
            // between calls cannot cause a later entry to be skipped.
            let live = descriptors.take(if proc { 0 } else { usize::MAX }).filter_map(|(fd, external)| {
                (external || self.descriptor_flag(fd).is_some()).then_some((fd as usize + 2, fd as usize))
            });
            // Table slots give stable offsets even when a child exits between reads.
            let processes = pids.iter().enumerate().filter_map(|(i, &pid)|
                (proc && pid != 0 && !pids[..i].contains(&pid)).then_some((i + 2, pid as usize)));
            for (slot, value) in [(0, 0), (1, 0)].into_iter().chain(live).chain(processes) {
                if slot < h.pos { continue; }
                let mut digits = [0; 20];
                let (name, inode, kind) = match slot {
                    0 => (b".".as_slice(), h.node.inode(), 4),
                    1 => (b"..".as_slice(), if proc { Node::Root } else { Node::Proc }.inode(), 4),
                    _ => {
                        let name = decimal(value, &mut digits);
                        if proc { (name, 0x20000 + value as u64, 4) }
                        else { (name, 0x10000 + value as u64, 10) }
                    }
                };
                let Some(n) = Self::dirent(&mut out[used..], slot + 1, name, inode, kind) else {
                    if used == 0 { return Err(-22); }
                    self.position(h.description, h.pos);
                    return Ok(used);
                };
                h.pos = slot + 1;
                used += n;
            }
            if !proc { self.position(h.description, h.pos); return Ok(used); }
        }
        let writable_parent = match h.node {
            Node::TmpDir => Some((&b"/tmp"[..], Node::Root)),
            Node::RuntimeDirectory(index) => {
                let d = &self.temporary_directories[index];
                if d.length == 0 { return Ok(0); }
                let parent = &d.name[..d.length];
                let end = parent.iter().rposition(|&b| b == b'/').unwrap_or(0);
                let ancestor = &parent[..end];
                let parent_node = self.temporary_directory_index(ancestor)
                    .map(Node::RuntimeDirectory).or_else(|| Node::lookup(ancestor))
                    .or_else(|| self.package_directory(ancestor)).unwrap_or(Node::Root);
                Some((parent, parent_node))
            }
            _ => None,
        };
        if let Some((parent, parent_node)) = writable_parent {
            let dirs = self.temporary_directories.iter().enumerate().map(|(i, d)|
                (2 + i, &d.name[..d.length], Node::RuntimeDirectory(i).inode(), 4));
            let files = self.temporary.iter().enumerate().map(|(i, f)|
                (2 + TEMP_DIRS + i, f.name(), Node::Temporary(i).inode(), if f.symlink {10} else if f.fifo.is_some() {1} else {8}));
            let sockets = sockets.map(|(i, name)|
                (2 + TEMP_DIRS + TEMP_FILES + i, name, 0x800 + i as u64, 12));
            let dots = [(0, b".".as_slice(), h.node.inode(), 4), (1, b"..".as_slice(), parent_node.inode(), 4)];
            let mut used = 0;
            for (slot, name, inode, kind) in dots.into_iter().chain(dirs.chain(files).chain(sockets).filter_map(|(slot, path, ino, kind)| {
                let name = path.strip_prefix(parent)?.strip_prefix(b"/")?;
                (!name.is_empty() && !name.contains(&b'/')).then_some((slot, name, ino, kind))
            })) {
                if slot < h.pos { continue; }
                let Some(n) = Self::dirent(&mut out[used..], slot + 1, name, inode, kind) else {
                    if used == 0 { return Err(-22); } break;
                };
                used += n;
                h.pos = slot + 1;
            }
            self.position(h.description, h.pos);
            return Ok(used);
        }
        let children: &[(Node, &[u8])] = match h.node {
            Node::Lib => &[
                (Node::Lib, b"."),
                (Node::Root, b".."),
                (Node::Library, b"python312.zip"),
            ],
            Node::Root if option_env!("LINUX_EXECUTABLE") == Some("node") => &[
                (Node::Root, b"."),
                (Node::Root, b".."),
                (Node::Www, b"www"),
                (Node::Executable, b"node"),
            ],
            Node::Root if !LIBRARY.is_empty() => &[
                (Node::Root, b"."),
                (Node::Root, b".."),
                (Node::Www, b"www"),
                (Node::Lib, b"lib"),
            ],
            Node::Root => &[(Node::Root, b"."), (Node::Root, b".."), (Node::Www, b"www")],
            Node::Www => &[
                (Node::Www, b"."),
                (Node::Root, b".."),
                (Node::Hello, b"hello.txt"),
            ],
            Node::PackageDirectory(..) | Node::Proc | Node::ProcFds => &[],
            Node::TmpDir | Node::RuntimeDirectory(_) => return Err(-95),
            Node::Temporary(_) | Node::Null | Node::Urandom
            | Node::TlsIdentity | Node::TlsCa | Node::ContentionScript
            | Node::AuthDir
            | Node::Authorized
            | Node::Passwd
            | Node::Shells
            | Node::Host
            | Node::TempHost
            | Node::NginxConfig
            | Node::Pid
            | Node::ProcessStat(..)
            | Node::Database
            | Node::Journal
            | Node::Transfer
            | Node::ProxyConfig
            | Node::Hello
            | Node::Library
            | Node::Executable => return Err(-20),
        };
        let directory: Option<&[u8]> = match h.node {
            Node::PackageDirectory(i, len) => Some(&self.image.entry(i).ok_or(-2)?.0.as_bytes()[..len]),
            Node::Proc => Some(b"/proc"), Node::Root => Some(b""), Node::Www => Some(b"/www"), Node::Lib => Some(b"/lib"),
            _ => None,
        };
        // After built-ins and dot entries, d_off indexes the sorted image.
        // Resume at the next raw entry even when a directory spans many files.
        let base = children.len() + if proc { 2 + pids.len() } else if matches!(h.node, Node::PackageDirectory(..)) { 2 } else { 0 };
        let first = match h.node {
            Node::PackageDirectory(i, _) => i,
            _ => directory.and_then(|path| self.image.first_child(path)).unwrap_or(self.image.file_count() + self.image.empty_dirs.len()),
        };
        let start = first.max(h.pos.saturating_sub(base));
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
                (name, Node::PackageDirectory(i, directory?.len() + 1 + name.len()).inode(), 4)
            } else if self.whiteouts[..self.hidden].contains(&file_index) {
                // A recreated name keeps its directory position but has a new inode.
                let index = self.temporary_index(self.image.file(file_index)?.0.as_bytes())?;
                let file = &self.temporary[index];
                (rest, Node::Temporary(index).inode(), if file.symlink { 10 } else if file.fifo.is_some() { 1 } else { 8 })
            } else { (rest, file_index as u64 + 1, 8) };
            if children.iter().any(|(_, n)| *n == name) { return None; }
            Some((base + next, name, inode, kind))
        });
        let dots = directory.into_iter().filter(|_| matches!(h.node, Node::PackageDirectory(..)))
            .flat_map(|path| {
                let parent = path.iter().rposition(|&b| b == b'/').and_then(|end| self.package_directory(&path[..end])).unwrap_or(Node::Root);
                [(b".".as_slice(), h.node.inode(), 4), (b"..".as_slice(), parent.inode(), 4)]
            });
        let entries = children.iter().map(|&(node, name)| (name, node.inode(),
            if node.mode() & 0o170000 == 0o040000 { 4 } else { 8 }));
        let fixed = entries.chain(dots).enumerate().skip(h.pos)
            .map(|(i, (name, inode, kind))| (i + 1, name, inode, kind));
        for (next, name, inode, kind) in fixed.chain(packaged) {
            let Some(n) = Self::dirent(&mut out[used..], next, name, inode, kind) else {
                if used == 0 { return Err(-22); } break;
            };
            used += n;
            h.pos = next;
        }
        self.position(h.description, h.pos);
        Ok(used)
    }
    fn dirent(out: &mut [u8], next: usize, name: &[u8], inode: u64, kind: u8) -> Option<usize> {
        let len = (19 + name.len() + 1).next_multiple_of(8);
        let entry = out.get_mut(..len)?;
        entry.fill(0);
        entry[..8].copy_from_slice(&inode.to_ne_bytes());
        entry[8..16].copy_from_slice(&(next as i64).to_ne_bytes());
        entry[16..18].copy_from_slice(&(len as u16).to_ne_bytes());
        entry[18] = kind;
        entry[19..19 + name.len()].copy_from_slice(name);
        Some(len)
    }
    fn package_directory(&self, path: &[u8]) -> Option<Node> {
        let directory = path.strip_suffix(b"/").unwrap_or(path);
        if directory.is_empty() { return None; }
        self.image.first_child(directory).map(|i| Node::PackageDirectory(i, directory.len()))
    }

    // ELF libraries frequently use $ORIGIN/../lib. Walk only the immutable
    // package namespace; an absent component or regular file cannot be traversed.
    fn package_path<'a>(&self, path: &'a [u8], scratch: &'a mut [u8; 256]) -> Option<&'a [u8]> {
        if !path.starts_with(b"/") || path.len() >= scratch.len() { return None; }
        if !path.windows(2).any(|w| matches!(w, b"/." | b"//")) { return Some(path); }
        let mut end = 0;
        for component in path.split(|&c| c == b'/').filter(|part| !part.is_empty()) {
            match component {
                b"." | b".." => {
                    if end != 0 && self.image.first_child(&scratch[..end]).is_none() { return None; }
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

    pub fn script_header(&mut self, path: &[u8], out: &mut [u8]) -> Result<usize, i64> {
        let i = self.temporary_index(path).ok_or(-2)?;
        let file = &mut self.temporary[i];
        if file.fifo.is_some() || file.symlink || file.mode & 0o111 == 0 { return Err(-13); }
        Ok(file.read(&self.blocks, 0, out))
    }

    pub fn access(&self, dir: u64, path: &[u8], mode: u64) -> i64 {
        if mode & !7 != 0 { return -22; }
        let mut record = [0; 144];
        let result = self.stat(dir, path, 0, &mut record);
        // Single identity. Only executable discovery needs mode bits.
        // Actual opens still enforce read-only images and mount boundaries.
        const X_OK: u64 = 1;
        if result != 0 || mode & X_OK == 0 { return result; }
        let bits = u32::from_ne_bytes(record[24..28].try_into().unwrap());
        if bits & 0o111 != 0 { 0 } else { -13 }
    }

    fn directory_stat(&self, i: usize, out: &mut [u8]) -> i64 {
        let dir = &self.temporary_directories[i];
        let result = Self::owned_stat(out, Node::RuntimeDirectory(i).inode(), 0o040000 | dir.mode, 0);
        out[88..96].copy_from_slice(&dir.modified[0].to_ne_bytes());
        out[96..104].copy_from_slice(&dir.modified[1].to_ne_bytes());
        result
    }

    pub fn stat(&self, dir: u64, path: &[u8], flags: u64, out: &mut [u8]) -> i64 {
        let mut scratch = [0; 256];
        if let Some(path) = (dir as u32 == AT_FDCWD && matches!(flags, 0 | 0x100))
            .then(|| self.package_path(path, &mut scratch)).flatten() {
            if let Some(index) = self.temporary_directory_index(directory_key(path)) {
                return self.directory_stat(index, out);
            }
            let start = match self.search_visible_file(path) {
                Ok(i) => return self.package_stat(i as u64, out),
                Err(i) => i,
            };
            let directory = path.strip_suffix(b"/").unwrap_or(path);
            if !directory.is_empty() && Node::lookup(path).is_none() {
                if let Some(i) = self.image.first_child_from(directory, start) {
                    let node = Node::PackageDirectory(i, directory.len());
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
                let Some(n) = Self::writable_file_key(path).and_then(|key| self.temporary_index(key)).map(Node::Temporary).or_else(|| Node::lookup(path)) else {
                    return -2;
                };
                n
            } else {
                return -2;
            };
            if let Node::RuntimeDirectory(i) = node {
                return self.directory_stat(i, out);
            }
            if let Node::PackageDirectory(..) = node {
                return Self::write_stat(out, 4, node.inode(), node.mode(), 0);
            }
            if let Node::Temporary(i) = node {
                let file = &self.temporary[i];
                let kind = if file.symlink { 0o120000 } else if file.fifo.is_some() { 0o010000 } else { 0o100000 };
                let result = Self::owned_stat(out, node.inode(), kind | file.mode, file.len() as u64);
                if file.name().is_empty() { out[16..24].fill(0); }
                out[88..96].copy_from_slice(&file.modified[0].to_ne_bytes());
                out[96..104].copy_from_slice(&file.modified[1].to_ne_bytes());
                return result;
            }
            (
                node.inode(),
                node.mode(),
                if let Some(k) = node.db_index() {
                    let Some(len) = self.db_lengths[k] else { return -2; };
                    len as u64
                } else if node == Node::Executable {
                    option_env!("NODE_FILE_SIZE")
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(0)
                } else {
                    node.contents().map_or(0, |v| v.len() as u64)
                },
            )
        };
        Self::write_stat(out, 0, inode, mode, len)
    }

    pub fn package_open(&self, dir: u64, path: &[u8], flags: u64) -> Option<Result<u64, i64>> {
        if dir as u32 != AT_FDCWD { return None; }
        let mut scratch = [0; 256];
        let path = self.package_path(path, &mut scratch)?;
        let index = self.visible_file_index(path)?;
        // Every packaged entry is a regular file, so O_NOFOLLOW is satisfied.
        const READ_ONLY_FLAGS: u64 = 0x80000 | 0x20000 | 0x8000 | 0x800; // CLOEXEC | NOFOLLOW | LARGEFILE | NONBLOCK
        Some(if flags & !READ_ONLY_FLAGS == 0 { Ok(index as u64) } else { Err(-13) })
    }

    pub fn package_seek_position(&self, index: usize, pos: u32, offset: i64, whence: u64) -> Result<u32, i64> {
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

    pub fn pipe_stat(inode: u64, out: &mut [u8]) -> i64 {
        Self::write_stat(out, 3, inode, 0o010600, 0)
    }

    pub fn process_maps_stat(out: &mut [u8]) -> i64 { Self::write_stat(out, 5, 1, 0o100444, 0) }

    pub fn package_stat(&self, index: u64, out: &mut [u8]) -> i64 {
        let Some((path, len)) = self.image.file(index as usize) else { return -9; };
        let executable = path.as_bytes() == package::EXECUTABLE_PATH
            || self.image.executables.contains(&path)
            || !crate::link::channel::PEER_FORK && crate::link::channel::WORKER_VMS != 0
                && crate::link::channel::WORKER_PROGRAMS.iter().any(|&(name, _)| name == path);
        Self::write_stat(out, 2, index + 1, if executable { 0o100555 } else { 0o100444 }, len)
    }

    pub fn owned_stat(out: &mut [u8], inode: u64, mode: u32, len: u64) -> i64 {
        let result = Self::write_stat(out, 0, inode, mode, len);
        out[28..32].copy_from_slice(&TEMP_OWNER.to_ne_bytes());
        out[32..36].copy_from_slice(&TEMP_OWNER.to_ne_bytes());
        result
    }

    pub fn write_stat(out: &mut [u8], device: u64, inode: u64, mode: u32, len: u64) -> i64 {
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

#[test]
fn packaged_stat_preserves_the_linux_record_layout() {
    let files = Files::new();
    let mut record = [0xff; 144];
    assert_eq!(files.readlink(b""), -2);
    for (index, (_, data)) in package::FILES.iter().enumerate() {
        let name = package::FILES[index].0.as_bytes();
        assert_eq!(files.package_open(u64::from(AT_FDCWD), name, 0x80000), Some(Ok(index as u64)));
        // Ruby opens its script with O_RDONLY | O_CLOEXEC | O_NONBLOCK.
        assert_eq!(files.package_open(u64::from(AT_FDCWD), name, 0xa0000), Some(Ok(index as u64)));
        assert_eq!(files.package_open(u64::from(AT_FDCWD), name, 0x80800), Some(Ok(index as u64)));
        assert_eq!(files.package_open(u64::from(AT_FDCWD), name, 0x80802), Some(Err(-13)));
        assert_eq!(files.package_open(u64::from(AT_FDCWD), name, 2), Some(Err(-13)));
        assert_eq!(files.package_open(3, name, 0), None);
        assert_eq!(files.readlink(name), -22);
        assert_eq!(files.package_stat(index as u64, &mut record), 0);
        let mut expected = [0u8; 144];
        expected[..8].copy_from_slice(&2u64.to_le_bytes());
        expected[8..16].copy_from_slice(&(index as u64 + 1).to_le_bytes());
        expected[16..24].copy_from_slice(&1u64.to_le_bytes());
        let mode = if name == package::EXECUTABLE_PATH
            || package::EXECUTABLES.iter().any(|path| path.as_bytes() == name)
            || !crate::link::channel::PEER_FORK && crate::link::channel::WORKER_VMS != 0 && crate::link::channel::WORKER_PROGRAMS.iter()
            .any(|&(path, _)| path.as_bytes() == name) { 0o100555u32 } else { 0o100444 };
        assert_eq!(files.access(u64::from(AT_FDCWD), name, 5), if mode == 0o100555 { 0 } else { -13 });
        assert_eq!(files.access(u64::from(AT_FDCWD), name, 2), 0);
        expected[24..28].copy_from_slice(&mode.to_le_bytes());
        expected[48..56].copy_from_slice(&(data.len() as u64).to_le_bytes());
        expected[56..64].copy_from_slice(&4096u64.to_le_bytes());
        assert_eq!(record, expected);
        let end = u32::try_from(data.len()).unwrap();
        assert_eq!(files.package_seek_position(index, 0, 0, 2), Ok(end));
        assert_eq!(files.package_seek_position(index, 4, -3, 1), Ok(1));
        assert_eq!(files.package_seek_position(index, 0, -1, 0), Err(-22));
        assert_eq!(files.package_seek_position(index, u32::MAX, 1, 1), Err(-75));
    }
    assert_eq!(files.package_stat(package::FILES.len() as u64, &mut record), -9);
}

#[test]
fn stat_reports_implicit_packaged_directories_at_component_boundaries() {
    let mut files = Files::new();
    let Some((path, _)) = package::PACKAGE_META.iter().find(|(p, _)| {
        p.rsplit_once('/').is_some_and(|(parent, _)| parent.len() > 1 && Node::lookup(parent.as_bytes()).is_none())
    }) else { return };
    let (parent, leaf) = path.rsplit_once('/').unwrap();
    let back = parent.rsplit('/').next().unwrap();
    let rpath = format!("{parent}/../{back}/{leaf}");
    let cwd = u64::from(AT_FDCWD);
    assert_eq!(files.package_open(cwd, rpath.as_bytes(), 0), files.package_open(cwd, path.as_bytes(), 0));
    for bad in [format!("{path}/../{leaf}"), format!("{parent}/missing-component/../{leaf}")] {
        assert_eq!(files.package_open(cwd, bad.as_bytes(), 0), None);
    }
    let fd = files.open(cwd, parent.as_bytes(), 0x10000);
    assert!(fd >= FILE_FD as i64);
    let mut names = std::collections::BTreeSet::new();
    let mut entries = [0u8; 320];
    loop {
        let n = files.entries(fd as u64, &mut entries).unwrap();
        if n == 0 { break; }
        let mut offset = 0;
        while offset < n {
            let record = &entries[offset..n];
            let len = u16::from_le_bytes(record[16..18].try_into().unwrap()) as usize;
            let name = record[19..len].split(|&b| b == 0).next().unwrap();
            assert!(names.insert(name.to_vec()));
            offset += len;
        }
    }
    assert!(names.contains(b".".as_slice()) && names.contains(b"..".as_slice()));
    assert!(names.contains(leaf.as_bytes()));
    assert_eq!(files.close(fd as u64), 0);
    let mut stat = [0; 144];
    for name in [parent.to_string(), format!("{parent}/")] {
        assert_eq!(files.stat(u64::from(AT_FDCWD), name.as_bytes(), 0x100, &mut stat), 0);
        assert_eq!(u32::from_ne_bytes(stat[24..28].try_into().unwrap()), 0o40555);
    }
    let absent = format!("{parent}-absent");
    assert_eq!(files.stat(u64::from(AT_FDCWD), absent.as_bytes(), 0, &mut stat), -2);
}

#[test]
fn independent_append_descriptors_write_at_the_current_end() {
    if TEMP_FILES == 0 { return; }
    let mut files = Files::new();
    let cwd = u64::from(AT_FDCWD);
    let path = b"/tmp/log";
    let a = files.create_temp(cwd, path, 0x441, 0o644).unwrap() as u64;
    let b = files.create_temp(cwd, path, 0x402, 0).unwrap() as u64;
    assert_eq!(files.write(a, b"a"), Ok(1));
    assert_eq!(files.write(b, b"b"), Ok(1));
    assert_eq!(files.write(a, b"c"), Ok(1));
    let mut bytes = [0; 3];
    assert_eq!(files.pread(b, 0, &mut bytes), Ok(3));
    assert_eq!(&bytes, b"abc");
}

#[test]
fn nginx_can_reopen_a_runtime_file_for_nonblocking_reads() {
    if TEMP_FILES == 0 { return; }
    let mut files = Files::new();
    let cwd = u64::from(AT_FDCWD);
    let path = b"/tmp/runtime.log";
    let writer = files.create_temp(cwd, path, 0x41, 0o600).unwrap() as u64;
    assert_eq!(files.write(writer, b"ready"), Ok(5));
    let reader = files.create_temp(cwd, path, 0x800, 0).unwrap();
    assert!(reader >= 0, "nonblocking open returned {reader}");
    let mut bytes = [0; 5];
    assert_eq!(files.read(reader as u64, &mut bytes), Ok(5));
    assert_eq!(&bytes, b"ready");
    assert_eq!(files.status_flags(reader as u64).unwrap() & 0x800, 0x800);
}

#[test]
fn runtime_pid_file_has_two_paths_and_is_separate_from_tmp() {
    if TEMP_FILES == 0 { return; }
    let mut files = Files::new();
    let cwd = u64::from(AT_FDCWD);
    let fd = files.create_temp(cwd, b"/var/run/service.pid", 0x42, 0o644).unwrap() as u64;
    assert_eq!(files.pwrite(fd, 0, b"32"), Ok(2));
    assert_eq!(files.write(fd, b"4"), Ok(1));
    let reader = files.create_temp(cwd, b"/run/service.pid", 0, 0).unwrap() as u64;
    let mut contents = [0; 2];
    assert_eq!(files.read(reader, &mut contents), Ok(2));
    assert_eq!(&contents, b"42");
    assert_eq!(files.create_temp(cwd, b"/tmp/service.pid", 0, 0), None);
    assert_eq!(files.unlink(b"/run/service.pid"), 0);
    assert_eq!(files.create_temp(cwd, b"/var/run/service.pid", 0, 0), None);
}

#[test]
fn nested_configuration_can_be_created_truncated_and_reopened() {
    if TEMP_FILES == 0 { return; }
    let mut files = Files::new();
    let cwd = u64::from(AT_FDCWD);
    let path = b"/tmp/server/nginx.conf";
    let flags = 0x80241; // O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC
    assert_eq!(files.mkdir(b"/tmp/server", 0o700), 0);
    let fd = files.create_temp(cwd, path, flags, 0o644).unwrap();
    assert_eq!(fd as u64, FILE_FD);
    assert_eq!(files.fchmod(fd as u64, 0o640), 0);
    let mut stat = [0; 144];
    assert_eq!(files.stat(cwd, path, 0, &mut stat), 0);
    assert_eq!(u32::from_ne_bytes(stat[24..28].try_into().unwrap()), 0o100640);
    assert_eq!(files.write(fd as u64, &[42; 6476]), Ok(6476));
    assert_eq!(files.read(fd as u64, &mut [0]), Err(-9));
    assert_eq!(files.close(fd as u64), 0);
    let reader = files.create_temp(cwd, path, 0, 0).unwrap() as u64;
    assert_eq!(files.read(reader, &mut [0; 4]), Ok(4));
    assert_eq!(files.create_temp(cwd, path, flags, 0o600), Some(fd + 1));
    assert_eq!(files.read(reader, &mut [0]), Ok(0));
}

#[test]
fn whole_file_write_lock_is_owned_by_the_process() {
    if TEMP_FILES == 0 { return; }
    let mut files = Files::new();
    let cwd = u64::from(AT_FDCWD);
    let fd = files.create_temp(cwd, b"/tmp/lock-test", 0x42, 0o600).unwrap() as u64;
    let mut lock = [0; 32];
    lock[..2].copy_from_slice(&1i16.to_ne_bytes());
    assert_eq!(files.record_lock(fd, false, &mut lock), 0);
    files.inherit(Fork::new(0, 1).unwrap());
    files.select_process(1).unwrap();
    assert_eq!(files.record_lock(fd, false, &mut lock), -11);
    let mut unlock = [0; 32];
    unlock[..2].copy_from_slice(&2i16.to_ne_bytes());
    assert_eq!(files.record_lock(fd, false, &mut unlock), 0);
    assert_eq!(files.record_lock(fd, false, &mut lock), -11);
    files.select_process(0).unwrap();
    let alias = files.duplicate(fd, 0, false) as u64;
    assert_eq!(files.close(alias), 0);
    files.select_process(1).unwrap();
    assert_eq!(files.record_lock(fd, false, &mut lock), 0);
    files.drop_process_files();
    files.select_process(0).unwrap();
    assert_eq!(files.record_lock(fd, false, &mut lock), 0);
}

#[test]
fn unnamed_tmpfs_files_are_independent_and_reusable() {
    if TEMP_FILES == 0 { return; }
    let mut files = Files::new();
    let cwd = u64::from(AT_FDCWD);
    let flags = O_TMPFILE | 2 | 0x80000;
    let first = u64::try_from(files.create_temp(cwd, b"/tmp/", flags, 0o600).unwrap()).unwrap();
    let second = u64::try_from(files.create_temp(cwd, b"/tmp", flags, 0o600).unwrap()).unwrap();
    let mut stat = [0; 144];
    assert_eq!(files.stat(first, b"", AT_EMPTY_PATH, &mut stat), 0);
    assert_eq!(&stat[16..24], &[0; 8]);
    assert_eq!(files.write(first, b"first"), Ok(5));
    assert_eq!(files.read(second, &mut [0]), Ok(0));
    assert_eq!(files.seek(first, 0, 0), 0);
    let mut data = [0; 5];
    assert_eq!(files.read(first, &mut data), Ok(5));
    assert_eq!(&data, b"first");
    assert_eq!(files.close(first), 0);
    assert_eq!(files.close(second), 0);
    for _ in 0..=TEMP_FILES {
        let fd = files.create_temp(cwd, b"/tmp", flags, 0o600).unwrap();
        assert_eq!(files.close(u64::try_from(fd).unwrap()), 0);
    }
}

#[test]
fn unlinked_temporary_inode_and_cursor_survive_fork() {
    if TEMP_FILES == 0 { return; }
    let mut files = Files::new();
    let cwd = u64::from(AT_FDCWD);
    let name = b"/tmp/heartbeat";
    // Importers probe optional source files under HOME using O_RDONLY | O_CLOEXEC.
    let read_flags = 0x80000;
    assert_eq!(files.create_temp(cwd, name, read_flags, 0), None);
    assert_eq!(files.open(cwd, name, read_flags), -2);
    let flags = 0x20000 | 0xc2;
    let fd = files.create_temp(cwd, name, flags, 0o600).unwrap() as u64;
    assert_eq!(fd, FILE_FD);
    assert_eq!(files.create_temp(cwd, name, flags, 0o600), Some(-17));
    files.write(fd, b"abc").unwrap();
    assert_eq!(files.unlink(name), 0);
    assert_eq!(files.unlink(name), -2);
    files.inherit(Fork::new(0, 3).unwrap());
    files.select_process(3).unwrap();
    assert_eq!(files.seek(fd, 0, 0), 0);
    let mut buf = [0u8; 1];
    assert_eq!(files.read(fd, &mut buf), Ok(1));
    assert_eq!(&buf, b"a");
    let mut times = [0; 32];
    times[16..24].copy_from_slice(&19i64.to_le_bytes());
    assert_eq!(files.update_file_time(fd, None, &times), 0);
    assert_eq!(files.close(fd), 0);
    files.select_process(0).unwrap();
    assert_eq!(files.read(fd, &mut buf), Ok(1));
    assert_eq!(&buf, b"b");
    let mut stat = [0; 144];
    assert_eq!(files.stat(fd, b"", AT_EMPTY_PATH, &mut stat), 0);
    assert_eq!(&stat[88..96], &19i64.to_le_bytes());
    assert_eq!(files.close(fd), 0);
}

#[test]
fn proc_listing_resumes_after_an_earlier_process_exits() {
    let mut files = Files::new();
    let fd = u64::try_from(files.open(u64::from(AT_FDCWD), b"/proc", 0x10000)).unwrap();
    let mut read = |pids: &[u32], out: &mut [u8]| {
        files.directory_entries(fd, out, core::iter::empty(), core::iter::empty(), pids)
    };
    let mut buf = [0; 32];
    let live = [1, 78, 0, 78, 12345];
    assert_eq!(read(&live, &mut buf[..8]), Err(-22));
    for expected in [b".".as_slice(), b"..", b"1", b"78"] {
        assert_eq!(read(&live, &mut buf), Ok(24));
        assert_eq!(buf[19..].split(|&b| b == 0).next().unwrap(), expected);
    }
    assert_eq!(read(&[1, 0, 0, 0, 12345], &mut buf), Ok(32));
    assert_eq!(&buf[19..25], b"12345\0");
}

#[test]
fn service_restart_restores_the_image_working_directory() {
    let mut files = Files::new();
    let cwd = package::WORKING_DIRECTORY;
    assert_eq!(files.directory(), cwd);
    assert_eq!(files.change_directory(b"/"), 0);
    assert_eq!(files.change_directory(cwd), 0);
    assert_eq!(files.change_directory(b"/www"), 0);
    files.reset_process(0).unwrap();
    assert_eq!(files.directory(), cwd);
}

#[test]
fn removed_child_cwd_cannot_follow_reused_directory_slot() {
    let mut files = Files::new();
    let events = crate::events::Events::new();
    let path = b"/tmp/project";
    assert_eq!(files.mkdir(path, 0o700), 0);
    assert_eq!(files.change_directory(path), 0);
    files.inherit(Fork::new(0, 1).unwrap());
    assert_eq!(files.change_directory(b".."), 0);
    assert_eq!(files.directory(), b"/tmp");
    assert_eq!(files.process_directory(1), Some(path.as_slice()));
    assert_eq!(files.remove_directory(path, &events), 0);
    assert_eq!(files.mkdir(path, 0o700), 0);
    files.select_process(1).unwrap();
    assert_eq!(files.process_directory(1), None);
    assert_eq!(files.change_directory(b".."), -2);
    assert_eq!(files.change_directory(b"missing/.."), -2);
    assert!(files.directory().is_empty());
    assert_eq!(files.change_directory(path), 0);
    assert_eq!(files.directory(), path);
    files.reset_process(1).unwrap();
    assert_eq!(files.remove_directory(path, &events), 0);
}

#[test]
fn child_inherits_directory_and_can_change_it_independently() {
    let mut files = Files::new();
    assert_eq!(files.change_directory(b"/www"), 0);
    assert_eq!(files.change_directory(b"hello.txt/.."), -20);
    assert_eq!(files.change_directory(b"missing/.."), -2);
    files.inherit(Fork::new(0, 1).unwrap());
    files.select_process(1).unwrap();
    assert_eq!(files.directory(), b"/www");
    assert_eq!(files.change_directory(b"./../.."), 0);
    assert_eq!(files.directory(), b"/");
    files.select_process(0).unwrap();
    assert_eq!(files.directory(), b"/www");
}

#[test]
fn access_checks_existence_and_executable_discovery() {
    let mut files = Files::new();
    let cwd = u64::from(AT_FDCWD);
    let path = b"/tmp/tool";
    assert_eq!(files.access(cwd, path, 0), -2);
    let fd = files.create_temp(cwd, path, 0x42, 0).unwrap();
    assert!(fd >= 0);
    assert_eq!(files.access(cwd, path, 6), 0);
    assert_eq!(files.access(cwd, path, 1), -13);
    assert_eq!(files.access(cwd, path, 8), -22);
    for mode in [0o001, 0o010, 0o100] {
        assert_eq!(files.fchmod(fd as u64, mode), 0);
        assert_eq!(files.access(cwd, path, 7), 0);
    }
    assert_eq!(files.close(fd as u64), 0);
    assert_eq!(files.unlink(path), 0);
    assert_eq!(files.access(cwd, path, 6), -2);
}

#[test]
fn temporary_directory_mode_survives_duplicate_mkdir() {
    let mut files = Files::new();
    let path = b"/tmp/runtime";
    files.umask(0o027);
    assert_eq!(files.mkdir(path, 0o777), 0);
    assert_eq!(files.mkdir(path, 0o700), -17);
    let mut stat = [0; 144];
    assert_eq!(files.stat(AT_FDCWD.into(), path, 0, &mut stat), 0);
    assert_eq!(u32::from_ne_bytes(stat[24..28].try_into().unwrap()), 0o40750);
}

#[test]
fn temporary_working_directory_supports_chmod_and_nested_logs() {
    let mut files = Files::new();
    assert_eq!(Node::TmpDir.mode(), 0o41777);
    assert_eq!(files.mkdir(b"/tmp/service/logs", 0o755), -2);
    assert_eq!(files.mkdir(b"/tmp/service", 0o700), 0);
    assert_eq!(files.chmod_path(b"/tmp/service", 0o755), Some(0));
    assert_eq!(files.chown_directory(b"/tmp/service", 65534, u32::MAX), 0);
    assert_eq!(files.chown_directory(b"/tmp/service", 0, 65534), -1);
    assert_eq!(files.chown_directory(b"/tmp/missing", 65534, 65534), -2);
    assert_eq!(files.mkdir(b"/tmp/service/logs", 0o700), 0);
    assert_eq!(files.mkdir(b"/tmp/service/../outside", 0o700), -2);
    let mut stat = [0; 144];
    for (path, mode) in [(b"/tmp/service".as_slice(), 0o40755u32), (b"/tmp/service/logs", 0o40700)] {
        assert_eq!(files.stat(AT_FDCWD.into(), path, 0, &mut stat), 0);
        assert_eq!(u32::from_ne_bytes(stat[24..28].try_into().unwrap()), mode);
    }
}

#[test]
fn replacing_a_worker_releases_only_that_workers_database_locks() {
    let mut files = Files::new();
    let parent = 0;
    let worker = PROCESS_TABLES - 1;
    let mut parent_only = LockOwners::EMPTY;
    parent_only.set(parent, true);
    files.db_readers[2] = parent_only;
    files.db_readers[2].set(worker, true);
    files.db_writers[3].set(worker, true);
    files.db_writers[4] = parent_only;
    assert_eq!(files.db_readers[2].other(parent), Some(worker as u32));
    assert_eq!(files.db_readers[2].other(worker), Some(parent as u32));
    files.inherit(Fork::new(parent, worker).unwrap());
    assert_eq!(files.db_readers[2], parent_only);
    assert_eq!(files.db_writers[3], LockOwners::EMPTY);
    assert_eq!(files.db_writers[4], parent_only);
}

#[test]
fn configured_database_survives_closing_all_process_descriptors() {
    let mut files = Files::new();
    let cwd = u64::from(AT_FDCWD);
    let fd = files.open(cwd, b"/db", 0x42);
    if !SQLITE_FILES {
        assert_eq!(fd, -2);
        return;
    }
    let fd = u64::try_from(fd).unwrap();
    assert_eq!(files.pwrite(fd, 0, b"record"), Ok(6));
    assert_eq!(files.close(fd), 0);
    files.select_process(3).unwrap();
    let reader = u64::try_from(files.open(cwd, b"/db", 0)).unwrap();
    let mut data = [0; 6];
    assert_eq!(files.pread(reader, 0, &mut data), Ok(6));
    assert_eq!(&data, b"record");
}

#[test]
fn urandom_reads_partial_words_and_reports_character_device() {
    let mut files = Files::new();
    let fd = files.open(u64::from(AT_FDCWD), b"/dev/urandom", 0x80000);
    assert!(fd >= 0);
    let mut stat = [0; 144];
    assert_eq!(files.stat(fd as u64, b"", AT_EMPTY_PATH, &mut stat), 0);
    assert_eq!(u32::from_le_bytes(stat[24..28].try_into().unwrap()), 0o20444);
    let mut bytes = [0xab; 19];
    assert_eq!(files.read(fd as u64, &mut bytes[1..18]), Ok(17));
    assert_eq!((bytes[0], bytes[18]), (0xab, 0xab));
    assert_eq!(files.read(fd as u64, &mut []), Ok(0));
}

#[test]
fn concurrent_worker_spawn_files_remain_readable_after_close() {
    if crate::link::channel::WORKER_VMS == 0 { return; }
    let mut files = Files::new();
    let (workers, steps) = if crate::link::channel::PEER_FORK { (1, 16) } else { (2, 64) };
    for worker in 0..workers {
        for step in 0..steps {
            let path = format!("/tmp/worker-{worker}-arg-{step}");
            let fd = files.create_temp(u64::from(AT_FDCWD), path.as_bytes(), 0xc2, 0o600).unwrap();
            assert!(fd >= 0);
            let size = if step % 4 == 0 { 513 } else { 1 };
            assert_eq!(files.write(fd as u64, &[step; 513][..size]), Ok(size));
            assert_eq!(files.close(fd as u64), 0);
        }
    }
    for worker in 0..workers {
        let last = steps - 1;
        let path = format!("/tmp/worker-{worker}-arg-{last}");
        let fd = files.create_temp(u64::from(AT_FDCWD), path.as_bytes(), 0, 0).unwrap();
        let mut byte = [0];
        assert_eq!(files.read(fd as u64, &mut byte), Ok(1));
        assert_eq!(byte, [last]);
        assert_eq!(files.close(fd as u64), 0);
    }
}

#[test]
fn passenger_instance_files_share_the_temporary_storage_budget() {
    if TEMP_FILES == 0 { return; }
    let mut files = Files::new();
    for dir in ["/tmp/passenger.test", "/tmp/passenger.test/agents.s", "/tmp/passenger.test/apps.s",
                "/tmp/passenger.test/web_server_info", "/tmp/passenger.test/spawn"] {
        assert_eq!(files.mkdir(dir.as_bytes(), 0o700), 0);
    }
    let names = ["properties.json", "lock", "watchdog.pid", "core.pid", "full_admin_password.txt",
                 "creation_finalized", "web_server_info/control_process.pid", "read_only_admin_password.txt"];
    for (index, name) in names.iter().enumerate() {
        let path = format!("/tmp/passenger.test/{name}");
        let fd = files.create_temp(u64::from(AT_FDCWD), path.as_bytes(), 0xc2, 0o600).unwrap();
        assert!(fd >= 0);
        assert_eq!(files.write(fd as u64, &[index as u8]), Ok(1));
        assert_eq!(files.close(fd as u64), 0);
    }
    for (index, name) in names.iter().enumerate() {
        let path = format!("/tmp/passenger.test/{name}");
        let fd = files.create_temp(u64::from(AT_FDCWD), path.as_bytes(), 0, 0).unwrap();
        let mut byte = [0xff];
        assert_eq!(files.read(fd as u64, &mut byte), Ok(1));
        assert_eq!(byte, [index as u8]);
        assert_eq!(files.close(fd as u64), 0);
    }
}

#[test]
fn flock_follows_open_file_descriptions_through_fork_and_last_close() {
    if TEMP_FILES == 0 { return; }
    let mut f = Files::new();
    let path = b"/tmp/lock";
    let a = f.create_temp(u64::from(AT_FDCWD), path, 0x42, 0o600).unwrap() as u64;
    assert_eq!(f.flock(a, 2).0, 0);
    f.inherit(Fork::new(0, 1).unwrap());
    assert_eq!(f.close(a), 0);
    let b = f.create_temp(u64::from(AT_FDCWD), path, 2, 0).unwrap() as u64;
    assert_eq!(f.flock(b, 1 | 4).0, -11);
    f.select_process(1).unwrap();
    assert_eq!(f.flock(a, 1).0, 0);
    f.select_process(0).unwrap();
    assert_eq!(f.flock(b, 1).0, 0);
    assert_eq!(f.flock(b, 2 | 4).0, -11);
    f.select_process(1).unwrap();
    assert_eq!(f.close(a), 0);
    f.select_process(0).unwrap();
    assert_eq!(f.flock(b, 2).0, 0);
    assert_eq!(f.flock(b, 8).0, 0);
}

#[test]
fn separate_image_roots_have_their_own_names_lengths_and_working_directory() {
    let a = Files::for_image(ImageDirectory { packed: [IndexPart::EMPTY; 2], executables: &[], files: &[("/first/file", 7)], empty_dirs: &[], cwd: b"/first" }, WritableStorage::new());
    let b = Files::for_image(ImageDirectory { packed: [IndexPart::EMPTY; 2], executables: &[], files: &[("/second/file", 19)], empty_dirs: &[], cwd: b"/second" }, WritableStorage::new());
    for (root, own, other, directory, length) in [
        (&a, b"/first/file".as_slice(), b"/second/file".as_slice(), b"/first".as_slice(), 7),
        (&b, b"/second/file".as_slice(), b"/first/file".as_slice(), b"/second".as_slice(), 19),
    ] {
        assert_eq!(root.directory(), directory);
        assert_eq!(root.package_open(u64::from(AT_FDCWD), own, 0), Some(Ok(0)));
        assert_eq!(root.package_open(u64::from(AT_FDCWD), other, 0), None);
        assert_eq!(root.package_seek_position(0, 0, 0, 2), Ok(length));
    }
}

#[test]
fn two_filesystems_can_write_the_same_path_independently() {
    let cwd = u64::from(AT_FDCWD);
    let mut first = Files::new();
    let mut second = Files::new();
    let mut surviving = Vec::new();
    for path in [b"/db".as_slice(), b"/db-journal", b"/tmp/same"] {
        let temporary = path.starts_with(b"/tmp/");
        if (temporary && TEMP_FILES == 0) || (!temporary && !SQLITE_FILES) { continue; }
        let open = |files: &mut Files| -> u64 {
            let fd = if temporary { files.create_temp(cwd, path, 0x42, 0o600).unwrap() }
                     else { files.open(cwd, path, 0x42) };
            u64::try_from(fd).unwrap()
        };
        let a = open(&mut first);
        let b = open(&mut second);
        assert_eq!(first.pwrite(a, 0, b"one"), Ok(3));
        assert_eq!(second.pwrite(b, 0, b"two"), Ok(3));
        let mut data = [0; 3];
        assert_eq!(first.pread(a, 0, &mut data), Ok(3));
        assert_eq!(&data, b"one");
        assert_eq!(first.close(a), 0);
        assert_eq!(second.pread(b, 0, &mut data), Ok(3));
        assert_eq!(&data, b"two");
        surviving.push(b);
    }
    drop(first);
    for fd in surviving {
        let mut data = [0; 3];
        assert_eq!(second.pread(fd, 0, &mut data), Ok(3));
        assert_eq!(&data, b"two");
        assert_eq!(second.close(fd), 0);
    }
}

#[test]
fn temporary_descriptor_supports_sparse_database_sized_offsets() {
    if TEMP_FILES == 0 { return; }
    let mut files = Files::new();
    let fd = files.create_temp(u64::from(AT_FDCWD), b"/tmp/sparse", 0x42, 0o600).unwrap() as u64;
    let end = 1500 * 1024 * 1024;
    assert_eq!(files.truncate(fd, end), 0);
    assert_eq!(files.pwrite(fd, end - 1, &[42]), Ok(1));
    let mut bytes = [1; 2];
    assert_eq!(files.pread(fd, end - 2, &mut bytes), Ok(2));
    assert_eq!(bytes, [0, 42]);
    assert_eq!(files.truncate(fd, end - 1), 0);
    assert_eq!(files.truncate(fd, end), 0);
    assert_eq!(files.pread(fd, end - 2, &mut bytes), Ok(2));
    assert_eq!(bytes, [0, 0]);
}

#[test]
fn writable_root_lists_immediate_children_and_resumes_from_cookie() {
    if TEMP_FILES == 0 { return; }
    let mut files = Files::new();
    let cwd = u64::from(AT_FDCWD);
    assert_eq!(files.mkdir(b"/tmp/data", 0o700), 0);
    for path in [b"/tmp/data/hidden".as_slice(), b"/tmp/visible"] {
        let fd = files.create_temp(cwd, path, 0x42, 0o600).unwrap();
        assert!(fd >= 0);
        assert_eq!(files.close(fd as u64), 0);
    }
    let root = u64::try_from(files.open(cwd, b"/tmp", 0x10000)).unwrap();
    let mut names = Vec::new();
    let mut buf = [0; 32];
    loop {
        let n = files.entries(root, &mut buf).unwrap();
        if n == 0 { break; }
        let record = &buf[19..n];
        names.push(record[..record.iter().position(|&b| b == 0).unwrap()].to_vec());
    }
    assert_eq!(names, [b".".as_slice(), b"..", b"data", b"visible"]);
}

#[test]
fn replacing_a_file_preserves_both_open_inodes() {
    if TEMP_FILES == 0 { return; }
    let mut files = Files::new();
    let events = crate::events::Events::new();
    let cwd = u64::from(AT_FDCWD);
    let src = files.create_temp(cwd, b"/tmp/src", 0x42, 0o600).unwrap() as u64;
    let dst = files.create_temp(cwd, b"/tmp/dst", 0x42, 0o600).unwrap() as u64;
    assert_eq!(files.write(src, b"A"), Ok(1));
    assert_eq!(files.write(dst, b"B"), Ok(1));
    assert_eq!(files.rename(b"/tmp/src\0/tmp/missing/entry\0", &events), -2);
    assert_eq!(files.rename(b"/tmp/src\0/tmp/dst\0", &events), 0);
    assert_eq!(files.create_temp(cwd, b"/tmp/src", 0, 0), None);
    let reopened = files.create_temp(cwd, b"/tmp/dst", 0, 0).unwrap() as u64;
    for (fd, expected) in [(src, b'A'), (dst, b'B'), (reopened, b'A')] {
        let mut data = [0];
        assert_eq!(files.pread(fd, 0, &mut data), Ok(1));
        assert_eq!(data[0], expected);
    }
}

#[test]
fn trailing_slashes_do_not_leak_directory_slots() {
    let mut files = Files::new();
    let events = crate::events::Events::new();
    for _ in 0..=TEMP_DIRS {
        assert_eq!(files.mkdir(b"/tmp/.cache", 0o700), 0);
        assert_eq!(files.mkdir(b"/tmp/.cache/sub", 0o700), 0);
        assert_eq!(files.remove_directory(b"/tmp/.cache/", &events), -39);
        assert_eq!(files.remove_directory(b"/tmp/.cache/sub//", &events), 0);
        assert_eq!(files.remove_directory(b"/tmp/.cache/", &events), 0);
        assert_eq!(files.remove_directory(b"/tmp/.cache", &events), -2);
    }
}

#[test]
fn writable_directory_lookup_tracks_roots_children_and_removal() {
    let mut files = Files::new();
    let events = crate::events::Events::new();
    if let Some(root) = extra_mount() {
        assert_eq!(files.temporary_directory_index(root), Some(0));
    }
    let path = b"/tmp/lookup-child";
    assert_eq!(files.mkdir(path, 0o700), 0);
    let index = files.temporary_directory_index(path).unwrap();
    assert!(files.temporary_directories[index].matches(path));
    assert_eq!(files.temporary_directory_index(b"/tmp2/lookup-child"), None);
    assert_eq!(files.remove_directory(path, &events), 0);
    assert_eq!(files.temporary_directory_index(path), None);
}

#[test]
fn mounted_cache_directories_are_bounded_and_reusable() {
    if extra_mount().is_none() { return; }
    let mut files = Files::new();
    let events = crate::events::Events::new();
    // The mount point itself occupies the first directory slot.
    let limit = option_env!("CONTAINER_TMPFS_DIRS").filter(|s| !s.is_empty())
        .map_or(MOUNTED_FILES / 2, |s| s.parse::<usize>().unwrap());
    for index in 1..limit {
        assert_eq!(files.mkdir(format!("/tmp/{index:02x}").as_bytes(), 0o700), 0);
    }
    assert_eq!(files.mkdir(b"/tmp/overflow", 0o700), -28);
    assert_eq!(files.remove_directory(b"/tmp/01", &events), 0);
    assert_eq!(files.mkdir(b"/tmp/reused", 0o700), 0);
}

#[test]
fn configured_mount_keeps_its_own_directory_entries() {
    let Some(root) = extra_mount() else { return; };
    let mut files = Files::new();
    let cwd = u64::from(AT_FDCWD);
    let nested = [root, b"/nested"].concat();
    assert_eq!(files.mkdir(&nested, 0o700), 0);
    for (parent, value) in [(nested.as_slice(), b'A'), (b"/tmp".as_slice(), b'B')] {
        let path = [parent, b"/record"].concat();
        let fd = files.create_temp(cwd, &path, 0x42, 0o600).unwrap() as u64;
        assert_eq!(files.write(fd, &[value]), Ok(1));
        assert_eq!(files.close(fd), 0);
    }
    for (parent, expected) in [(nested.as_slice(), b'A'), (b"/tmp".as_slice(), b'B')] {
        let path = [parent, b"/record"].concat();
        let fd = files.create_temp(cwd, &path, 0, 0).unwrap() as u64;
        let mut value = [0];
        assert_eq!(files.read(fd, &mut value), Ok(1));
        assert_eq!(value[0], expected);
        assert_eq!(files.close(fd), 0);
    }
    let events = crate::events::Events::new();
    let cross = [nested.as_slice(), b"/record\0/tmp/record\0"].concat();
    assert_eq!(files.rename(&cross, &events), -18);
    let fd = files.open(cwd, root, 0x10000) as u64;
    let mut entries = [0; 256];
    let n = files.entries(fd, &mut entries).unwrap();
    assert!(entries[..n].windows(7).any(|s| s == b"nested\0"));
    assert!(!entries[..n].windows(7).any(|s| s == b"record\0"));
}

#[test]
fn mounted_service_can_create_and_reopen_its_startup_files() {
    let Some(root) = extra_mount() else { return; };
    let mut files = Files::new();
    let cwd = u64::from(AT_FDCWD);
    let paths: Vec<_> = (0..TEMP_FILES).map(|i| [root, format!("/file-{i}").as_bytes()].concat()).collect();
    for path in &paths {
        let fd = files.create_temp(cwd, path, 0xc2, 0o600).unwrap();
        assert!(fd >= 0, "create returned {fd}");
        assert_eq!(files.close(fd as u64), 0);
    }
    let overflow = [root, b"/overflow"].concat();
    assert_eq!(files.create_temp(cwd, &overflow, 0xc2, 0o600), Some(-28));
    for path in paths.iter().rev() {
        let fd = files.create_temp(cwd, path, 0, 0).unwrap();
        assert!(fd >= 0);
        assert_eq!(files.close(fd as u64), 0);
    }
}

#[test]
fn mounted_directory_supports_startup_writability_probe() {
    let Some(root) = extra_mount() else { return; };
    let cwd = u64::from(AT_FDCWD);
    let mut files = Files::new();
    assert_eq!(files.readlink(root), -22);
    let directory = [root, b"/"].concat();
    assert_eq!(files.stat(cwd, &directory, 0, &mut [0; 144]), 0);
    assert_eq!(files.change_directory(&directory), 0);
    assert_eq!(files.directory(), root);
    assert_eq!(files.change_directory(b"/"), 0);
    let probe = [root, b"/is_writable"].concat();
    let fd = files.create_temp(cwd, &probe, 0x1e8, 0o640).unwrap();
    assert!(fd >= 0);
    assert_eq!(files.sync(fd as u64), 0);
    assert_eq!(files.close(fd as u64), 0);
    assert_eq!(files.access(cwd, &probe, 4), 0);
    let fd = files.create_temp(cwd, &probe, 0, 0).unwrap() as u64;
    assert_eq!(files.fchmod(fd, 0o004), 0);
    assert_eq!(files.access(cwd, &probe, 4), 0);
    assert_eq!(files.close(fd), 0);
    assert_eq!(files.unlink(&probe), 0);
}

#[test]
fn merged_directory_order_preserves_file_indexes() {
    let image = ImageDirectory {
        packed: [IndexPart::EMPTY; 2],
        executables: &[],
        files: &[("/b", 7), ("/e", 9)],
        empty_dirs: &[(0, "/a/"), (2, "/c/"), (3, "/d/"), (5, "/f/")],
        cwd: b"/",
    };
    assert!(image.entries().eq([("/a/", 0), ("/b", 0), ("/c/", 0), ("/d/", 0), ("/e", 1), ("/f/", 0)]));
    assert_eq!(image.entry(6), None);
}

#[test]
fn empty_packaged_directory_lists_only_dot_entries() {
    let mut files = Files::for_image(
        ImageDirectory { packed: [IndexPart::EMPTY; 2], executables: &[], files: &[], empty_dirs: &[(0, "/etc/service.d/")], cwd: b"/" },
        WritableStorage::new(),
    );
    let fd = u64::try_from(files.open(u64::from(AT_FDCWD), b"/etc/service.d", 0x10000)).unwrap();
    assert_eq!(files.directory_name(fd), Some(b"/etc/service.d".as_slice()));
    let mut entry = [0; 24];
    for name in [b".\0".as_slice(), b"..\0"] {
        assert_eq!(files.entries(fd, &mut entry), Ok(entry.len()));
        assert_eq!(entry[18], 4);
        assert_eq!(&entry[19..19 + name.len()], name);
    }
    assert_eq!(files.entries(fd, &mut entry), Ok(0));
}

#[test]
fn mounted_peer_child_can_use_spare_handles_for_regular_files() {
    if !crate::link::channel::PEER_FORK || extra_mount().is_none() { return; }
    let mut files = Files::new();
    files.select_process(crate::link::channel::worker_table(0)).unwrap();
    for i in 0..=OPEN_FILES {
        let name = format!("/tmp/data-{i}");
        let fd = files.create_temp(u64::from(AT_FDCWD), name.as_bytes(), 0xc2, 0o600).unwrap();
        assert!(fd >= 0, "open file {i} returned {fd}");
    }
}

#[test]
fn mounted_directory_can_open_with_table_files_still_live() {
    let Some(root) = extra_mount() else { return; };
    let mut files = Files::new();
    let cwd = u64::from(AT_FDCWD);
    for i in 0..24 {
        let name = format!("/tmp/table-{i}");
        let fd = files.create_temp(cwd, name.as_bytes(), 0xc2, 0o600).unwrap();
        assert!(fd >= 0, "table {i} returned {fd}");
    }
    let dir = files.open(cwd, root, 0x10000);
    assert!(dir >= 0, "directory open returned {dir}");
    assert_eq!(files.sync(dir as u64), 0);
}

#[test]
fn duplicate_flags_are_private_and_only_last_close_reclaims_the_description() {
    let mut files = Files::new();
    let cwd = u64::from(AT_FDCWD);
    let fd = u64::try_from(files.open(cwd, b"/dev/null", 2)).unwrap();
    let copy = u64::try_from(files.duplicate(fd, 0, true)).unwrap();
    assert_eq!(files.cloexec(fd).copied(), Some(false));
    assert_eq!(files.cloexec(copy).copied(), Some(true));
    files.inherit(Fork::new(0, 1).unwrap());
    files.drop_process_files();
    files.select_process(1).unwrap();
    assert_eq!(files.close(fd), 0);
    assert_eq!(files.descriptions.iter().flatten().count(), 1);
    assert_eq!(files.write(copy, b"ok"), Ok(2));
    files.inherit(Fork::new(0, 1).unwrap());
    assert!(files.descriptions.iter().all(Option::is_none));
    assert_eq!(files.close(copy), -9);
}

#[test]
fn open_description_pool_recycles_after_a_child_drops_its_table() {
    let mut files = Files::new();
    let cwd = u64::from(AT_FDCWD);
    // Fill the process table, then keep its descriptions live only in the child.
    let mut count = 0;
    loop {
        let fd = files.open(cwd, b"/dev/null", 2);
        if fd == -24 { break; }
        assert!(fd >= 0 && count < HANDLE_SLOTS);
        count += 1;
    }
    assert!(count >= OPEN_FILES);
    files.inherit(Fork::new(0, 1).unwrap());
    files.reset_process(0).unwrap();
    assert_eq!(files.descriptions.iter().flatten().count(), count);
    files.reset_process(1).unwrap();
    assert!(files.descriptions.iter().all(Option::is_none));
    for _ in 0..count { assert!(files.open(cwd, b"/dev/null", 2) >= 0); }
    assert_eq!(files.open(cwd, b"/dev/null", 2), -24);
}

#[test]
fn large_mount_can_add_schema_files_after_initialization() {
    let Some(root) = extra_mount() else { return; };
    if !crate::link::channel::LARGE_KERNEL_STACK { return; }
    let mut files = Files::new();
    let cwd = u64::from(AT_FDCWD);
    for i in 0..320 {
        let name = format!("{}/metadata-{i}", core::str::from_utf8(root).unwrap());
        let fd = files.create_temp(cwd, name.as_bytes(), 0xc2, 0o600).unwrap();
        assert!(fd >= 0, "file {i} returned {fd}");
        assert_eq!(files.close(fd as u64), 0);
    }
}

#[test]
fn exec_closes_only_marked_file_slots_in_the_selected_process() {
    let mut files = Files::new();
    let fd = u64::try_from(files.open(u64::from(AT_FDCWD), b"/dev/null", 2)).unwrap();
    let copy = u64::try_from(files.duplicate(fd, 0, true)).unwrap();
    files.inherit(Fork::new(0, 1).unwrap());
    files.select_process(1).unwrap();
    files.close_on_exec();
    assert_eq!(files.close(copy), -9);
    assert_eq!(files.write(fd, b"child"), Ok(5));
    files.select_process(0).unwrap();
    assert_eq!(files.write(copy, b"parent"), Ok(6));
    assert_eq!(files.cloexec(copy).copied(), Some(true));
}

#[test]
fn file_allocation_respects_image_aliases_in_the_same_process() {
    if HIGH_FILE_FDS.is_empty() { return; }
    let pages = crate::link::channel::PackageSlots::test_pages();
    let pool = crate::link::channel::PackageSlots::replies(pages.leak());
    let mut files = Files::with_packages(pool);
    let table = pool.table(0).unwrap();
    let source = table.open(1, false).unwrap();
    let fd = HIGH_FILE_FDS.start;
    assert_eq!(files.available_fd(fd, true), Some(fd));
    assert_eq!(table.duplicate_high(source, fd, false), Some(fd as i64));
    assert_ne!(files.available_fd(fd, true), Some(fd));
    files.select_process(1).unwrap();
    assert_eq!(files.available_fd(fd, true), Some(fd));
    files.select_process(0).unwrap();
    assert!(table.close(fd));
    assert_eq!(files.available_fd(fd, true), Some(fd));
}

#[test]
fn executable_discovery_uses_the_image_manifest() {
    let files = Files::for_image(ImageDirectory {
        packed: [IndexPart::EMPTY; 2],
        files: &[("/bin/helper", 7), ("/bin/input", 7)],
        executables: &["/bin/helper"],
        empty_dirs: &[],
        cwd: b"/",
    }, WritableStorage::new());
    assert_eq!(files.program_path(1), Some(b"/bin/helper".as_slice()));
    for invalid in [0, 2, u32::MAX] { assert_eq!(files.program_path(invalid), None); }
    assert_eq!(files.access(u64::from(AT_FDCWD), b"/bin/helper", 1), 0);
    assert_eq!(files.access(u64::from(AT_FDCWD), b"/bin/input", 1), -13);
}

#[test]
fn sorted_image_lookup_matches_merged_directory_order() {
    const FRONT: IndexPart = PackedIndex::<1, 6>::new(&[("/lib/b", 2)]).view();
    const BACK: IndexPart = PackedIndex::<1, 7>::new(&[("/lib2/c", 3)]).view();
    let image = ImageDirectory {
        files: &[("/lib-old", 0), ("/lib/a", 1)],
        packed: [FRONT, BACK],
        executables: &[],
        empty_dirs: &[(0, "/empty/"), (2, "/lib/0/"), (6, "/z/")],
        cwd: b"/",
    };
    // The merged range spans empty directories, plain and packed files.
    assert_eq!(image.after_subtree(3, b"/lib/"), 5);
    assert_eq!(image.entry(5).unwrap().0, "/lib2/c");
    for name in ["/", "/empty", "/lib", "/lib/0", "/lib-old", "/lib/a", "/lib/b", "/lib2/c", "/lib2", "/z", "/zz"] {
        let path = name.as_bytes();
        assert_eq!(image.search_file(path).ok(), image.files.iter().chain(&[("/lib/b", 2), ("/lib2/c", 3)]).position(|(p, _)| *p == name));
        for query in [name.to_string(), format!("{name}/")] {
            let start = image.search_file(query.as_bytes()).unwrap_or_else(|i| i);
            assert_eq!(image.first_child_from(path, start), image.first_child(path), "{query}");
        }
        assert_eq!(image.first_child(path), image.entries().position(|(p, _)|
            p.strip_prefix(name).is_some_and(|suffix| suffix.starts_with('/'))));
    }
}

#[test]
fn packaged_directory_cursor_skips_subtrees_across_duplicate_handles() {
    let mut files = Files::for_image(ImageDirectory {
        packed: [IndexPart::EMPTY; 2],
        executables: &[],
        files: &[("/a", 1), ("/dir-old", 1), ("/dir/a/1", 1), ("/dir/a/2", 1),
            ("/dir/a/3", 1), ("/dir/b", 1), ("/dir/d", 1), ("/dir2/e", 1)],
        empty_dirs: &[(6, "/dir/c/")],
        cwd: b"/",
    }, WritableStorage::new());
    let fd = u64::try_from(files.open(u64::from(AT_FDCWD), b"/dir", 0x10000)).unwrap();
    let copy = u64::try_from(files.duplicate(fd, 0, false)).unwrap();
    let mut entry = [0; 24];
    for (index, name) in [".", "..", "a", "b", "c", "d"].iter().enumerate() {
        let handle = [fd, copy][index % 2];
        assert_eq!(files.entries(handle, &mut entry[..16]), Err(-22));
        assert_eq!(files.entries(handle, &mut entry), Ok(24));
        assert_eq!(&entry[19..19+name.len()], name.as_bytes());
        if *name == "a" {
            // Two dot entries plus the five raw entries before /dir/b.
            assert_eq!(i64::from_ne_bytes(entry[8..16].try_into().unwrap()), 7);
        }
        assert_eq!(entry[19+name.len()], 0);
    }
    assert_eq!(files.entries(copy, &mut entry), Ok(0));
    assert_eq!(files.seek(fd, 0, 0), 0);
    assert_eq!(files.entries(copy, &mut entry), Ok(24));
    assert_eq!(&entry[19..21], b".\0");
}


#[test]
fn script_header_requires_executable_storage_and_preserves_offset() {
    let mut files = Files::new();
    let path = b"/tmp/runner";
    let mut bytes = [0; 16];
    assert_eq!(files.script_header(path, &mut bytes), Err(-2));
    let fd = files.create_temp(u64::from(AT_FDCWD), path, 0x42, 0o600).unwrap();
    assert!(fd >= 0);
    let fd = fd as u64;
    assert_eq!(files.write(fd, b"#!/bin/sh\necho hi\n"), Ok(18));
    assert_eq!(files.script_header(path, &mut bytes), Err(-13));
    assert_eq!(files.fchmod(fd, 0o700), 0);
    assert_eq!(files.script_header(path, &mut bytes), Ok(16));
    assert_eq!(&bytes, b"#!/bin/sh\necho h");
    assert_eq!(files.read(fd, &mut bytes), Ok(0));
}

#[test]
fn mounted_tree_uses_configured_path_and_inode_budgets() {
    if extra_mount().is_none() { return; }
    let mut files = Files::new();
    let cwd = u64::from(AT_FDCWD);
    let limit = option_env!("CONTAINER_TMPFS_PATH_BYTES").filter(|s| !s.is_empty())
        .map_or(112, |s| s.parse::<usize>().unwrap());
    let mut parent = b"/tmp/".to_vec();
    parent.resize(limit - 8, b'd');
    assert_eq!(files.mkdir(&parent, 0o700), 0);
    for i in 0..TEMP_FILES {
        let path = [parent.as_slice(), format!("/{i:07}").as_bytes()].concat();
        let fd = files.create_temp(cwd, &path, 0x42, 0o600).unwrap();
        assert!(fd >= 0, "file {i}: {fd}");
        assert_eq!(files.close(fd as u64), 0);
    }
    assert_eq!(files.create_temp(cwd, b"/tmp/overflow", 0x42, 0o600), Some(-28));
}

#[test]
fn tmpfs_sqlite_shared_and_reserved_locks_are_independent() {
    if TEMP_FILES == 0 { return; }
    let mut files = Files::new();
    let fd = files.create_temp(u64::from(AT_FDCWD), b"/tmp/cache.db", 0x42, 0o600).unwrap() as u64;
    let lock = |kind: i16, offset: i64, len: i64| {
        let mut bytes = [0; 32];
        bytes[..2].copy_from_slice(&kind.to_ne_bytes());
        bytes[8..16].copy_from_slice(&(0x40000000 + offset).to_ne_bytes());
        bytes[16..24].copy_from_slice(&len.to_ne_bytes());
        bytes
    };
    assert_eq!(files.record_lock(fd, false, &mut lock(0, 0, 1)), 0);
    assert_eq!(files.record_lock(fd, false, &mut lock(0, 2, 510)), 0);
    assert_eq!(files.record_lock(fd, false, &mut lock(2, 0, 1)), 0);
    files.inherit(Fork::new(0, 1).unwrap());
    files.select_process(1).unwrap();
    assert_eq!(files.record_lock(fd, false, &mut lock(1, -0x40000000, 0)), -11);
    assert_eq!(files.record_lock(fd, false, &mut lock(1, 2, 1)), -22);
    let mut shared = lock(1, 2, 510);
    assert_eq!(files.record_lock(fd, true, &mut shared), 0);
    assert_eq!(shared[0], 0);
    assert_eq!(shared[16..24], 510i64.to_ne_bytes());
    assert_eq!(files.record_lock(fd, false, &mut lock(1, 1, 1)), 0);
    assert_eq!(files.record_lock(fd, false, &mut lock(1, 2, 510)), -11);
    files.select_process(0).unwrap();
    let mut query = lock(1, 1, 1);
    assert_eq!(files.record_lock(fd, true, &mut query), 0);
    assert_eq!(query[0], 1);
    assert_eq!(files.close(fd), 0);
    files.select_process(1).unwrap();
    assert_eq!(files.record_lock(fd, false, &mut lock(1, 2, 510)), 0);
}

#[test]
fn tmpfs_wal_index_locks_report_the_conflicting_byte() {
    if TEMP_FILES == 0 { return; }
    let mut files = Files::new();
    let fd = files.create_temp(u64::from(AT_FDCWD), b"/tmp/cache.db-shm", 0x42, 0o600).unwrap() as u64;
    let lock = |kind: i16, start: i64, len: i64| {
        let mut bytes = [0; 32];
        bytes[..2].copy_from_slice(&kind.to_ne_bytes());
        bytes[8..16].copy_from_slice(&start.to_ne_bytes());
        bytes[16..24].copy_from_slice(&len.to_ne_bytes());
        bytes
    };
    let mut query = lock(1, 128, 1);
    assert_eq!(files.record_lock(fd, true, &mut query), 0);
    assert_eq!(query[0], 2);
    assert_eq!(files.record_lock(fd, false, &mut lock(0, 128, 1)), 0);
    assert_eq!(files.record_lock(fd, false, &mut lock(1, 120, 3)), 0);
    files.inherit(Fork::new(0, 1).unwrap());
    files.select_process(1).unwrap();
    assert_eq!(files.record_lock(fd, false, &mut lock(1, 123, 5)), 0);
    assert_eq!(files.record_lock(fd, false, &mut lock(1, 128, 1)), -11);
    let mut query = lock(0, 121, 1);
    assert_eq!(files.record_lock(fd, true, &mut query), 0);
    assert_eq!(query[0], 1);
    assert_eq!(query[8..16], 121i64.to_ne_bytes());
    files.select_process(0).unwrap();
    assert_eq!(files.record_lock(fd, false, &mut lock(2, 0, 0)), 0);
    files.select_process(1).unwrap();
    assert_eq!(files.record_lock(fd, false, &mut lock(1, 120, 9)), 0);
}

#[test]
fn mounted_image_unlink_hides_name_across_recreation_but_preserves_open_index() {
    let mut files = Files::for_image(ImageDirectory {
        packed: [IndexPart::EMPTY; 2], executables: &[], empty_dirs: &[], cwd: b"/",
        files: &[("/etc/static", 1), ("/tmp/sub/generated", 17)],
    }, WritableStorage::new());
    let cwd = u64::from(AT_FDCWD);
    let path = b"/tmp/sub/generated";
    let mut record = [0; 144];
    assert_eq!(files.package_open(cwd, path, 0), Some(Ok(1)));
    assert_ne!(files.unlink(b"/etc/static"), 0);
    assert_eq!(files.package_open(cwd, b"/etc/static", 0), Some(Ok(0)));
    assert_eq!(files.unlink(path), 0);
    assert_eq!(files.unlink(path), -2);
    assert_eq!(files.access(cwd, path, 0), -2);
    assert_eq!(files.package_open(cwd, path, 0), None);
    assert_eq!(files.package_stat(1, &mut record), 0);
    assert_eq!(files.package_seek_position(1, 0, 0, 2), Ok(17));
    let dir = u64::try_from(files.open(cwd, b"/tmp/sub", 0x10000)).unwrap();
    let mut entries = [0; 256];
    let n = files.entries(dir, &mut entries).unwrap();
    assert!(!entries[..n].windows(9).any(|s| s == b"generated"));
    let fd = u64::try_from(files.create_temp(cwd, path, 0x41, 0o644).unwrap()).unwrap();
    assert_eq!(files.access(cwd, path, 0), 0);
    let reopened = u64::try_from(files.open(cwd, b"/tmp/sub", 0x10000)).unwrap();
    let n = files.entries(reopened, &mut entries).unwrap();
    assert!(entries[..n].windows(9).any(|s| s == b"generated"));
    assert_eq!(files.close(fd), 0);
    assert_eq!(files.unlink(path), 0);
    assert_eq!(files.access(cwd, path, 0), -2);
}

#[test]
fn packed_paths_preserve_byte_boundaries_and_sizes() {
    const TAIL: IndexPart = PackedIndex::<2, 5>::new(&[("/é", 0), ("/z", u32::MAX as u64)]).view();
    assert_eq!(TAIL.file(0), Some(("/é", 0)));
    assert_eq!(TAIL.file(1), Some(("/z", u32::MAX as u64)));
    assert_eq!(TAIL.file(2), None);
    assert_eq!(IndexPart::EMPTY.file(0), None);
}

#[test]
fn queued_and_inherited_file_references_survive_table_replacement() {
    if TEMP_FILES == 0 { return; }
    let mut files = Files::new();
    let fd = files.create_temp(u64::from(AT_FDCWD), b"/tmp/shared", 0xc2, 0o600).unwrap() as u64;
    let id = files.hold_file(fd).unwrap();
    let i = usize::from(id);
    assert!(files.duplicate(fd, FILE_FD, true) >= 0);
    assert_eq!(files.redirect_low(fd, 1, false), Some(1));
    let fork = Fork::new(0, 1).unwrap();
    files.inherit(fork);
    files.inherit(fork);
    assert_eq!(files.references[i], 7);
    files.drop_process_files();
    files.select_process(1).unwrap();
    files.close_on_exec();
    assert_eq!(files.references[i], 3);
    files.drop_process_files();
    assert_eq!(files.references[i], 1);
    let received = files.install_file(id, false).unwrap();
    assert_eq!(files.hold_file(received), Some(id));
    assert_eq!(files.close(received), 0);
    assert!(files.descriptions[i].is_some());
    files.drop_file(id);
    assert!(files.descriptions[i].is_none());
    assert_eq!(files.references[i], 0);
}
