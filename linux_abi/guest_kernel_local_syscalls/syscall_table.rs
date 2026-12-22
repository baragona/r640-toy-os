// SPDX-License-Identifier: GPL-2.0-only
#![forbid(unsafe_code)]
// Per-syscall routing table: handle in the guest kernel, forward concurrently, or
// forward exclusively, with the service op and argument layout.
pub(super) use toy_abi::service_request_numbers;
use service_request_numbers::*;

pub const DUP3: u64 = 292;
pub const SCHED_GETPARAM: u64 = 143;
pub const SCHED_GETSCHEDULER: u64 = 145;
pub const SCHED_GETAFFINITY: u64 = 204;
pub const GETCPU: u64 = 309;
pub const WRITEV: u64 = 20;
pub const PREADV: u64 = 295;
pub const PWRITEV: u64 = 296;
pub const PREADV2: u64 = 327;
pub const PWRITEV2: u64 = 328;
pub const PPOLL: u64 = 271;


#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyscallRoute { GuestKernel, Concurrent, Exclusive }

#[derive(Clone, Copy)]
pub enum SyscallArguments {
    Direct, One, Two, Three, ConnectedIo, EpollSize, SignalMask, AtPath, AtPathOnly, AtPathFlags, RemoveDirectory,
    DupFlags, Owner, PathMode, AtMode, Path, PathOutput, LinkAt, Statx, Task,
}

// Scheduling applies to the original number, even when two ABI variants
// share a service operation. Unlisted calls always rendezvous first.
#[derive(Clone, Copy)]
struct SyscallSpec { route: SyscallRoute, op: u16, layout: SyscallArguments }

const SYMLINKAT: u64 = 266;
const FCHOWNAT: u64 = 260;
const MKDIRAT: u64 = 258;
const FCHMODAT: u64 = 268;
const FCHMODAT2: u64 = 452;
const COUNT: usize = FCHMODAT2 as usize + 1;
static CALLS: [Option<SyscallSpec>; COUNT] = {
    use super::{LOCAL_NUMBERS, RT_SIGACTION};
    use SyscallArguments::*;
    use SyscallRoute::*;
    let mut calls = [None; COUNT];
    macro_rules! register {
        ($route:ident, $layout:ident, $($number:expr $(=> $op:expr)?),+ $(,)?) => {$({
            let nr: u64 = $number;
            let op: u64 = register!(@target nr $(, $op)?);
            assert!(op < COUNT as u64 && calls[nr as usize].is_none());
            calls[nr as usize] = Some(SyscallSpec { route: $route, op: op as u16, layout: $layout });
        })+};
        (@target $nr:ident) => { $nr };
        (@target $nr:ident, $op:expr) => { $op };
    }

    let mut i = 0;
    while i < LOCAL_NUMBERS.len() {
        register!(GuestKernel, Direct, LOCAL_NUMBERS[i]);
        i += 1;
    }
    register!(Concurrent, Direct, READ, WRITE, WRITEV, POLL, EPOLL_CTL, RT_SIGACTION);
    // These queries read group state under its lock and only copy to existing
    // writable mappings. Multi-vCPU worker retirement still synchronizes separately.
    register!(Concurrent, Direct, SCHED_GETPARAM, SCHED_GETSCHEDULER, SCHED_GETAFFINITY, GETCPU);
    register!(Concurrent, One, EPOLL_CREATE1);
    register!(Concurrent, ConnectedIo, SENDTO => WRITE, RECVFROM => READ);
    register!(Concurrent, SignalMask, EPOLL_PWAIT);

    // Address space, process, thread, clock and signal operations.
    register!(Exclusive, Direct, 9, 10, 11, 12, 28, 158, 318,
        15, 56, 57, 58, 59, 60, 61, 62, 112, 128, 130, 131, 202, 230, 231, 234);
    register!(Exclusive, Task, 247 => 61, 435 => 56); // waitid, clone3

    register!(Exclusive, Direct, IOCTL, FCNTL, PREAD, PWRITE, READV,
        SELECT, 270, PPOLL, CONNECT, SENDMSG, RECVMSG, BIND,
        SOCKETPAIR, SETSOCKOPT, GETSOCKOPT,
        GETCWD, FCHDIR, GETDENTS64, OPENAT, MKNODAT, NEWFSTATAT,
        UNLINKAT, UTIMENSAT, FALLOCATE, PIPE2, PRLIMIT64, FACCESSAT2, 5, 138,
        ACCEPT4 => ACCEPT, PREADV => READV, PWRITEV => WRITEV,
        PREADV2 => READV, PWRITEV2 => WRITEV);
    register!(Exclusive, Three, SOCKET, LSEEK, FCHOWN, ACCEPT, GETSOCKNAME, GETPEERNAME, EPOLL_WAIT => EPOLL_PWAIT);
    register!(Exclusive, EpollSize, EPOLL_CREATE => EPOLL_CREATE1);
    register!(Exclusive, Two, DUP2, EVENTFD2, PIDFD_OPEN, LISTEN, SHUTDOWN, FLOCK, FCHMOD, FTRUNCATE);
    register!(Exclusive, DupFlags, DUP3 => DUP2);
    register!(Exclusive, One, CLOSE, DUP, FSYNC, FDATASYNC, UMASK, 22 => PIPE2);
    register!(Exclusive, Owner, CHOWN, LCHOWN => CHOWN, FCHOWNAT => CHOWN);
    register!(Exclusive, PathMode, MKDIR, CHMOD, MEMFD_CREATE);
    register!(Exclusive, AtMode, MKDIRAT => MKDIR, FCHMODAT => CHMOD, FCHMODAT2 => CHMOD);
    register!(Exclusive, Path, UNLINK, CHDIR);
    register!(Exclusive, AtPathFlags, RENAME, SYMLINK);
    register!(Exclusive, LinkAt, SYMLINKAT => SYMLINK);
    register!(Exclusive, PathOutput, READLINK);
    register!(Exclusive, AtPath, 21 => FACCESSAT2, 4 => NEWFSTATAT, 6 => NEWFSTATAT, 137 => NEWFSTATAT);
    // No extended attributes are stored. listxattr and llistxattr return
    // an empty list for existing paths and preserve the service's lookup errors.
    register!(Exclusive, AtPathOnly, 194 => FACCESSAT2, 195 => FACCESSAT2);
    register!(Exclusive, AtPathFlags, 2 => OPENAT, 133 => MKNODAT);
    register!(Exclusive, RemoveDirectory, 84 => UNLINKAT);
    register!(Exclusive, Statx, 332 => NEWFSTATAT);
    calls
};

pub fn syscall_spec(nr: u64) -> Option<(SyscallRoute, u64, SyscallArguments)> {
    let spec = CALLS.get(usize::try_from(nr).ok()?)?.as_ref()?;
    Some((spec.route, u64::from(spec.op), spec.layout))
}

pub fn route(nr: u64) -> SyscallRoute {
    syscall_spec(nr).map_or(SyscallRoute::Exclusive, |spec| spec.0)
}

// A wake only validates the address and updates the serialized wait queue.
// A wait still needs a stable comparison with the user word.
pub fn exit_route(nr: u64, second: u64) -> SyscallRoute {
    if nr == 202 && super::futex_wake(second) {
        SyscallRoute::Concurrent
    } else {
        route(nr)
    }
}

#[test]
fn futex_only_wakes_skip_the_translation_rendezvous() {
    for flags in (0..1024).chain([u64::MAX, 1 << 32 | 1]) {
        assert_eq!(exit_route(202, flags) == SyscallRoute::Concurrent,
            matches!(flags, 1 | 10 | 129 | 138 | 257 | 266 | 385 | 394));
        assert_eq!(exit_route(10, flags), SyscallRoute::Exclusive);
    }
}

#[test]
fn every_rewrite_has_a_registered_target() {
    for spec in CALLS.iter().flatten() {
        assert!(CALLS[spec.op as usize].is_some());
    }
    for nr in [400, COUNT as u64, 1 << 32, u64::MAX] {
        assert!(syscall_spec(nr).is_none());
        assert_eq!(route(nr), SyscallRoute::Exclusive);
    }
}


pub fn canonical_call(gpr: &[u64; 15], op: u64, layout: SyscallArguments) -> (u64, u64, u64, u64, u64) {
    use SyscallArguments::*;
    const AT_FDCWD: u64 = -100i64 as u64;
    let (nr, a, b, c, d) = (gpr[0], gpr[5], gpr[4], gpr[3], gpr[9]);
    match layout {
        Task => (nr, a, b, c, d), // unsupported task variants fall through to ENOSYS
        Direct => (op, a, b, c, d),
        Three => (op, a, b, c, 0),
        ConnectedIo => {
            if gpr[7] == 0 && gpr[8] == 0 { (op, a, b, c, d) }
            else { (nr, a, b, c, d) }
        }
        EpollSize => (op, 0, a, 1, 0), // legacy size hint present
        SignalMask => (op, a, b, c, gpr[7]),
        Statx => (op, a, b, gpr[7], c & 0x1100),
        AtPath => (op, AT_FDCWD, a, b, if nr == 6 { 0x100 } else { 0 }), // lstat
        AtPathOnly => (op, AT_FDCWD, a, 0, 0),
        RemoveDirectory => (op, AT_FDCWD, a, 0x200, 0),
        AtPathFlags => (op, AT_FDCWD, a, b, c),
        One => (op, a, 0, 0, 0),
        Two => (op, a, b, 0, 0),
        DupFlags => (op, u64::from(a as u32), u64::from(b as u32), 0, DUP_DISTINCT | u64::from(c as u32)),
        // Pack the path flags above the 32-bit gid in the existing RPC word.
        Owner => {
            let (dir, path, uid, gid, flags) = match nr {
                FCHOWNAT => (a, b, c, d, gpr[7]),
                LCHOWN => (AT_FDCWD, a, b, c, 0x100),
                _ => (AT_FDCWD, a, b, c, 0),
            };
            (op, dir, path, (flags << 32) | u64::from(gid as u32), uid)
        },
        PathMode => (op, AT_FDCWD, a, 0, b),
        AtMode => (op, a, b, if nr == FCHMODAT2 { u64::from(d as u32) } else { 0 }, c),
        Path => (op, 0, a, 0, 0),
        LinkAt => (op, b, a, c, 0),
        PathOutput => (op, 0, a, b, c),
    }
}

#[test]
fn empty_attribute_lists_only_check_the_path() {
    for nr in [194, 195] {
        let mut regs = [u64::MAX; 15];
        regs[0] = nr;
        regs[5] = 0x1234;
        let (route, op, layout) = syscall_spec(nr).unwrap();
        assert_eq!(route, SyscallRoute::Exclusive);
        assert_eq!(canonical_call(&regs, op, layout), (FACCESSAT2, -100i64 as u64, 0x1234, 0, 0));
    }
}

// Keep the guest registers intact for both sides of clone. Unsupported
// process creation features retain ENOSYS for libc's legacy fallback.
pub fn task_call(g: &[u64; 15], copy_in: impl FnOnce(usize, &mut [u8]) -> Result<(), i32>) -> Result<(u64, [u64; 6]), i32> {
    let args = [g[5], g[4], g[3], g[9], g[7], g[8]];
    let Some((_, op, SyscallArguments::Task)) = syscall_spec(g[0]) else { return Ok((g[0], args)); };
    match op {
        56 => {
            let [ptr, size, ..] = args;
            if size < 64 { return Err(22); }
            if size > 88 { return Err(38); }
            let mut data = [0; 88];
            copy_in(ptr as usize, &mut data[..size as usize])?;
            let word = |i: usize| u64::from_le_bytes(data.as_chunks::<8>().0[i]);
            if word(0) != 0x003d0f00 || word(4) != 0 || data[64..].iter().any(|&x| x != 0) {
                return Err(38);
            }
            let top = word(5).checked_add(word(6)).ok_or(22)?;
            // The low end may contain an inaccessible pthread guard page.
            // The common clone path validates the initial SP and TID/TLS pointers.
            if word(5) == 0 || word(6) == 0 { return Err(22); }
            Ok((op, [word(0), top, word(3), word(2), word(7), 0]))
        }
        61 => {
            let [kind, id, info, options, usage, _] = args;
            let pid = match kind { 0 => u64::MAX, 1 if id > 0 && id <= i32::MAX as u64 => id, _ => return Err(22) };
            if !matches!(options, 4 | 5) || usage != 0 { return Err(22); }
            Ok((op, [pid, info, options & 1, 0, 0, 0]))
        }
        _ => Err(38),
    }
}

#[test]
fn mkdirat_preserves_directory_and_mode() {
    let mut regs = [u64::MAX; 15];
    regs[0] = MKDIRAT;
    regs[5] = 17;
    regs[4] = 0x1234;
    regs[3] = 0o750;
    let (_, op, layout) = syscall_spec(MKDIRAT).unwrap();
    assert_eq!(canonical_call(&regs, op, layout), (MKDIR, 17, 0x1234, 0, 0o750));
}

#[test]
fn ownership_preserves_flags_and_unsigned_gid() {
    let mut regs = [0; 15];
    regs[0] = FCHOWNAT;
    regs[5] = 17;
    regs[4] = 0x1234;
    regs[3] = 42;
    regs[9] = u64::MAX;
    regs[7] = 0x100;
    let (_, op, layout) = syscall_spec(FCHOWNAT).unwrap();
    assert_eq!(canonical_call(&regs, op, layout), (CHOWN, 17, 0x1234, 0x100_ffff_ffff, 42));
}
