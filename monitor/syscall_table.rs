// SPDX-License-Identifier: GPL-2.0-only
use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Route { Shim, Concurrent, Exclusive }

#[derive(Clone, Copy)]
pub(super) enum Arguments {
    Direct, One, Two, Three, ConnectedIo, EpollSize, SignalMask, AtPath, AtPathOnly, AtPathFlags, RemoveDirectory,
    DupFlags, Owner, PathMode, Path, PathOutput, Statx, Task,
}

// Scheduling applies to the original number, even when two ABI variants
// share a service operation. Unlisted calls always rendezvous first.
#[derive(Clone, Copy)]
struct Spec { route: Route, op: u16, layout: Arguments }

const COUNT: usize = FACCESSAT2 as usize + 1;
static CALLS: [Option<Spec>; COUNT] = {
    use super::super::shim_syscalls::*;
    use Arguments::*;
    use Route::*;
    let mut calls = [None; COUNT];
    macro_rules! register {
        ($route:ident, $layout:ident, $($number:expr $(=> $op:expr)?),+ $(,)?) => {$({
            let nr: u64 = $number;
            let op: u64 = register!(@target nr $(, $op)?);
            assert!(op < COUNT as u64 && calls[nr as usize].is_none());
            calls[nr as usize] = Some(Spec { route: $route, op: op as u16, layout: $layout });
        })+};
        (@target $nr:ident) => { $nr };
        (@target $nr:ident, $op:expr) => { $op };
    }

    let mut i = 0;
    while i < LOCAL_NUMBERS.len() {
        register!(Shim, Direct, LOCAL_NUMBERS[i]);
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
        GETCWD, FCHDIR, RENAME, SYMLINK, GETDENTS64, OPENAT, MKNODAT, NEWFSTATAT,
        UNLINKAT, UTIMENSAT, FALLOCATE, PIPE2, PRLIMIT64, FACCESSAT2, 5,
        ACCEPT4 => ACCEPT, PREADV => READV, PWRITEV => WRITEV,
        PREADV2 => READV, PWRITEV2 => WRITEV);
    register!(Exclusive, Three, SOCKET, LSEEK, FCHOWN, ACCEPT, GETSOCKNAME, GETPEERNAME, EPOLL_WAIT => EPOLL_PWAIT);
    register!(Exclusive, EpollSize, EPOLL_CREATE => EPOLL_CREATE1);
    register!(Exclusive, Two, DUP2, EVENTFD2, LISTEN, SHUTDOWN, FLOCK, FCHMOD, FTRUNCATE);
    register!(Exclusive, DupFlags, DUP3 => DUP2);
    register!(Exclusive, One, CLOSE, DUP, FSYNC, FDATASYNC, UMASK, 22 => PIPE2);
    register!(Exclusive, Owner, CHOWN, LCHOWN => CHOWN);
    register!(Exclusive, PathMode, MKDIR, CHMOD);
    register!(Exclusive, Path, UNLINK, CHDIR);
    register!(Exclusive, PathOutput, READLINK);
    register!(Exclusive, AtPath, 21 => FACCESSAT2, 4 => NEWFSTATAT, 6 => NEWFSTATAT);
    // No extended attributes are stored. listxattr and llistxattr return
    // an empty list for existing paths and preserve the service's lookup errors.
    register!(Exclusive, AtPathOnly, 194 => FACCESSAT2, 195 => FACCESSAT2);
    register!(Exclusive, AtPathFlags, 2 => OPENAT, 133 => MKNODAT);
    register!(Exclusive, RemoveDirectory, 84 => UNLINKAT);
    register!(Exclusive, Statx, 332 => NEWFSTATAT);
    calls
};

pub(super) fn syscall_spec(nr: u64) -> Option<(Route, u64, Arguments)> {
    let spec = CALLS.get(usize::try_from(nr).ok()?)?.as_ref()?;
    Some((spec.route, u64::from(spec.op), spec.layout))
}

pub fn route(nr: u64) -> Route {
    syscall_spec(nr).map_or(Route::Exclusive, |spec| spec.0)
}

// A wake only validates the address and updates the serialized wait queue.
// A wait still needs a stable comparison with the user word.
pub fn exit_route(nr: u64, second: u64) -> Route {
    if nr == 202 && super::super::shim_syscalls::futex_wake(second) {
        Route::Concurrent
    } else {
        route(nr)
    }
}

#[test]
fn futex_only_wakes_skip_the_translation_rendezvous() {
    for flags in (0..1024).chain([u64::MAX, 1 << 32 | 1]) {
        assert_eq!(exit_route(202, flags) == Route::Concurrent,
            matches!(flags, 1 | 10 | 129 | 138 | 257 | 266 | 385 | 394));
        assert_eq!(exit_route(10, flags), Route::Exclusive);
    }
}

#[test]
fn every_rewrite_has_a_registered_target() {
    for spec in CALLS.iter().flatten() {
        assert!(CALLS[spec.op as usize].is_some());
    }
    for nr in [400, COUNT as u64, 1 << 32, u64::MAX] {
        assert!(syscall_spec(nr).is_none());
        assert_eq!(route(nr), Route::Exclusive);
    }
}

#[test]
fn empty_attribute_lists_only_check_the_path() {
    for nr in [194, 195] {
        let mut regs = [u64::MAX; 15];
        regs[0] = nr;
        regs[5] = 0x1234;
        let (route, op, layout) = syscall_spec(nr).unwrap();
        assert_eq!(route, Route::Exclusive);
        assert_eq!(canonical_call(&regs, op, layout), (FACCESSAT2, -100i64 as u64, 0x1234, 0, 0));
    }
}
