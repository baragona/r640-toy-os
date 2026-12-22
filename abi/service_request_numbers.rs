// SPDX-License-Identifier: GPL-2.0-only
// Operation numbers for requests the guest kernel forwards to the service VM
// (mostly Linux syscall numbers plus private extensions).
pub const READ: u64 = 0;
pub const WRITE: u64 = 1;
pub const READLINK: u64 = 89;
pub const LSEEK: u64 = 8;
pub const DUP: u64 = 32;
pub const DUP2: u64 = 33;
pub const CLOSE: u64 = 3;
pub const FCNTL: u64 = 72;
pub const IOCTL: u64 = 16;
pub const POLL: u64 = 7;
pub const SETSOCKOPT: u64 = 54;
pub const SOCKET: u64 = 41;
pub const ACCEPT: u64 = 43;
pub const SENDTO: u64 = 44;
pub const RECVFROM: u64 = 45;
pub const GETSOCKNAME: u64 = 51;
pub const ACCEPT4: u64 = 288;
pub const GETCWD: u64 = 79;
pub const PRLIMIT64: u64 = 302;
pub const BIND: u64 = 49;
pub const LISTEN: u64 = 50;
pub const GETDENTS64: u64 = 217;
pub const OPENAT: u64 = 257;
pub const NEWFSTATAT: u64 = 262;
pub const EPOLL_CTL: u64 = 233;
pub const EPOLL_WAIT: u64 = 232;
pub const EPOLL_PWAIT: u64 = 281;
pub const EVENTFD2: u64 = 290;
pub const PIDFD_OPEN: u64 = 434;
pub const EPOLL_CREATE: u64 = 213;
pub const EPOLL_CREATE1: u64 = 291;
pub const CHOWN: u64 = 92;
pub const FCHOWN: u64 = 93;
pub const LCHOWN: u64 = 94;
pub const CHMOD: u64 = 90;
pub const FCHMOD: u64 = 91;
pub const SOCKETPAIR: u64 = 53;
pub const PIPE2: u64 = 293;
pub const SHUTDOWN: u64 = 48;
pub const PREAD: u64 = 17;
pub const PWRITE: u64 = 18;
pub const UTIMENSAT: u64 = 280;
pub const UMASK: u64 = 95;
pub const MKNODAT: u64 = 259;
pub const MKDIR: u64 = 83;
pub const CONNECT: u64 = 42;
pub const GETSOCKOPT: u64 = 55;
pub const GETPEERNAME: u64 = 52;
pub const SELECT: u64 = 23;
pub const FSYNC: u64 = 74;
pub const FDATASYNC: u64 = 75;
pub const MEMFD_CREATE: u64 = 319;
pub const FALLOCATE: u64 = 285;
pub const FTRUNCATE: u64 = 77;
pub const UNLINKAT: u64 = 263;
pub const FACCESSAT2: u64 = 439;
pub const SYMLINK: u64 = 88;
pub const RENAME: u64 = 82;
pub const UNLINK: u64 = 87;
pub const FLOCK: u64 = 73;
pub const CHDIR: u64 = 80;
pub const FCHDIR: u64 = 81;
pub const SENDMSG: u64 = 46;
pub const RECVMSG: u64 = 47;
pub const READV: u64 = 19;

// The low 32 bits carry Linux flags. dup3 requires distinct descriptors
// even when those flags are zero.
pub const DUP_DISTINCT: u64 = 1 << 32;

// SENDMSG appends little-endian fd words after its counted payload.
// RECVMSG carries control capacity in the upper half of the flags word.
// A rights reply ends with a count byte followed by a separate flags byte.
pub const RIGHTS_TRUNCATED: u8 = 0x80;
