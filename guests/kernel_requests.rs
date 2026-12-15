#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-2.0-only
// x86-64 Linux syscall numbers. A call is four little-endian words (number
// and three scalar arguments) followed by optional copied bytes. A return
// is a signed word followed by read data. Each thread slot can have one call in flight.
pub const READ: u64 = 0;
pub const WRITE: u64 = 1;
// Internal lookup only. The service returns bytes, never an executable grant.
pub const SCRIPT_HEADER: u64 = 59;
pub const SCRIPT_BYTES: usize = 256;
pub const READLINK: u64 = 89;
pub const LSEEK: u64 = 8;
pub const DUP: u64 = 32;
pub const DUP2: u64 = 33;
// The low 32 bits carry Linux flags. dup3 requires distinct descriptors
// even when those flags are zero.
pub const DUP_DISTINCT: u64 = 1 << 32;
pub const CLOSE: u64 = 3;
pub const FCNTL: u64 = 72;
pub const IOCTL: u64 = 16;
pub const FIONBIO: u64 = 0x5421;
pub const FIOASYNC: u64 = 0x5452;
// Only these requests have a known input pointer. No guest address is
// forwarded for other commands, including ioctls without a third argument.
pub fn ioctl_reads_int(command: u64) -> bool { matches!(command, FIONBIO | FIOASYNC) }
pub const F_SETOWN: u64 = 8;
pub const F_GETOWN: u64 = 9;
// pollfd records occupy the request body. Only revents returns, in order.
pub const POLLFD_BYTES: usize = 8;
pub const POLL: u64 = 7;
pub const SETSOCKOPT: u64 = 54;
pub const SOCKET: u64 = 41;
pub const ACCEPT: u64 = 43;
pub const SENDTO: u64 = 44;
pub const RECVFROM: u64 = 45;
pub const GETSOCKNAME: u64 = 51;
pub const ACCEPT4: u64 = 288;
pub const GETCWD: u64 = 79;
pub const RLIMIT_BYTES: usize = 2 * size_of::<u64>();
pub const PRLIMIT64: u64 = 302;
pub const MSG_NOSIGNAL: u64 = 0x4000;
pub const MSG_MORE: u64 = 0x8000;
pub const MSG_PEEK: u64 = 2;
// Private hint above Linux’s 32-bit flags. Streams can accept a prefix,
// but a packet socket must reject an incomplete record before delivery.
pub const SENDMSG_TRUNCATED: u64 = 1 << 32;

// SENDMSG appends little-endian fd words after its counted payload.
// RECVMSG carries control capacity in the upper half of the flags word.
// A rights reply ends with a count byte, with the high bit marking truncation.
pub const RIGHTS_TRUNCATED: u8 = 0x80;
pub const MSG_CMSG_CLOEXEC: u64 = 1 << 30;
pub const MSG_DONTWAIT: u64 = 0x40;
pub const SOCK_NONBLOCK: u64 = 0x800;
pub const SOCK_CLOEXEC: u64 = 0x80000;
pub const SOCKADDR_BYTES: usize = 16;
// Linux sockaddr_un has a two-byte family and a 108-byte sun_path.
pub const UNIX_ADDRESS_BYTES: usize = 110;
pub fn valid_socket_address(bytes: &[u8]) -> bool {
    match bytes {
        [1, 0, ..] => bytes.len() <= UNIX_ADDRESS_BYTES,
        [2, 0, ..] => bytes.len() == SOCKADDR_BYTES,
        _ => false,
    }
}

#[test]
fn socket_address_lengths_follow_the_address_family() {
    assert!(valid_socket_address(&[1, 0]));
    assert!(valid_socket_address(&[1, 0, b'/', b's', 0]));
    assert!(!valid_socket_address(&[1]));
    assert!(!valid_socket_address(&[2, 0]));
    let mut address = [0; UNIX_ADDRESS_BYTES + 1];
    address[0] = 1;
    assert!(valid_socket_address(&address[..UNIX_ADDRESS_BYTES]));
    assert!(!valid_socket_address(&address));
    address[0] = 2;
    assert!(valid_socket_address(&address[..SOCKADDR_BYTES]));
    assert!(!valid_socket_address(&address[..SOCKADDR_BYTES+1]));
}
pub const BIND: u64 = 49;
pub const LISTEN: u64 = 50;
pub const GETDENTS64: u64 = 217;
pub const OPENAT: u64 = 257;
pub const NEWFSTATAT: u64 = 262;
pub const STAT_BYTES: usize = 144;
pub const HEADER: usize = 32;
pub const LIMIT: usize = super::channel::SOCKET_PAYLOAD;
// Private READ/WRITE request marker. Regular files and blocking pipe writes can
// acknowledge a full chunk and request another. Other I/O may return short.
pub const ASK_FILE_CONTINUATION: u64 = u64::MAX;
pub const CONTINUE_FILE_IO: u64 = u64::MAX - 1;
pub const FULL_FILE_CHUNK: i64 = LIMIT as i64 + 1;
pub fn word(bytes: &[u8], index: usize) -> Option<u64> {
    let start = index.checked_mul(8)?;
    Some(u64::from_le_bytes(
        bytes.get(start..start.checked_add(8)?)?.try_into().ok()?,
    ))
}
pub const EPOLL_CTL: u64 = 233;
pub const EPOLL_WAIT: u64 = 232;
pub const EPOLL_PWAIT: u64 = 281;
pub const EVENTFD2: u64 = 290;
pub const EPOLL_CREATE: u64 = 213;
pub const EPOLL_CREATE1: u64 = 291;
pub const CHOWN: u64 = 92;
pub const FCHOWN: u64 = 93;
pub const LCHOWN: u64 = 94;
pub const CHMOD: u64 = 90;
pub const FCHMOD: u64 = 91;
pub const SOCKETPAIR: u64 = 53;
pub const PIPE2: u64 = 293;
pub const EPOLL_EVENT_BYTES: usize = 12;
pub const SHUTDOWN: u64 = 48;
pub const PREAD: u64 = 17;
pub const PWRITE: u64 = 18;
pub const UTIMENSAT: u64 = 280;
pub const UMASK: u64 = 95;
pub const UNAME: u64 = 63;
pub const UTS_BYTES: usize = 6 * 65;
pub const MKNODAT: u64 = 259;
pub const MKDIR: u64 = 83;
pub const CONNECT: u64 = 42;
pub const GETSOCKOPT: u64 = 55;
pub const GETPEERNAME: u64 = 52;
pub const SELECT: u64 = 23;
// x86-64 fd_set. The first word of each set travels in the header.
// The body carries the rest of read, then the rest of write. Replies
// contain both complete sets, padded to the original two-word minimum.
pub const FD_SET_BYTES: usize = 1024 / 8;
pub const SELECT_MIN_BYTES: usize = 16;
pub type SelectSets = [[u8; FD_SET_BYTES]; 2];

pub const FSYNC: u64 = 74;
pub const FDATASYNC: u64 = 75;
pub const FALLOCATE: u64 = 285;
// The service returns a tmpfs payload page index for a whole-file mapping.
pub const MAP_TMPFS: u64 = 9;
pub use super::channel::PRIVATE_SNAPSHOT;
pub const FTRUNCATE: u64 = 77;
pub const UNLINKAT: u64 = 263;
pub const FACCESSAT2: u64 = 439;
pub const SYMLINK: u64 = 88;
pub const RENAME: u64 = 82;
pub const UNLINK: u64 = 87;
pub const FLOCK: u64 = 73;
pub const FLOCK_BYTES: usize = 32; // x86-64 struct flock
pub const CHDIR: u64 = 80;
pub const FCHDIR: u64 = 81;
pub const SENDMSG: u64 = 46;
pub const RECVMSG: u64 = 47;
pub const READV: u64 = 19;
