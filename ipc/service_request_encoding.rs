#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-2.0-only
// Wire format for syscalls forwarded to the service VM: request/return
// layout, ioctl/poll/sendmsg flag constants and request numbers.
use toy_abi::service_request_numbers;
pub use service_request_numbers::*;

// x86-64 Linux syscall numbers. A call is four little-endian words (number
// and three scalar arguments) followed by optional copied bytes. A return
// is a signed word followed by read data. Each thread slot can have one call in flight.
// Internal lookup only. The service returns bytes, never an executable grant.
pub const SCRIPT_HEADER: u64 = 59;
pub const SCRIPT_BYTES: usize = 256;
pub const FIONREAD: u64 = 0x541b;
pub const FIONBIO: u64 = 0x5421;
pub const FIOASYNC: u64 = 0x5452;
// Only these requests have a known input pointer. No guest address is
// forwarded for other commands, including ioctls without a third argument.
pub fn ioctl_reads_int(command: u64) -> bool { matches!(command, FIONBIO | FIOASYNC) }
pub const F_SETOWN: u64 = 8;
pub const F_GETOWN: u64 = 9;
// pollfd records occupy the request body. Only revents returns, in order.
pub const POLLFD_BYTES: usize = 8;
pub const RLIMIT_BYTES: usize = 2 * size_of::<u64>();
pub const MSG_NOSIGNAL: u64 = 0x4000;
pub const MSG_MORE: u64 = 0x8000;
pub const MSG_PEEK: u64 = 2;
// Private hint above Linux’s 32-bit flags. Streams can accept a prefix,
// but a packet socket must reject an incomplete record before delivery.
pub const SENDMSG_TRUNCATED: u64 = 1 << 32;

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
// NEWFSTATAT uses the low 32 bits of word two for the thread count.
pub const STAT_FILESYSTEM: u64 = 1 << 33;
pub const STATFS_BYTES: usize = 120;
pub const STAT_EXTENDED: u64 = 1 << 32;
pub const STATX_BYTES: usize = 256;
pub const STAT_BYTES: usize = 144;
pub const HEADER: usize = 32;
pub const LIMIT: usize = super::guest_memory_layout::SOCKET_PAYLOAD;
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
pub const EPOLL_EVENT_BYTES: usize = 12;
// x86-64 fd_set. The first word of each set travels in the header.
// The body carries the rest of read, then the rest of write. Replies
// contain both complete sets, padded to the original two-word minimum.
// Bound raw select by the two complete sets that fit one reply.
pub const FD_SET_BYTES: usize = (LIMIT / 16) * 8;
pub const SELECT_MIN_BYTES: usize = 16;
pub type SelectSets = [[u8; FD_SET_BYTES]; 2];

// The service returns a tmpfs payload page index for a whole-file mapping.
pub const MAP_TMPFS: u64 = 9;
pub use super::guest_memory_layout::PRIVATE_SNAPSHOT;
pub const FLOCK_BYTES: usize = 32; // x86-64 struct flock
