// SPDX-License-Identifier: GPL-2.0-only
#![forbid(unsafe_code)]
// Validates and marshals readv/writev/sendmsg/recvmsg iovec arrays into a
// single service request.
use super::syscall_table::{service_request_numbers::{READV, RECVMSG, SENDMSG}, WRITEV};

const IOV_MAX: usize = 1024; // Linux UIO_MAXIOV

// Reads use the first nonempty vector. Gather writes into one request and
// tell the service when a message has more bytes than the request holds.
pub fn marshal_iovecs(vectors: usize, count: usize, op: u64,
    payload: &mut [u8], range: impl Fn(usize, usize, bool) -> bool,
    read: impl Fn(usize, &mut [u8]) -> bool) -> Result<(usize, usize, bool), i32> {
    if count > IOV_MAX {
        return Err(if matches!(op, SENDMSG | RECVMSG) { 90 } else { 22 });
    }
    const VECTOR_BYTES: usize = 2 * size_of::<u64>();
    let size = count * VECTOR_BYTES;
    if vectors.checked_add(size).is_none() || !range(vectors, size, false) { return Err(14); }
    let receive = matches!(op, READV | RECVMSG);
    let mut first = 0;
    let mut used = 0;
    for index in 0..count {
        let mut fields = [0; VECTOR_BYTES];
        if !read(vectors + index * VECTOR_BYTES, &mut fields) { return Err(14); }
        let ptr = u64::from_ne_bytes(fields.as_chunks::<8>().0[0]) as usize;
        let len = u64::from_ne_bytes(fields.as_chunks::<8>().0[1]) as usize;
        let take = len.min(payload.len() - used);
        if len == 0 { continue; }
        if take == 0 { return Ok((first, used, true)); }
        if !range(ptr, take, receive) { return Err(14); }
        if used == 0 { first = ptr; }
        if !receive && !read(ptr, &mut payload[used..used + take]) { return Err(14); }
        used += take;
        if receive { break; }
        if take < len { return Ok((first, used, true)); }
        if op == WRITEV && used == payload.len() { break; }
    }
    Ok((first, used, false))
}

#[test]
fn reject_invalid_vector_arrays_before_copying() {
    for (base, count, op, error) in [
        (0, 1025, SENDMSG, 90), (0, usize::MAX, READV, 22),
        (usize::MAX - 15, 1, WRITEV, 14),
    ] {
        assert_eq!(marshal_iovecs(base, count, op, &mut [0; 4],
            |_, _, _| panic!("invalid array"), |_, _| panic!("unexpected copy")), Err(error));
    }
}

#[test]
fn short_send_and_receive_use_distinct_copy_directions() {
    for op in [SENDMSG, RECVMSG] {
        let mut payload = [0; 3];
        let result = marshal_iovecs(16, 1, op, &mut payload,
            |p, n, write| (p, n, write) == (16, 16, false) || (p, n, write) == (64, 3, op == RECVMSG),
            |p, out| {
                if p == 16 {
                    out[..8].copy_from_slice(&64u64.to_ne_bytes());
                    out[8..].copy_from_slice(&4u64.to_ne_bytes());
                } else {
                    assert_eq!((op, p), (SENDMSG, 64));
                    out.copy_from_slice(b"abc");
                }
                true
            });
        assert_eq!(result, Ok((64, 3, op == SENDMSG)));
        assert_eq!(payload, if op == SENDMSG { *b"abc" } else { [0; 3] });
    }
}
