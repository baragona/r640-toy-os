// SPDX-License-Identifier: GPL-2.0-only
#![forbid(unsafe_code)]
//! Translate Linux control messages to the service wire format. The caller
//! provides the address-space accessors. Only the service installs handles.
use super::syscall_table::service_request_numbers::RIGHTS_TRUNCATED;

use toy_abi::guest_layout::RIGHTS_LIMIT;
pub const RIGHTS_BYTES: usize = 4 * RIGHTS_LIMIT;
pub const CONTROL_BYTES: usize = 32 + 16 + RIGHTS_BYTES.next_multiple_of(8); // ucred and SCM_RIGHTS
pub fn send_rights(copy_in: impl FnOnce(usize, &mut [u8]) -> Result<(), i32>, src: usize, len: u64, rights: &mut [u8; RIGHTS_BYTES]) -> Result<usize, i32> {
    if !(20..=16 + RIGHTS_BYTES.next_multiple_of(8) as u64).contains(&len) { return Err(95); }
    let mut message = [0; 16 + RIGHTS_BYTES.next_multiple_of(8)];
    copy_in(src, &mut message[..len as usize])?;
    let used = u64::from_ne_bytes(message[..8].try_into().unwrap()) as usize;
    if used > 16 + RIGHTS_BYTES || !(20..=len as usize).contains(&used) || used % 4 != 0 || len as usize > used.next_multiple_of(8)
        || message[8..12] != 1u32.to_ne_bytes() || message[12..16] != 1u32.to_ne_bytes() { return Err(95); }
    rights[..used - 16].copy_from_slice(&message[16..used]);
    Ok(used - 16)
}

// Service trailer is an optional ucred, then installed fds and count and flags bytes.
// Check the whole record before writing either control message to userspace.
pub fn receive_control(copy_out: impl FnOnce(usize, &[u8]) -> bool, (dst, capacity): (usize, usize), trailer: &[u8]) -> Option<(u64, u32)> {
    const MSG_CTRUNC: u32 = 8;
    let mut flags = 0;
    let (cred, rights) = if trailer.len() % 4 == 2 {
        let (bytes, &[count, status]) = trailer.split_last_chunk::<2>()?;
        let count = usize::from(count);
        if status == RIGHTS_TRUNCATED { flags = MSG_CTRUNC; }
        else if status != 0 || count == 0 { return None; }
        if count > RIGHTS_LIMIT { return None; }
        bytes.split_at(bytes.len().checked_sub(count * 4)?)
    } else { (trailer, &[][..]) };
    if !cred.is_empty() && (cred.len() != 12 || i32::from_le_bytes(cred[..4].try_into().ok()?) <= 0) { return None; }
    if rights.as_chunks::<4>().0.iter().any(|fd| !(1..=u16::MAX as u32).contains(&u32::from_le_bytes(*fd))) { return None; }
    let mut message = [0; CONTROL_BYTES];
    let mut used = 0;
    for (kind, payload) in [(2u32, cred), (1u32, rights)] {
        if payload.is_empty() { continue; }
        let len = 16 + payload.len();
        if used + len > capacity { flags = MSG_CTRUNC; break; }
        let header = &mut message[used..used + len];
        header[..8].copy_from_slice(&(len as u64).to_ne_bytes());
        header[8..12].copy_from_slice(&1u32.to_ne_bytes()); // SOL_SOCKET
        header[12..16].copy_from_slice(&kind.to_ne_bytes());
        header[16..].copy_from_slice(payload);
        used = capacity.min(used + len.next_multiple_of(8));
    }
    copy_out(dst, &message[..used]).then_some((used as u64, flags))
}

#[test]
fn no_copy_on_invalid_rights_or_impossible_control_length() {
    for count in 1..=RIGHTS_LIMIT {
        let mut trailer = [0; RIGHTS_BYTES + 2];
        trailer[count * 4] = count as u8;
        assert_eq!(receive_control(|_, _| unreachable!(), (1, CONTROL_BYTES),
            &trailer[..count * 4 + 2]), None);
    }
    for len in [0, 19, 17 + RIGHTS_BYTES.next_multiple_of(8) as u64, u64::MAX] {
        assert_eq!(send_rights(|_, _| unreachable!(), 1, len, &mut [0; RIGHTS_BYTES]), Err(95));
    }
}

#[test]
fn descriptor_control_round_trips_with_exact_capacity() {
    for count in 1..=RIGHTS_LIMIT {
        let mut trailer = [0; RIGHTS_BYTES + 2];
        for i in 0..count { trailer[i * 4] = i as u8 + 1; }
        let n = count * 4;
        trailer[n] = count as u8;
        let mut msg = [0; CONTROL_BYTES];
        let len = (16 + n) as u64;
        assert_eq!(receive_control(|_, bytes| {
            msg[..bytes.len()].copy_from_slice(bytes);
            true
        }, (1, len as usize), &trailer[..n + 2]), Some((len, 0)));
        let mut rights = [0; RIGHTS_BYTES];
        assert_eq!(send_rights(|_, bytes| {
            bytes.copy_from_slice(&msg[..bytes.len()]);
            Ok(())
        }, 1, len, &mut rights), Ok(n));
        assert_eq!(rights[..n], trailer[..n]);
    }
}

#[test]
fn full_batch_accepts_alignment_padding_but_rejects_an_extra_descriptor() {
    let mut rights = [0; RIGHTS_BYTES];
    let padded = (16 + RIGHTS_BYTES).next_multiple_of(8);
    for used in [16 + RIGHTS_BYTES, padded] {
        let result = send_rights(|_, msg| {
            msg[..8].copy_from_slice(&used.to_ne_bytes());
            msg[8..12].copy_from_slice(&1u32.to_ne_bytes());
            msg[12..16].copy_from_slice(&1u32.to_ne_bytes());
            Ok(())
        }, 1, padded as u64, &mut rights);
        assert_eq!(result, if used == padded { Err(95) } else { Ok(253 * 4) });
    }
    assert_eq!(receive_control(|_, _| unreachable!(), (0, 0), &[0, 1]), None);
}
