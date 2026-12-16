#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-2.0-only
// Private CPUID hypercall ABI for the NIC driver VM: start queues and ring RX/TX tails.
// Private CPUID leaf. Only the NIC role can start its queues and ring a tail.
pub const LEAF: u32 = 0x4000_0640;
pub const DESCRIPTOR_COUNT: usize = 16;
pub const RING_BYTES: usize = DESCRIPTOR_COUNT * 16;
pub const START: u32 = 0;
pub const RX_TAIL: u32 = 1;
pub const TX_TAIL: u32 = RX_TAIL + DESCRIPTOR_COUNT as u32;
#[derive(Debug, PartialEq)]
pub enum NicQueue {
    Rx,
    Tx,
}
pub fn decode_tail(op: u32) -> Option<(NicQueue, u32)> {
    if (RX_TAIL..TX_TAIL).contains(&op) {
        Some((NicQueue::Rx, op - RX_TAIL))
    } else if (TX_TAIL..TX_TAIL + DESCRIPTOR_COUNT as u32).contains(&op) {
        Some((NicQueue::Tx, op - TX_TAIL))
    } else {
        None
    }
}
