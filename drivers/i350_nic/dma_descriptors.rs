// SPDX-License-Identifier: GPL-2.0-only
// I350 DMA rings: advanced RX/TX descriptors and packet buffers shared with the NIC, held as atomics.
use toy_abi::nic_driver_calls::SLOTS;
pub const BUFFER: usize = 2048;
use core::sync::atomic::{AtomicU32, AtomicU64, AtomicU8, Ordering::Relaxed};
// Both advanced descriptors have a buffer address and two 32-bit words.
// RX writeback replaces these with packet metadata; TX writeback sets DD.
#[repr(C)]
pub(crate) struct Descriptor {
    pub(crate) buffer: AtomicU64,
    pub(crate) lower: AtomicU32,
    pub(crate) upper: AtomicU32,
}
impl Descriptor {
    const fn empty() -> Self {
        Self {
            buffer: AtomicU64::new(0),
            lower: AtomicU32::new(0),
            upper: AtomicU32::new(0),
        }
    }
    pub(crate) fn prepare_rx(&self, buffer: &Packet) {
        self.buffer.store(buffer.as_ptr() as u64, Relaxed);
        self.lower.store(0, Relaxed);
        self.upper.store(0, Relaxed);
    }
}
const _: () = assert!(
    size_of::<Descriptor>() == 16
        && core::mem::offset_of!(Descriptor, lower) == 8
        && core::mem::offset_of!(Descriptor, upper) == 12
);
type Packet = [AtomicU8; BUFFER];
#[repr(align(128))]
pub(crate) struct Ring(pub(crate) [Descriptor; SLOTS]);
#[repr(align(4096))]
pub(crate) struct Buffers(pub(crate) [Packet; SLOTS]);
#[link_section = ".dma.rx_ring"]
pub(crate) static RX: Ring = Ring([const { Descriptor::empty() }; SLOTS]);
#[link_section = ".dma.tx_ring"]
pub(crate) static TX: Ring = Ring([const { Descriptor::empty() }; SLOTS]);
#[link_section = ".dma.rx"]
pub(crate) static RECEIVED: Buffers =
    Buffers([const { [const { AtomicU8::new(0) }; BUFFER] }; SLOTS]);
#[link_section = ".dma.tx"]
pub(crate) static SENDING: Buffers =
    Buffers([const { [const { AtomicU8::new(0) }; BUFFER] }; SLOTS]);
