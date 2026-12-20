// SPDX-License-Identifier: GPL-2.0-only
// I350 DMA rings: advanced RX/TX descriptors and packet buffers shared with the NIC, held as atomics.
use toy_abi::nic_driver_calls::DESCRIPTOR_COUNT;
pub(crate) const BUFFER: usize = 2048;
use core::sync::atomic::{AtomicU32, AtomicU64, AtomicU8, Ordering::Relaxed};
// Both advanced descriptors have a buffer address and two 32-bit words.
// RX writeback replaces these with packet metadata; TX writeback sets DD.
#[repr(C)]
pub(crate) struct DmaDescriptor {
    pub(crate) buffer: AtomicU64,
    pub(crate) lower: AtomicU32,
    pub(crate) upper: AtomicU32,
}
impl DmaDescriptor {
    const fn empty() -> Self {
        Self {
            buffer: AtomicU64::new(0),
            lower: AtomicU32::new(0),
            upper: AtomicU32::new(0),
        }
    }
    pub(crate) fn prepare_rx(&self, buffer: &PacketBuffer) {
        self.buffer.store(buffer.as_ptr() as u64, Relaxed);
        self.lower.store(0, Relaxed);
        self.upper.store(0, Relaxed);
    }
}
const _: () = assert!(
    size_of::<DmaDescriptor>() == 16
        && core::mem::offset_of!(DmaDescriptor, lower) == 8
        && core::mem::offset_of!(DmaDescriptor, upper) == 12
);
type PacketBuffer = [AtomicU8; BUFFER];
#[repr(align(128))]
pub(crate) struct DescriptorRing(pub(crate) [DmaDescriptor; DESCRIPTOR_COUNT]);
#[repr(align(4096))]
pub(crate) struct PacketBuffers(pub(crate) [PacketBuffer; DESCRIPTOR_COUNT]);
// SAFETY: guest_layout.ld places this DMA object in its own reserved range.
#[allow(unsafe_code)]
#[link_section = ".dma.rx_ring"]
pub(crate) static RX: DescriptorRing = DescriptorRing([const { DmaDescriptor::empty() }; DESCRIPTOR_COUNT]);
// SAFETY: guest_layout.ld places this DMA object in its own reserved range.
#[allow(unsafe_code)]
#[link_section = ".dma.tx_ring"]
pub(crate) static TX: DescriptorRing = DescriptorRing([const { DmaDescriptor::empty() }; DESCRIPTOR_COUNT]);
// SAFETY: guest_layout.ld places this DMA object in its own reserved range.
#[allow(unsafe_code)]
#[link_section = ".dma.rx"]
pub(crate) static RECEIVED: PacketBuffers =
    PacketBuffers([const { [const { AtomicU8::new(0) }; BUFFER] }; DESCRIPTOR_COUNT]);
// SAFETY: guest_layout.ld places this DMA object in its own reserved range.
#[allow(unsafe_code)]
#[link_section = ".dma.tx"]
pub(crate) static SENDING: PacketBuffers =
    PacketBuffers([const { [const { AtomicU8::new(0) }; BUFFER] }; DESCRIPTOR_COUNT]);
