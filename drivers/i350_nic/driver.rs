#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-2.0-only
// Intel I350 NIC driver guest: polls the RX/TX descriptor rings and relays Ethernet frames
// to and from the network and file service over an IPC link. The monitor programs the device and confines its DMA.
use crate::dma_descriptors::{RECEIVED, RX, SENDING, TX};
// The boot CPU exclusively controls function zero. Descriptors and buffers have
// identity DMA addresses; the NIC and CPU exchange ownership at the queue tails.

use core::sync::atomic::{fence, Ordering, Ordering::Relaxed};

use toy_abi::nic_driver_calls;
pub(crate) use nic_driver_calls::DESCRIPTOR_COUNT;
use nic_driver_calls::{RX_TAIL, TX_TAIL};
fn call(op: u32) -> u64 {
    let r = core::arch::x86_64::__cpuid_count(nic_driver_calls::LEAF, op);
    u64::from(r.eax) | (u64::from(r.edx) << 32)
}
const RX_END_OF_PACKET: u32 = 1 << 1;
const RX_FRAME_ERRORS: u32 = 0x97000000;
const TX_DATA_EOP_FCS_REPORT: u32 = (3 << 20) | (1 << 29) | (1 << 24) | (1 << 25) | (1 << 27);
use crate::dma_descriptors::BUFFER;
const DONE: u32 = 1;
pub(super) fn run() -> ! {
    // DMA storage contains only atomic integers. Never lend device-owned memory
    // to the packet parser. Stage each completed frame in ordinary CPU-owned RAM.
    let mut link = crate::shared_memory_mappings::SharedMappings::component_endpoint();
    let mut scratch = [0u8; BUFFER + 6];

    for descriptor_index in 0..DESCRIPTOR_COUNT {
        RX.0[descriptor_index].prepare_rx(&RECEIVED.0[descriptor_index]);
        TX.0[descriptor_index]
            .buffer
            .store(SENDING.0[descriptor_index].as_ptr() as u64, Relaxed);
        TX.0[descriptor_index].upper.store(DONE, Relaxed);
    }
    fence(Ordering::SeqCst);
    let mac = call(nic_driver_calls::START).to_le_bytes();
    scratch[..6].copy_from_slice(&mac[..6]);
    let (mut ri, mut ti) = (0, 0);
    let mut idle = crate::shared_memory_mappings::IdlePoll::default();
    loop {
        if let Some(packet) = link.receive() {
            idle.observe(true);
            if (14..=BUFFER).contains(&packet.len()) {
                let t = &TX.0[ti];
                if t.upper.load(Relaxed) & DONE != 0 {
                    for (byte, dma) in packet.iter().zip(&SENDING.0[ti]) {
                        dma.store(*byte, Relaxed);
                    }
                    t.lower
                        .store(TX_DATA_EOP_FCS_REPORT | packet.len() as u32, Relaxed);
                    t.upper.store((packet.len() as u32) << 14, Relaxed);
                    fence(Ordering::SeqCst);
                    ti = (ti + 1) % DESCRIPTOR_COUNT;
                    call(TX_TAIL + ti as u32);
                }
            }
        }
        let r = &RX.0[ri];
        let status = r.lower.load(Relaxed);
        if status & DONE == 0 {
            idle.observe(false);
            continue;
        }
        idle.observe(true);
        fence(Ordering::SeqCst);
        let length = (r.upper.load(Relaxed) & 0xffff) as usize;
        // A completed, single-descriptor frame with no receive errors.
        if status & RX_END_OF_PACKET != 0 && status & RX_FRAME_ERRORS == 0 && length <= BUFFER {
            let packet = &mut scratch[6..6 + length];
            for (byte, dma) in packet.iter_mut().zip(&RECEIVED.0[ri]) {
                *byte = dma.load(Relaxed);
            }
            link.send(&scratch[..6 + length]);
        }
        // Restore the original DMA address after RX writeback, then release the slot.
        r.prepare_rx(&RECEIVED.0[ri]);
        idle.observe(true);
        fence(Ordering::SeqCst);
        call(RX_TAIL + ri as u32);
        ri = (ri + 1) % DESCRIPTOR_COUNT;
    }
}
