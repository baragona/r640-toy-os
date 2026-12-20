#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-2.0-only
// Monitor-side Intel I350 setup: programs queue registers and ring tails on behalf of the NIC driver VM without exposing the BAR.
// Function zero is exclusively assigned. Only the monitor maps its BAR.
// No guest operand is interpreted as a register offset, DMA base or host pointer.
use super::guest_memory::DMA;
use crate::mmio::MmioWindow;
use crate::tsc_ticks;
use core::hint::spin_loop;

const RCTL: usize = 0x100;
const TCTL: usize = 0x400;
const TIPG: usize = 0x410;
const SRRCTL: usize = 0x280c;
const RAL: usize = 0x5400;
const RAH: usize = 0x5404;
const RXQ: usize = 0x2800;
const TXQ: usize = 0x3800;
// Both queue register banks use the same descriptor-ring layout.
const BASE_HIGH: usize = 0x04;
const RING_LENGTH: usize = 0x08;
const HEAD: usize = 0x10;
const TAIL: usize = 0x18;
const QUEUE_CONTROL: usize = 0x28;
use super::nic_driver_calls::RING_BYTES;
const BUFFER: usize = 2048;
const QUEUE_ENABLE: u32 = 1 << 25;
const SRRCTL_ADVANCED_ONE_BUFFER: u32 = 1 << 25;

struct NicPort {
    regs: MmioWindow,
}
impl NicPort {
    fn wait_for(&self, offset: usize, mask: u32, expected: u32) -> Option<()> {
        let start = tsc_ticks::read();
        while self.regs.r32(offset)? & mask != expected {
            if tsc_ticks::read().wrapping_sub(start) > 3_000_000_000 {
                return None;
            }
            spin_loop();
        }
        Some(())
    }
    fn queue(&self, base: usize, addr: u64) -> Option<()> {
        self.regs.w32(base, addr as u32)?;
        self.regs.w32(base + BASE_HIGH, (addr >> 32) as u32)?;
        self.regs.w32(base + RING_LENGTH, RING_BYTES as u32)?;
        self.regs.w32(base + HEAD, 0)?;
        self.regs.w32(base + TAIL, 0)?;
        // Writeback threshold 1, host threshold 1, prefetch threshold 8.
        self.regs.w32(
            base + QUEUE_CONTROL,
            QUEUE_ENABLE | (1 << 16) | (1 << 8) | 8,
        )?;
        self.wait_for(base + QUEUE_CONTROL, QUEUE_ENABLE, QUEUE_ENABLE)
    }
    fn open(bar: MmioWindow) -> Option<(Self, [u8; 6])> {
        let port = Self { regs: bar };
        const CTRL: usize = 0;
        const IMC: usize = 0xd8;
        const RESET: u32 = 1 << 26;
        port.regs.w32(IMC, u32::MAX)?;
        port.regs.w32(RCTL, 0)?;
        port.regs.w32(TCTL, 0)?;
        port.regs.w32(CTRL, port.regs.r32(CTRL)? | RESET)?;
        const STATUS: usize = 0x08;
        const RESET_SETTLE_TSC_TICKS: u64 = 300_000_000;
        port.regs.r32(STATUS)?; // flush the posted reset before waiting for auto-load
        let start = tsc_ticks::read();
        while tsc_ticks::read().wrapping_sub(start) < RESET_SETTLE_TSC_TICKS {
            spin_loop();
        }
        port.wait_for(CTRL, RESET, 0)?;
        port.regs.w32(IMC, u32::MAX)?;
        port.regs.w32(
            CTRL,
            (port.regs.r32(CTRL)? | 0x60) & !((1 << 3) | (1 << 11) | (1 << 12)),
        )?;
        let low = port.regs.r32(RAL)?.to_le_bytes();
        let high = port.regs.r32(RAH)?;
        let mac = [
            low[0],
            low[1],
            low[2],
            low[3],
            high as u8,
            (high >> 8) as u8,
        ];
        port.regs.w32(RAH, high | (1 << 31))?;
        Some((port, mac))
    }
}

pub(crate) struct I350Device {
    port: NicPort,
    mac: u64,
    started: bool,
}
impl I350Device {
    pub(crate) fn open(bar: MmioWindow) -> Option<Self> {
        let (port, bytes) = NicPort::open(bar)?;
        let mut mac = [0; 8];
        mac[..6].copy_from_slice(&bytes);
        Some(Self {
            port,
            mac: u64::from_le_bytes(mac),
            started: false,
        })
    }
    pub(crate) fn call(&mut self, op: u32) -> Option<u64> {
        use super::nic_driver_calls::*;
        if op == START && !self.started {
            let port = &self.port;
            port.regs
                .w32(SRRCTL, SRRCTL_ADVANCED_ONE_BUFFER | (BUFFER as u32 / 1024))?; // single-buffer advanced RX
            port.queue(TXQ, (DMA + RING_BYTES) as u64)?;
            port.queue(RXQ, DMA as u64)?;
            port.regs.w32(TIPG, (6 << 20) | (8 << 10) | 10)?; // interpacket gap timings
            port.regs.w32(TCTL, (64 << 12) | (15 << 4) | 0xa)?; // enable TX and pad short packets
            port.regs.w32(RCTL, (1 << 26) | (1 << 15) | 2)?; // strip CRC, accept broadcasts, enable RX
            core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
            port.regs.w32(RXQ + TAIL, (DESCRIPTOR_COUNT - 1) as u32)?;
            self.started = true;
            return Some(self.mac);
        }
        if !self.started {
            return None;
        }
        let (queue, tail) = decode_tail(op)?;
        let reg = match queue {
            NicQueue::Rx => RXQ,
            NicQueue::Tx => TXQ,
        };
        self.port.regs.w32(reg + TAIL, tail)?;
        Some(0)
    }
}
