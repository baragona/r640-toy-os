#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-2.0-only
// Pure PCIe capability checks: confirms the NIC sits directly below a root port and computes the ACS control bits to enforce.
// The supported assignment is one controller directly below a PCIe root port.
pub(crate) fn root_port(mut config: impl FnMut(u8) -> u32) -> bool {
    if config(8) >> 16 != 0x0604 || (config(12) >> 16) & 0x7f != 1 || config(4) & (1 << 20) == 0 {
        return false;
    }
    let mut offset = config(0x34) as u8;
    for _ in 0..48 {
        if offset < 0x40 || offset & 3 != 0 {
            return false;
        }
        let cap = config(offset);
        if cap as u8 == 0x10 {
            return (cap >> 20) & 15 == 4;
        }
        offset = (cap >> 8) as u8;
    }
    false
}
pub(crate) fn acs_offset(mut read: impl FnMut(usize) -> Option<u32>) -> Option<usize> {
    let mut offset = 0x100;
    for _ in 0..960 {
        if !(0x100..=0xffc).contains(&offset) || offset % 4 != 0 {
            return None;
        }
        let cap = read(offset)?;
        if cap == 0 || cap == u32::MAX {
            return None;
        }
        if cap as u16 == 0x0d {
            return (offset <= 0xff8 && (cap >> 16) & 15 == 1).then_some(offset + 4);
        }
        offset = (cap >> 20) as usize;
    }
    None
}
// Source validation, translation blocking, P2P request/completion redirect,
// upstream forwarding. Never allow direct translated P2P on this port.
const REQUIRED: u16 = 0x1f;
const DIRECT_TRANSLATED: u16 = 1 << 6;
pub(crate) fn control(capability: u16, current: u16) -> Option<u16> {
    (capability & REQUIRED == REQUIRED).then_some((current | REQUIRED) & !DIRECT_TRANSLATED)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn requires_redirect_and_blocks_translated_peer_traffic() {
        for bit in 0..5 {
            assert!(control(REQUIRED & !(1 << bit), 0xffff).is_none());
        }
        assert_eq!(control(REQUIRED | DIRECT_TRANSLATED, 0x60), Some(0x3f));
        assert!(root_port(|o| match o {
            8 => 0x06040000,
            12 => 1 << 16,
            4 => 1 << 20,
            0x34 => 0x40,
            0x40 => 0x00420010,
            _ => 0,
        }));
        assert!(!root_port(|o| match o {
            8 => 0x06040000,
            12 => 1 << 16,
            4 => 1 << 20,
            0x34 => 0x40,
            0x40 => 0x00620010,
            _ => 0,
        }));
        assert_eq!(
            acs_offset(|o| Some(if o == 0x100 { 0x11010001 } else { 0x1000d })),
            Some(0x114)
        );
        assert_eq!(acs_offset(|_| Some(0x10010001)), None);
    }
}
