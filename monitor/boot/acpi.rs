// SPDX-License-Identifier: GPL-2.0-only
// SAFETY: Firmware supplies mapped ACPI records whose spans are checked before use.
#![allow(unsafe_code)]
// ACPI table reader: validates RSDP/XSDT checksums and lengths against the firmware memory map and looks up tables by signature.
// ACPI tables may be read only while the firmware's identity mapping is live.
use core::sync::atomic::{AtomicU32, Ordering::Relaxed};

struct FirmwareMemoryMap<'a> {
    map: &'a [AtomicU32],
    stride: usize,
}
impl<'a> FirmwareMemoryMap<'a> {
    fn contains(&self, address: u64, len: usize) -> bool {
        let Some(end) = address.checked_add(len as u64) else {
            return false;
        };
        self.stride >= 10
            && len <= isize::MAX as usize
            && address != 0
            && self.map.chunks_exact(self.stride).any(|d| {
                // EFI_MEMORY_DESCRIPTOR: type, padding, physical start, virtual
                // start, page count, attributes. Never read the padding word.
                let wide = |i: usize| {
                    u64::from(d[i].load(Relaxed)) | (u64::from(d[i + 1].load(Relaxed)) << 32)
                };
                const ACPI_RECLAIM: u32 = 9;
                const ACPI_NVS: u32 = 10;
                let start = wide(2);
                matches!(d[0].load(Relaxed), ACPI_RECLAIM | ACPI_NVS)
                    && start <= address
                    && wide(6)
                        .checked_mul(4096)
                        .and_then(|size| start.checked_add(size))
                        .is_some_and(|limit| end <= limit)
            })
    }
}
fn sum(bytes: &[u8]) -> u8 {
    bytes.iter().fold(0u8, |a, b| a.wrapping_add(*b))
}

pub(super) struct AcpiRoot<'a, F> {
    entries: &'a [u8],
    bytes: F,
}
impl<'a, F: Fn(u64, usize) -> Option<&'a [u8]>> AcpiRoot<'a, F> {
    fn open(rsdp: u64, bytes: F) -> Option<Self> {
        let root = bytes(rsdp, 36)?;
        if &root[..8] != b"RSD PTR " || root[15] < 2 || sum(&root[..20]) != 0 || sum(root) != 0 {
            return None;
        }
        let xsdt = Self::sdt(&bytes, u64::from_le_bytes(root[24..32].try_into().ok()?))?;
        if &xsdt[..4] != b"XSDT" {
            return None;
        }
        Some(Self {
            entries: &xsdt[36..],
            bytes,
        })
    }
    fn sdt(bytes: &F, address: u64) -> Option<&'a [u8]> {
        let header = bytes(address, 36)?;
        let len = u32::from_le_bytes(header[4..8].try_into().ok()?) as usize;
        if !(36..=1024 * 1024).contains(&len) {
            return None;
        }
        let table = bytes(address, len)?;
        (sum(table) == 0).then_some(table)
    }
    pub(crate) fn table(&self, signature: &[u8; 4]) -> Option<&'a [u8]> {
        self.entries
            .chunks_exact(8)
            .filter_map(|p| Self::sdt(&self.bytes, u64::from_le_bytes(p.try_into().ok()?)))
            .find(|t| &t[..4] == signature)
    }
}
/// # Safety
/// The map and RSDP must be firmware-supplied. Firmware ACPI memory must
/// remain identity mapped and immutable throughout the returned root's lifetime.
pub(super) unsafe fn firmware<'a>(
    rsdp: u64,
    map: &'a [AtomicU32],
    stride: usize,
) -> Option<AcpiRoot<'a, impl Fn(u64, usize) -> Option<&'a [u8]>>> {
    let acpi = FirmwareMemoryMap { map, stride };
    AcpiRoot::open(rsdp, move |address, len| {
        if !acpi.contains(address, len) {
            return None;
        }
        // SAFETY: the caller guarantees immutable, identity-mapped firmware
        // tables for this lifetime. The complete range is in an ACPI descriptor.
        Some(unsafe { core::slice::from_raw_parts(address as *const u8, len) })
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_whole_ranges_inside_acpi_descriptors_are_accepted() {
        let words = [
            9, 0, 0x1000, 0, 0, 0, 1, 0, 0, 0, 0, 0, 10, 0, 0x4000, 1, 0, 0, 2, 0, 0, 0, 0, 0,
        ]
        .map(AtomicU32::new);
        let acpi = FirmwareMemoryMap {
            map: &words,
            stride: 12,
        };
        for stride in 0..10 {
            assert!(!FirmwareMemoryMap {
                map: &words,
                stride
            }
            .contains(0x1000, 36));
        }
        assert!(acpi.contains(0x1000, 4096));
        assert!(acpi.contains(0x1_0000_4000, 8192));
        assert!(!acpi.contains(0x1fff, 2));
        assert!(!acpi.contains(0, 36));
        assert!(!acpi.contains(u64::MAX - 1, 36));
        words[0].store(7, Relaxed);
        assert!(!acpi.contains(0x1000, 36));
        words[0].store(9, Relaxed);
        words[7].store(u32::MAX, Relaxed);
        assert!(!acpi.contains(0x1000, 36));
    }
    #[test]
    fn follows_checked_tables_and_rejects_a_corrupt_length() {
        #[repr(align(4096))]
        struct FirmwarePage([u8; 4096]);
        let mut page = FirmwarePage([0; 4096]);
        let base = page.0.as_ptr() as u64;
        let b = &mut page.0;
        b[..8].copy_from_slice(b"RSD PTR ");
        b[15] = 2;
        b[20..24].copy_from_slice(&36u32.to_le_bytes());
        b[24..32].copy_from_slice(&(base + 64).to_le_bytes());
        b[8] = sum(&b[..20]).wrapping_neg();
        b[32] = sum(&b[..36]).wrapping_neg();
        b[64..68].copy_from_slice(b"XSDT");
        b[68..72].copy_from_slice(&44u32.to_le_bytes());
        b[100..108].copy_from_slice(&(base + 128).to_le_bytes());
        b[73] = sum(&b[64..108]).wrapping_neg();
        b[128..132].copy_from_slice(b"DMAR");
        b[132..136].copy_from_slice(&48u32.to_le_bytes());
        b[137] = sum(&b[128..176]).wrapping_neg();
        fn lookup(b: &[u8], base: u64) -> Option<&[u8]> {
            AcpiRoot::open(base, |address, len| {
                let i = usize::try_from(address.checked_sub(base)?).ok()?;
                b.get(i..i.checked_add(len)?)
            })?
            .table(b"DMAR")
        }
        assert_eq!(lookup(b, base).unwrap(), &b[128..176]);
        b[132..136].copy_from_slice(&4096u32.to_le_bytes());
        assert!(lookup(b, base).is_none());
    }
}
