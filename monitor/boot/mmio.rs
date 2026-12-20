// SPDX-License-Identifier: GPL-2.0-only
// SAFETY: Device mappings are established by the caller and accesses checked against the window.
#![allow(unsafe_code)]
// Bounds- and alignment-checked volatile register access to a device MMIO aperture (used for the NIC BAR and VT-d unit).
// Checked accesses to a device aperture. The scalar types accepted by the
// public methods fix the transaction width and accept every possible bit pattern.
use core::marker::PhantomData;

// A volatile read must produce a valid value for every device bit pattern.
trait RegisterWord: Copy {}
impl RegisterWord for u16 {}
impl RegisterWord for u32 {}
impl RegisterWord for u64 {}

pub(crate) struct MmioWindow {
    // Device handles stay on the acquiring CPU: neither Send nor Sync.
    cpu_local: PhantomData<*mut ()>,
    base: usize,
    len: usize,
}

impl MmioWindow {
    /// # Safety
    /// The entire range must be live, identity-mapped uncached device memory
    /// throughout use. The caller owns register access and must restrict the
    /// offsets, widths and values to operations supported by this device.
    pub(crate) unsafe fn new(base: u64, len: usize) -> Option<Self> {
        let base = usize::try_from(base).ok()?;
        base.checked_add(len)?;
        (base != 0 && len != 0).then_some(Self {
            base,
            len,
            cpu_local: PhantomData,
        })
    }

    fn address<T>(&self, off: usize) -> Option<usize> {
        if !off.is_multiple_of(align_of::<T>()) || off.checked_add(size_of::<T>())? > self.len {
            return None;
        }
        let address = self.base.checked_add(off)?;
        address.is_multiple_of(align_of::<T>()).then_some(address)
    }

    fn read<T: RegisterWord>(&self, off: usize) -> Option<T> {
        let addr = self.address::<T>(off)?;
        // SAFETY: new established the mapping; address checked width and alignment.
        // Only integer accessors below instantiate T.
        Some(unsafe { core::ptr::read_volatile(core::ptr::without_provenance(addr)) })
    }

    fn write<T: RegisterWord>(&self, off: usize, value: T) -> Option<()> {
        let addr = self.address::<T>(off)?;
        // SAFETY: same range, alignment and device contract as read.
        unsafe { core::ptr::write_volatile(core::ptr::without_provenance_mut(addr), value) };
        Some(())
    }

    pub(crate) fn r16(&self, off: usize) -> Option<u16> {
        self.read(off)
    }
    pub(crate) fn w16(&self, off: usize, val: u16) -> Option<()> {
        self.write(off, val)
    }
    pub(crate) fn r32(&self, off: usize) -> Option<u32> {
        self.read(off)
    }
    pub(crate) fn w32(&self, off: usize, val: u32) -> Option<()> {
        self.write(off, val)
    }
    pub(crate) fn r64(&self, off: usize) -> Option<u64> {
        self.read(off)
    }
    pub(crate) fn w64(&self, off: usize, val: u64) -> Option<()> {
        self.write(off, val)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn checks_whole_access_and_absolute_alignment_without_touching_hardware() {
        let window = MmioWindow {
            cpu_local: PhantomData,
            base: 0x1000,
            len: 16,
        };
        assert_eq!(window.address::<u16>(14), Some(0x100e));
        assert_eq!(window.address::<u32>(12), Some(0x100c));
        assert_eq!(window.address::<u64>(8), Some(0x1008));
        assert_eq!(window.r64(12), None);
        assert_eq!(window.w32(2, 0), None);
        assert_eq!(window.r16(usize::MAX), None);
        assert_eq!(window.w16(16, 0), None);
    }
}
