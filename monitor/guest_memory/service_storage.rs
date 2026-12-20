// SPDX-License-Identifier: GPL-2.0-only
//! Firmware supplies storage once. The manager leases it only when a service starts.
#![forbid(unsafe_code)]
use super::{AtomicU8, EptPermissions, GuestRam, HIGH_BASE, PAGE, Relaxed, SERVICE_PRIVATE_BYTES,
    STACK_TOP, StorageGrant, WB, service_metadata};
use crate::guest_memory_layout::{MAX_TMPFS_MIB, TMPFS_BYTES_PER_MIB};

// A free block has a single owner. Never manufacture a mutable reference
// after firmware hands it over: old monitor views use atomic shared slices.
pub(crate) struct FreeServicePages(pub(super) &'static [AtomicU8]);

pub(crate) struct ServiceStoragePool<const N: usize>([Option<FreeServicePages>; N]);

impl<const N: usize> ServiceStoragePool<N> {
    pub(crate) const fn new() -> Self { Self([const { None }; N]) }

    pub(crate) fn provision(&mut self, ram: &GuestRam, elf: &[u8],
        allocate: impl FnOnce(usize) -> Option<&'static mut [AtomicU8]>) -> Option<()> {
        let bytes = StorageLayout::for_image(ram, elf)?.total;
        if bytes == 0 { return Some(()); }
        let pages = allocate(bytes)?;
        if pages.len() != bytes || pages.as_ptr() as usize % PAGE != 0 { return None; }
        self.release(FreeServicePages(pages))
    }

    pub(crate) fn release(&mut self, pages: FreeServicePages) -> Option<()> {
        *self.0.iter_mut().find(|entry| entry.is_none())? = Some(pages);
        Some(())
    }

    pub(crate) fn assign(&mut self, ram: &GuestRam, elf: &[u8]) -> Option<()> {
        let layout = StorageLayout::for_image(ram, elf)?;
        if layout.total == 0 { return Some(()); }
        let entry = self.0.iter_mut().find(|entry|
            entry.as_ref().is_some_and(|pages| pages.0.len() == layout.total))?;
        ram.10.wait(|owner| {
            if owner.is_some() { return None; }
            let grant = layout.bind(entry.take()?);
            let workspace = &grant.data[..crate::guest_memory_layout::SERVICE_DIRECTORY_BYTES];
            ram.rpc_endpoints().runtime_files.wait(|files| files.publish_directory(workspace));
            *owner = Some(grant);
            Some(())
        })?;
        if layout.data_bytes > SERVICE_PRIVATE_BYTES && ram.publish_file_data().is_none() {
            self.release(ram.revoke_storage()?)?;
            return None;
        }
        Some(())
    }
}

struct StorageLayout<'a> {
    data_bytes: usize,
    mapped: usize,
    total: usize,
    metadata: &'a [u8],
}

impl<'a> StorageLayout<'a> {
    fn for_image(ram: &GuestRam, elf: &'a [u8]) -> Option<Self> {
        let (_, quota) = ram.rpc_endpoints().storage_budget();
        Self::new(quota.filter(|s| !s.is_empty()), service_metadata(elf)?)
    }

    fn new(quota: Option<&str>, metadata: &'a [u8]) -> Option<Self> {
        let mib = match quota {
            Some(value) => value.parse::<usize>().ok().filter(|n| (1..=MAX_TMPFS_MIB).contains(n))?,
            None => 0,
        };
        let data_bytes = SERVICE_PRIVATE_BYTES + mib * TMPFS_BYTES_PER_MIB;
        let extra = if metadata.is_empty() { 0 } else {
            PAGE.checked_add(metadata.len().checked_next_multiple_of(PAGE)?)?
        };
        let mapped = data_bytes.checked_add(extra)?;
        if mapped > (2 << 30) - HIGH_BASE { return None; }
        let total = mapped + mapped.div_ceil(STACK_TOP) * PAGE;
        Some(Self { data_bytes, mapped, total, metadata })
    }

    // The pool supplies an exact-size, aligned, zeroed block. Rebuild leaves
    // for this image even when the previous occupant had the same footprint.
    fn bind(&self, FreeServicePages(backing): FreeServicePages) -> StorageGrant {
        let (frames, leaves) = backing.split_at(self.mapped);
        for (i, page) in frames.chunks_exact(PAGE).enumerate() {
            let perms = match (i * PAGE).cmp(&self.data_bytes) {
                core::cmp::Ordering::Less => EptPermissions::Write,
                core::cmp::Ordering::Equal => continue, // unmapped guard
                core::cmp::Ordering::Greater => EptPermissions::Read,
            };
            let bits = page.as_ptr() as u64 | WB | perms as u64;
            for (dst, byte) in leaves[i*8..][..8].iter().zip(bits.to_le_bytes()) {
                dst.store(byte, Relaxed);
            }
        }
        let data = &frames[..self.data_bytes];
        let start = self.mapped - self.metadata.len().next_multiple_of(PAGE);
        let metadata = &frames[start..start + self.metadata.len()];
        for (dst, &byte) in metadata.iter().zip(self.metadata) { dst.store(byte, Relaxed); }
        StorageGrant { backing, data, leaves, metadata }
    }
}

#[cfg(test)]
impl GuestRam {
    pub(crate) fn reserve_service_memory(&self, elf: &[u8],
        allocate: impl FnOnce(usize) -> Option<&'static mut [AtomicU8]>) -> Option<()> {
        let mut pool = ServiceStoragePool::<1>::new();
        pool.provision(self, elf, allocate)?;
        pool.assign(self, elf)
    }

    pub(crate) fn reserve_storage(&self, mib: Option<&str>,
        allocate: impl FnOnce(usize) -> Option<&'static mut [AtomicU8]>) -> Option<()> {
        let layout = StorageLayout::new(mib, &[])?;
        self.10.wait(|owner| {
            if owner.is_some() { return None; }
            let pages = allocate(layout.total)?;
            if pages.len() != layout.total || pages.as_ptr() as usize % PAGE != 0 { return None; }
            *owner = Some(layout.bind(FreeServicePages(pages)));
            Some(())
        })
    }
}

#[test]
fn released_storage_moves_between_services_without_firmware_or_stale_data() {
    use super::{ExtendedPageTable, RpcEndpointTable};
    static A: RpcEndpointTable = RpcEndpointTable::new();
    static B: RpcEndpointTable = RpcEndpointTable::new();
    static FIRST: GuestRam = GuestRam::with_rpc_endpoints(&[], &A);
    static SECOND: GuestRam = GuestRam::with_rpc_endpoints(&[], &B);

    // A read-only segment above the stack guard, parsed by the real loader.
    let mut elf = [0u8; 128];
    elf[32] = 64;
    elf[56] = 1;
    elf[64] = 1;
    elf[68] = 4;
    elf[72] = 120;
    elf[80..88].copy_from_slice(&(HIGH_BASE as u64).to_le_bytes());
    elf[96] = 8;
    elf[104] = 8;
    elf[120..].fill(91);
    let mut pool = ServiceStoragePool::<1>::new();
    pool.provision(&FIRST, &elf, |size| {
        let bytes = Box::leak((0..size + PAGE).map(|_| AtomicU8::new(0)).collect::<Vec<_>>().into_boxed_slice());
        let start = bytes.as_ptr().align_offset(PAGE);
        bytes.get_mut(start..start + size)
    }).unwrap();
    pool.assign(&FIRST, &elf).unwrap();
    assert!(pool.assign(&SECOND, &elf).is_none());
    let original = FIRST.10.wait(|grant| grant.unwrap());
    assert_eq!(original.metadata[0].load(Relaxed), 91);
    for byte in original.data { byte.store(42, Relaxed); }
    let mut ept = ExtendedPageTable::new();
    let pages = ept.reclaim(&FIRST, None).unwrap().unwrap();
    assert!(pages.0.iter().all(|byte| byte.load(Relaxed) == 0));
    pool.release(pages).unwrap();
    assert!(FIRST.10.wait(|grant| grant.is_none()));
    elf[120..].fill(67);
    pool.assign(&SECOND, &elf).unwrap();
    let fresh = SECOND.10.wait(|grant| grant.unwrap());
    assert!(core::ptr::eq(original.backing, fresh.backing));
    assert!(fresh.data.iter().all(|byte| byte.load(Relaxed) == 0));
    assert_eq!(fresh.metadata[0].load(Relaxed), 67);
    assert!(fresh.leaves[SERVICE_PRIVATE_BYTES / PAGE * 8..][..8].iter()
        .all(|byte| byte.load(Relaxed) == 0));
}
