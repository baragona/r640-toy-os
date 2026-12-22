// SPDX-License-Identifier: GPL-2.0-only
// Typed constructors for EPT leaves and guest PTEs; the only code allowed to put a host physical address into a mapping.
// Only these constructors can produce the address part of a leaf.
use super::{RpcDirection, GuestRam, DomainKind, PAGE, WB};

#[derive(Clone, Copy)]
pub(super) enum EptPermissions {
    Read = 1,
    Write = 3,
    Execute = 5,
}

// The monitor uses an identity mapping. Only constructors here can bind
// a host address to an owned page, after resolving the backing object.
#[derive(Clone, Copy)]
#[repr(transparent)]
struct HostPhysAddr(u64);

#[derive(Clone, Copy)]
#[repr(transparent)]
pub(crate) struct GuestPhysAddr(pub usize);

#[derive(Clone, Copy)]
#[repr(transparent)]
pub(crate) struct GuestVirtAddr(pub usize);

#[derive(Clone, Copy)]
pub(super) struct HostFrame(HostPhysAddr);
impl HostFrame {
    pub(crate) fn ram(ram: &GuestRam, GuestPhysAddr(page): GuestPhysAddr) -> Option<Self> {
        if page % PAGE != 0 {
            return None;
        }
        ram.with_backing(page, PAGE, |bytes| Self(HostPhysAddr(bytes.as_ptr() as u64)))
    }
    // The private heap is one contiguous bank. Keep the bank pinned while
    // installing its leaves, and derive every host frame from the checked slice.
    pub(crate) fn visit_heap(ram: &GuestRam, start: usize, end: usize,
        mut install: impl FnMut(usize, Self) -> Option<()>) -> Option<()> {
        if start < super::HIGH_BASE || start % PAGE != 0 || end % PAGE != 0
            || start >= end || end > ram.heap_end() { return None; }
        ram.with_backing(start, end - start, |bytes| {
            for (index, host_frame) in bytes.chunks_exact(PAGE).enumerate() {
                install(start + index * PAGE, Self(HostPhysAddr(host_frame.as_ptr() as u64)))?;
            }
            Some(())
        })?
    }
    pub(crate) fn jit(ram: &GuestRam, index: usize) -> Option<Self> {
        Some(Self(HostPhysAddr(ram.high()?.1.chunks_exact(PAGE).nth(index)?.as_ptr() as u64)))
    }
    pub(super) fn shared_data(host_frame: &super::shared_mappings::SharedFrame, writable: bool) -> EptLeaf {
        Self(HostPhysAddr(host_frame.address())).leaf(if writable { EptPermissions::Write } else { EptPermissions::Read })
    }
    pub(crate) fn clock() -> EptLeaf {
        Self(HostPhysAddr(core::ptr::from_ref(&super::CLOCK) as u64)).leaf(EptPermissions::Read)
    }
    pub(crate) fn vdso() -> EptLeaf {
        Self(HostPhysAddr(super::VDSO_CODE.0.as_ptr() as u64)).leaf(EptPermissions::Execute)
    }
    pub(crate) fn guest_kernel_code() -> EptLeaf {
        Self(HostPhysAddr(super::GUEST_KERNEL.0.as_ptr() as u64)).leaf(EptPermissions::Execute)
    }
    pub(crate) fn guest_kernel_data(index: usize) -> Option<EptLeaf> {
        let page = super::GUEST_KERNEL.0.chunks_exact(PAGE).nth(index)?;
        (index >= 2).then(|| Self(HostPhysAddr(page.as_ptr() as u64)).leaf(EptPermissions::Read))
    }
    pub(crate) fn file_pins(page: &crate::guest_memory_layout::FilePinPage) -> EptLeaf {
        Self::shared_page(page, EptPermissions::Read)
    }
    fn shared_page<T>(page: &T, perms: EptPermissions) -> EptLeaf {
        Self(HostPhysAddr(core::ptr::from_ref(page) as u64)).leaf(perms)
    }
    pub(crate) fn rpc_page(ram: &GuestRam, role: DomainKind, direction: RpcDirection, page_index: usize) -> Option<EptLeaf> {
        if role.uses_guest_kernel() || page_index >= direction.pages() {
            return None;
        }
        let perms = if Some(role) == direction.guest_writer() {
            EptPermissions::Write
        } else if Some(role) == direction.reverse().guest_writer() {
            EptPermissions::Read
        } else {
            return None;
        };
        let page = ram.rpc_endpoints().guest_page(role, direction, page_index)?;
        Some(Self::shared_page(page, perms))
    }
    pub(crate) fn stream(ram: &GuestRam, role: DomainKind, grant: usize, index: usize, peer: bool) -> Option<EptLeaf> {
        if role != DomainKind::Service { return None; }
        let pages = ram.rpc_endpoints().stream_endpoints(grant, peer)?;
        let address = if index == pages.data.len() {
            core::ptr::from_ref(&pages.flags) as u64
        } else {
            core::ptr::from_ref(pages.data.get(index)?) as u64
        };
        Some(Self(HostPhysAddr(address)).leaf(if peer { EptPermissions::Read } else { EptPermissions::Write }))
    }
    pub(crate) fn control(ram: &GuestRam, role: DomainKind, page_index: usize) -> Option<EptLeaf> {
        if role != DomainKind::Service { return None; }
        let (pair, _) = ram.rpc_endpoints().grant(page_index)?;
        Some(Self(HostPhysAddr(core::ptr::from_ref(&pair.1) as u64)).leaf(EptPermissions::Read))
    }
    pub(crate) fn leaf(self, perms: EptPermissions) -> EptLeaf {
        let HostPhysAddr(address) = self.0;
        EptLeaf(address | WB | perms as u64)
    }
}

#[derive(Clone, Copy)]
pub(super) enum GuestPage {
    Supervisor,
    Absent,
    Read,
    Write,
    FileExec,
}
impl GuestPage {
    pub(crate) fn encode(self, GuestPhysAddr(page): GuestPhysAddr) -> u64 {
        match self {
            Self::Supervisor => page as u64 | 0x63,
            Self::Absent => 0,
            Self::Read => page as u64 | 0x65,
            Self::Write => page as u64 | 0x67,
            Self::FileExec => (page + super::LINUX_END) as u64 | 0x65,
        }
    }
}

#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct EptLeaf(u64);
impl EptLeaf {
    pub(crate) const EMPTY: Self = Self(0);
    pub(crate) fn bits(self) -> u64 {
        self.0
    }
}
#[repr(transparent)]
pub(super) struct AtomicLeaf(core::sync::atomic::AtomicU64);
impl AtomicLeaf {
    pub(crate) const fn empty() -> Self {
        Self(core::sync::atomic::AtomicU64::new(0))
    }
    pub(crate) fn get(&self) -> EptLeaf {
        EptLeaf(self.0.load(super::Relaxed))
    }
    pub(crate) fn set(&self, leaf: EptLeaf) {
        self.0.store(leaf.0, super::Relaxed);
    }
}

#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct DirectoryEntry(u64);

#[repr(C, align(4096))]
pub(super) struct EptDirectory([DirectoryEntry; 512]);
impl EptDirectory {
    pub(crate) const fn empty() -> Self {
        Self([DirectoryEntry(0); 512])
    }
    pub(crate) fn addr(&self) -> u64 {
        self.0.as_ptr() as u64
    }
    pub(crate) fn link(&mut self, entry_index: usize, target_table: &Self) {
        self.0[entry_index] = DirectoryEntry(target_table.addr() | 7);
    }
    pub(crate) fn link_leaves(&mut self, entry_index: usize, target_table: &super::EptLeafTable) {
        self.0[entry_index] = DirectoryEntry(target_table.0.as_ptr() as u64 | 7);
    }
    pub(super) fn link_storage(&mut self, entry_index: usize, table: &[core::sync::atomic::AtomicU8]) -> Option<()> {
        let address = table.as_ptr() as u64;
        if table.len() != PAGE || address % PAGE as u64 != 0 || self.0.get(entry_index)?.0 != 0 { return None; }
        self.0[entry_index] = DirectoryEntry(address | 7);
        Some(())
    }
    pub(crate) fn entries(&self) -> impl Iterator<Item = u64> + '_ {
        self.0.iter().map(|entry| entry.0)
    }
}
