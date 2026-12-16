// SPDX-License-Identifier: GPL-2.0-only
// Typed constructors for EPT leaves and guest PTEs; the only code allowed to put a host physical address into a mapping.
// Only these constructors can produce the address part of a leaf.
use super::{Direction, Ram, Role, PAGE, WB};

#[derive(Clone, Copy)]
pub(super) enum Perms {
    Read = 1,
    Write = 3,
    Execute = 5,
}

#[derive(Clone, Copy)]
pub(super) struct OwnedPage(u64);
impl OwnedPage {
    pub fn ram(ram: &Ram, page: usize) -> Option<Self> {
        if page % PAGE != 0 {
            return None;
        }
        ram.with_backing(page, PAGE, |bytes| Self(bytes.as_ptr() as u64))
    }
    // The private heap is one contiguous bank. Keep the bank pinned while
    // installing its leaves, and derive every frame from the checked slice.
    pub fn visit_heap(ram: &Ram, start: usize, end: usize,
        mut install: impl FnMut(usize, Self) -> Option<()>) -> Option<()> {
        if start < super::HIGH_BASE || start % PAGE != 0 || end % PAGE != 0
            || start >= end || end > ram.heap_end() { return None; }
        ram.with_backing(start, end - start, |bytes| {
            for (index, frame) in bytes.chunks_exact(PAGE).enumerate() {
                install(start + index * PAGE, Self(frame.as_ptr() as u64))?;
            }
            Some(())
        })?
    }
    pub fn jit(ram: &Ram, index: usize) -> Option<Self> {
        Some(Self(ram.high()?.1.chunks_exact(PAGE).nth(index)?.as_ptr() as u64))
    }
    pub(super) fn shared_data(frame: &super::shared_mappings::Frame, writable: bool) -> EptLeaf {
        Self(frame.address()).leaf(if writable { Perms::Write } else { Perms::Read })
    }
    pub fn clock() -> EptLeaf {
        Self(core::ptr::from_ref(&super::CLOCK) as u64).leaf(Perms::Read)
    }
    pub fn vdso() -> EptLeaf {
        Self(super::VDSO_CODE.0.as_ptr() as u64).leaf(Perms::Execute)
    }
    pub fn shim_code() -> EptLeaf {
        Self(super::SHIM.0.as_ptr() as u64).leaf(Perms::Execute)
    }
    pub fn shim_data(index: usize) -> Option<EptLeaf> {
        let page = super::SHIM.0.chunks_exact(PAGE).nth(index)?;
        (index >= 2).then(|| Self(page.as_ptr() as u64).leaf(Perms::Read))
    }
    pub fn mailbox(ram: &Ram, role: Role, direction: Direction, slot: usize) -> Option<EptLeaf> {
        if role.linux_abi() || slot >= direction.pages() {
            return None;
        }
        let perms = if Some(role) == direction.guest_writer() {
            Perms::Write
        } else if Some(role) == direction.reverse().guest_writer() {
            Perms::Read
        } else {
            return None;
        };
        let page = ram.mailboxes().guest_page(role, direction, slot)?;
        Some(Self(core::ptr::from_ref(page) as u64).leaf(perms))
    }
    pub fn stream(ram: &Ram, role: Role, grant: usize, index: usize, peer: bool) -> Option<EptLeaf> {
        if role != Role::Kernel { return None; }
        let pages = ram.mailboxes().stream_endpoints(grant, peer)?;
        let address = if index == pages.data.len() {
            core::ptr::from_ref(&pages.flags) as u64
        } else {
            core::ptr::from_ref(pages.data.get(index)?) as u64
        };
        Some(Self(address).leaf(if peer { Perms::Read } else { Perms::Write }))
    }
    pub fn control(ram: &Ram, role: Role, slot: usize) -> Option<EptLeaf> {
        if role != Role::Kernel { return None; }
        let (pair, _) = ram.mailboxes().grant(slot)?;
        Some(Self(core::ptr::from_ref(&pair.1) as u64).leaf(Perms::Read))
    }
    pub fn leaf(self, perms: Perms) -> EptLeaf {
        EptLeaf(self.0 | WB | perms as u64)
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
    pub fn encode(self, page: usize) -> u64 {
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
    pub const EMPTY: Self = Self(0);
    pub fn bits(self) -> u64 {
        self.0
    }
}
#[repr(transparent)]
pub(super) struct AtomicLeaf(core::sync::atomic::AtomicU64);
impl AtomicLeaf {
    pub const fn empty() -> Self {
        Self(core::sync::atomic::AtomicU64::new(0))
    }
    pub fn get(&self) -> EptLeaf {
        EptLeaf(self.0.load(super::Relaxed))
    }
    pub fn set(&self, leaf: EptLeaf) {
        self.0.store(leaf.0, super::Relaxed);
    }
}

#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct DirectoryEntry(u64);

#[repr(C, align(4096))]
pub(super) struct EptDirectory([DirectoryEntry; 512]);
impl EptDirectory {
    pub const fn empty() -> Self {
        Self([DirectoryEntry(0); 512])
    }
    pub fn addr(&self) -> u64 {
        self.0.as_ptr() as u64
    }
    pub fn link(&mut self, slot: usize, child: &Self) {
        self.0[slot] = DirectoryEntry(child.addr() | 7);
    }
    pub fn link_leaves(&mut self, slot: usize, child: &super::LeafTable) {
        self.0[slot] = DirectoryEntry(child.0.as_ptr() as u64 | 7);
    }
    pub(super) fn link_storage(&mut self, slot: usize, table: &[core::sync::atomic::AtomicU8]) -> Option<()> {
        let address = table.as_ptr() as u64;
        if table.len() != PAGE || address % PAGE as u64 != 0 || self.0.get(slot)?.0 != 0 { return None; }
        self.0[slot] = DirectoryEntry(address | 7);
        Some(())
    }
    pub fn entries(&self) -> impl Iterator<Item = u64> + '_ {
        self.0.iter().map(|entry| entry.0)
    }
}
