// SPDX-License-Identifier: GPL-2.0-only
pub(crate) const PAGE: usize = 4096;
#[repr(C, align(4096))]
pub(crate) struct PageTable(pub [u64; 512]);
impl PageTable {
    pub(crate) const fn empty() -> Self {
        Self([0; 512])
    }
    pub(crate) fn addr(&self) -> u64 {
        self.0.as_ptr() as u64
    }
}
