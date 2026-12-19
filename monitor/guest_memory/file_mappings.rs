// SPDX-License-Identifier: GPL-2.0-only
//! File-backed guest virtual mappings for the process's own proc maps file.
use super::{workload::PACKAGE_META, GuestRam, LINUX_END, PAGE};
use core::fmt::{self, Write};
use core::sync::atomic::{AtomicU64, Ordering::Relaxed};

const PAGES: usize = if PACKAGE_META.is_empty() { 0 } else { LINUX_END / PAGE };
pub(super) struct FileMappings([AtomicU64; PAGES]);

impl FileMappings {
    pub(super) const fn new() -> Self { Self([const { AtomicU64::new(0) }; PAGES]) }
    pub(super) fn get(&self, page: usize) -> u64 {
        self.0.get(page).map_or(0, |v| v.load(Relaxed))
    }
    pub(super) fn set(&self, page: usize, value: u64) {
        if let Some(entry) = self.0.get(page) { entry.store(value, Relaxed); }
    }
}

struct ReadWindow<'a> { skip: usize, used: usize, out: &'a mut [u8] }

impl Write for ReadWindow<'_> {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        let skip = self.skip.min(text.len());
        self.skip -= skip;
        let source = &text.as_bytes()[skip..];
        let count = source.len().min(self.out.len() - self.used);
        self.out[self.used..self.used+count].copy_from_slice(&source[..count]);
        self.used += count;
        if count < source.len() { Err(fmt::Error) } else { Ok(()) }
    }
}

impl GuestRam {
    pub fn map_shared_package(&self, index: usize, offset: usize, len: usize) -> Result<usize, i32> {
        let start = self.map_packaged_file(index, offset, 0, len, 1, false)?;
        for page in start / PAGE..start / PAGE + len.div_ceil(PAGE) {
            self.1[page].fetch_or(super::IMMUTABLE, Relaxed);
        }
        Ok(start)
    }

    pub fn map_packaged_file(&self, index: usize, offset: usize, addr: usize, len: usize, prot: u8, fixed: bool) -> Result<usize,i32> {
        let data = self.image_files().get(index).ok_or(9)?.1;
        let maps = &self.high().ok_or(12)?.5;
        let start = self.map_file(data, offset, addr, len, prot, fixed)?;
        let first = start / PAGE;
        let tag = ((index as u64 + 1) << 32) | (offset / PAGE) as u64;
        for n in 0..len.div_ceil(PAGE) { maps.set(first + n, tag + n as u64); }
        Ok(start)
    }

    pub fn read_file_mappings(&self, offset: usize, out: &mut [u8]) -> usize {
        let Some(high) = self.high() else { return 0 };
        let mut window = ReadWindow { skip: offset, used: 0, out };
        let mut page = 0;
        while page < PAGES && window.used < window.out.len() {
            let start = page;
            let tag = high.5.get(page);
            page += 1;
            if tag == 0 { continue; }
            let perms = self.1[start].load(Relaxed) & 7;
            while page < PAGES && high.5.get(page) == tag + (page - start) as u64
                && self.1[page].load(Relaxed) & 7 == perms { page += 1; }
            let inode = tag >> 32;
            let Some(&(name, _)) = self.image_files().get(inode as usize - 1) else { continue };
            let flags = match perms { 1 => "r--p", 3 => "rw-p", 5 => "r-xp", _ => "---p" };
            let file_offset = u64::from(tag as u32) * PAGE as u64;
            if writeln!(window, "{:08x}-{:08x} {flags} {file_offset:08x} 00:02 {inode} {name}",start*PAGE,page*PAGE).is_err() { break; }
        }
        window.used
    }
}
