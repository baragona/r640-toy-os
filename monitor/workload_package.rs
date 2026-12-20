#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-2.0-only
// Serves read/pread/mmap of files packaged into the workload image directly from the monitor.
pub(super) const MAP_DENYWRITE: u64 = 0x800;
use super::guest_memory::GuestRam;
use super::service_request_encoding::{PREAD, READ};
use super::guest_memory_layout::{PackageTable, PROC_MAPS_INDEX};

pub(crate) fn syscall(ram: &GuestRam, descriptors: &PackageTable, nr: u64, args: [u64; 6]) -> Option<Result<usize, i32>> {
    if !matches!(nr, READ | PREAD | 9) || !ram.has_image_files() {
        return None;
    }
    let [a, b, c, d, e, f] = args;
    let fd = if nr == 9 { e } else { a };
    let (index, pos) = descriptors.lookup(fd)?;
    let mut maps = [0u8; 1024];
    let proc_file = index >= super::guest_memory_layout::CMDLINE_BASE;
    let offset = if nr == READ { pos as usize } else { d as usize };
    if nr != 9 {
        let copy = |bytes: &[u8]| {
            let n = bytes.len().min(c as usize);
            if !ram.user_range(b as usize, n, true) {
                Err(14)
            } else if nr == READ && descriptors.advance(fd, index, pos, n).is_none() {
                Err(11)
            } else {
                ram.write(b as usize, &bytes[..n]);
                Ok(n)
            }
        };
        if !proc_file {
            return ram.with_image_file(index, |_, data| copy(data.get(offset..).unwrap_or(&[])));
        }
        let cap = maps.len().min(c as usize);
        let n = if index == PROC_MAPS_INDEX {
            ram.read_file_mappings(offset, &mut maps[..cap])
        } else {
            let pid = (index - super::guest_memory_layout::CMDLINE_BASE) as u32;
            let Some(n) = ram.rpc_endpoints().read_command(pid, offset, &mut maps[..cap]) else { return Some(Err(3)); };
            n
        };
        return Some(copy(&maps[..n]));
    }
    if proc_file { return Some(Err(19)); }
    Some(match nr {
        // Immutable image bytes can be shared by value. Never grant a writable
        // alias or turn a shared mapping into a private writable one.
        9 if d == 1 && c == 1 => ram.map_shared_package(index, f as usize, b as usize),
        9 if d == 1 => Err(13),
        9 if d & !(0x10 | MAP_DENYWRITE) == 2 && matches!(c, 1 | 3 | 5) => ram.map_packaged_file(
            index,
            f as usize,
            a as usize,
            b as usize,
            c as u8,
            d & 0x10 != 0,
        ),
        9 => Err(22),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::super::guest_memory_layout::PackageDescriptorPool;

    #[test]
    fn close_and_reuse_reset_the_cursor_and_reject_stale_updates() {
        let pages = PackageDescriptorPool::test_pages();
        let pool = PackageDescriptorPool::replies(&pages);
        let descriptors = pool.table(0).unwrap();
        let fd = descriptors.open(2, false).unwrap();
        assert_eq!(descriptors.advance(fd, 2, 0, 19), Some(()));
        assert_eq!(descriptors.lookup(fd), Some((2, 19)));
        assert!(descriptors.close(fd));
        assert!(!descriptors.close(fd));
        assert_eq!(descriptors.open(3, false), Some(fd));
        assert_eq!(descriptors.advance(fd, 2, 19, 1), None);
        assert_eq!(descriptors.lookup(fd), Some((3, 0)));
    }

    #[test]
    fn simultaneous_opens_get_distinct_descriptors() {
        let pages = PackageDescriptorPool::test_pages();
        let pool = PackageDescriptorPool::replies(&pages);
        let table = pool.table(0).unwrap();
        std::thread::scope(|scope| {
            let shared = &table;
            use super::super::guest_memory_layout::PACKAGE_HANDLE_COUNT;
            let fork_vms: Vec<_> = (0..PACKAGE_HANDLE_COUNT)
                .map(|index| scope.spawn(move || shared.open(index as u64, false).unwrap()))
                .collect();
            let mut used = [false; PACKAGE_HANDLE_COUNT];
            for (index, fork_vm) in fork_vms.into_iter().enumerate() {
                let entry = (fork_vm.join().unwrap() - super::super::guest_memory_layout::PACKAGE_FD) as usize;
                assert!(!used[entry]);
                used[entry] = true;
                assert_eq!(table.lookup(super::super::guest_memory_layout::PACKAGE_FD + entry as u64), Some((index, 0)));
            }
            assert_eq!(table.open(0, false), None);
        });
    }
}

#[test]
fn fork_keeps_a_shared_cursor_until_both_descriptors_close() {
    let pages = super::guest_memory_layout::PackageDescriptorPool::test_pages();
    let pool = super::guest_memory_layout::PackageDescriptorPool::replies(&pages);
    let parent = pool.table(0).unwrap();
    let child_table = pool.table(1).unwrap();
    let fd = parent.open(5, true).unwrap();
    parent.redirect_stdin(fd).unwrap();
    assert_eq!(parent.lookup(0), Some((5, 0)));
    pool.inherit(0, 1).unwrap();
    assert_eq!(child_table.cloexec(fd), Some(true));
    assert_eq!(child_table.cloexec(0), Some(false));
    child_table.set_cloexec(fd, false).unwrap();
    assert_eq!(parent.cloexec(fd), Some(true));
    assert_eq!(child_table.cloexec(fd), Some(false));
    assert_eq!(child_table.advance(fd, 5, 0, 4), Some(()));
    assert_eq!(parent.lookup(fd), Some((5, 4)));
    assert!(parent.close(fd));
    assert_eq!(parent.open(7, false), Some(fd));
    assert_eq!(child_table.lookup(fd), Some((5, 4)));
    assert!(child_table.close(fd));
    assert_eq!(parent.lookup(fd), Some((7, 0)));
    assert_eq!(child_table.lookup(0), Some((5, 4)));
    parent.close_all();
    assert_eq!(parent.lookup(0), None);
    assert_eq!(child_table.advance(0, 5, 4, 2), Some(()));
    child_table.close_all();
    assert_eq!(child_table.lookup(0), None);
}
