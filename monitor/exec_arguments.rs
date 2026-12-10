// SPDX-License-Identifier: GPL-2.0-only
#![forbid(unsafe_code)]
use super::memory::{boot, Ram, BOOT_INFO, STACK_TOP};

fn read(ram: &Ram, at: usize, out: &mut [u8]) -> Result<(), i32> {
    (ram.user_range(at, out.len(), false) && ram.read(at, out)).then_some(()).ok_or(14)
}

/// The destination VM is dormant until the caller publishes success. Only
/// private pointers into its initial user stack enter its boot record.
pub fn prepare(source: &Ram, dest: &Ram, allowed: &[u8], path: usize, vectors: [usize; 2], ids: u64) -> Result<(), i32> {
    for (i, expected) in allowed.iter().copied().chain([0]).enumerate() {
        let mut byte = [0];
        read(source, path.checked_add(i).ok_or(14)?, &mut byte)?;
        if byte[0] != expected { return Err(2); }
    }
    let record = |offset, value: u64| dest.write(BOOT_INFO + offset, &value.to_ne_bytes()).then_some(()).ok_or(14);
    let mut count = 0;
    let mut cursor = boot::INITIAL_SP + boot::STRING_OFFSET;
    for (group, vector) in vectors.into_iter().enumerate() {
        let start = count;
        if vector != 0 {
            loop {
                let mut pointer = [0; 8];
                read(source, vector.checked_add((count - start) * 8).ok_or(14)?, &mut pointer)?;
                let mut addr = usize::from_ne_bytes(pointer);
                if addr == 0 { break; }
                if count == boot::EXEC_POINTERS { return Err(7); }
                record(core::mem::offset_of!(boot::Boot, exec_pointers) + count * 8, cursor as u64)?;
                loop {
                    let mut byte = [0];
                    if cursor == STACK_TOP { return Err(7); }
                    read(source, addr, &mut byte)?;
                    dest.write(cursor, &byte).then_some(()).ok_or(14)?;
                    cursor += 1;
                    if byte[0] == 0 { break; }
                    addr = addr.checked_add(1).ok_or(14)?;
                }
                count += 1;
            }
        }
        record(core::mem::offset_of!(boot::Boot, exec_counts) + group * 8, (count - start) as u64)?;
    }
    let mut session = [0; 8];
    source.read(super::memory::SESSION_LEADER, &mut session).then_some(()).ok_or(14)?;
    dest.write(super::memory::SESSION_LEADER, &session).then_some(()).ok_or(14)?;
    record(core::mem::offset_of!(boot::Boot, exec_pid), ids)
}

#[test]
fn exec_copies_user_strings_and_rebases_the_pointers_into_child_memory() {
    use super::memory::{Ept, LinuxPages};
    static HIGH: LinuxPages = LinuxPages::new();
    static SOURCE: Ram = Ram::with_linux_pages(&HIGH);
    static CHILD: Ram = Ram::new();
    Ept::new().init(&SOURCE, super::channel::Role::Linux, include_bytes!(env!("LINUX_HTTPD"))).unwrap();
    let base = STACK_TOP - 256;
    SOURCE.write(base, b"/bin/tool\0arg\0KEY=value\0");
    SOURCE.write(base + 48, &(base as u64).to_le_bytes());
    SOURCE.write(base + 56, &(base as u64 + 10).to_le_bytes());
    SOURCE.write(base + 80, &(base as u64 + 14).to_le_bytes());
    let vecs = [base + 48, base + 80];
    assert_eq!(prepare(&SOURCE, &CHILD, b"/bin/other", base, vecs, 27), Err(2));
    assert_eq!(prepare(&SOURCE, &CHILD, b"/bin/tool", base, [usize::MAX, 0], 27), Err(14));
    prepare(&SOURCE, &CHILD, b"/bin/tool", base, vecs, 27).unwrap();
    let mut counts = [0; 16];
    CHILD.read(BOOT_INFO + core::mem::offset_of!(boot::Boot, exec_counts), &mut counts);
    assert_eq!(counts[..8], 2u64.to_le_bytes());
    assert_eq!(counts[8..], 1u64.to_le_bytes());
    let strings = boot::INITIAL_SP + boot::STRING_OFFSET;
    for (index, offset) in [0, 10, 14].into_iter().enumerate() {
        let mut address = [0; 8];
        CHILD.read(BOOT_INFO + core::mem::offset_of!(boot::Boot, exec_pointers) + 8 * index, &mut address);
        assert_eq!(usize::from_ne_bytes(address), strings + offset);
    }
    let mut contents = [0; 24];
    CHILD.read(strings, &mut contents);
    assert_eq!(&contents, b"/bin/tool\0arg\0KEY=value\0");
}
