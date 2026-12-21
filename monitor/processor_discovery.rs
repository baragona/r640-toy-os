// SPDX-License-Identifier: GPL-2.0-only
#![forbid(unsafe_code)]

// Keep the boot CPU first. One logical CPU per physical core, including
// the boot core. MADT entries may mix local APIC and x2APIC records.
pub(crate) fn choose(madt: &[u8], bsp: u32, shift: u32, ids: &mut [u32]) -> Option<usize> {
    if shift >= u32::BITS { return None; }
    *ids.first_mut()? = bsp;
    let mut count = 1;
    let mut entries = madt.get(44..)?;
    while !entries.is_empty() && count < ids.len() {
        let len = usize::from(*entries.get(1)?);
        if len < 2 { return None; }
        let (entry, rest) = entries.split_at_checked(len)?;
        entries = rest;
        let word = |i: usize| Some(u32::from_le_bytes(*entry.get(i..)?.first_chunk()?));
        let (id, flags) = match entry.first()? {
            0 => (u32::from(*entry.get(3)?), word(4)?),
            9 => (word(4)?, word(8)?),
            _ => continue,
        };
        if flags & 1 != 0 && !ids.get(..count)?.iter().any(|other| other >> shift == id >> shift) {
            *ids.get_mut(count)? = id;
            count = count.checked_add(1)?;
        }
    }
    Some(count)
}

#[test]
fn discover_enabled_cores_across_both_apic_formats() {
    let mut table = vec![0; 44];
    table.extend([0, 8, 0, 2, 1, 0, 0, 0, 0, 8, 0, 4, 0, 0, 0, 0]);
    for id in 256u32..336 {
        table.extend([9, 16, 0, 0]);
        table.extend(id.to_le_bytes());
        table.extend(1u32.to_le_bytes());
        table.extend(id.to_le_bytes());
    }
    let mut ids = [0; 63];
    assert_eq!(choose(&table, 257, 1, &mut ids), Some(41));
    assert_eq!(&ids[..3], &[257, 2, 258]);
    assert_eq!(ids[40], 334);
    assert_eq!(choose(&table, 257, 1, &mut ids[..3]), Some(3));
    table.pop();
    assert_eq!(choose(&table, 257, 1, &mut ids), None);
}
