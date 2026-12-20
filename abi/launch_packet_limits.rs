// SPDX-License-Identifier: GPL-2.0-only
#![forbid(unsafe_code)]
// Launch-packet ABI shared with the workload embedder: boot record fields,
// argv/envp/string budgets and initial stack addresses.

pub const MAIN: u64 = 0;
pub const STREAM_WRITER: u64 = 1;
pub const STORAGE_WRITER: u64 = 2;
pub const STORAGE_READER: u64 = 3;
pub const EXEC: u64 = 4;
// Launch packet limits shared with workloads/embed_workload_files.py.
// argv and envp share 479 slots. Adding auxiliary entries grows the
// header downwards without reducing the pointer or string budgets.
pub const EXEC_POINTERS: usize = 479;
const STRING_BYTES: usize = 64 * 1024;
pub const STACK_FIXED_WORDS: usize = 3 + 15 * 2;
pub const SEED_WORDS: usize = 2;
pub const STRING_OFFSET: usize =
    (EXEC_POINTERS + STACK_FIXED_WORDS + SEED_WORDS) * size_of::<u64>();

/// Read-only inputs consumed by the guest kernel before it starts userspace.
#[repr(C)]
pub struct LaunchPacket {
    pub header: LaunchHeader,
    pub header_segment: u64, // mapped address of the segment containing the program headers
    pub segment_offset: u64, // corresponding offset in the executable
    pub program_bias: u64,
    pub interpreter_bias: u64,
    pub interpreter_entry: u64, // unrelocated e_entry
    pub variant: u64,
    pub entropy: [u64; 2],
    pub exec_pid: u64, // low word pid, high word parent pid
    pub exec_counts: [u64; 2], // argc, envc
    pub exec_filename: u64,
}

impl Default for LaunchPacket {
    fn default() -> Self {
        Self { header: LaunchHeader::default(), header_segment: 0, segment_offset: 0,
            program_bias: 0, interpreter_bias: 0, interpreter_entry: 0, variant: MAIN,
            entropy: [0; 2], exec_pid: 0, exec_counts: [0; 2],
            exec_filename: 0 }
    }
}

// All Linux roles permanently map this part of the initial stack RW.
// Exclude the last page, which a fixed-address ELF may reserve.
pub const STACK_COPY_START: usize = 0x20_0000 - 128 * 1024;
pub const INITIAL_STACK_END: usize = 0x1f_f000;
// The header precedes sixteen pages of argument and environment strings.
pub const LAUNCH_BYTES: usize = STRING_OFFSET + STRING_BYTES;
pub const INITIAL_SP: usize = INITIAL_STACK_END - LAUNCH_BYTES;
const _: () = assert!(INITIAL_SP % 16 == 0);

#[repr(transparent)]
pub struct LaunchHeader(pub [u8; 64]);
impl Default for LaunchHeader {
    fn default() -> Self { Self([0; 64]) }
}

impl LaunchPacket {
    pub fn aux_image(&self) -> Option<[u64; 4]> {
        let h = &self.header.0;
        if h[..7] != *b"\x7fELF\x02\x01\x01" || u16::from_le_bytes(h[54..56].try_into().ok()?) != 56 {
            return None;
        }
        let offset = u64::from_le_bytes(h[32..40].try_into().ok()?);
        let phdr = self.header_segment.checked_add(offset.checked_sub(self.segment_offset)?)?;
        let count = u16::from_le_bytes(h[56..58].try_into().ok()?);
        let entry = u64::from_le_bytes(h[24..32].try_into().ok()?).checked_add(self.program_bias)?;
        (count != 0 && entry != 0).then_some([phdr, u64::from(count), self.interpreter_bias, entry])
    }

    pub fn first_pc(&self) -> Option<u64> {
        let program_entry = self.aux_image()?[3];
        match (self.interpreter_bias, self.interpreter_entry) {
            (0, 0) => Some(program_entry),
            (0, _) => None,
            (base, entry) => base.checked_add(entry),
        }
    }
}

#[cfg(test)]
#[test]
fn relocated_entry_and_headers_use_their_own_bases() {
    let mut boot = LaunchPacket::default();
    boot.header.0[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    boot.header.0[24..32].copy_from_slice(&0x170u64.to_le_bytes());
    boot.header.0[32..40].copy_from_slice(&0x80u64.to_le_bytes());
    boot.header.0[54..56].copy_from_slice(&56u16.to_le_bytes());
    boot.header.0[56..58].copy_from_slice(&3u16.to_le_bytes());
    boot.program_bias = 0x400000;
    boot.header_segment = 0x500000;
    boot.segment_offset = 0x40;
    assert_eq!(boot.first_pc(), Some(0x400170));
    boot.interpreter_bias = 0x600000;
    boot.interpreter_entry = 0x120;
    assert_eq!(boot.first_pc(), Some(0x600120));
    assert_eq!(boot.aux_image(), Some([0x500040, 3, 0x600000, 0x400170]));
    boot.segment_offset = 0x81;
    assert_eq!(boot.aux_image(), None);
    boot.segment_offset = 0x40;
    boot.interpreter_entry = u64::MAX;
    assert_eq!(boot.first_pc(), None);
}

pub fn stack_buffer(addr: u64, len: usize) -> bool {
    addr >= STACK_COPY_START as u64
        && addr.checked_add(len as u64).is_some_and(|end| end <= INITIAL_STACK_END as u64)
}

#[test]
fn stack_copy_requires_the_whole_buffer_in_permanent_pages() {
    for len in [8, 16, 32, 390] {
        for edge in [STACK_COPY_START, INITIAL_STACK_END] {
            for addr in edge - len - 1..=edge + 64 {
                assert_eq!(stack_buffer(addr as u64, len),
                    (addr..addr + len).all(|n| (STACK_COPY_START..INITIAL_STACK_END).contains(&n)));
            }
        }
        assert!(!stack_buffer(u64::MAX - 1, len));
        assert!(!stack_buffer(0, len));
    }
}
