// SPDX-License-Identifier: GPL-2.0-only
#![forbid(unsafe_code)]
// Lays out the initial userspace stack (argv, envp, auxv, strings, random
// seed) for the embedded workload before the first CPL3 entry.
#[derive(Clone, Copy, Debug, Default)]
pub struct LaunchArguments {
    pub main: &'static [&'static [u8]],
    pub stream_writer: &'static [&'static [u8]],
    pub storage_writer: &'static [&'static [u8]],
    pub storage_reader: &'static [&'static [u8]],
    pub environment: &'static [&'static [u8]],
}

const STRING_BYTES: usize = super::launch_packet_limits::LAUNCH_BYTES - super::launch_packet_limits::STRING_OFFSET;

/// The initial userspace stack pages, laid out before entering CPL3.
#[repr(C)]
pub struct InitialStack {
    header: [u64; super::argv_environment_staging::STACK_WORDS],
    seed: [u64; super::launch_packet_limits::SEED_WORDS],
    strings: [u8; STRING_BYTES],
}
const _: () = assert!(core::mem::size_of::<InitialStack>() == super::launch_packet_limits::LAUNCH_BYTES);
const _: () = assert!(core::mem::offset_of!(InitialStack, strings) == super::launch_packet_limits::STRING_OFFSET);

impl InitialStack {
    pub fn initialize(&mut self, boot: &super::launch_packet_limits::LaunchPacket, arguments: LaunchArguments) -> Option<()> {
        let strings = self.strings.as_ptr() as usize;
        let random = self.seed.as_ptr() as u64;
        prepare(boot, arguments, strings, random, &mut self.strings, &mut self.header)?;
        self.seed = boot.entropy;
        Some(())
    }
}

pub fn prepare(
    boot: &super::launch_packet_limits::LaunchPacket,
    arguments: LaunchArguments,
    strings_base: usize,
    random: u64,
    strings: &mut [u8],
    header: &mut [u64; super::argv_environment_staging::STACK_WORDS],
) -> Option<()> {
    // The guest kernel chooses argv and envp for the supplied executable variant.
    use super::launch_packet_limits::{MAIN, STREAM_WRITER, STORAGE_READER, STORAGE_WRITER};
    let role = boot.variant;
    if role == super::launch_packet_limits::EXEC {
        return super::argv_environment_staging::initialize(header, boot.aux_image()?, random, boot.exec_counts, boot.exec_filename);
    }
    let args = match role {
        STREAM_WRITER => arguments.stream_writer,
        MAIN => arguments.main,
        STORAGE_WRITER => arguments.storage_writer,
        STORAGE_READER => arguments.storage_reader,
        _ => return None,
    };
    if args.is_empty() { return None; }
    let mut cursor = 0usize;
    let mut copy = |arg: &[u8]| {
        let start = cursor;
        let end = start.checked_add(arg.len())?;
        strings.get_mut(start..end)?.copy_from_slice(arg);
        *strings.get_mut(end)? = 0;
        cursor = end + 1;
        strings_base
            .checked_add(start)
            .map(|p| p as u64)
    };
    let pointers = &mut header[..super::launch_packet_limits::EXEC_POINTERS];
    let mut envc = 0;
    for (i, arg) in args.iter().enumerate() {
        *pointers.get_mut(i)? = copy(arg)?;
    }
    let environment = arguments.environment.iter().copied().filter(|_| role == MAIN);
    for (index, value) in environment.enumerate() {
        *pointers.get_mut(args.len() + index)? = copy(value)?;
        envc += 1;
    }
    let filename = pointers[0];
    super::argv_environment_staging::initialize(header, boot.aux_image()?, random, [args.len() as u64, envc], filename)
}

#[cfg(test)]
#[test]
fn auxiliary_vector_points_to_this_process_entropy() {
    let mut stack = InitialStack { header: [0; super::argv_environment_staging::STACK_WORDS], seed: [0; 2],
        strings: [0; STRING_BYTES] };
    let mut boot = super::launch_packet_limits::LaunchPacket { entropy: [0x1234, 0x5678], ..Default::default() };
    boot.header.0.copy_from_slice(&include_bytes!(env!("LINUX_HTTPD"))[..64]);
    stack.initialize(&boot, LaunchArguments { main: &[b"/app"], ..Default::default() }).unwrap();
    let argc = stack.header[0] as usize;
    let env = &stack.header[argc + 2..];
    let aux = &env[env.iter().position(|&value| value == 0).unwrap() + 1..];
    assert_eq!(aux.chunks_exact(2).find(|pair| pair[0] == 25).unwrap()[1], stack.seed.as_ptr() as u64);
    assert_eq!(stack.seed, boot.entropy);
}
