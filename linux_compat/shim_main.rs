// SPDX-License-Identifier: GPL-2.0-only
#![no_std]
mod boot;
mod shim_syscalls;
core::arch::global_asm!(include_str!("shim_entry.S"), load_base = const shim_syscalls::SHIM_ENTRY, signal_actions = const shim_syscalls::SIGNAL_ACTIONS, exchange_record = const shim_syscalls::EXCHANGE_RECORD, copy_out = const shim_syscalls::COPY_OUT, exchange_word = const shim_syscalls::EXCHANGE_WORD, process_root = const paging::PROCESS_ROOT, user_sp = const boot::INITIAL_SP, first_table = const paging::FIRST_USER_TABLE, shape = const core::mem::offset_of!(boot::Boot, paging), options(att_syntax));

mod paging;
mod stack;

#[no_mangle]
pub extern "C" fn initial_address_space(root: &mut paging::Directories, shape: &[usize; 4]) -> usize {
    let physical = root.as_ptr() as usize; // The bootstrap page table identity-maps the directories.
    if physical != paging::PROCESS_ROOT || shape[0] != paging::FIRST_USER_TABLE { return 0; }
    paging::initialize(root, paging::PROCESS_ROOT, shape).unwrap_or(0)
}
mod launch;

#[no_mangle]
pub extern "C" fn startup_stack_writable(table: &paging::LeafTable) -> bool {
    paging::writable_identity_range(table, boot::INITIAL_SP, core::mem::size_of::<launch::InitialStack>())
}

#[no_mangle]
pub extern "C" fn initial_stack(out: &mut launch::InitialStack, boot: &boot::Boot, dispositions: &mut shim_syscalls::Dispositions, first: &mut shim_syscalls::ThreadContext) -> u64 {
    let ids = if boot.exec_pid != 0 { boot.exec_pid } else { 1 };
    *first = shim_syscalls::ThreadContext { tid: u64::from(ids as u32), pid: ids as u32,
        parent_pid: (ids >> 32) as u32, ..Default::default() };
    dispositions.fill(shim_syscalls::SignalAction::default());
    out.initialize(boot).and_then(|()| boot.first_pc()).unwrap_or(0)
}

#[no_mangle]
pub extern "C" fn dispatch_shim_syscall(arg: u64, second: u64, third: u64, nr: u64, thread: &mut shim_syscalls::ThreadContext, fourth: u64, fifth: u64) -> i64 {
    if nr == shim_syscalls::CAPSET {
        return shim_syscalls::capset(arg, second, thread.tid, |src| exchange_user_word(src, 0, 0));
    }
    if nr == shim_syscalls::PRCTL {
        return shim_syscalls::prctl(arg, second, third, fourth, fifth);
    }
    if nr == shim_syscalls::RT_SIGACTION {
        if fourth != 8 { return -22; }
        let Some(offset) = shim_syscalls::action_offset(arg, second != 0) else { return -22 };
        unsafe extern "C" { fn exchange_record(input: u64, output: u64, offset: usize) -> u64; }
        // SAFETY: the assembly follows SysV and passes integer operands to the
        // monitor, which checks both user buffers and the private record offset.
        return if unsafe { exchange_record(second, third, offset) } == 0 { 0 } else { -14 };
    }
    if nr == shim_syscalls::RT_SIGPROCMASK {
        return shim_syscalls::signal_mask(arg, second, third, fourth, thread, exchange_user_word);
    }
    if nr == shim_syscalls::GETTIMEOFDAY {
        return shim_syscalls::gettimeofday(arg, second, clock_sample, copy_to_user);
    }
    if nr == shim_syscalls::TIME {
        let (seconds, _) = clock_sample(0);
        return shim_syscalls::time(arg, seconds, |dst, value| copy_to_user(dst, &value.to_le_bytes()));
    }
    if matches!(nr, shim_syscalls::CLOCK_GETTIME | shim_syscalls::CLOCK_GETRES) {
        let write = |dst, first: u64, second: u64| {
            let mut bytes = [0; 16];
            bytes[..8].copy_from_slice(&first.to_le_bytes());
            bytes[8..].copy_from_slice(&second.to_le_bytes());
            copy_to_user(dst, &bytes)
        };
        return if nr == shim_syscalls::CLOCK_GETRES { shim_syscalls::clock_getres(arg, second, write) }
            else { shim_syscalls::clock_gettime(arg, second, clock_sample, write) };
    }
    shim_syscalls::process_identity(arg, second as u32, third as u32, nr, thread)
}

fn exchange_user_word(input: u64, output: u64, old: u64) -> Option<u64> {
    unsafe extern "C" { fn exchange_word(input: u64, output: u64, old: u64, result: &mut u64) -> u64; }
    let mut result = 0;
    // SAFETY: the assembly follows SysV, writing one word to result. Only the
    // monitor interprets input/output as addresses, after checking guest access.
    (unsafe { exchange_word(input, output, old, &mut result) } == 0).then_some(result)
}

fn clock_sample(source: u32) -> (u64, u32) {
    let tick = core::arch::x86_64::__cpuid_count(shim_syscalls::CLOCK_SAMPLE, source);
    (u64::from(tick.edx) << 32 | u64::from(tick.eax), tick.ebx)
}

fn copy_to_user(dst: u64, bytes: &[u8]) -> bool {
    unsafe extern "C" { fn copy_out(dst: u64, source: *const u8, len: usize) -> u64; }
    // SAFETY: the buffer stays live for the synchronous call. The monitor
    // accepts only bytes in this vCPU's shim stack and checks the destination.
    unsafe { copy_out(dst, bytes.as_ptr(), bytes.len()) == 0 }
}
