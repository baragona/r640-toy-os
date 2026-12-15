// SPDX-License-Identifier: GPL-2.0-only
#![no_std]
mod boot;
mod shim_syscalls;
core::arch::global_asm!(include_str!("shim_entry.S"), load_base = const shim_syscalls::SHIM_ENTRY, signal_actions = const shim_syscalls::SIGNAL_ACTIONS, exchange_record = const shim_syscalls::EXCHANGE_RECORD, copy_out = const shim_syscalls::COPY_OUT, exchange_word = const shim_syscalls::EXCHANGE_WORD, user_sp = const boot::INITIAL_SP, first_table = const paging::FIRST_USER_TABLE, options(att_syntax));

mod paging;
mod stack;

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
    use shim_syscalls::LocalCall::*;
    let Some(call) = shim_syscalls::local_call(nr) else { return -38 };
    match call {
        // EINVAL lets libuv fall back to ordinary reads and writes.
        Sendfile => -22,
        Capset => shim_syscalls::capset(arg, second, thread.tid, |src| exchange_user_word(src, 0, 0)),
        Prctl => shim_syscalls::prctl(arg, second, third, fourth, fifth),
        Identity => shim_syscalls::process_identity(arg, second as u32, third as u32, nr, thread),
        SignalMask => shim_syscalls::signal_mask(arg, second, third, fourth, thread, exchange_user_word),
        SignalAction => {
            if fourth != 8 { return -22; }
            let Some(offset) = shim_syscalls::action_offset(arg, second != 0) else { return -22 };
            if second == 0 && third == 0 { return 0; }
            unsafe extern "C" { fn exchange_record(input: u64, output: u64, offset: usize) -> u64; }
            // SAFETY: the monitor checks both buffers and the private record offset.
            if unsafe { exchange_record(second, third, offset) } == 0 { 0 } else { -14 }
        }
        TimeOfDay => shim_syscalls::gettimeofday(arg, second, clock_sample, copy_to_user),
        Time => {
            let (seconds, _) = clock_sample(0);
            shim_syscalls::time(arg, seconds, |dst, value| copy_to_user(dst, &value.to_le_bytes()))
        }
        Clock => {
            let write = |dst, first: u64, second: u64| {
                let mut bytes = [0; 16];
                bytes[..8].copy_from_slice(&first.to_le_bytes());
                bytes[8..].copy_from_slice(&second.to_le_bytes());
                copy_to_user(dst, &bytes)
            };
            if nr == shim_syscalls::CLOCK_GETRES { shim_syscalls::clock_getres(arg, second, write) }
            else { shim_syscalls::clock_gettime(arg, second, clock_sample, write) }
        }
    }
}

fn exchange_user_word(input: u64, output: u64, old: u64) -> Option<u64> {
    if (input == 0 || boot::stack_buffer(input, 8)) && (output == 0 || boot::stack_buffer(output, 8)) {
        let mut result = 0u64;
        // SAFETY: both non-null spans are private user stack memory for
        // the life of this image. Snapshot before writing an aliased output.
        unsafe {
            if input != 0 {
                core::arch::asm!("mov {}, [{}]", out(reg) result, in(reg) input, options(nostack, preserves_flags));
            }
            if output != 0 {
                core::arch::asm!("mov [{}], {}", in(reg) output, in(reg) old, options(nostack, preserves_flags));
            }
        }
        return Some(result);
    }
    unsafe extern "C" { fn exchange_word(input: u64, output: u64, old: u64, result: &mut u64) -> u64; }
    let mut result = 0u64;
    // SAFETY: the assembly follows SysV, writing one word to result. Only the
    // monitor interprets input/output as addresses, after checking guest access.
    (unsafe { exchange_word(input, output, old, &mut result) } == 0).then_some(result)
}

fn clock_sample(source: u32) -> (u64, u32) {
    if source != 3 {
        // SAFETY: EPT pins the aligned clock page read-only for this VM.
        // The monitor publishes each field atomically and never unmaps it
        // while the shim runs. No address comes from the caller.
        let page = unsafe { &*(shim_syscalls::CLOCK_PAGE as *const shim_syscalls::ClockPage) };
        return page.sample(source);
    }
    // Only thread CPU time needs the scheduler's accounting.
    let tick = core::arch::x86_64::__cpuid_count(shim_syscalls::CLOCK_SAMPLE, source);
    (u64::from(tick.edx) << 32 | u64::from(tick.eax), tick.ebx)
}

fn copy_to_user(dst: u64, bytes: &[u8]) -> bool {
    if boot::stack_buffer(dst, bytes.len()) {
        // SAFETY: the entire destination is permanently writable, disjoint
        // from the shim stack. Entry clears DF. Form no user references.
        unsafe {
            core::arch::asm!("rep movsb", inout("rdi") dst => _,
                inout("rsi") bytes.as_ptr() => _, inout("rcx") bytes.len() => _,
                options(nostack, preserves_flags));
        }
        return true;
    }
    unsafe extern "C" { fn copy_out(dst: u64, source: *const u8, len: usize) -> u64; }
    // SAFETY: the buffer stays live for the synchronous call. The monitor
    // accepts only bytes in this vCPU's shim stack and checks the destination.
    unsafe { copy_out(dst, bytes.as_ptr(), bytes.len()) == 0 }
}
