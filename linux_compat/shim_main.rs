// SPDX-License-Identifier: GPL-2.0-only
#![no_std]
mod boot;
mod shim_syscalls;
use shim_syscalls::futex_queue;
core::arch::global_asm!(
    include_str!("shim_entry.S"),
    local = const shim_syscalls::LOCAL_ENTRY as usize,
    stack_start = const boot::STACK_COPY_START,
    stack_end = const boot::INITIAL_STACK_END,
    hints = const shim_syscalls::FUTEX_HINTS,
    word_shift = const futex_queue::WORD_SHIFT,
    page_delta = const futex_queue::PAGE_SHIFT - futex_queue::WORD_SHIFT,
    bucket_mask = const futex_queue::BUCKETS - 1,
    load_base = const shim_syscalls::SHIM_ENTRY,
    signal_actions = const shim_syscalls::SIGNAL_ACTIONS,
    user_sp = const boot::INITIAL_SP,
    first_table = const paging::FIRST_USER_TABLE,
    options(att_syntax)
);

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
        Uname => {
            // COPY_OUT accepts sources on this trap stack only.
            let record = shim_syscalls::UTS;
            if copy_to_user(arg, core::hint::black_box(&record)) { 0 } else { -14 }
        }
        Capset => shim_syscalls::capset(arg, second, thread.tid, |src| exchange_user_word(src, 0, 0)),
        Prctl => shim_syscalls::prctl(arg, second, third, fourth, fifth),
        SavedIdentity => shim_syscalls::copy_identity([arg, second, third], copy_to_user),
        Identity => shim_syscalls::process_identity(arg, second as u32, third as u32, nr, thread),
        SignalMask => shim_syscalls::signal_mask(arg, second, third, fourth, thread, exchange_user_word),
        TimeOfDay => shim_syscalls::gettimeofday(arg, second, clock_sample, copy_to_user),
        Times => shim_syscalls::times(arg, clock_sample(1), |dst, record| copy_to_user(dst, record)),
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
        user_access(|| unsafe {
            if input != 0 {
                core::arch::asm!("mov {}, [{}]", out(reg) result, in(reg) input, options(nostack, preserves_flags));
            }
            if output != 0 {
                core::arch::asm!("mov [{}], {}", in(reg) output, in(reg) old, options(nostack, preserves_flags));
            }
        });
        return Some(result);
    }
    if shim_syscalls::LOCAL_ENTRY && (input == 0 || local_buffer(input, 8))
        && (output == 0 || local_buffer(output, 8)) {
        return shim_syscalls::exchange_user(input as usize, output as usize, old.to_le_bytes(),
            |src, dst| {
                unsafe extern "C" { fn copy_input(dst: *mut u8, src: usize, len: usize) -> bool; }
                // SAFETY: the destination is private shim storage. The checked user
                // source is pinned or covered by the copy_load fault fixup.
                unsafe { copy_input(dst.as_mut_ptr(), src, dst.len()) }
            }, |dst, bytes| copy_to_user(dst as u64, bytes)).map(u64::from_le_bytes);
    }
    monitor_copy_request(input, output, old, shim_syscalls::CopyOp::ExchangeWord)
}

#[repr(C)]
struct CopyReply { status: u64, value: u64 }

fn monitor_copy_request(a: u64, b: u64, c: u64, operation: shim_syscalls::CopyOp) -> Option<u64> {
    unsafe extern "C" { fn monitor_copy(a: u64, b: u64, c: u64, operation: u32) -> CopyReply; }
    // SAFETY: the SysV stub preserves RBX and returns the two integer words
    // in RAX/RDX. The monitor checks all spans and offsets synchronously.
    let reply = unsafe { monitor_copy(a, b, c, operation as u32) };
    (reply.status == 0).then_some(reply.value)
}

fn clock_sample(source: u32) -> (u64, u32) {
    if source != 3 {
        // SAFETY: EPT pins the aligned clock page read-only for this VM.
        // The monitor publishes each field atomically and never unmaps it
        // while the shim runs. No address comes from the caller.
        let page = unsafe { &*(shim_syscalls::CLOCK_PAGE as *const shim_syscalls::ClockPage) };
        return user_access(|| page.sample(source));
    }
    // Only thread CPU time needs the scheduler's accounting.
    let tick = core::arch::x86_64::__cpuid_count(shim_syscalls::CLOCK_SAMPLE, source);
    (u64::from(tick.edx) << 32 | u64::from(tick.eax), tick.ebx)
}

// Only infallible accesses to pinned mappings use this window.
fn user_access<T>(access: impl FnOnce() -> T) -> T {
    if !shim_syscalls::LOCAL_ENTRY { return access(); }
    // SAFETY: the local entry contract requires SMAP and CPL0.
    unsafe { core::arch::asm!("stac", options(nostack)); }
    let value = access();
    // SAFETY: close the same AC window before returning to the dispatcher.
    unsafe { core::arch::asm!("clac", options(nostack)); }
    value
}

fn local_buffer(addr: u64, len: usize) -> bool {
    shim_syscalls::low_buffer(addr as usize, len) || boot::stack_buffer(addr, len)
}

fn copy_to_user(dst: u64, bytes: &[u8]) -> bool {
    if shim_syscalls::LOCAL_ENTRY && local_buffer(dst, bytes.len()) {
        unsafe extern "C" { fn copy_output(dst: u64, src: *const u8, len: usize) -> bool; }
        // SAFETY: bounded user-only destination, pinned source for this call.
        // The monitor redirects faults at copy_store to copy_failed.
        return unsafe { copy_output(dst, bytes.as_ptr(), bytes.len()) };
    }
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
    monitor_copy_request(dst, bytes.as_ptr() as u64, bytes.len() as u64, shim_syscalls::CopyOp::Output).is_some()
}

#[no_mangle]
static shim_local_bitmap: [u64; 8] = {
    let mut map = [0; 8];
    let mut i = 0;
    while i < shim_syscalls::LOCAL_NUMBERS.len() {
        let n = shim_syscalls::LOCAL_NUMBERS[i] as usize;
        map[n / 64] |= 1 << (n % 64);
        i += 1;
    }
    map
};
