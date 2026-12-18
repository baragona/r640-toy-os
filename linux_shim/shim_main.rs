// SPDX-License-Identifier: GPL-2.0-only
// Root of the in-guest CPL0 Linux syscall shim: wires the local handlers,
// user-access helpers and monitor copy requests; built by build_shim.sh.
#![no_std]
#[panic_handler]
// SAFETY: UD2 terminates this guest.
#[allow(unsafe_code)]
fn panic(_: &core::panic::PanicInfo) -> ! {
    // SAFETY: UD2 retires the current guest without touching memory.
    unsafe { core::arch::asm!("ud2", options(noreturn, nostack)) }
}
use toy_abi::launch_packet_limits;
use toy_linux_abi::shim_local_syscalls;
use shim_local_syscalls::futex_queue;
// SAFETY: The entry stub uses the same stack, page table and thread offsets as Rust.
#[allow(unsafe_code)]
mod entry_assembly {
    use super::{futex_queue, guest_page_tables, launch_packet_limits, shim_local_syscalls};
    core::arch::global_asm!(
        include_str!("shim_entry.S"),
        stack_start = const launch_packet_limits::STACK_COPY_START,
        stack_end = const launch_packet_limits::INITIAL_STACK_END,
        hints = const shim_local_syscalls::FUTEX_HINTS,
        word_shift = const futex_queue::WORD_SHIFT,
        page_delta = const futex_queue::PAGE_SHIFT - futex_queue::WORD_SHIFT,
        bucket_mask = const futex_queue::BUCKETS - 1,
        load_base = const shim_local_syscalls::SHIM_ENTRY,
        signal_actions = const shim_local_syscalls::SIGNAL_ACTIONS,
        user_sp = const launch_packet_limits::INITIAL_SP,
        first_table = const guest_page_tables::FIRST_USER_TABLE,
        options(att_syntax)
    );
}

use toy_linux_abi::guest_page_tables;
#[allow(dead_code)]
mod workload {
    include!(env!("WORKLOAD_FILES"));
}

use toy_linux_abi::initial_user_stack;

// SAFETY: The shim assembly imports this unique symbol with the matching layout and ABI.
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn startup_stack_writable(table: &guest_page_tables::LeafTable) -> bool {
    guest_page_tables::writable_identity_range(table, launch_packet_limits::INITIAL_SP, core::mem::size_of::<initial_user_stack::InitialStack>())
}

// SAFETY: The shim assembly imports this unique symbol with the matching layout and ABI.
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn initial_stack(out: &mut initial_user_stack::InitialStack, boot: &launch_packet_limits::LaunchPacket, dispositions: &mut shim_local_syscalls::SignalDispositions, first: &mut shim_local_syscalls::ThreadContext) -> u64 {
    let ids = if boot.exec_pid != 0 { boot.exec_pid } else { 1 };
    *first = shim_local_syscalls::ThreadContext { tid: u64::from(ids as u32), pid: ids as u32,
        parent_pid: (ids >> 32) as u32, ..Default::default() };
    dispositions.fill(shim_local_syscalls::SignalAction::default());
    out.initialize(boot, initial_user_stack::LaunchArguments {
        main: workload::ARGS,
        stream_writer: workload::STREAM_ARGS,
        storage_writer: workload::WRITER_ARGS,
        storage_reader: workload::READER_ARGS,
        environment: workload::ENVIRONMENT,
    }).and_then(|()| boot.first_pc()).unwrap_or(0)
}

// SAFETY: The shim assembly imports this unique symbol with the matching layout and ABI.
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn dispatch_shim_syscall(arg: u64, second: u64, third: u64, nr: u64, thread: &mut shim_local_syscalls::ThreadContext, fourth: u64, fifth: u64) -> i64 {
    use shim_local_syscalls::LocalCall::*;
    let Some(call) = shim_local_syscalls::local_call(nr) else { return -38 };
    match call {
        // EINVAL lets libuv fall back to ordinary reads and writes.
        Sendfile => -22,
        Uname => {
            // COPY_OUT accepts sources on this trap stack only.
            let record = shim_local_syscalls::UTS;
            if copy_to_user(arg, core::hint::black_box(&record)) { 0 } else { -14 }
        }
        Capset => shim_local_syscalls::capset(arg, second, thread.tid, |src| exchange_user_word(src, 0, 0)),
        Prctl => shim_local_syscalls::prctl(arg, second, third, fourth, fifth),
        SavedIdentity => shim_local_syscalls::copy_identity([arg, second, third], copy_to_user),
        Identity => shim_local_syscalls::process_identity(arg, second as u32, third as u32, nr, thread),
        SignalMask => shim_local_syscalls::signal_mask(arg, second, third, fourth, thread, exchange_user_word),
        TimeOfDay => shim_local_syscalls::gettimeofday(arg, second, clock_sample, copy_to_user),
        Times => shim_local_syscalls::times(arg, clock_sample(1), |dst, record| copy_to_user(dst, record)),
        Time => {
            let (seconds, _) = clock_sample(0);
            shim_local_syscalls::time(arg, seconds, |dst, value| copy_to_user(dst, &value.to_le_bytes()))
        }
        Clock => {
            let write = |dst, first: u64, second: u64| {
                let mut bytes = [0; 16];
                bytes[..8].copy_from_slice(&first.to_le_bytes());
                bytes[8..].copy_from_slice(&second.to_le_bytes());
                copy_to_user(dst, &bytes)
            };
            if nr == shim_local_syscalls::CLOCK_GETRES { shim_local_syscalls::clock_getres(arg, second, write) }
            else { shim_local_syscalls::clock_gettime(arg, second, clock_sample, write) }
        }
    }
}

// SAFETY: The assembly copy primitive handles user faults.
#[allow(unsafe_code)]
fn exchange_user_word(input: u64, output: u64, old: u64) -> Option<u64> {
    if (input == 0 || local_buffer(input, 8))
        && (output == 0 || local_buffer(output, 8)) {
        return shim_local_syscalls::exchange_user(input as usize, output as usize, old.to_le_bytes(),
            |src, dst| {
                unsafe extern "C" { fn copy_input(dst: *mut u8, src: usize, len: usize) -> bool; }
                // SAFETY: the destination is private shim storage. The checked user
                // source is pinned or covered by the copy_load fault fixup.
                unsafe { copy_input(dst.as_mut_ptr(), src, dst.len()) }
            }, |dst, bytes| copy_to_user(dst as u64, bytes)).map(u64::from_le_bytes);
    }
    monitor_copy_request(input, output, old, shim_local_syscalls::CopyOp::ExchangeWord)
}

#[repr(C)]
struct CopyReply { status: u64, value: u64 }

// SAFETY: The stub implements the SysV copy ABI.
#[allow(unsafe_code)]
fn monitor_copy_request(a: u64, b: u64, c: u64, operation: shim_local_syscalls::CopyOp) -> Option<u64> {
    unsafe extern "C" { fn monitor_copy(a: u64, b: u64, c: u64, operation: u32) -> CopyReply; }
    // SAFETY: the SysV stub preserves RBX and returns the two integer words
    // in RAX/RDX. The monitor checks all spans and offsets synchronously.
    let reply = unsafe { monitor_copy(a, b, c, operation as u32) };
    (reply.status == 0).then_some(reply.value)
}

// SAFETY: The monitor pins the clock page read-only.
#[allow(unsafe_code)]
fn clock_sample(source: u32) -> (u64, u32) {
    if source != 3 {
        // SAFETY: EPT pins the aligned clock page read-only for this VM.
        // The monitor publishes each field atomically and never unmaps it
        // while the shim runs. No address comes from the caller.
        let page = unsafe { &*(shim_local_syscalls::CLOCK_PAGE as *const shim_local_syscalls::ClockPage) };
        return user_access(|| page.sample(source));
    }
    // Only thread CPU time needs the scheduler's accounting.
    let tick = core::arch::x86_64::__cpuid_count(shim_local_syscalls::CLOCK_SAMPLE, source);
    (u64::from(tick.edx) << 32 | u64::from(tick.eax), tick.ebx)
}

// Only infallible accesses to pinned mappings use this window.
// SAFETY: Only the CPL0 shim opens and closes the SMAP window.
#[allow(unsafe_code)]
fn user_access<T>(access: impl FnOnce() -> T) -> T {
    // SAFETY: the local entry contract requires SMAP and CPL0.
    unsafe { core::arch::asm!("stac", options(nostack)); }
    let value = access();
    // SAFETY: close the same AC window before returning to the dispatcher.
    unsafe { core::arch::asm!("clac", options(nostack)); }
    value
}

fn local_buffer(addr: u64, len: usize) -> bool {
    shim_local_syscalls::low_buffer(addr as usize, len) || launch_packet_limits::stack_buffer(addr, len)
}

// SAFETY: The assembly copy primitive handles user faults.
#[allow(unsafe_code)]
fn copy_to_user(dst: u64, bytes: &[u8]) -> bool {
    if local_buffer(dst, bytes.len()) {
        unsafe extern "C" { fn copy_output(dst: u64, src: *const u8, len: usize) -> bool; }
        // SAFETY: bounded user-only destination, pinned source for this call.
        // The monitor redirects faults at copy_store to copy_failed.
        return unsafe { copy_output(dst, bytes.as_ptr(), bytes.len()) };
    }
    monitor_copy_request(dst, bytes.as_ptr() as u64, bytes.len() as u64, shim_local_syscalls::CopyOp::Output).is_some()
}

// SAFETY: The shim assembly imports this unique symbol with the matching layout and ABI.
#[allow(unsafe_code)]
#[no_mangle]
static shim_local_bitmap: [u64; 8] = {
    let mut map = [0; 8];
    let mut i = 0;
    while i < shim_local_syscalls::LOCAL_NUMBERS.len() {
        let n = shim_local_syscalls::LOCAL_NUMBERS[i] as usize;
        map[n / 64] |= 1 << (n % 64);
        i += 1;
    }
    map
};
