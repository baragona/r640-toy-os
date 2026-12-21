// SPDX-License-Identifier: GPL-2.0-only
// Root of the in-guest CPL0 Linux syscall guest kernel: wires the local handlers,
// user-access helpers and monitor copy requests; built by build_guest_kernel.sh.
#![cfg_attr(not(test), deny(
    clippy::arithmetic_side_effects,
    clippy::unwrap_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::cognitive_complexity,
    clippy::let_underscore_must_use,
    clippy::large_stack_arrays,
    clippy::cast_sign_loss,
    clippy::cast_possible_wrap,
    clippy::cast_lossless,
    clippy::fn_to_numeric_cast_any,
    trivial_casts,
    elided_lifetimes_in_paths,
    missing_debug_implementations,
))]
#![no_std]
#[panic_handler]
// SAFETY: UD2 terminates this guest.
#[allow(unsafe_code)]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    // SAFETY: UD2 retires the current guest without touching memory.
    unsafe { core::arch::asm!("ud2", options(noreturn, nostack)) }
}
use toy_abi::launch_packet_limits;
use toy_linux_abi::guest_kernel_local_syscalls;
use guest_kernel_local_syscalls::futex_queue;
// SAFETY: The entry stub uses the same stack, page table and thread offsets as Rust.
#[allow(unsafe_code)]
mod entry_assembly {
    use super::{guest_page_tables, launch_packet_limits, guest_kernel_local_syscalls};
    core::arch::global_asm!(
        include_str!("guest_kernel_entry.S"),
        load_base = const guest_kernel_local_syscalls::GUEST_KERNEL_ENTRY,
        tss_base_mask = const guest_kernel_local_syscalls::TSS_BASE_MASK,
        signal_actions = const guest_kernel_local_syscalls::SIGNAL_ACTIONS,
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

// SAFETY: The guest kernel assembly imports this unique symbol with the matching layout and ABI.
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn startup_stack_writable(table: &guest_page_tables::LeafTable) -> bool {
    guest_page_tables::writable_identity_range(table, launch_packet_limits::INITIAL_SP, core::mem::size_of::<initial_user_stack::InitialStack>())
}

// SAFETY: The guest kernel assembly imports this unique symbol with the matching layout and ABI.
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn initial_stack(out: &mut initial_user_stack::InitialStack, boot: &launch_packet_limits::LaunchPacket, dispositions: &mut guest_kernel_local_syscalls::SignalDispositions, first: &mut guest_kernel_local_syscalls::ThreadContext) -> u64 {
    let ids = if boot.exec_pid != 0 { boot.exec_pid } else { 1 };
    *first = guest_kernel_local_syscalls::ThreadContext { tid: u64::from(ids as u32), pid: ids as u32,
        parent_pid: (ids >> 32) as u32, ..Default::default() };
    dispositions.fill(guest_kernel_local_syscalls::SignalAction::default());
    out.initialize(boot, initial_user_stack::LaunchArguments {
        main: workload::ARGS,
        stream_writer: workload::STREAM_ARGS,
        storage_writer: workload::WRITER_ARGS,
        storage_reader: workload::READER_ARGS,
        environment: workload::ENVIRONMENT,
    }).and_then(|()| boot.first_pc()).unwrap_or(0)
}

// SAFETY: The guest kernel assembly imports this unique symbol with the matching layout and ABI.
#[allow(unsafe_code)]
#[no_mangle]
extern "C" fn dispatch_guest_kernel_syscall(
    arg: u64, second: u64, third: u64, nr: u64,
    thread: &mut guest_kernel_local_syscalls::ThreadContext,
    fourth: u64, fifth: u64, sixth: u64,
) -> DispatchResult {
    if nr == 202 {
        return match private_futex(arg, second, third, sixth) {
            Some(value) => DispatchResult { value, forward: 0 },
            None => DispatchResult::forward(nr),
        };
    }
    use guest_kernel_local_syscalls::LocalCall::*;
    let Some(call) = guest_kernel_local_syscalls::local_call(nr) else { return DispatchResult::forward(nr) };
    let value = match call {
        // EINVAL lets libuv fall back to ordinary reads and writes.
        Sendfile => -22,
        Uname => {
            // COPY_OUT accepts sources on this trap stack only.
            let record = guest_kernel_local_syscalls::UTS;
            if copy_to_user(arg, core::hint::black_box(&record)) { 0 } else { -14 }
        }
        Capset => guest_kernel_local_syscalls::capset(arg, second, thread.tid, |src| exchange_user_word(src, 0, 0)),
        Prctl => guest_kernel_local_syscalls::prctl(arg, second, third, fourth, fifth),
        SavedIdentity => guest_kernel_local_syscalls::copy_identity([arg, second, third], copy_to_user),
        Identity => guest_kernel_local_syscalls::process_identity(arg, second as u32, third as u32, nr, thread),
        SignalMask => guest_kernel_local_syscalls::signal_mask(arg, second, third, fourth, thread, exchange_user_word),
        TimeOfDay => guest_kernel_local_syscalls::gettimeofday(arg, second, clock_sample, copy_to_user),
        Times => guest_kernel_local_syscalls::times(arg, clock_sample(1), |dst, record| copy_to_user(dst, record)),
        Time => {
            let (seconds, _) = clock_sample(0);
            guest_kernel_local_syscalls::time(arg, seconds, |dst, value| copy_to_user(dst, &value.to_le_bytes()))
        }
        Clock => {
            let write = |dst, first: u64, second: u64| {
                let mut bytes = [0; 16];
                bytes[..8].copy_from_slice(&first.to_le_bytes());
                bytes[8..].copy_from_slice(&second.to_le_bytes());
                copy_to_user(dst, &bytes)
            };
            if nr == guest_kernel_local_syscalls::CLOCK_GETRES { guest_kernel_local_syscalls::clock_getres(arg, second, write) }
            else { guest_kernel_local_syscalls::clock_gettime(arg, second, clock_sample, write) }
        }
    };
    DispatchResult { value, forward: 0 }
}

// SAFETY: The assembly copy primitive handles user faults.
#[allow(unsafe_code)]
fn exchange_user_word(input: u64, output: u64, old: u64) -> Option<u64> {
    if (input == 0 || local_buffer(input, 8))
        && (output == 0 || local_buffer(output, 8)) {
        return guest_kernel_local_syscalls::exchange_user(input as usize, output as usize, old.to_le_bytes(),
            |src, dst| {
                unsafe extern "C" { fn copy_input(dst: *mut u8, src: usize, len: usize) -> bool; }
                // SAFETY: the destination is private guest kernel storage. The checked user
                // source is pinned or covered by the copy_load fault fixup.
                unsafe { copy_input(dst.as_mut_ptr(), src, dst.len()) }
            }, |dst, bytes| copy_to_user(dst as u64, bytes)).map(u64::from_le_bytes);
    }
    monitor_copy_request(input, output, old, guest_kernel_local_syscalls::CopyOp::ExchangeWord)
}

// SAFETY: This is the guest's synchronous monitor copy ABI.
#[allow(unsafe_code)]
fn monitor_copy_request(a: u64, b: u64, c: u64, operation: guest_kernel_local_syscalls::CopyOp) -> Option<u64> {
    let status: u64;
    let value: u64;
    // SAFETY: Preserve RBX across CPUID. The monitor validates spans before
    // access and returns a full 64-bit word in RDX, unlike __cpuid_count.
    unsafe {
        core::arch::asm!(
            "push rbx", "cpuid", "pop rbx",
            inlateout("rax") u64::from(operation as u32) => status,
            in("rdi") a, in("rsi") b, inlateout("rdx") c => value,
            out("rcx") _,
        );
    }
    (status == 0).then_some(value)
}

// SAFETY: The monitor pins the clock page read-only.
#[allow(unsafe_code)]
fn clock_sample(source: u32) -> (u64, u32) {
    if source != 3 {
        // SAFETY: EPT pins the aligned clock page read-only for this VM.
        // The monitor publishes each field atomically and never unmaps it
        // while the guest kernel runs. No address comes from the caller.
        let page = unsafe { &*(guest_kernel_local_syscalls::CLOCK_PAGE as *const guest_kernel_local_syscalls::ClockPage) };
        return user_access(|| page.sample(source));
    }
    // Only thread CPU time needs the scheduler's accounting.
    let tick = core::arch::x86_64::__cpuid_count(guest_kernel_local_syscalls::CLOCK_SAMPLE, source);
    (u64::from(tick.edx) << 32 | u64::from(tick.eax), tick.ebx)
}

// Only infallible accesses to pinned mappings use this window.
// SAFETY: Only the CPL0 guest kernel opens and closes the SMAP window.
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
    guest_kernel_local_syscalls::low_buffer(addr as usize, len) || launch_packet_limits::stack_buffer(addr, len)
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
    monitor_copy_request(dst, bytes.as_ptr() as u64, bytes.len() as u64, guest_kernel_local_syscalls::CopyOp::Output).is_some()
}

// SysV returns these words in RAX and RDX. Preserve even unknown high
// syscall numbers bit-for-bit when sending the request to the monitor.
#[repr(C)]
struct DispatchResult { value: i64, forward: u64 }

impl DispatchResult {
    fn forward(nr: u64) -> Self {
        Self { value: i64::from_ne_bytes(nr.to_ne_bytes()), forward: 1 }
    }
}

// SAFETY: Only the pinned user stack and the supervisor hint bytes are read.
#[allow(unsafe_code)]
fn private_futex(addr: u64, flags: u64, expected: u64, mask: u64) -> Option<i64> {
    use core::sync::atomic::{AtomicU32, AtomicU8, Ordering, fence};
    if addr & 3 != 0 || !launch_packet_limits::stack_buffer(addr, 4) { return None; }
    let address = usize::try_from(addr).ok()?;
    futex_queue::private_result(flags, expected, mask, || {
        let ptr = core::ptr::with_exposed_provenance_mut(address);
        // SAFETY: The aligned 32-bit word is wholly within the pinned stack.
        user_access(|| unsafe { AtomicU32::from_ptr(ptr).load(Ordering::Relaxed) })
    }, || fence(Ordering::SeqCst), || {
        let index = usize::from(futex_queue::bucket(address));
        let hints = guest_kernel_local_syscalls::FUTEX_HINTS;
        let ptr = core::ptr::with_exposed_provenance_mut(hints.wrapping_add(index));
        // SAFETY: bucket is bounded by BUCKETS and the hint array is pinned.
        unsafe { AtomicU8::from_ptr(ptr).load(Ordering::Relaxed) }
    })
}
