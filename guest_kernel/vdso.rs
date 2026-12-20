// SPDX-License-Identifier: GPL-2.0-only
#![no_std]
#![deny(unsafe_code, unsafe_op_in_unsafe_fn)]

// SAFETY: The linker exports only these Linux x86-64 user-mode entry points.
// All output pointers follow the caller's Linux time_t or two-word time ABI.
#[allow(unsafe_code)]
mod entry_points {
    use core::sync::atomic::Ordering;
    use toy_linux_abi::clock_resolution;

    use toy_linux_abi::guest_kernel_local_syscalls::ClockPage;

    fn clock() -> &'static ClockPage {
        let page: *const ClockPage;
        // SAFETY: vdso.ld locates this aligned, read-only page immediately
        // before the ELF image. Use RIP-relative addressing without a GOT.
        unsafe {
            core::arch::asm!("lea {}, [rip + clock_page]", out(reg) page,
                options(nostack, nomem, preserves_flags));
            &*page
        }
    }

    fn realtime() -> Option<u64> {
        let ms = clock().realtime_ms.load(Ordering::Relaxed);
        (ms != 0).then_some(ms)
    }

    unsafe fn fallback(number: i64, first: usize, second: usize) -> i64 {
        let result;
        // SAFETY: Forward the original user arguments with the Linux
        // SYSCALL register convention. The syscall may modify user memory.
        unsafe {
            core::arch::asm!("syscall", inlateout("rax") number => result,
                in("rdi") first, in("rsi") second, lateout("rcx") _, lateout("r11") _,
                options(nostack));
        }
        result
    }

    #[no_mangle]
    unsafe extern "C" fn __vdso_clock_gettime(id: u32, out: *mut [u64; 2]) -> i32 {
        let ms = match id {
            0 => realtime(),
            1 | 4 | 6 => Some(clock().monotonic_ms.load(Ordering::Relaxed)),
            _ => None,
        };
        let Some(ms) = ms.filter(|_| !out.is_null()) else {
            // SAFETY: Pass through clock_gettime's clock ID and timespec.
            return unsafe { fallback(228, id as usize, out.addr()) } as i32;
        };
        // SAFETY: The caller supplies writable timespec storage, possibly unaligned.
        unsafe { out.write_unaligned([ms / 1000, (ms % 1000) * 1_000_000]) };
        0
    }

    #[no_mangle]
    unsafe extern "C" fn __vdso_gettimeofday(out: *mut [u64; 2], zone: usize) -> i32 {
        let Some(ms) = realtime().filter(|_| zone == 0 && !out.is_null()) else {
            // SAFETY: Preserve both gettimeofday arguments for the kernel.
            return unsafe { fallback(96, out.addr(), zone) } as i32;
        };
        // SAFETY: The caller supplies writable timeval storage.
        unsafe { out.write_unaligned([ms / 1000, (ms % 1000) * 1000]) };
        0
    }

    #[no_mangle]
    unsafe extern "C" fn __vdso_time(out: *mut u64) -> i64 {
        let Some(ms) = realtime() else {
            // SAFETY: time accepts an optional time_t pointer.
            return unsafe { fallback(201, out.addr(), 0) };
        };
        let seconds = ms / 1000;
        if !out.is_null() {
            // SAFETY: A non-null pointer designates writable time_t storage.
            unsafe { out.write_unaligned(seconds) };
        }
        seconds as i64
    }

    #[no_mangle]
    unsafe extern "C" fn __vdso_clock_getres(id: u32, out: *mut [u64; 2]) -> i32 {
        if id >= u32::BITS || clock_resolution::SUPPORTED & (1u32 << id) == 0 {
            return -22;
        }
        if !out.is_null() {
            // SAFETY: A non-null pointer designates writable timespec storage.
            unsafe { out.write_unaligned([0, clock_resolution::NANOS]) };
        }
        0
    }
}
