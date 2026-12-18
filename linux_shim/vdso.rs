// SPDX-License-Identifier: GPL-2.0-only
#![no_std]
#![deny(unsafe_code, unsafe_op_in_unsafe_fn)]
// Minimal Linux vDSO (clock_gettime, gettimeofday, time, clock_getres)
// reading the monitor-published clock page.
#[path = "../linux_abi/clock_resolution.rs"]
mod clock_resolution;
// Linux x86-64 vDSO entry points. The linker places the monitor clock
// one page before the ELF header. A single aligned load snapshots each
// timestamp. Unsupported clocks keep the ordinary Linux syscall path.
// SAFETY: These unique SysV exports run in user mode and only read the
// clock mapping and write the caller's user buffers.
#[allow(unsafe_code)]
mod entry_points {
    use super::clock_resolution;

    core::arch::global_asm!(r#"
.text
.globl __vdso_clock_gettime
.type __vdso_clock_gettime,@function
__vdso_clock_gettime:
    test %rsi,%rsi
    jz 4f
    test %edi,%edi
    jz 1f
    cmp $1,%edi
    je 2f
    cmp $4,%edi
    je 2f
    cmp $6,%edi
    jne 4f
2:  mov clock_page(%rip),%rax
    jmp 3f
1:  mov clock_page+8(%rip),%rax
    test %rax,%rax
    jz 4f
3:  xor %edx,%edx
    mov $1000,%ecx
    div %rcx
    imul $1000000,%rdx,%rdx
    mov %rax,(%rsi)
    mov %rdx,8(%rsi)
    xor %eax,%eax
    ret
4:  mov $228,%eax
    syscall
    ret
.size __vdso_clock_gettime,.-__vdso_clock_gettime

.globl __vdso_gettimeofday
.type __vdso_gettimeofday,@function
__vdso_gettimeofday:
    test %rsi,%rsi
    jnz 1f
    test %rdi,%rdi
    jz 1f
    mov clock_page+8(%rip),%rax
    test %rax,%rax
    jz 1f
    xor %edx,%edx
    mov $1000,%ecx
    div %rcx
    imul $1000,%rdx,%rdx
    mov %rax,(%rdi)
    mov %rdx,8(%rdi)
    xor %eax,%eax
    ret
1:  mov $96,%eax
    syscall
    ret
.size __vdso_gettimeofday,.-__vdso_gettimeofday

.globl __vdso_time
.type __vdso_time,@function
__vdso_time:
    mov clock_page+8(%rip),%rax
    test %rax,%rax
    jz 1f
    xor %edx,%edx
    mov $1000,%ecx
    div %rcx
    test %rdi,%rdi
    jz 2f
    mov %rax,(%rdi)
2:  ret
1:  mov $201,%eax
    syscall
    ret
.size __vdso_time,.-__vdso_time

.globl __vdso_clock_getres
.type __vdso_clock_getres,@function
__vdso_clock_getres:
    cmp $32,%edi
    jae 1f
    mov ${supported},%eax
    bt %edi,%eax
    jnc 1f
    test %rsi,%rsi
    jz 2f
    movq $0,(%rsi)
    movq ${nanos},8(%rsi)
2:  xor %eax,%eax
    ret
1:  mov $-22,%eax
    ret
.size __vdso_clock_getres,.-__vdso_clock_getres
"#, supported = const clock_resolution::SUPPORTED, nanos = const clock_resolution::NANOS,
    options(att_syntax));
}
