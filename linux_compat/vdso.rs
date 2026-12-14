// SPDX-License-Identifier: GPL-2.0-only
#![no_std]
// Linux x86-64 vDSO entry points. The linker places the monitor clock
// one page before the ELF header. A single aligned load snapshots each
// timestamp. Unsupported clocks keep the ordinary Linux syscall path.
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
"#, options(att_syntax));
