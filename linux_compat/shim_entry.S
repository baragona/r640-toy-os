/* SPDX-License-Identifier: GPL-2.0-only */
/* Initial non-root CPL0 entry on the private shim stack. The boot
 * record starts one page below RSP. */
.section .text.entry,"ax"
.global shim_load_base
.set shim_load_base, {load_base}
.global shim_start
shim_start:
    mov %rdi, %r12 /* private first-thread context supplied at VM creation */
    leaq -4096+{shape}(%rsp), %rsi
    mov ${process_root}, %edi
    call initial_address_space
    test %rax, %rax
    jz .Linvalid
    mov %rax, %cr3
    mov ${first_table}, %edi
    call startup_stack_writable
    test %al, %al
    jz .Linvalid
    mov ${user_sp}, %edi
    leaq -4096(%rsp), %rsi
    mov ${signal_actions}, %edx
    mov %r12, %rcx
    xor %r12d, %r12d
    call initial_stack
    test %rax, %rax
    jz .Linvalid
    mov %rax, %rdi
    xor %edx, %edx /* rtld_fini at ELF entry */
    mov $27, %eax
    mov %eax, %ds
    mov %eax, %es
    pushq %rax
    pushq ${user_sp}
    pushq $2
    pushq $35
    pushq %rdi
    xor %eax, %eax
    xor %edi, %edi
    xor %esi, %esi
    iretq
.Linvalid:
    ud2

/* The monitor reflects a native SYSCALL #UD for calls handled by this shim.
 * The interrupt gate switches to this vCPU's RSP0. RCX and R11 are
 * the only syscall-clobbered registers besides the result in RAX. */
.org 128
.global shim_syscall_entry
shim_syscall_entry:
    /* Preserve syscall arguments across the SysV Rust call. Hardware pushed
     * five words on the aligned RSP0 stack, so one more word aligns CALL. */
    push %rdi
    push %rsi
    push %rdx
    push %r8
    push %r9
    push %r10
    push %r8  /* Fifth syscall argument occupies the SysV alignment slot. */
    cld
    /* 5 frame words, 6 saved arguments and the stack argument below RSP0. */
    lea 12*8(%rsp), %r8
    mov %r10, %r9
    mov %rax, %rcx
    call dispatch_shim_syscall
    add $8, %rsp
    pop %r10
    pop %r9
    pop %r8
    pop %rdx
    pop %rsi
    pop %rdi
    mov (%rsp), %rcx
    add $2, %rcx
    mov %rcx, (%rsp)
    andq $-65537, 16(%rsp) /* discard RF added by fault delivery */
    mov 16(%rsp), %r11
    iretq

/* The monitor returns status in RAX and the original input word in RDX.
 * RBX is callee-saved even across the intercepted CPUID. */
.global exchange_word
exchange_word:
    push %rbx
    mov %rcx, %r8
    mov ${exchange_word}, %eax
    cpuid
    mov %rdx, (%r8)
    pop %rbx
    ret

.global exchange_record
exchange_record:
    push %rbx
    mov ${exchange_record}, %eax
    cpuid
    pop %rbx
    ret

.global copy_out
copy_out:
    push %rbx
    mov ${copy_out}, %eax
    cpuid
    pop %rbx
    ret
