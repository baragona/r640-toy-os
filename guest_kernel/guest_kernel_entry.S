/* SPDX-License-Identifier: GPL-2.0-only */
/* Initial non-root CPL0 entry on the private guest_kernel stack. The boot
 * record starts one page below RSP. */
.section .text.entry,"ax"
.global guest_kernel_load_base
.set guest_kernel_load_base, {load_base}
.global guest_kernel_start
guest_kernel_start:
    mov %rdi, %r12 /* private first-thread context supplied at VM creation */
    mov ${first_table}, %edi
    call startup_stack_writable
    test %al, %al
    jz .Linvalid
    mov ${user_sp}, %edi
    leaq -4096(%rsp), %rsi
    mov ${signal_actions}, %edx
    mov %r12, %rcx
    xor %r12d, %r12d
    stac /* initial_stack writes the validated user launch buffer */
    call initial_stack
    clac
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

/* SysV (dst, src, len). Both exits clear AC before returning to Rust. */
.global copy_output
copy_output:
    mov %rdx, %rcx
    stac
.global copy_store
copy_store:
    rep movsb
    mov $1, %al
    clac
    ret
.global copy_failed
copy_failed:
    clac
    xor %eax, %eax
    ret

/* SysV (private destination, user source, length). */
.global copy_input
copy_input:
    mov %rdx, %rcx
    stac
.global copy_load
copy_load:
    rep movsb
    mov $1, %al
    clac
    ret

.org 144
.global guest_kernel_forward
guest_kernel_forward:
    cpuid
    ud2
.org 160
.global guest_kernel_lstar
guest_kernel_lstar:
    /* No use of the user stack or user GS. TR indexes the fixed GDT.
     * TSS bases occupy the 24 bits before the access byte. CR2 is
     * saved on VM exit and is scratch until we have a stack. */
    mov %rax, %cr2
    xor %eax, %eax
    str %ax
    movl 0x4002(%rax), %eax
    andl ${tss_base_mask}, %eax
    mov 4(%rax), %rax
    xchg %rsp, %rax
    pushq $27
    push %rax
    push %r11
    pushq $35
    sub $2, %rcx
    push %rcx
    mov %cr2, %rax
    /* Preserve syscall arguments across the SysV Rust call. We pushed
     * five words on the aligned RSP0 stack, so one more word aligns CALL. */
    push %rdi
    push %rsi
    push %rdx
    push %r8
    push %r10
    push %r9  /* Sixth argument is the second stack parameter. */
    push %r8  /* Fifth syscall argument occupies the SysV alignment slot. */
    cld
    /* 5 frame words, 6 saved arguments and the stack argument below RSP0. */
    lea 12*8(%rsp), %r8
    mov %r10, %r9
    mov %rax, %rcx
    call dispatch_guest_kernel_syscall
    add $8, %rsp
    test %rdx, %rdx /* Rust returns the forward flag in RDX. */
    pop %r9
    pop %r10
    pop %r8
    pop %rdx
    pop %rsi
    pop %rdi
    jz .Lreturn
    /* Reconstruct the exact SYSCALL register image for monitor forwarding.
     * No more stack accesses after restoring user RSP. */
    mov (%rsp), %rcx
    add $2, %rcx
    mov 16(%rsp), %r11
    mov 24(%rsp), %rsp
    jmp guest_kernel_forward
.Lreturn:
    mov (%rsp), %rcx
    add $2, %rcx
    mov %rcx, (%rsp)
    andq $-65537, 16(%rsp) /* discard RF added by fault delivery */
    mov 16(%rsp), %r11
    iretq
