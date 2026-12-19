/* SPDX-License-Identifier: GPL-2.0-only */
/* Initial non-root CPL0 entry on the private shim stack. The boot
 * record starts one page below RSP. */
.section .text.entry,"ax"
.global shim_load_base
.set shim_load_base, {load_base}
.global shim_start
shim_start:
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

.org 144
.global shim_forward
shim_forward:
    cpuid
    ud2
.org 160
.global shim_lstar
shim_lstar:
    cmp $202, %rax
    je .Lfutex
    cmp $512, %rax
    jae shim_forward
    btq %rax, shim_local_bitmap(%rip)
    jnc shim_forward
.Lframe:
    /* No use of the user stack or user GS. TR indexes the fixed GDT.
     * TSS bases fit in 16 bits. CR2 is saved across VM exits and is
     * scratch until we have a stack (all these reads are pinned). */
    mov %rax, %cr2
    xor %eax, %eax
    str %ax
    movzwq 0x4002(%rax), %rax
    mov 4(%rax), %rax
    xchg %rsp, %rax
    pushq $27
    push %rax
    push %r11
    pushq $35
    sub $2, %rcx
    push %rcx
    mov %cr2, %rax
    cmp $202, %rax
    jne .Lsave
    jmp .Lfutex_result

.Lfutex:
    /* An aligned word in this pinned range cannot straddle the end. */
    test $3, %dil
    jne shim_forward
    cmp ${stack_start}, %rdi
    jb shim_forward
    cmp ${stack_end}, %rdi
    jae shim_forward
    cmp $128, %rsi /* FUTEX_WAIT_PRIVATE */
    je .Lcompare
    cmp $129, %rsi /* FUTEX_WAKE_PRIVATE */
    jne .Lprivate_bitset
.Lwake:
    /* Pair with the registration fence before the expected-value read. */
    mov %rcx, %cr2
    mov %rdi, %rax
    shr ${word_shift}, %rax
    mov %rax, %rcx
    shr ${page_delta}, %rcx
    xor %ecx, %eax
    and ${bucket_mask}, %eax
    mfence
    cmpb $0, {hints}(%rax)
    mov %cr2, %rcx
    mov $202, %eax
    jne shim_forward
    jmp .Lframe
.Lsave:
    /* Preserve syscall arguments across the SysV Rust call. We pushed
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
.Lreturn:
    mov (%rsp), %rcx
    add $2, %rcx
    mov %rcx, (%rsp)
    andq $-65537, 16(%rsp) /* discard RF added by fault delivery */
    mov 16(%rsp), %r11
    iretq

/* SysV passes the operation in ECX after three arguments. The monitor
 * returns status in RAX and the exchanged word (when requested) in RDX. */
.global monitor_copy
monitor_copy:
    push %rbx
    mov %ecx, %eax
    cpuid
    pop %rbx
    ret

/* SysV (dst, src, len). Both exits clear AC before returning to Rust. */
.org 440
.global copy_output
copy_output:
    mov %rdx, %rcx
    stac
.org 448, 0x90
.global copy_store
copy_store:
    rep movsb
    mov $1, %al
    clac
    ret
.org 456
.global copy_failed
copy_failed:
    clac
    xor %eax, %eax
    ret

/* SysV (private destination, user source, length). */
.org 464
.global copy_input
copy_input:
    mov %rdx, %rcx
    stac
.org 472, 0x90
.global copy_load
copy_load:
    rep movsb
    mov $1, %al
    clac
    ret

.Lprivate_bitset:
    /* Only a nonempty mask can complete locally. The monitor owns the
     * waiter set, timeouts and any nonempty bucket (including collisions). */
    test %r9d, %r9d
    jz shim_forward
    cmp $138, %rsi /* FUTEX_WAKE_BITSET_PRIVATE */
    je .Lwake
    cmp $137, %rsi /* FUTEX_WAIT_BITSET_PRIVATE, monotonic */
    je .Lcompare
    cmp $393, %rsi /* FUTEX_WAIT_BITSET_PRIVATE | FUTEX_CLOCK_REALTIME */
    jne shim_forward
.Lcompare:
    /* Only a mismatch completes locally. On equality the monitor must
     * register and re-read before blocking to avoid missing a wake. */
    stac
    cmp %edx, (%rdi)
    clac
    jne .Lframe
    jmp shim_forward

.Lfutex_result:
    /* Local WAIT always means EAGAIN. Local WAKE found no waiter. */
    xor %eax, %eax
    cmp $129, %esi
    je .Lreturn
    cmp $138, %esi
    je .Lreturn
    mov $-11, %rax
    jmp .Lreturn
