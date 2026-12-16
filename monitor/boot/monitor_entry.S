/* SPDX-License-Identifier: GPL-2.0-only */
// Low-level entry stubs: enter_monitor loads the new GDT, stack and CR3; fault_halt and ignore_nmi are the minimal exception handlers.
// Microsoft x64 ABI: RCX = physical PML4, RDX = aligned stack top, R8 = GDTR operand, R9 = CR4 with PGE cleared.
.text
.globl enter_monitor
enter_monitor:
    cli
    cld
    mov %rdx, %rsp
    lgdt (%r8)
    // A far return loads CS with the new GDT code selector (entry 1).
    pushq $8
    lea segments_ready(%rip), %rax
    pushq %rax
    lretq
segments_ready:
    mov $16, %eax
    mov %ax, %ds
    mov %ax, %es
    mov %ax, %ss
    xor %eax, %eax
    mov %ax, %fs
    mov %ax, %gs
    // Clear global-page enable to flush old global translations; CR3 then
    // selects the monitor identity map. RIP and RSP keep their addresses.
    mov %r9, %cr4
    mov %rcx, %cr3
    // Reserve the caller-provided shadow space required by the x64 C ABI.
    sub $32, %rsp
    call monitor_main
.globl fault_halt
fault_halt:
    cli
    hlt
    jmp fault_halt
.globl ignore_nmi
ignore_nmi:
    iretq
