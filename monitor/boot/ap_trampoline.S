/* SPDX-License-Identifier: GPL-2.0-only */
// AP startup trampoline: real-mode SIPI code that switches an application processor to long mode and jumps to its Rust entry.
// Position-independent SIPI entry. The BSP fills the trailer once at reservation.
// DS=CS in real mode; ESI keeps the physical base across the long-mode jump.
.text
.globl ap_blob
.code16
ap_blob:
    cli
    cld
    mov %cs,%ax
    mov %ax,%ds
    movzwl %ax,%esi
    shll $4,%esi
    lgdtl {gdtr}
    mov %cr4,%eax
    orl $0x620,%eax       // PAE, OSFXSR, OSXMMEXCPT
    mov %eax,%cr4
    leal {page}(%esi),%eax
    mov %eax,%cr3
    movl $0xc0000080,%ecx
    rdmsr
    orl $0x100,%eax       // EFER.LME
    wrmsr
    mov %cr0,%eax
    andl $0xfffffff3,%eax // clear EM and TS
    orl $0x80010023,%eax // PG, WP, NE, MP, PE
    mov %eax,%cr0
    ljmpl *{far_jump}
.org ap_blob + {long_mode}
.code64
    mov $16,%eax
    mov %ax,%ds
    mov %ax,%es
    mov %ax,%ss
    mov {host_cr3}(%rsi),%rax
    mov %rax,%cr3
    mov {stack_top}(%rsi),%rax
    mov (%rax),%rsp
    mov {cpu_index}(%rsi),%rax
    mov (%rax),%rcx
    sub $40,%rsp
    jmp *{rust_entry}(%rsi)
.org ap_blob + {gdtr}
.space {gdt} - {gdtr}
.quad 0,0x00af9b000000ffff,0x00cf93000000ffff
.org ap_blob + {blob_bytes}
