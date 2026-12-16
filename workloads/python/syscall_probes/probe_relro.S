/* SPDX-License-Identifier: GPL-2.0-only */
# A read-only transition of one private page, as used by static glibc.
.global _start
.section .text
_start:
    lea page(%rip), %rdi
    movb $42, (%rdi)
    mov $4096, %esi
    mov $1, %edx                # PROT_READ
    mov $10, %eax               # SYS_mprotect
    syscall
    test %rax, %rax
    jne failure
    cmpb $42, (%rdi)
    jne failure
    xor %edi, %edi
    jmp done
failure:
    mov $1, %edi
done:
    mov $60, %eax
    syscall
.section .bss
.balign 4096
page: .skip 4096
.section .note.GNU-stack,"",@progbits
