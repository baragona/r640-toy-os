/* SPDX-License-Identifier: GPL-2.0-only */
# Standalone Linux ABI probe. Exit zero only after a page can be acquired,
# written at both ends, and returned to the original process break.
.global _start
.section .text
_start:
    mov $12, %eax                 # SYS_brk(0) queries the break
    xor %edi, %edi
    syscall
    mov %rax, %r8
    lea 4096(%rax), %rdi
    mov $12, %eax
    syscall
    cmp %rdi, %rax
    jne failure
    movb $42, (%r8)
    movb $43, -1(%rax)
    cmpb $42, (%r8)
    jne failure
    cmpb $43, -1(%rax)
    jne failure
    mov %r8, %rdi
    mov $12, %eax
    syscall
    cmp %r8, %rax
    jne failure
    xor %edi, %edi
    jmp done
failure:
    mov $1, %edi
done:
    mov $60, %eax                 # SYS_exit
    syscall
.section .note.GNU-stack,"",@progbits
