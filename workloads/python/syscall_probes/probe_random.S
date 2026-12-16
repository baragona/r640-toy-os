/* SPDX-License-Identifier: GPL-2.0-only */
# Independent Linux ABI probe for the bounded getrandom syscall.
.global _start
.section .text
_start:
    sub $32, %rsp
    mov %rsp, %rdi
    mov $24, %esi
    mov $1, %edx                 # GRND_NONBLOCK
    mov $318, %eax               # SYS_getrandom
    syscall
    cmp $24, %rax
    jne failure
    mov $1, %edi                 # Unmapped destination must fail with EFAULT.
    mov $318, %eax
    syscall
    cmp $-14, %rax
    jne failure
    xor %edi, %edi
    jmp done
failure:
    mov $1, %edi
done:
    mov $60, %eax
    syscall
.section .note.GNU-stack,"",@progbits
