# SPDX-License-Identifier: GPL-2.0-only
# x86-64 static ELF probe for diagnostics/syscall_exits.md
.global _start
_start:
 sub $512,%rsp
 mov $1000,%ebp
1:
 mov $39,%eax
 syscall
 test %rax,%rax
 jle bad
 mov %rsp,%rdi
 mov $129,%esi
 mov $1,%edx
 mov $202,%eax
 syscall
 test %rax,%rax
 jne bad
 mov $63,%eax
 syscall
 test %rax,%rax
 jne bad
 dec %ebp
 jne 1b
 mov $0x118000,%edi
 mov $63,%eax
 syscall
 cmp $-14,%rax
 jne bad
 xor %edi,%edi
 jmp done
bad:
 mov $77,%edi
done:
 mov $60,%eax
 syscall
 ud2
