# SPDX-License-Identifier: GPL-2.0-only
# x86-64 static ELF probe for diagnostics/syscall_exits.md
# Loops getpid, private wake and uname via the guest kernel's local entry, then checks
# EFAULT and signal-mask handling; exits 77 on failure.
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
 # A mismatched wait must return immediately.
 movl $0,(%rdi)
 mov $128,%esi
 xor %r10d,%r10d
 mov $202,%eax
 syscall
 cmp $-11,%rax
 jne bad
 # Exercise both private bitset clocks and an empty wake bucket.
 mov $1,%r9d
 mov $137,%esi
 mov $202,%eax
 syscall
 cmp $-11,%rax
 jne bad
 mov $393,%esi
 mov $202,%eax
 syscall
 cmp $-11,%rax
 jne bad
 mov $138,%esi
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
 # Install from read-only ELF data, then verify a failed replacement
 # neither writes the old-mask buffer nor changes the thread mask.
 mov $2,%edi
 lea mask(%rip),%rsi
 mov %rsp,%rdx
 mov $8,%r10d
 mov $14,%eax
 syscall
 test %rax,%rax
 jne bad
 cmpq $0,(%rsp)
 jne bad
 mov $0x118000,%esi
 mov $14,%eax
 syscall
 cmp $-14,%rax
 jne bad
 cmpq $0,(%rsp)
 jne bad
 xor %esi,%esi
 mov $14,%eax
 syscall
 test %rax,%rax
 jne bad
 cmpq $512,(%rsp)
 jne bad
 # Exchange a full-width signal mask outside the direct-copy window.
 # The monitor returns the new mask in RDX. A 32-bit CPUID wrapper
 # would truncate it before the next read.
 mov $9,%eax
 xor %edi,%edi
 mov $4096,%esi
 mov $3,%edx
 mov $34,%r10d
 mov $-1,%r8
 xor %r9d,%r9d
 syscall
 test %rax,%rax
 js bad
 mov %rax,%rsi
 movabs $0x1000000000200,%r12
 mov %r12,(%rsi)
 mov $2,%edi
 mov %rsp,%rdx
 mov $8,%r10d
 mov $14,%eax
 syscall
 test %rax,%rax
 jne bad
 cmpq $512,(%rsp)
 jne bad
 xor %esi,%esi
 mov $14,%eax
 syscall
 test %rax,%rax
 jne bad
 cmp %r12,(%rsp)
 jne bad
 # Reuse the service request and reply slots for socket(AF_INET, SOCK_STREAM) and close.
 mov $128,%ebp
2:
 mov $2,%edi
 mov $1,%esi
 xor %edx,%edx
 mov $41,%eax
 syscall
 test %rax,%rax
 js bad
 mov %rax,%rdi
 mov $3,%eax
 syscall
 test %rax,%rax
 jne bad
 dec %ebp
 jne 2b
 xor %edi,%edi
 jmp done
bad:
 mov $77,%edi
done:
 mov $60,%eax
 syscall
 ud2
 .balign 8
mask: .quad 512
