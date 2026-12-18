# SPDX-License-Identifier: GPL-2.0-only
# Give the application one fork VM. Reap 12 children killed by SIGTRAP,
# then prove the same grant can run a child to normal completion.
.global _start
_start:
 sub $16,%rsp
 mov $12,%ebp
again:
 mov $57,%eax
 syscall
 test %rax,%rax
 js fork_failed
 jz child
 mov %eax,%ebx
 mov %eax,%edi
 mov %rsp,%rsi
 movl $-1,(%rsp)
 xor %edx,%edx
 xor %r10d,%r10d
 mov $61,%eax
 syscall
 cmp %ebx,%eax
 jne wait_failed
 test %ebp,%ebp
 jz last
 mov (%rsp),%eax
 and $127,%eax
 cmp $5,%eax
 jne status_failed
 dec %ebp
 jmp again
child:
 test %ebp,%ebp
 jz clean
 # Clone a sibling and let it make service calls before trapping.
 sub $16384,%rsp
 mov $56,%eax
 mov $0x003d0f00,%edi
 lea 8192(%rsp),%rsi
 mov %rsp,%rdx
 lea 4(%rsp),%r10
 lea 64(%rsp),%r8
 movl $0,8(%rsp)
 syscall
 test %rax,%rax
 js thread_failed
 jz helper
spin:
 cmpl $0,8(%rsp)
 jne trap
 mov $24,%eax
 syscall
 jmp spin
trap:
 int3
 ud2
helper:
 sub $8192,%rsp
loop:
 mov $41,%eax
 mov $2,%edi
 mov $1,%esi
 xor %edx,%edx
 syscall
 test %rax,%rax
 js thread_failed
 mov %eax,%edi
 mov $3,%eax
 syscall
 test %rax,%rax
 jne thread_failed
 movl $1,8(%rsp)
 jmp loop
thread_failed:
 mov $231,%eax
 mov $56,%edi
 syscall
 ud2
clean:
 mov $37,%edi
 jmp finish
last:
 cmpl $(37<<8),(%rsp)
 jne status_failed
 xor %edi,%edi
 jmp finish
fork_failed:
 mov $57,%edi
 jmp finish
wait_failed:
 mov $61,%edi
 jmp finish
status_failed:
 mov $5,%edi
finish:
 mov $60,%eax
 syscall
 ud2
