/* SPDX-License-Identifier: GPL-2.0-only */
// VM entry/exit stub: run_vcpu saves host registers, loads guest GPR/FX state and does VMLAUNCH/VMRESUME; vm_exit saves guest state back.
// Win64 RCX = GPR/FX context, EDX = previously launched. Enter with IF=0.
// VM exits restore host RIP/RSP from the VMCS, but leave GPRs and FP state live.
.text
.globl run_vcpu
run_vcpu:
    push %rbp
    push %rbx
    push %rdi
    push %rsi
    push %r12
    push %r13
    push %r14
    push %r15
    sub ${host_stack_bytes}, %rsp
    fxsave64 (%rsp)
    mov %cr2, %rax
    mov %rax, {fx_bytes}(%rsp)
    push %rcx
    mov $0x6c14, %eax       // HOST_RSP
    vmwrite %rsp, %rax
    jbe enter_failed
    fxrstor64 {fx}(%rcx)
    mov {cr2}(%rcx), %rax
    mov %rax, %cr2
    test %edx, %edx
    mov {gpr}+0*{word}(%rcx), %rax
    mov {gpr}+1*{word}(%rcx), %rbx
    mov {gpr}+3*{word}(%rcx), %rdx
    mov {gpr}+4*{word}(%rcx), %rsi
    mov {gpr}+5*{word}(%rcx), %rdi
    mov {gpr}+6*{word}(%rcx), %rbp
    mov {gpr}+7*{word}(%rcx), %r8
    mov {gpr}+8*{word}(%rcx), %r9
    mov {gpr}+9*{word}(%rcx), %r10
    mov {gpr}+10*{word}(%rcx), %r11
    mov {gpr}+11*{word}(%rcx), %r12
    mov {gpr}+12*{word}(%rcx), %r13
    mov {gpr}+13*{word}(%rcx), %r14
    mov {gpr}+14*{word}(%rcx), %r15
    mov {gpr}+2*{word}(%rcx), %rcx
    jnz resume
    vmlaunch
    jmp enter_failed
resume:
    vmresume
enter_failed:
    mov $1, %eax
    jmp restore_host
.globl vm_exit
vm_exit:
    push %r15
    push %r14
    push %r13
    push %r12
    push %r11
    push %r10
    push %r9
    push %r8
    push %rbp
    push %rdi
    push %rsi
    push %rdx
    push %rcx
    push %rbx
    push %rax
    cld
    mov {gpr_bytes}(%rsp), %rdi
    fxsave64 {fx}(%rdi)
    mov %cr2, %rax
    mov %rax, {cr2}(%rdi)
    .if {gpr}
    add ${gpr}, %rdi
    .endif
    mov %rsp, %rsi
    mov ${gpr_count}, %ecx
    rep movsq
    add ${gpr_bytes}, %rsp
    xor %eax, %eax
restore_host:
    add ${word}, %rsp
    mov {fx_bytes}(%rsp), %r8
    mov %r8, %cr2
    fxrstor64 (%rsp)
    add ${host_stack_bytes}, %rsp
    pop %r15
    pop %r14
    pop %r13
    pop %r12
    pop %rsi
    pop %rdi
    pop %rbx
    pop %rbp
    ret
