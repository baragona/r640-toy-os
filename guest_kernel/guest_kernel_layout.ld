/* SPDX-License-Identifier: GPL-2.0-only */
/* Linker script for guest_kernel.bin: entry code first, fixed offsets for the forward,
 * LSTAR and copy-fixup symbols, then a separate constants mapping. */
ENTRY(guest_kernel_start)
SECTIONS {
    . = guest_kernel_load_base;
    .guest_kernel : { KEEP(*(.text.entry)) *(.text .text.*) }
    ASSERT(guest_kernel_forward == guest_kernel_load_base + 144, "syscall forwarding address")
    ASSERT(guest_kernel_lstar == guest_kernel_load_base + 160, "LSTAR address")
    ASSERT(copy_store == guest_kernel_load_base + 448 && copy_failed == guest_kernel_load_base + 456, "copy exception table")
    ASSERT(copy_load == guest_kernel_load_base + 472, "copy input exception site")
    ASSERT(SIZEOF(.guest_kernel) <= 4096, "guest_kernel exceeds shared code page")
    .constants (guest_kernel_load_base + 8192) : { *(.rodata .rodata.*) *(.data.rel.ro*) *(.got .got.*) }
    ASSERT(SIZEOF(.constants) < 12288, "guest_kernel constants exceed mapping")
    .pad (guest_kernel_load_base + 20479) : { BYTE(0) }
    /DISCARD/ : { *(.comment*) *(.eh_frame*) }
}
