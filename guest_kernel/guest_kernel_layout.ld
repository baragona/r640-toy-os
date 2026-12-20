/* SPDX-License-Identifier: GPL-2.0-only */
/* Linker script for guest_kernel.bin: entry code first, fixed offsets for the forward,
 * LSTAR and copy-fixup table, then a separate constants mapping. */
ENTRY(guest_kernel_start)
SECTIONS {
    . = guest_kernel_load_base;
    .guest_kernel : { KEEP(*(.text.entry)) *(.text .text.*) }
    ASSERT(guest_kernel_forward == guest_kernel_load_base + 144, "syscall forwarding address")
    ASSERT(guest_kernel_lstar == guest_kernel_load_base + 160, "LSTAR address")
    ASSERT(SIZEOF(.guest_kernel) <= 4096, "guest_kernel exceeds shared code page")
    .constants (guest_kernel_load_base + 8192) : { *(.rodata .rodata.*) *(.data.rel.ro*) *(.got .got.*) }
    ASSERT(SIZEOF(.constants) <= 12282, "guest_kernel constants exceed mapping")
    /* The monitor reads these offsets from its own immutable image. */
    .copy_fixups (guest_kernel_load_base + 20480 - 6) : {
        SHORT(copy_store - guest_kernel_load_base)
        SHORT(copy_load - guest_kernel_load_base)
        SHORT(copy_failed - guest_kernel_load_base)
    }
    /DISCARD/ : { *(.comment*) *(.eh_frame*) }
}
