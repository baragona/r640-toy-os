/* SPDX-License-Identifier: GPL-2.0-only */
/* Linker script for shim.bin: entry code first, fixed offsets for the forward,
 * LSTAR and copy-fixup symbols, then a separate constants mapping. */
ENTRY(shim_start)
SECTIONS {
    . = shim_load_base;
    .shim : { KEEP(*(.text.entry)) *(.text .text.*) }
    ASSERT(shim_forward == shim_load_base + 144, "syscall forwarding address")
    ASSERT(shim_lstar == shim_load_base + 160, "LSTAR address")
    ASSERT(copy_store == shim_load_base + 448 && copy_failed == shim_load_base + 456, "copy exception table")
    ASSERT(copy_load == shim_load_base + 472, "copy input exception site")
    ASSERT(SIZEOF(.shim) <= 4096, "shim exceeds shared code page")
    .constants (shim_load_base + 8192) : { *(.rodata .rodata.*) *(.data.rel.ro*) *(.got .got.*) }
    ASSERT(SIZEOF(.constants) < 12288, "shim constants exceed mapping")
    .pad (shim_load_base + 20479) : { BYTE(0) }
    /DISCARD/ : { *(.comment*) *(.eh_frame*) }
}
