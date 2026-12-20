/* SPDX-License-Identifier: GPL-2.0-only */
/* Linker script for the 4 KiB vDSO shared object: single load segment,
 * clock page one page below, and the LINUX_2.6 exported symbols. */
PHDRS {
    image PT_LOAD FILEHDR PHDRS FLAGS(5);
    dynamic PT_DYNAMIC FLAGS(4);
}
SECTIONS {
    HIDDEN(clock_page = -4096);
    . = SIZEOF_HEADERS;
    .hash : { *(.hash) } :image
    .dynsym : { *(.dynsym) }
    .dynstr : { *(.dynstr) }
    .gnu.version : { *(.gnu.version) }
    .gnu.version_d : { *(.gnu.version_d) }
    .text : { *(.text*) }
    .dynamic : { *(.dynamic) } :image :dynamic
    /DISCARD/ : { *(.comment*) *(.eh_frame*) }
}
VERSION {
    LINUX_2.6 { global: __vdso_clock_gettime; __vdso_gettimeofday; __vdso_time; __vdso_clock_getres; local: *; };
}
