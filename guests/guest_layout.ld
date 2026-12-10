/* SPDX-License-Identifier: GPL-2.0-only */
ENTRY(guest_start)
PHDRS {
    library PT_LOAD FLAGS(4);
    code PT_LOAD FLAGS(5);
    ro PT_LOAD FLAGS(4);
    data PT_LOAD FLAGS(6);
    dma PT_LOAD FLAGS(6);
    files PT_LOAD FLAGS(6);
}
SECTIONS {
    .library 0x20000 : { KEEP(*(.python_library)) } :library
    ASSERT(. <= 0x100000, "Python library overlaps guest entry")
    . = 0x100000;
    .text : { KEEP(*(.entry)) *(.text .text.*)
        /* CPL3 virtual halt ABI: the monitor recognizes HLT followed by RET. */
        park_until_request = .; BYTE(0xf4) BYTE(0xc3)
    } :code
    . = ALIGN(4096);
    .rodata : { *(.rodata .rodata.*) } :ro
    . = ALIGN(4096);
    .data : { *(.data .data.* .got .got.*) } :data
    .bss (NOLOAD) : { *(.bss .bss.* COMMON) } :data
    ASSERT(. <= 0x160000, "guest private image overlaps IPC mailboxes")
    .ipc 0x160000 (NOLOAD) : {
        KEEP(*(.ipc.rx)) KEEP(*(.ipc.tx)) KEEP(*(.ipc.request)) KEEP(*(.ipc.response)) KEEP(*(.ipc.web_request)) KEEP(*(.ipc.web_response)) KEEP(*(.ipc.socket_call)) KEEP(*(.ipc.socket_return))
    } :NONE
    ASSERT(RX_PAGE == 0x160000 && TX_PAGE == 0x161000 &&
           REQUEST_PAGE == 0x162000 && RESPONSE_PAGE == 0x163000 &&
           WEB_REQUEST == 0x164000 && WEB_RESPONSE == 0x165000 && SOCKET_CALL == 0x166000 && SOCKET_RETURN == SOCKET_CALL + socket_endpoints * 4096 && SIZEOF(.ipc) == (6 + 2 * socket_endpoints) * 4096, "IPC page layout mismatch")
    .report (0x160000 + SIZEOF(.ipc)) (NOLOAD) : { KEEP(*(.ipc.report)) } :NONE
    . = 0x180000;
    .dma (NOLOAD) : { *(.dma.rx_ring) rx_ring_end = .; *(.dma.tx_ring) tx_ring_end = .;
        . = ALIGN(4096); rx_start = .; *(.dma.rx)
        tx_start = .; *(.dma.tx)
        . = ALIGN(4096); } :dma
    ASSERT(SIZEOF(.dma) == 0 || (rx_ring_end == 0x180100 && tx_ring_end == 0x180200 && rx_start == 0x181000 && tx_start == 0x189000 && . == 0x191000), "unexpected I350 DMA layout")
    ASSERT(. <= 0x1c0000, "DMA pool overlaps guest stack")
    .kernel_files 0x1a0000 (NOLOAD) : { *(.kernel_files) } :files
    ASSERT(SIZEOF(.kernel_files) <= 0x20000, "kernel files overlap grant window")
    .grant_probe 0x1c0000 (NOLOAD) : { KEEP(*(.grant_probe)) } :NONE
    /DISCARD/ : { *(.eh_frame*) *(.comment*) *(.note*) }
}
