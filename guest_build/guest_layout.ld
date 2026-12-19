/* SPDX-License-Identifier: GPL-2.0-only */
/* Guest linker script: places code, data, DMA, file and storage segments at the addresses the monitor's memory layout expects. */
ENTRY(guest_start)
PHDRS {
    library PT_LOAD FLAGS(4);
    code PT_LOAD FLAGS(5);
    ro PT_LOAD FLAGS(4);
    data PT_LOAD FLAGS(6);
    dma PT_LOAD FLAGS(6);
    blocks PT_LOAD FLAGS(6);
    files PT_LOAD FLAGS(6);
    index PT_LOAD FLAGS(4);
    storage PT_LOAD FLAGS(6);
    metadata PT_LOAD FLAGS(4);
}
SECTIONS {
    .library library_base : { INCLUDE early_rodata.ld } :library
    ASSERT(. <= library_limit, "read-only library overlaps reserved guest memory")
    . = 0x100000;
    .text : { KEEP(*(.entry)) *(.text .text.*)
        /* CPL3 virtual halt ABI: the monitor recognizes HLT followed by RET. */
        park_until_request = .; BYTE(0xf4) BYTE(0xc3)
    } :code
    . = ALIGN(4096);
    .rodata : { INCLUDE local_rodata.ld } :ro
    . = ALIGN(4096);
    .data : { *(.data .data.* .got .got.*) } :data
    .bss (NOLOAD) : { *(.bss .bss.* COMMON) } :data
    ASSERT(. <= ipc_base, "guest private image overlaps IPC RPC endpoints")
    .ipc ipc_base (NOLOAD) : {
        KEEP(*(.ipc.rx)) KEEP(*(.ipc.tx)) KEEP(*(.ipc.request)) KEEP(*(.ipc.response)) KEEP(*(.ipc.auxiliary_request)) KEEP(*(.ipc.auxiliary_response))
    } :NONE
    ASSERT(RX_PAGE == ipc_base && TX_PAGE == ipc_base + 1 * 4096 &&
           REQUEST_PAGE == ipc_base + 2 * 4096 && RESPONSE_PAGE == ipc_base + 3 * 4096 &&
           AUXILIARY_REQUEST == ipc_base + 4 * 4096 && AUXILIARY_RESPONSE == ipc_base + 5 * 4096 && SIZEOF(.ipc) == 6 * 4096, "IPC page layout mismatch")
    .regions (NOLOAD) : { KEEP(*(.regions)) } :NONE
    ASSERT(. <= report_base && . <= dma_base, "region controls overlap report or DMA")
    ASSERT(dma_base % 4096 == 0 && dma_base + 0x11000 <= 0x1c0000, "invalid DMA window")
    blocks_base = dma_base;
    . = dma_base;
    .dma (NOLOAD) : { *(.dma.rx_ring) rx_ring_end = .; *(.dma.tx_ring) tx_ring_end = .;
        . = ALIGN(4096); rx_start = .; *(.dma.rx)
        tx_start = .; *(.dma.tx)
        . = ALIGN(4096); } :dma
    ASSERT(SIZEOF(.dma) == 0 || (rx_ring_end == dma_base + 0x100 && tx_ring_end == dma_base + 0x200 && rx_start == dma_base + 0x1000 && tx_start == dma_base + 0x9000 && . == dma_base + 0x11000), "unexpected I350 DMA layout")
    ASSERT(. <= 0x1f8000, "DMA pool overlaps guest stack")
    .temporary_blocks blocks_base (NOLOAD) : { *(.temporary_blocks) } :blocks
    ASSERT(SIZEOF(.temporary_blocks) <= 0x20000, "temporary storage overlaps database storage")
    ASSERT(SIZEOF(.temporary_blocks) == 0 || blocks_base + SIZEOF(.temporary_blocks) <= 0x1a0000, "temporary blocks overlap grant window")
    .service_files 0x1a0000 (NOLOAD) : { *(.service_files) } :files
    ASSERT(SIZEOF(.service_files) == 0 || report_base + 4096 <= 0x1a0000, "service files overlap IPC")
    ASSERT(SIZEOF(.service_files) <= 0x20000, "service files overlap grant window")
    .grant_probe 0x1c0000 (NOLOAD) : { KEEP(*(.grant_probe)) } :NONE
    .report report_base (NOLOAD) : { KEEP(*(.ipc.report)) } :NONE
    .image_index index_base : { *(.image_index) } :index
    ASSERT(. <= 0x200000, "package index exceeds private service RAM")
    .socket_ipc 0x200000 (NOLOAD) : {
        KEEP(*(.ipc.socket_call)) KEEP(*(.ipc.socket_return))
    } :NONE
    ASSERT(SOCKET_CALL == 0x200000 && SOCKET_RETURN == SOCKET_CALL + socket_endpoints * 4096 &&
           SIZEOF(.socket_ipc) == 2 * socket_endpoints * 4096 && . <= 0x400000, "socket window layout mismatch")
    .stream_ipc (NOLOAD) : { KEEP(*(.stream_ipc)) } :NONE
    ASSERT(ADDR(.stream_ipc) == SOCKET_RETURN + socket_endpoints * 4096 && . <= 0x400000, "stream page layout mismatch")
    .container_storage 0x400000 (NOLOAD) : {
        . += stack_bytes;
        container_storage = .;
        . += storage_bytes;
    } :storage
    /* Private read-only data follows the exact writable grant and an unmapped page. */
    .service_rodata ALIGN(4096) + 4096 : { INCLUDE service_rodata.ld } :metadata
    ASSERT(. <= 0x80000000, "service storage and metadata exceed the address space")
    /DISCARD/ : { *(.eh_frame*) *(.comment*) *(.note*) }
}
