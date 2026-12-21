#![cfg_attr(not(test), deny(
    missing_debug_implementations,
))]
#![no_std]
// SPDX-License-Identifier: GPL-2.0-only
// UEFI entry point (efi_main): maps memory, reads the memory map, exits boot services, starts CPUs, and hands off to the monitor.
#![no_main]
#![deny(
    clippy::undocumented_unsafe_blocks,
    clippy::missing_safety_doc,
    clippy::multiple_unsafe_ops_per_block
)]
#![deny(unsafe_op_in_unsafe_fn, static_mut_refs)]

mod boot;
use boot::*;
mod rights;
mod generation;
mod fork_state;
use toy_abi::resource_manager_calls;
mod vcpu_lifecycle;
mod syscall_exit_profile;
use toy_ipc::guest_memory_layout;
mod vmcs_fields;
#[allow(dead_code)]
use toy_linux_abi::guest_kernel_local_syscalls;
mod exit_dispatch;
mod exit_interruption_info;
mod jit_reservation;
mod forwarded_linux_syscalls;
mod monitor_lock;
mod guest_memory;

mod exec_arguments;
mod dma_grant;
mod workload_package;
mod i350_mmio_grant;
use toy_abi::nic_driver_calls;
use toy_abi::topology::CPU_CAPACITY;
mod cpu_rendezvous;
mod processor_discovery;
mod cpu_run_queue;
use toy_ipc::service_request_encoding;
mod thread_group;
mod virtual_tsc;
mod vmx;
mod vtd_iommu;

mod scheduler;
mod serial_progress_log;
use core::mem::size_of;
use core::sync::atomic::{AtomicU8, AtomicU32, AtomicU64, Ordering::Relaxed};

use core::ptr::{null, null_mut};
use uefi_raw::{
    protocol::loaded_image::LoadedImageProtocol, table::system::SystemTable, Handle, Status,
};

// The loader and its static storage are part of the same EFI image as the monitor.
#[repr(C, align(4096))]
struct BootPageTables {
    root: [AtomicU64; 512],
    pointers: [AtomicU64; 512],
    // One directory per GiB in the 39-bit identity map. Populate only used slots.
    directories: [[AtomicU64; 512]; 512],
}
static TABLES: BootPageTables = BootPageTables {
    root: [const { AtomicU64::new(0) }; 512],
    pointers: [const { AtomicU64::new(0) }; 512],
    directories: [const { [const { AtomicU64::new(0) }; 512] }; 512],
};

impl BootPageTables {
    fn map_gib(&self, index: usize) -> Option<()> {
        let pointer = self.pointers.get(index)?;
        if pointer.load(Relaxed) != 0 {
            return Some(());
        }
        let directory = self.directories.get(index)?;
        const WRITABLE_PRESENT: u64 = 3;
        pointer.store(directory.as_ptr() as u64 | WRITABLE_PRESENT, Relaxed);
        for (i, entry) in directory.iter().enumerate() {
            let physical = ((index as u64) << 30) + ((i as u64) << 21);
            let uncached = if (2..4).contains(&index) { 0x18 } else { 0 };
            entry.store(physical | WRITABLE_PRESENT | (1 << 7) | uncached, Relaxed);
        }
        Some(())
    }
}

const MAP_WORDS: usize = scheduler::CPU_STACK_BYTES / size_of::<AtomicU32>();
#[repr(align(16))]
struct MemoryMap {
    words: [AtomicU32; MAP_WORDS],
}
static MAP: MemoryMap = MemoryMap {
    words: [const { AtomicU32::new(0) }; MAP_WORDS],
};

/// # Safety
/// Firmware must supply the current image handle and live UEFI system and service tables.
// SAFETY: The UEFI loader and monitor_entry.S each have a unique entry symbol with a fixed ABI.
#[allow(unsafe_code)]
#[no_mangle]
pub unsafe extern "efiapi" fn efi_main(handle: Handle, system: *mut SystemTable) -> Status {
    // SAFETY: UEFI supplies a live, aligned system table and boot services
    // for this invocation. The boot token is consumed at ExitBootServices.
    if !system.is_aligned() {
        return Status::INVALID_PARAMETER;
    }
    // SAFETY: the caller supplies the live system table; null is rejected.
    let Some(system) = (unsafe { system.as_ref() }) else {
        return Status::INVALID_PARAMETER;
    };
    if !system.boot_services.is_aligned() || !system.runtime_services.is_aligned() {
        return Status::INVALID_PARAMETER;
    }
    // SAFETY: the system table identifies boot services valid until successful exit.
    let Some(services) = (unsafe { system.boot_services.as_ref() }) else {
        return Status::INVALID_PARAMETER;
    };
    // SAFETY: the firmware runtime-services table remains live throughout boot.
    let Some(runtime) = (unsafe { system.runtime_services.as_ref() }) else {
        return Status::INVALID_PARAMETER;
    };
    let mut boot = FirmwareBoot {
        handle,
        system,
        services,
        runtime,
    };
    let (start, size, device) = match boot.image() {
        Ok(bounds) => bounds,
        Err(status) => return status,
    };
    let Some(end) = start.checked_add(size) else {
        return Status::UNSUPPORTED;
    };
    if end <= start || end > (1 << 39) {
        return Status::UNSUPPORTED;
    }

    // Only the boot CPU accesses TABLES. Cover low MMIO and the whole loaded image.
    let tables = &TABLES;
    for index in (0..4).chain((start as usize >> 30)..=((end as usize - 1) >> 30)) {
        if tables.map_gib(index).is_none() {
            return Status::UNSUPPORTED;
        }
    }
    if scheduler::reserve_guest_memory(|len| {
        use uefi_raw::table::boot::{AllocateType, MemoryType};
        const PAGE: usize = 4096;
        let mut address = (1u64 << 39) - 1;
        if len == 0 || len % PAGE != 0 { return None; }
        // SAFETY: boot services are live. The output receives a fresh, exclusive allocation.
        let status = unsafe { (services.allocate_pages)(AllocateType::MAX_ADDRESS, MemoryType::LOADER_DATA, len / PAGE, &mut address) };
        if status != Status::SUCCESS || address == 0 || address % PAGE as u64 != 0 { return None; }
        let end = address.checked_add(len as u64)?;
        if end > 1 << 39 { return None; }
        for index in (address as usize >> 30)..=((end as usize - 1) >> 30) {
            tables.map_gib(index)?;
        }
        let base = address as *mut AtomicU8;
        // SAFETY: this entire allocation belongs to this bank. Zero initializes every AtomicU8 before publication.
        unsafe { base.write_bytes(0, len) };
        // SAFETY: the mapped, initialized bank is permanently reserved and has no other Rust references.
        Some(unsafe { core::slice::from_raw_parts_mut(base, len) })
    }, ept_leaf_tables).is_none() { return Status::OUT_OF_RESOURCES; }
    tables.root[0].store(tables.pointers.as_ptr() as u64 | 3, Relaxed);
    if let Err(status) = boot.prepare() {
        return status;
    }
    if let Err(status) = boot.load_files(device) {
        return status;
    }
    loop {
        let key = match boot.discover() {
            Ok(key) => key,
            Err(status) => return status,
        };
        match boot.exit(key) {
            Ok(()) => {
                // SAFETY: the initialized host tables cover the image; firmware has released the map and discovery has finished reading it.
                unsafe { cpu_tables_and_registers::enter() }
            }
            Err((still_live, Status::INVALID_PARAMETER)) => boot = still_live,
            Err((_, status)) => return status,
        }
    }
}

// Consume the exclusive, zeroed firmware allocation before any EPT
// pointer is published. The monitor never maps these pages into a guest.
#[allow(unsafe_code)]
fn ept_leaf_tables(bytes: &'static mut [AtomicU8]) -> Option<&'static mut [guest_memory::EptLeafTable]> {
    let count = bytes.len().checked_div(size_of::<guest_memory::EptLeafTable>())?;
    let ptr = bytes.as_mut_ptr().cast::<guest_memory::EptLeafTable>();
    if !ptr.is_aligned() || !bytes.len().is_multiple_of(size_of::<guest_memory::EptLeafTable>()) {
        return None;
    }
    // SAFETY: the aligned slice contains exactly count full tables of
    // AtomicU64 words. All bit patterns are valid and no byte alias survives.
    Some(unsafe { core::slice::from_raw_parts_mut(ptr, count) })
}

// This token is private to EFI entry. A successful exit consumes it.
struct FirmwareBoot<'a> {
    handle: Handle,
    system: &'a SystemTable,
    services: &'a uefi_raw::table::boot::BootServices,
    runtime: &'a uefi_raw::table::runtime::RuntimeServices,
}
// SAFETY: Only efi_main constructs this token and exit consumes it before firmware mappings change.
#[allow(unsafe_code)]
impl FirmwareBoot<'_> {
    fn image(&self) -> Result<(u64, u64, Handle), Status> {
        let mut ptr = null_mut();
        // SAFETY: use the current image handle and the matching protocol GUID.
        // Success gives a live interface; copy the bounds before leaving boot services.
        let status = unsafe {
            (self.services.handle_protocol)(self.handle, &LoadedImageProtocol::GUID, &mut ptr)
        };
        if status != Status::SUCCESS {
            return Err(status);
        }
        // SAFETY: firmware returned the interface for this exact protocol GUID.
        let image =
            unsafe { ptr.cast::<LoadedImageProtocol>().as_ref() }.ok_or(Status::UNSUPPORTED)?;
        Ok((image.image_base as u64, image.image_size, image.device_handle))
    }
    fn load_files(&self, device: Handle) -> Result<(), Status> {
        for image in scheduler::boot_filesystems().filter(|image| image.bytes != 0) {
            let bytes = self.reserve_slice(image.bytes, 0u8)?;
            boot_volume::read_payload(self.services, device, image.name, bytes)?;
            let storage = self.reserve_slice(image.index.len(), ("", &[][..]))?;
            let files = guest_memory::file_payload::bind_files(image.index, bytes, storage)
                .ok_or(Status::LOAD_ERROR)?;
            image.install(files);
        }
        Ok(())
    }

    fn reserve_slice<T: Copy>(&self, count: usize, initial: T) -> Result<&'static mut [T], Status> {
        use uefi_raw::table::boot::{AllocateType, MemoryType};
        let layout = core::alloc::Layout::array::<T>(count).map_err(|_| Status::OUT_OF_RESOURCES)?;
        if layout.size() == 0 || layout.align() > 4096 { return Err(Status::LOAD_ERROR); }
        let mut address = (1u64 << 39) - 1;
        let pages = layout.size().div_ceil(4096);
        // SAFETY: firmware returns an exclusive, page-aligned loader allocation.
        let status = unsafe { (self.services.allocate_pages)(AllocateType::MAX_ADDRESS, MemoryType::LOADER_DATA, pages, &mut address) };
        if status != Status::SUCCESS { return Err(status); }
        let end = address.checked_add(layout.size() as u64).ok_or(Status::OUT_OF_RESOURCES)?;
        if address == 0 || address % 4096 != 0 || end > 1 << 39 { return Err(Status::UNSUPPORTED); }
        for i in (address as usize >> 30)..=((end as usize - 1) >> 30) {
            TABLES.map_gib(i).ok_or(Status::UNSUPPORTED)?;
        }
        let ptr = address as *mut core::mem::MaybeUninit<T>;
        // SAFETY: the allocation covers the checked layout and stays identity mapped.
        let storage = unsafe { core::slice::from_raw_parts_mut(ptr, count) };
        storage.fill(core::mem::MaybeUninit::new(initial));
        // SAFETY: every element was initialized above. Ownership passes to the monitor.
        Ok(unsafe { storage.assume_init_mut() })
    }

    fn prepare(&mut self) -> Result<(), Status> {
        // SAFETY: disabling the live boot watchdog requires no data buffer.
        let status = unsafe { (self.services.set_watchdog_timer)(0, 0, 0, null()) };
        if status != Status::SUCCESS {
            return Err(status);
        }
        let mut time = uefi_raw::time::Time::default();
        // SAFETY: these services and the initialized output are live before ExitBootServices.
        let time_status = unsafe { (self.runtime.get_time)(&mut time, null_mut()) };
        let start = tsc_ticks::read();
        // SAFETY: boot services are live; Stall takes only a delay in microseconds.
        let delay_status = unsafe { (self.services.stall)(20_000) };
        let end = tsc_ticks::read();
        if delay_status == Status::SUCCESS {
            let boot_unix_seconds = (time_status == Status::SUCCESS)
                .then(|| tsc_ticks::unix_seconds(&time))
                .flatten();
            tsc_ticks::initialize(start, end, boot_unix_seconds);
        }
        if start_application_processors::enabled() {
            start_application_processors::reserve(self.services, ap_entry).ok_or(Status::OUT_OF_RESOURCES)?;
        }
        Ok(())
    }
    fn discover(&mut self) -> Result<usize, Status> {
        let (mut size, mut key, mut stride, mut version) = (size_of::<MemoryMap>(), 0, 0, 0);
        // SAFETY: this unique boot invocation owns MAP. The firmware call
        // finishes before the validated descriptors are read for discovery.
        let status = unsafe {
            (self.services.get_memory_map)(
                &mut size,
                MAP.words.as_ptr().cast_mut().cast(),
                &mut key,
                &mut stride,
                &mut version,
            )
        };
        if status != Status::SUCCESS {
            return Err(status);
        }
        if stride < 40 || stride % 4 != 0 || size % stride != 0 {
            return Err(Status::UNSUPPORTED);
        }
        let words = MAP.words.get(..size / 4).ok_or(Status::UNSUPPORTED)?;
        // SAFETY: the validated live firmware map and system table belong to this boot token.
        unsafe { pci_configuration::discover(self.system, words, stride / 4) }
            .ok_or(Status::UNSUPPORTED)?;
        Ok(key)
    }
    fn exit(self, key: usize) -> Result<(), (Self, Status)> {
        // SAFETY: same image handle and most recent map key. Only a failed
        // call returns the boot token for another attempt.
        let status = unsafe { (self.services.exit_boot_services)(self.handle, key) };
        if status == Status::SUCCESS {
            Ok(())
        } else {
            Err((self, status))
        }
    }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    cpu_tables_and_registers::halt(&())
}

// SAFETY: The UEFI loader and monitor_entry.S each have a unique entry symbol with a fixed ABI.
#[allow(unsafe_code)]
#[no_mangle]
extern "win64" fn monitor_main() -> ! {
    cpu_tables_and_registers::initialize_idt();
    let divisor = guest_memory_layout::LAUNCH.diagnostic_clock_divisor.get();
    if divisor != 1 {
        serial_progress_log::record(b"clock_divisor", 0, divisor);
    }
    scheduler::run()
}

extern "win64" fn ap_entry(index: usize) -> ! {
    start_application_processors::initialize_ap(index);
    scheduler::ap(index)
}
