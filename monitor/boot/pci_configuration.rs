// SPDX-License-Identifier: GPL-2.0-only
// SAFETY: The monitor owns PCI configuration ports during device discovery.
#![allow(unsafe_code)]
// PCI discovery and setup: finds the I350 NIC and its root port via ACPI MCFG/DMAR, enables ACS isolation, and records the BAR and VT-d unit.
// acpi.rs validates firmware table ranges. This module selects the NIC and configures PCI access.
// Firmware-owned ACPI bytes are read before ExitBootServices. Keep only the
// selected PCI function, its BAR, and the responsible VT-d remapping unit.
use core::arch::asm;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering::Relaxed};
use uefi_raw::table::system::SystemTable;

static NIC: AtomicU64 = AtomicU64::new(0);
static FUNCTIONS: AtomicU32 = AtomicU32::new(0);
pub(crate) fn nic_bdf() -> u16 {
    NIC.load(Relaxed) as u16
}
static DRHD: AtomicU64 = AtomicU64::new(0);
// Physical address of the ACS capability/control pair on our dedicated port.
static ACS: AtomicU64 = AtomicU64::new(0);
fn find_port(nic: u16, mcfg: &[u8]) -> Option<u64> {
    let bus = (nic >> 8) as u8;
    if bus == 0 {
        return None;
    }
    // Reject any other device on the downstream bus. Discovery separately
    // checks every function on the controller itself.
    for device_number in 0..32 {
        let bdf = (nic & 0xff00) | (device_number << 3);
        if bdf != nic && (0..8).any(|f| pci(bdf + f, 0) as u16 != 0xffff) {
            return None;
        }
    }
    let mut parent = None;
    for bdf in 0..(u16::from(bus) << 8) {
        if pci(bdf, 0) as u16 == 0xffff || pci(bdf, 8) >> 16 != 0x0604 {
            continue;
        }
        let buses = pci(bdf, 0x18);
        if (buses >> 8) as u8 != bus {
            continue;
        }
        if buses as u8 != (bdf >> 8) as u8
            || (buses >> 16) as u8 != bus
            || !super::pcie::root_port(|offset| pci(bdf, offset))
            || parent.replace(bdf).is_some()
        {
            return None;
        }
    }
    let port = parent?;
    let allocations = mcfg.get(44..)?;
    if allocations.len() % 16 != 0 {
        return None;
    }
    let mut ranges = allocations
        .chunks_exact(16)
        .filter(|e| e[8..10] == [0; 2] && (e[10]..=e[11]).contains(&((port >> 8) as u8)));
    let base = quad(ranges.next()?, 0)?;
    if ranges.next().is_some() || base % (1 << 20) != 0 {
        return None;
    }
    let address = base.checked_add(u64::from(port) << 12)?;
    // Our host maps the 2–4 GiB device window uncached after firmware exit.
    if !(0x80000000..0x1_0000_0000).contains(&address) {
        return None;
    }
    // SAFETY: trusted MCFG identifies this function's aligned ECAM page in
    // the device window; firmware provides its mapping during discovery.
    let page = unsafe { crate::mmio::MmioWindow::new(address, 4096) }?;
    if page.r32(0)? != pci(port, 0) {
        return None;
    }
    let offset = super::pcie::acs_offset(|off| page.r32(off))?;
    Some(address + offset as u64)
}
pub(crate) fn nic_present() -> bool { FUNCTIONS.load(Relaxed) != 0 }
pub(crate) fn isolate_port() -> Option<()> {
    // Firmware discovery verified a dedicated root port and ACS v1 register.
    // After firmware exit the NIC has bus mastering disabled. Program only
    // its upstream ACS control halfword and verify the enforced policy.
    // SAFETY: find_port saved the verified four-byte ACS capability/control
    // pair inside the dedicated port's ECAM page. Zero means undiscovered.
    let pair = unsafe { crate::mmio::MmioWindow::new(ACS.load(Relaxed), 4) }?;
    let wanted = super::pcie::control(pair.r16(0)?, pair.r16(2)?)?;
    pair.w16(2, wanted)?;
    (pair.r16(2)? == wanted).then_some(())
}
const CONFIG_ADDRESS: u16 = 0xcf8;
const CONFIG_DATA: u16 = 0xcfc;
const COMMAND: u8 = 4;
const IO_SPACE: u16 = 1;
const MEMORY_SPACE: u16 = 1 << 1;
const BUS_MASTER: u16 = 1 << 2;
const INTX_DISABLE: u16 = 1 << 10;

mod config {
    use super::*;
    // CF8 is a shared selector. Hold the lock across each transaction, including
    // the complete probe and restore while memory decoding is disabled.
    static PORTS: crate::monitor_lock::MonitorLock<ConfigPorts> = crate::monitor_lock::MonitorLock::new(ConfigPorts);
    struct ConfigPorts;
    enum ConfigWrite {
        ProbeBar0,
        RestoreBar0(u32),
        Command(u16),
    }
    impl ConfigPorts {
        fn select(&mut self, bdf: u16, offset: u8) {
            let address = 0x80000000 | (u32::from(bdf) << 8) | u32::from(offset & !3);
            // SAFETY: CPL0, fixed PCI selector port, aligned configuration dword.
            unsafe {
                asm!("out dx,eax", in("dx") CONFIG_ADDRESS, in("eax") address, options(nostack))
            }
        }
        fn read(&mut self, bdf: u16, offset: u8) -> u32 {
            self.select(bdf, offset);
            let value;
            // SAFETY: the lock preserves the selected register until this fixed-port read.
            unsafe { asm!("in eax,dx", in("dx") CONFIG_DATA, out("eax") value, options(nostack)) }
            value
        }
        fn write(&mut self, nic: &NicFunction, operation: ConfigWrite) {
            match operation {
                ConfigWrite::Command(bits) => {
                    self.select(nic.0, COMMAND);
                    // SAFETY: write only the command halfword, preserving the adjacent PCI status.
                    unsafe {
                        asm!("out dx,ax", in("dx") CONFIG_DATA, in("ax") bits, options(nostack))
                    }
                }
                ConfigWrite::ProbeBar0 => self.bar0(nic, u32::MAX),
                ConfigWrite::RestoreBar0(original) => self.bar0(nic, original),
            }
        }
        fn bar0(&mut self, nic: &NicFunction, value: u32) {
            self.select(nic.0, 0x10);
            // SAFETY: the locked probe writes BAR0 only with decoding and DMA disabled.
            unsafe { asm!("out dx,eax", in("dx") CONFIG_DATA, in("eax") value, options(nostack)) }
        }
    }
    pub(super) fn pci(bdf: u16, offset: u8) -> u32 {
        PORTS.wait(|ports| ports.read(bdf, offset))
    }
    pub(super) struct NicFunction(u16);
    impl NicFunction {
        pub(super) fn discovered(index: u16) -> Option<Self> {
            (index < 4 && FUNCTIONS.load(Relaxed) & (1 << index) != 0)
                .then(|| Self(NIC.load(Relaxed) as u16 + index))
        }
        pub(super) fn command(&self, mode: DeviceAccess) {
            PORTS.wait(|ports| {
                let old = ports.read(self.0, COMMAND) as u16;
                let decode = if self.0 == NIC.load(Relaxed) as u16 {
                    match mode {
                        DeviceAccess::Disabled => 0,
                        DeviceAccess::MmioOnly => MEMORY_SPACE,
                        DeviceAccess::Dma => MEMORY_SPACE | BUS_MASTER,
                    }
                } else { 0 };
                let bits = ((old | INTX_DISABLE) & !(IO_SPACE | MEMORY_SPACE | BUS_MASTER)) | decode;
                ports.write(self, ConfigWrite::Command(bits));
            });
        }
        pub(super) fn probe_bar0(&self) -> Option<(u32, u32)> {
            PORTS.wait(|ports| {
                if ports.read(self.0, COMMAND) as u16 & (IO_SPACE | MEMORY_SPACE | BUS_MASTER) != 0
                {
                    return None;
                }
                let original = ports.read(self.0, 0x10);
                if !matches!(original & 7, 0 | 4)
                    || original & 4 != 0 && ports.read(self.0, 0x14) != 0
                {
                    return None;
                }
                ports.write(self, ConfigWrite::ProbeBar0);
                let mask = ports.read(self.0, 0x10) & !15;
                ports.write(self, ConfigWrite::RestoreBar0(original));
                Some((original, mask))
            })
        }
    }
}
use config::{pci, NicFunction};
#[derive(Clone, Copy)]
pub(crate) enum DeviceAccess { Disabled, MmioOnly, Dma }
pub(crate) fn command(mode: DeviceAccess) {
    for function in (0..4).filter_map(NicFunction::discovered) {
        function.command(mode);
    }
}
// Called after firmware exit with I/O, memory decoding and bus mastering disabled.
pub(crate) fn aperture() -> Option<crate::mmio::MmioWindow> {
    let mut primary = None;
    for function in 0..4 {
        let Some(nic) = NicFunction::discovered(function) else {
            continue;
        };
        let (lo, mask) = nic.probe_bar0()?;
        let size = mask.wrapping_neg() as usize;
        let base = u64::from(lo & !15);
        if size != 1 << 20
            || !(0x8000_0000..0x1_0000_0000).contains(&base)
            || base % size as u64 != 0
        {
            return None;
        }
        if function == 0 {
            // SAFETY: PCI enumeration identified the I350 and sized this BAR
            // with decoding disabled. The full aligned aperture is in our UC window.
            primary = unsafe { crate::mmio::MmioWindow::new(base, size) };
        }
    }
    primary
}
pub(crate) fn word(bytes: &[u8], i: usize) -> Option<u16> {
    Some(u16::from_le_bytes(bytes.get(i..i + 2)?.try_into().ok()?))
}
pub(crate) fn quad(bytes: &[u8], i: usize) -> Option<u64> {
    Some(u64::from_le_bytes(bytes.get(i..i + 8)?.try_into().ok()?))
}
fn scope_bdf(scope: &[u8]) -> Option<u16> {
    let size = scope.len();
    let mut bus = scope[5];
    let mut final_bdf = 0;
    for (i, path) in scope[6..].chunks_exact(2).enumerate() {
        if path[0] > 31 || path[1] > 7 {
            return None;
        }
        final_bdf = (u16::from(bus) << 8) | u16::from(path[0] << 3 | path[1]);
        if (i + 1) * 2 < size - 6 {
            bus = (pci(final_bdf, 0x18) >> 8) as u8;
        }
    }
    Some(final_bdf)
}
fn scope_matches(mut bytes: &[u8], nic: u16) -> Option<bool> {
    while !bytes.is_empty() {
        let size = usize::from(*bytes.get(1)?);
        if size < 8 || size % 2 != 0 {
            return None;
        }
        let scope = bytes.get(..size)?;
        bytes = &bytes[size..];
        if !matches!(scope[0], 1 | 2) {
            continue;
        }
        let final_bdf = scope_bdf(scope)?;
        if scope[0] == 1 && final_bdf == nic {
            return Some(true);
        }
        if scope[0] == 2 {
            let buses = pci(final_bdf, 0x18);
            if ((buses >> 8) as u8..=(buses >> 16) as u8).contains(&((nic >> 8) as u8)) {
                return Some(true);
            }
        }
    }
    Some(false)
}
/// # Safety
/// The UEFI system table, its configuration entries and the firmware memory map
/// must remain valid throughout discovery, before ExitBootServices.
pub(crate) unsafe fn discover(system: &SystemTable, map: &[AtomicU32], stride: usize) -> Option<()> {
    let count = system.number_of_configuration_table_entries;
    if count == 0
        || system.configuration_table.is_null()
        || !system.configuration_table.is_aligned()
        || count
            > isize::MAX as usize
                / core::mem::size_of::<uefi_raw::table::configuration::ConfigurationTable>()
    {
        return None;
    }
    // SAFETY: UEFI owns this configuration-table array until boot services exit.
    let tables = unsafe { core::slice::from_raw_parts(system.configuration_table, count) };
    let rsdp = tables
        .iter()
        .find(|t| t.vendor_guid == uefi_raw::guid!("8868e871-e4f1-11d3-bc22-0080c73c8881"))?
        .vendor_table;
    // SAFETY: this boot invocation owns the live map and the RSDP came from its system table.
    let root = unsafe { super::acpi::firmware(rsdp as u64, map, stride) }?;
    if crate::start_application_processors::enabled() {
        let madt = root.table(b"APIC")?;
        crate::start_application_processors::choose(madt)?;
    }
    let Some(nic) = (0..8192)
        .map(|device_number| device_number << 3)
        .find(|bdf| pci(*bdf, 0) == 0x15218086) else {
        // An offline deployment has no NIC guest or device grant.
        return crate::guest_memory_layout::PRIVATE_ETHERNET.then_some(());
    };
    let dmar = root.table(b"DMAR")?;
    let mcfg = root.table(b"MCFG")?;
    ACS.store(find_port(nic, mcfg)?, Relaxed);
    let unit = unit_for(dmar, nic)?;
    check_reserved_regions(dmar, unit)?;
    if unit % 4096 != 0 || unit == 0 || unit >= 1 << 32 {
        return None;
    }
    NIC.store(u64::from(nic), Relaxed);
    let mut functions = 0;
    for function in 0..8 {
        match pci(nic + function, 0) {
            0xffff_ffff => (),
            0x15218086 if function < 4 && unit_for(dmar, nic + function)? == unit => {
                functions |= 1 << function
            }
            _ => return None,
        }
    }
    if functions & 1 == 0 {
        return None;
    }
    FUNCTIONS.store(functions, Relaxed);
    DRHD.store(unit, Relaxed);
    Some(())
}

fn unit_for(dmar: &[u8], nic: u16) -> Option<u64> {
    let mut rest = dmar.get(48..)?;
    let (mut explicit, mut fallback) = (None, None);
    while !rest.is_empty() {
        let size = usize::from(word(rest, 2)?);
        if size < 4 {
            return None;
        }
        let entry = rest.get(..size)?;
        rest = &rest[size..];
        match word(entry, 0)? {
            0 if word(entry, 6)? == 0 => {
                let addr = quad(entry, 8)?;
                if entry[4] & 1 != 0 {
                    if fallback.replace(addr).is_some() {
                        return None;
                    }
                } else if scope_matches(entry.get(16..)?, nic)? && explicit.replace(addr).is_some()
                {
                    return None;
                }
            }
            _ => {}
        }
    }
    explicit.or(fallback)
}

fn check_reserved_regions(dmar: &[u8], unit: u64) -> Option<()> {
    let mut rest = dmar.get(48..)?;
    while !rest.is_empty() {
        let size = usize::from(word(rest, 2)?);
        if size < 4 {
            return None;
        }
        let entry = rest.get(..size)?;
        rest = &rest[size..];
        if word(entry, 0)? != 1 || word(entry, 6)? != 0 {
            continue;
        }
        // Reject ownership when a device behind this unit needs a firmware
        // reserved DMA region. Its default-deny context would break that device.
        let mut scopes = entry.get(24..)?;
        while !scopes.is_empty() {
            let n = usize::from(*scopes.get(1)?);
            if n < 8 || n % 2 != 0 || scopes[0] != 1 {
                return None;
            }
            let scope = scopes.get(..n)?;
            if unit_for(dmar, scope_bdf(scope)?)? == unit {
                return None;
            }
            scopes = &scopes[n..];
        }
    }
    Some(())
}

pub(crate) fn remapping_registers() -> Option<crate::mmio::MmioWindow> {
    // Only fixed registers in the first page are used. Before using fault
    // records or IOTLB registers, derive the full extent from CAP.FRO/NFR
    // or ECAP.IRO, then validate the whole range against the UC device window.
    let base = DRHD.load(Relaxed);
    if !(0x8000_0000..0x1_0000_0000).contains(&base) || base % 4096 != 0 {
        return None;
    }
    // SAFETY: trusted ACPI discovery selected this DRHD for the assigned
    // requester; this aligned page lies in the monitor's uncached device window.
    unsafe { crate::mmio::MmioWindow::new(base, 4096) }
}
