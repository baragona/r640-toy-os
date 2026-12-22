// SPDX-License-Identifier: GPL-2.0-only
#![forbid(unsafe_code)]
use crate::guest_memory_layout::LAUNCH;
use core::sync::atomic::{AtomicU8, Ordering::Relaxed};
use crate::{guest_memory_layout::{self, DomainKind, RpcDirection, RpcPage, RPC_ENDPOINT_COUNT},
    monitor_lock::MonitorLock};
use super::{CLOCK, CommandLine, StreamEndpoints, timed_endpoints};

/// A point-to-point Ethernet grant. Each service writes its transmit page and
/// reads the other end's transmit page. Neither end receives a physical NIC.
pub(crate) struct EthernetPair(pub(super) [RpcPage; 2], pub(super) toy_ipc::shared_region::RegionControl, pub(super) [StreamEndpoints; 2],
    // Private to the monitor. A departed service may still have live
    // translations until its last vCPU and EPT have been reclaimed.
    AtomicU8);
impl EthernetPair {
    #[expect(clippy::declare_interior_mutable_const, reason = "each link needs independent static pages")]
    pub(crate) const EMPTY: Self = Self([const { RpcPage::empty() }; 2], toy_ipc::shared_region::RegionControl::pair(), [const { StreamEndpoints::EMPTY }; 2], AtomicU8::new(0));

    // Called serially by the manager. Neither a departure nor one fenced
    // mapping alone authorizes writes to the surviving peer's pages.
    fn withdraw(&self, end: EthernetEnd) -> Option<()> {
        let bit = 1 << end as u8;
        let retired = self.1.snapshot();
        if retired.members & u32::from(bit) != 0 { return None; }
        let previous = self.3.fetch_or(bit, Relaxed);
        if previous & bit != 0 { return None; }
        if previous == 0 { return Some(()); }
        if retired.members != 0 { return None; }
        for page in &self.0 { page.reset_retired(); }
        for streams in &self.2 { streams.reset_retired(); }
        self.1.renew_pair(retired)?;
        self.3.store(0, Relaxed);
        Some(())
    }
}
#[derive(Clone, Copy)]
pub(crate) enum EthernetEnd { First, Second }
const COMMAND_COUNT: usize = if guest_memory_layout::LAUNCH.has_fork_pool() { guest_memory_layout::MAX_FORK_VMS_PER_BANK } else { 0 };
pub(crate) struct RpcEndpointTable {
    pub(crate) service_wait: guest_memory_layout::PollWait,
    driver_wait: guest_memory_layout::PollWait,
    pub(crate) fork_vm_commands: [MonitorLock<CommandLine>; COMMAND_COUNT],
    // Published once by the owning service before any client starts.
    pub(super) runtime_files: MonitorLock<super::file_payload::RuntimeFiles>,
    pub(super) file_data: MonitorLock<Option<&'static [AtomicU8]>>,
    ethernet: Option<(&'static EthernetPair, EthernetEnd)>,
    loopback: Option<&'static EthernetPair>,
    upstream_link: Option<&'static EthernetPair>,
    pub(crate) file_pins: [guest_memory_layout::FilePinPage; guest_memory_layout::FILE_PIN_PAGES],
    pub(super) pages: [RpcPage; RPC_ENDPOINT_COUNT],
    timed_endpoints: timed_endpoints::TimedEndpoints<{ timed_endpoints::words(guest_memory_layout::SOCKET_ENDPOINTS) }>,
}
static DEPLOYMENT_ETHERNET: EthernetPair = EthernetPair::EMPTY;
// A bundled pair has an explicit link. Runtime namespaces start unpaired.
pub(crate) static PEER_ENDPOINTS: RpcEndpointTable = if LAUNCH.container {
    RpcEndpointTable::with_ethernet(&DEPLOYMENT_ETHERNET, EthernetEnd::Second)
} else {
    static UPLINK: EthernetPair = EthernetPair::EMPTY;
    RpcEndpointTable::with_ethernet(&UPLINK, EthernetEnd::First)
};
static UPSTREAM_LINK: EthernetPair = EthernetPair::EMPTY;
pub(crate) static UPSTREAM_ENDPOINTS: RpcEndpointTable = RpcEndpointTable::with_ethernet(&UPSTREAM_LINK, EthernetEnd::Second);
static LOOPBACK_LINK: EthernetPair = EthernetPair::EMPTY;
pub(crate) static COMPANION_ENDPOINTS: RpcEndpointTable = if guest_memory_layout::LOOPBACK_SERVICE {
    RpcEndpointTable::with_ethernet(&LOOPBACK_LINK, EthernetEnd::Second)
} else { RpcEndpointTable::with_ethernet(&UPSTREAM_LINK, EthernetEnd::First) };
const EXTRA: usize = guest_memory_layout::RUNTIME_EXTRA_PAIRS;
static LINKS: [EthernetPair; EXTRA] = [const { EthernetPair::EMPTY }; EXTRA];
static TABLES: [RpcEndpointTable; EXTRA] = {
    let mut tables = [const { RpcEndpointTable::new() }; EXTRA];
    let mut links = LINKS.as_slice();
    let mut remaining = tables.as_mut_slice();
    while let ([table, rest @ ..], [link, tail @ ..]) = (remaining, links) {
        *table = RpcEndpointTable::with_ethernet(link, EthernetEnd::First);
        remaining = rest;
        links = tail;
    }
    tables
};
const RUNTIME_TABLES: [&RpcEndpointTable; EXTRA] = {
    let mut tables = [&APPLICATION_ENDPOINTS; EXTRA];
    let mut sources = TABLES.as_slice();
    let mut remaining = tables.as_mut_slice();
    while let ([table, rest @ ..], [source, tail @ ..]) = (remaining, sources) {
        *table = source;
        remaining = rest;
        sources = tail;
    }
    tables
};
pub(crate) const PROCESS_ENDPOINT_TABLES: &[&RpcEndpointTable] = if EXTRA != 0 {
    &RUNTIME_TABLES
} else if guest_memory_layout::COMPANION_SERVICE {
    &[&UPSTREAM_ENDPOINTS, &COMPANION_ENDPOINTS]
} else if guest_memory_layout::UPSTREAM_SERVICE { &[&UPSTREAM_ENDPOINTS] } else { &[] };
const _: () = assert!(PROCESS_ENDPOINT_TABLES.len() == guest_memory_layout::PROCESS_LAYOUTS.len());

pub(crate) static APPLICATION_ENDPOINTS: RpcEndpointTable = if guest_memory_layout::UPSTREAM_SERVICE && !guest_memory_layout::PAIR_COPY {
    RpcEndpointTable {
        loopback: if guest_memory_layout::LOOPBACK_SERVICE { Some(&LOOPBACK_LINK) } else { None },
        ..RpcEndpointTable::with_streams(&DEPLOYMENT_ETHERNET, &UPSTREAM_LINK)
    }
} else if guest_memory_layout::PRIVATE_ETHERNET {
    RpcEndpointTable::with_ethernet(&DEPLOYMENT_ETHERNET, EthernetEnd::First)
} else { RpcEndpointTable::new() };

impl RpcEndpointTable {
    // Select stack and storage budgets from the same service identity.
    // A replica runs the primary image with fresh backing of its own.
    pub(crate) fn storage_budget(&self) -> (Option<&'static str>, Option<&'static str>) {
        if core::ptr::eq(self, &PEER_ENDPOINTS) {
            (LAUNCH.peer_tmpfs_path, LAUNCH.peer_tmpfs_mib)
        } else if core::ptr::eq(self, &APPLICATION_ENDPOINTS)
            || guest_memory_layout::PAIR_COPY && core::ptr::eq(self, &COMPANION_ENDPOINTS) {
            (LAUNCH.workload_tmpfs_path, LAUNCH.workload_tmpfs_mib)
        } else if guest_memory_layout::LOOPBACK_SERVICE && core::ptr::eq(self, &COMPANION_ENDPOINTS) {
            (LAUNCH.loopback_tmpfs_path, LAUNCH.loopback_tmpfs_mib)
        } else { (None, None) }
    }

    pub(crate) const fn new() -> Self {
        Self {
            fork_vm_commands: [const { MonitorLock::new(CommandLine::new()) }; COMMAND_COUNT],
            runtime_files: MonitorLock::new(super::file_payload::RuntimeFiles::EMPTY),
            file_data: MonitorLock::new(None),
            service_wait: guest_memory_layout::PollWait::new(),
            driver_wait: guest_memory_layout::PollWait::new(),
            ethernet: None, loopback: None, upstream_link: None,
            file_pins: [const { guest_memory_layout::FilePinPage::empty() }; guest_memory_layout::FILE_PIN_PAGES],
            pages: [const { RpcPage::empty() }; RPC_ENDPOINT_COUNT],
            timed_endpoints: timed_endpoints::TimedEndpoints::new(),
        }
    }

    pub(crate) const fn with_ethernet(pair: &'static EthernetPair, end: EthernetEnd) -> Self {
        Self { ethernet: Some((pair, end)), ..Self::new() }
    }

    // Only the client receives two grants. Both servers use their ordinary
    // Tx/Rx pages, and neither can map the other server's connection.
    pub(crate) const fn with_streams(first: &'static EthernetPair, second: &'static EthernetPair) -> Self {
        Self { upstream_link: Some(second), ..Self::with_ethernet(first, EthernetEnd::First) }
    }

    pub(super) fn process_layout(&self) -> Option<&'static guest_memory_layout::ProcessLayout> {
        let index = PROCESS_ENDPOINT_TABLES.iter().position(|&endpoints| core::ptr::eq(self, endpoints))?;
        guest_memory_layout::PROCESS_LAYOUTS.get(index)
    }

    /// Translate a manager endpoint number only within the receiving container's grant.
    pub(crate) fn local_reply_index(&self, endpoint_index: usize) -> Option<usize> {
        if let Some(layout) = self.process_layout() {
            layout.local(endpoint_index)
        } else if core::ptr::eq(self, &PEER_ENDPOINTS) {
            endpoint_index.checked_sub(guest_memory_layout::SOCKET_ENDPOINTS)
                .filter(|&local_index| local_index < guest_memory_layout::PEER_ENDPOINTS)
        } else if core::ptr::eq(self, &APPLICATION_ENDPOINTS) && endpoint_index < guest_memory_layout::APPLICATION_ENDPOINTS {
            Some(endpoint_index)
        } else { None }
    }

    pub(super) fn grant(&self, grant_index: usize) -> Option<(&'static EthernetPair, EthernetEnd)> {
        match grant_index {
            0 => self.ethernet,
            1 => Some((self.upstream_link?, EthernetEnd::First)),
            2 => Some((self.loopback?, EthernetEnd::First)),
            _ => None,
        }
    }

    pub(super) fn stream_endpoints(&self, grant: usize, peer: bool) -> Option<&'static StreamEndpoints> {
        let (pair, end) = self.grant(grant)?;
        Some(&pair.2[end as usize ^ peer as usize])
    }

    // Only the local RPC pages belong to the service. The EthernetPair
    // pages have an independent lifetime and may still have a live reader.
    pub(crate) fn release_runtime_files(&self) {
        self.runtime_files.wait(|files| files.clear());
    }

    pub(crate) fn reset_retired(&self) {
        self.release_runtime_files();
        self.service_wait.notify();
        self.driver_wait.notify();
        self.timed_endpoints.visit(|index| self.timed_endpoints.set(index, false));
        for command in &self.fork_vm_commands {
            command.wait(|line| *line = CommandLine::new());
        }
        for page in &self.file_pins { page.reset_retired(); }
        for page in &self.pages { page.reset_retired(); }
    }

    // A departing peer may still have translations for the old stream.
    // Only the manager renews a pair, after both withdrawals and scrubbing.
    pub(crate) fn can_attach_service(&self) -> bool {
        (0..3).filter_map(|index| self.grant(index)).all(|(pair, _)| pair.1.pair_live())
    }

    pub(crate) fn withdraw_ethernet(&self) -> Option<()> {
        for grant_index in 0..3 {
            if let Some((pair, end)) = self.grant(grant_index) {
                pair.withdraw(end)?;
            }
        }
        Some(())
    }

    pub(crate) fn maps_pair(&self, pair: &EthernetPair) -> bool {
        (0..3).filter_map(|i| self.grant(i)).any(|(other, _)| core::ptr::eq(pair, other))
    }

    // Called under the manager lock after withdrawing this service's EPT.
    // A peer that never started has no vCPU to announce its departure.
    pub(crate) fn release_unmapped_peers(&self, mapped: impl Fn(&EthernetPair) -> bool) -> Option<()> {
        for (pair, end) in (0..3).filter_map(|i| self.grant(i)) {
            if pair.1.pair_live() || mapped(pair) { continue; }
            let peer = match end {
                EthernetEnd::First => EthernetEnd::Second,
                EthernetEnd::Second => EthernetEnd::First,
            };
            pair.1.depart(peer as u32);
            pair.withdraw(peer)?;
        }
        Some(())
    }

    pub(crate) fn close_ethernet(&self) {
        for grant_index in 0..3 {
            if let Some((pair, end)) = self.grant(grant_index) {
                pair.1.depart(end as u32);
            }
        }
    }

    pub(crate) fn has_runtime_link(&self) -> bool {
        self.runtime_files.wait(|files| files.has_link())
    }

    pub(crate) fn ethernet_pages(&self) -> Option<[usize; 2]> {
        let address = |dir| self.guest_page(DomainKind::Service, dir, 0)
            .map(|page| core::ptr::from_ref(page) as usize);
        Some([address(RpcDirection::Rx)?, address(RpcDirection::Tx)?])
    }

    pub(super) fn guest_page(&self, role: DomainKind, direction: RpcDirection, page_index: usize) -> Option<&RpcPage> {
        // Private services never use the demo app/web protocol. Only the primary
        // service can substitute granted streams at these virtual addresses.
        if role == DomainKind::Service {
            let grant = match direction {
                RpcDirection::Request | RpcDirection::Response => self.loopback,
                RpcDirection::AuxiliaryRequest | RpcDirection::AuxiliaryResponse => self.upstream_link,
                RpcDirection::Rx | RpcDirection::Tx | RpcDirection::SocketCall
                    | RpcDirection::SocketReturn => None,
            };
            if let Some(pair) = grant {
                if page_index != 0 { return None; }
                return pair.0.get(matches!(direction, RpcDirection::Response | RpcDirection::AuxiliaryResponse) as usize);
            }
        }
        if let Some((pair, end)) = self.ethernet {
            if role == DomainKind::Service && matches!(direction, RpcDirection::Tx | RpcDirection::Rx) {
                if page_index != 0 { return None; }
                let transmit = matches!(end, EthernetEnd::Second) as usize;
                return pair.0.get(transmit ^ matches!(direction, RpcDirection::Rx) as usize);
            }
        }
        self.page(direction, page_index)
    }

    pub(super) fn page(&self, direction: RpcDirection, page_index: usize) -> Option<&RpcPage> {
        if page_index >= direction.pages() { return None; }
        self.pages.get(direction.index() + page_index)
    }

    pub(crate) fn set_clock(&self, endpoint_index: usize, enabled: bool) {
        if endpoint_index >= guest_memory_layout::SOCKET_ENDPOINTS { return; }
        self.timed_endpoints.set(endpoint_index, enabled);
    }

    pub(crate) fn advance_clocks(&self, ms: u64) {
        // Reuse the vDSO sample. No timestamp work on the syscall path.
        if let Some(endpoint) = self.socket_endpoint(0) {
            endpoint.socket_control().realtime_ms.store(CLOCK.realtime_ms.load(Relaxed), Relaxed);
        }
        self.timed_endpoints.visit(|endpoint_index| {
            if let Some(endpoint) = self.socket_endpoint(endpoint_index) { endpoint.socket_control().monotonic_ms.fetch_max(ms, Relaxed); }
        });
    }

    pub(crate) fn read_command(&self, pid: u32, offset: usize, out: &mut [u8]) -> Option<usize> {
        use guest_memory_layout::{EXEC_GENERATION, fork_vm_endpoint_index};
        guest_memory_layout::command_index(pid)?;
        self.fork_vm_commands.iter().enumerate().find_map(|(fork_vm, command_lock)| {
            let generation = &self.socket_endpoint(fork_vm_endpoint_index(fork_vm))?.socket_control().fork_generation;
            if generation.load(core::sync::atomic::Ordering::Acquire) != (pid | EXEC_GENERATION) { return None; }
            command_lock.wait(|cmd| cmd.read(pid, offset, out))
        })
    }

    pub(crate) fn packages(&self) -> guest_memory_layout::PackageDescriptorPool<'_> {
        guest_memory_layout::PackageDescriptorPool::replies(&self.pages[RpcDirection::SocketReturn.index()..])
    }

    pub(crate) fn poll_wait(&self, domain_kind: DomainKind) -> Option<&guest_memory_layout::PollWait> {
        match domain_kind {
            DomainKind::Service => Some(&self.service_wait),
            DomainKind::NicDriver => Some(&self.driver_wait),
            DomainKind::ResourceManager | DomainKind::Process(_) => None,
        }
    }

    // Only bare endpoint tables connect to the physical driver. Private
    // deployments overlay these addresses with independent stream grants.
    fn nic_endpoint(&self, outbound: RpcDirection) -> Option<guest_memory_layout::RpcEndpoint<'_>> {
        if self.ethernet.is_some() { return None; }
        Some(guest_memory_layout::RpcEndpoint {
            outbound, own: self.page(outbound, 0)?, peer: self.page(outbound.reverse(), 0)?,
        })
    }

    pub(crate) fn park_poller(&self, domain_kind: DomainKind) -> bool {
        match domain_kind {
            DomainKind::Service => {
                // Batch TX notifications at the existing yield, without a
                // hypercall per packet. The driver also rechecks after arming.
                let woke = self.nic_endpoint(RpcDirection::Rx).is_some_and(|driver|
                    driver.unread() && self.driver_wait.notify());
                self.service_wait.park(|| self.has_requests()
                    || self.nic_endpoint(RpcDirection::Tx).is_some_and(|service| service.unread()));
                woke
            }
            DomainKind::NicDriver => {
                self.driver_wait.park(|| self.nic_endpoint(RpcDirection::Rx)
                    .is_some_and(|driver| driver.unread()));
                false
            }
            DomainKind::ResourceManager | DomainKind::Process(_) => false,
        }
    }

    pub(crate) fn wait_for_request(&self) {
        use core::sync::atomic::Ordering::Acquire;
        use guest_memory_layout::{EXEC_GENERATION, MAX_FORK_VMS_PER_BANK, fork_vm_endpoint_index};

        // Fork inheritance is a request too. Both processes wait for this
        // acknowledgment before either can publish a normal syscall.
        self.service_wait.park_until_request(|| self.has_requests()
            || (0..MAX_FORK_VMS_PER_BANK).any(|i| {
                self.socket_endpoint(fork_vm_endpoint_index(i)).is_some_and(|call| {
                    let pid = call.socket_control().fork_generation.load(Acquire) & !EXEC_GENERATION;
                    pid != 0 && call.peer.inherited_pid.load(Acquire) != pid
                })
            }));
    }

    fn has_requests(&self) -> bool {
        (0..guest_memory_layout::SOCKET_ENDPOINTS).any(|i|
            self.socket_endpoint(i).is_some_and(|call| !call.has_send_credit()))
    }

    pub(crate) fn socket_endpoint(&self, endpoint_index: usize) -> Option<guest_memory_layout::RpcEndpoint<'_>> {
        Some(guest_memory_layout::RpcEndpoint {
            outbound: RpcDirection::SocketCall,
            own: self.page(RpcDirection::SocketCall, endpoint_index)?,
            peer: self.page(RpcDirection::SocketReturn, endpoint_index)?,
        })
    }
}

#[test]
fn tx_wakes_parked_driver_and_prevents_parking_before_consumption() {
    static TABLE: RpcEndpointTable = RpcEndpointTable::new();
    let service = TABLE.nic_endpoint(RpcDirection::Tx).unwrap();
    let driver = TABLE.nic_endpoint(RpcDirection::Rx).unwrap();
    assert!(!TABLE.park_poller(DomainKind::NicDriver));
    assert!(TABLE.driver_wait.is_parked());
    assert!(service.send(&[0; 64]));
    assert!(TABLE.park_poller(DomainKind::Service));
    assert!(!TABLE.driver_wait.is_parked());
    TABLE.park_poller(DomainKind::NicDriver);
    assert!(!TABLE.driver_wait.is_parked());
    driver.receive(&mut [0; 64]);
    TABLE.park_poller(DomainKind::NicDriver);
    assert!(TABLE.driver_wait.is_parked());
    assert!(driver.send(&[1; 64]));
    TABLE.park_poller(DomainKind::Service);
    assert!(!TABLE.service_wait.is_parked());
}

#[test]
fn request_only_service_wait_checks_both_sides_of_publication() {
    static TABLE: RpcEndpointTable = RpcEndpointTable::new();
    let call = TABLE.socket_endpoint(0).unwrap();
    TABLE.wait_for_request();
    assert!(!TABLE.service_wait.expire());
    assert!(TABLE.service_wait.is_parked());
    assert!(call.send(&[0; 32]));
    assert!(TABLE.service_wait.notify());
    TABLE.wait_for_request();
    assert!(!TABLE.service_wait.is_parked());
}

#[test]
fn service_retirement_scrubs_local_rpc_without_resetting_shared_ethernet() {
    static PAIR: EthernetPair = EthernetPair::EMPTY;
    static TABLE: RpcEndpointTable = RpcEndpointTable::with_ethernet(&PAIR, EthernetEnd::First);
    let call = TABLE.socket_endpoint(0).unwrap();
    assert!(call.send(&[42; 32]));
    assert!(!call.has_send_credit());
    TABLE.set_clock(0, true);
    TABLE.service_wait.park_until_request(|| false);
    PAIR.0[0].canary.store(42, Relaxed);
    TABLE.reset_retired();
    assert!(call.has_send_credit());
    assert!(!TABLE.service_wait.is_parked());
    TABLE.timed_endpoints.visit(|_| panic!("retired timer"));
    assert_eq!(PAIR.0[0].canary.load(Relaxed), 42);
}

#[test]
fn stream_pages_are_reusable_only_after_both_services_are_fenced() {
    use guest_memory_layout::local_stream::{StreamData, StreamError};
    static LINK: EthernetPair = EthernetPair::EMPTY;
    static A: RpcEndpointTable = RpcEndpointTable::with_ethernet(&LINK, EthernetEnd::First);
    static B: RpcEndpointTable = RpcEndpointTable::with_ethernet(&LINK, EthernetEnd::Second);
    let stream = || StreamData::granted(&LINK.2[0].data[0], &LINK.2[1].data[0], &LINK.1);
    let stale = stream();
    for _ in 0..8 {
        let current = stream();
        assert_eq!(current.write(b"old"), Ok(3));
        LINK.0[0].canary.store(73, Relaxed);
        assert!(A.withdraw_ethernet().is_none());
        A.close_ethernet();
        assert!(!A.can_attach_service());
        assert!(!B.can_attach_service());
        B.close_ethernet();
        B.withdraw_ethernet().unwrap();
        assert!(B.withdraw_ethernet().is_none());
        assert!(!B.can_attach_service());
        assert_eq!(LINK.0[0].canary.load(Relaxed), 73);
        assert!(!LINK.1.pair_live());
        A.withdraw_ethernet().unwrap();
        assert!(LINK.1.pair_live());
        assert!(A.can_attach_service() && B.can_attach_service());
        assert_eq!(LINK.0[0].canary.load(Relaxed), 0);
        assert_eq!(stale.write(b"x"), Err(StreamError::BrokenPipe));
        assert_eq!(current.write(b"x"), Err(StreamError::BrokenPipe));
        let fresh = StreamData::granted(&LINK.2[1].data[0], &LINK.2[0].data[0], &LINK.1);
        assert_eq!(fresh.read(&mut [0; 3], false, false), Err(StreamError::WouldBlock));
    }
}

#[test]
fn unpaired_service_reclaims_both_pages_only_without_a_peer_mapping() {
    static LINK: EthernetPair = EthernetPair::EMPTY;
    static A: RpcEndpointTable = RpcEndpointTable::with_ethernet(&LINK, EthernetEnd::First);
    static B: RpcEndpointTable = RpcEndpointTable::with_ethernet(&LINK, EthernetEnd::Second);
    for service in [&A, &B] {
        LINK.0[0].canary.store(22, Relaxed);
        LINK.0[1].canary.store(23, Relaxed);
        service.close_ethernet();
        service.withdraw_ethernet().unwrap();
        service.release_unmapped_peers(|pair| B.maps_pair(pair)).unwrap();
        assert!(!service.can_attach_service());
        assert_eq!(LINK.0[0].canary.load(Relaxed), 22);
        assert_eq!(LINK.0[1].canary.load(Relaxed), 23);
        service.release_unmapped_peers(|_| false).unwrap();
        assert!(service.can_attach_service());
        assert!(LINK.0.iter().all(|page| page.canary.load(Relaxed) == 0));
    }
}
