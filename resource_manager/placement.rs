// SPDX-License-Identifier: GPL-2.0-only
//! Runtime placement uses independent endpoint ranges as the unit of ownership.
use toy_abi::resource_manager_calls::ContainerId;

#[derive(Clone, Copy, Debug)]
pub struct RuntimePair {
    pub application: u32,
    pub service: u32,
    pub endpoint: u32,
}

#[derive(Clone, Copy, Debug)]
pub struct RuntimeLease {
    owner: ContainerId,
    address: [u8; 4],
    endpoint: u32,
}

// Only publish a lease after both VMs have started. A failed stop must
// leave the address and the endpoint unavailable until retirement finishes.
pub fn launch(
    leases: &mut [Option<RuntimeLease>],
    pairs: impl Iterator<Item = RuntimePair>,
    address: [u8; 4],
    mut available: impl FnMut(RuntimePair) -> bool,
    start: impl FnOnce(RuntimePair) -> Option<ContainerId>,
) -> Option<ContainerId> {
    if address != [0; 4] && leases.iter().flatten().any(|live| live.address == address) {
        return None;
    }
    let pair = pairs
        .filter(|pair| {
            !leases
                .iter()
                .flatten()
                .any(|live| live.endpoint == pair.endpoint)
        })
        .find(|pair| available(*pair))?;
    let entry = leases.iter_mut().find(|entry| entry.is_none())?;
    let owner = start(pair)?;
    *entry = Some(RuntimeLease {
        owner,
        address,
        endpoint: pair.endpoint,
    });
    Some(owner)
}

pub fn stop(
    leases: &mut [Option<RuntimeLease>],
    owner: ContainerId,
    retire: impl FnOnce(ContainerId) -> bool,
) -> bool {
    let Some(entry) = leases
        .iter_mut()
        .find(|entry| entry.is_some_and(|live| live.owner == owner))
    else {
        return false;
    };
    if !retire(owner) {
        return false;
    }
    *entry = None;
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sparse_capacity_and_retirement() {
        let pairs = || {
            (1..=6).map(|n| RuntimePair {
                application: n * 3,
                service: n * 3 + 1,
                endpoint: n * 32,
            })
        };
        let mut leases = [None; 6];
        let run = |leases: &mut [Option<RuntimeLease>], address| {
            launch(
                leases,
                pairs(),
                address,
                |pair| pair.service != 4,
                |pair| ContainerId::from_token(pair.application),
            )
        };
        let ip = [10, 0, 0, 1];
        assert!(launch(&mut leases, pairs(), ip, |_| true, |_| None).is_none());
        let first = run(&mut leases, ip).unwrap();
        assert_eq!(first.token(), 6);
        assert!(run(&mut leases, ip).is_none());
        for _ in 0..4 {
            assert!(run(&mut leases, [0; 4]).is_some());
        }
        assert!(run(&mut leases, [0; 4]).is_none());
        assert!(!stop(&mut leases, first, |_| false));
        assert!(run(&mut leases, ip).is_none());
        assert!(stop(&mut leases, first, |_| true));
        let replacement = launch(
            &mut leases,
            pairs(),
            ip,
            |pair| pair.application == 6,
            |_| ContainerId::from_token(99),
        );
        assert_eq!(replacement.unwrap().token(), 99);
        assert!(!stop(&mut leases, first, |_| panic!("stale owner")));
    }
}
