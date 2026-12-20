#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-2.0-only
// Decodes VM-exit interruption information to tell NMIs from external interrupts.
// VM-exit interruption information, Intel SDM vol. 3C. Exception exits
// share reason zero with NMIs. The vector alone cannot distinguish them.
pub(crate) const EXCEPTION_OR_NMI: u64 = 0;
pub(crate) const EXTERNAL: u64 = 1;

#[derive(Debug, PartialEq)]
pub(crate) enum ExitInterrupt {
    Nmi,
    External(u8),
}
pub(crate) fn decode(reason: u64, info: u64) -> Option<ExitInterrupt> {
    const VALID: u64 = 1 << 31;
    const TYPE: u64 = 7 << 8;
    const ERROR_CODE: u64 = 1 << 11;
    const NMI: u64 = 2 << 8;
    if info & (VALID | ERROR_CODE) != VALID {
        return None;
    }
    match (reason, info & TYPE, info as u8) {
        (EXCEPTION_OR_NMI, NMI, 2) => Some(ExitInterrupt::Nmi),
        (EXTERNAL, 0, vector) => Some(ExitInterrupt::External(vector)),
        _ => None,
    }
}
