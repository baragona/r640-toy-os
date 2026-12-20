// SPDX-License-Identifier: GPL-2.0-only
//! Single-producer deployment port. Process a private snapshot of each frame.
use core::sync::atomic::{AtomicU8, AtomicU32, Ordering::{Acquire, Release, Relaxed}};
use toy_abi::resource_manager_calls::{ContainerId, CONTROL_BYTES, CONTROL_HEADER};
use toy_ipc::byte_ring::RingReader;
use super::{image_index::ImageRecord, LayerError};
use super::launch_request::{LaunchSource, decode_launch};

#[repr(C)]
pub struct ControlPort {
    pub wake: AtomicU8,
    pub completed: AtomicU8,
    pub result: AtomicU8,
    pub accepted: AtomicU8,
    pub published: AtomicU32,
    pub acknowledged: AtomicU32,
    pub length: AtomicU32,
    pub token: AtomicU32,
    pub bytes: [AtomicU8; CONTROL_BYTES],
}

const _: () = assert!(core::mem::offset_of!(ControlPort, bytes) == CONTROL_HEADER);

#[repr(u8)]
#[derive(Debug, PartialEq, Eq)]
pub enum ControlResult {
    InvalidRequest = 1,
    InvalidImage,
    Verified,
    Unsupported,
    Started,
    Stopped,
    UnknownContainer,
}

#[derive(Debug)]
pub enum ControlRequest<'a> {
    Run(&'a [u8]),
    Stop(ContainerId),
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct StopRequest {
    stop: u32,
}

impl ControlPort {
    pub const EMPTY: Self = Self {
        wake: AtomicU8::new(0), completed: AtomicU8::new(0), result: AtomicU8::new(0),
        accepted: AtomicU8::new(0), token: AtomicU32::new(0), published: AtomicU32::new(0), acknowledged: AtomicU32::new(0),
        length: AtomicU32::new(0), bytes: [const { AtomicU8::new(0) }; CONTROL_BYTES],
    };

    pub fn receive(&self, buffer: &mut [u8], dispatch: impl FnOnce(ControlRequest<'_>) -> ControlResult) {
        let wake = self.wake.load(Acquire);
        if wake == self.completed.load(Relaxed) { return; }
        self.accepted.store(wake, Release);
        self.token.store(0, Relaxed);
        let reader = RingReader {
            bytes: &self.bytes, published: &self.published, acknowledged: &self.acknowledged,
        };
        let result = match reader.read_frame(buffer, &self.length, |_| true) {
            Ok(Some(len)) => {
                let (frame, scratch) = buffer.split_at_mut(len);
                verify_request(frame, scratch, dispatch)
            }
            _ => ControlResult::InvalidRequest,
        };
        self.result.store(result as u8, Relaxed);
        self.completed.store(wake, Release);
    }
}

fn verify_request(frame: &[u8], scratch: &mut [u8], dispatch: impl FnOnce(ControlRequest<'_>) -> ControlResult) -> ControlResult {
    let mut image = frame;
    let Some(json) = super::take_blob(&mut image) else { return ControlResult::InvalidRequest };
    if image.is_empty() && super::bounded_json(json) {
        if let Ok((request, used)) = serde_json_core::from_slice::<StopRequest>(json) {
            if used == json.len() {
                return ContainerId::from_token(request.stop)
                    .map_or(ControlResult::InvalidRequest, |id| dispatch(ControlRequest::Stop(id)));
            }
        }
    }
    let Some(request) = decode_launch(json) else {
        return ControlResult::InvalidRequest;
    };
    match request.source {
        LaunchSource::FreezeWhenReady(_) => ControlResult::Unsupported,
        LaunchSource::Run(digest) => {
            match super::import_image(digest, image) {
                Ok(verified) => {
                    // One tar header occupies at least one 512-byte block.
                    let mut records = [ImageRecord::default(); CONTROL_BYTES / 512];
                    let limits = toy_abi::image_handoff::ImageLimits {
                        memory_pages: request.budget.memory_pages.get(),
                        writable_pages: request.budget.writable_pages,
                        vcpus: request.budget.vcpus.get(),
                    };
                    match verified.handoff(limits, &mut records, scratch) {
                        Ok(bytes) => dispatch(ControlRequest::Run(bytes)),
                        Err(LayerError::InvalidRootfs | LayerError::StorageFull | LayerError::BudgetExceeded) => ControlResult::Unsupported,
                        Err(_) => ControlResult::InvalidImage,
                    }
                }
                Err(_) => ControlResult::InvalidImage,
            }
        }
        LaunchSource::Clone(_) if image.is_empty() => ControlResult::Unsupported,
        LaunchSource::Clone(_) => ControlResult::InvalidRequest,
    }
}
