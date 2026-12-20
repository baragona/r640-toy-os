// SPDX-License-Identifier: GPL-2.0-only
//! Single-producer deployment port. Process a private snapshot of each frame.
use core::sync::atomic::{AtomicU8, AtomicU32, Ordering::{Acquire, Release, Relaxed}};
use toy_abi::resource_manager_calls::{CONTROL_BYTES, CONTROL_HEADER};
use toy_ipc::byte_ring::RingReader;
use super::{image_index::ImageRecord, LayerError};
use super::launch_request::{LaunchSource, decode_launch};

#[repr(C)]
pub struct ControlPort {
    pub wake: AtomicU8,
    pub completed: AtomicU8,
    pub result: AtomicU8,
    reserved: u8,
    pub published: AtomicU32,
    pub acknowledged: AtomicU32,
    pub length: AtomicU32,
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
}

impl ControlPort {
    pub const EMPTY: Self = Self {
        wake: AtomicU8::new(0), completed: AtomicU8::new(0), result: AtomicU8::new(0),
        reserved: 0, published: AtomicU32::new(0), acknowledged: AtomicU32::new(0),
        length: AtomicU32::new(0), bytes: [const { AtomicU8::new(0) }; CONTROL_BYTES],
    };

    pub fn receive(&self, buffer: &mut [u8], stage: impl FnOnce(&[u8]) -> bool) {
        let wake = self.wake.load(Acquire);
        if wake == self.completed.load(Relaxed) { return; }
        let reader = RingReader {
            bytes: &self.bytes, published: &self.published, acknowledged: &self.acknowledged,
        };
        let result = match reader.read_frame(buffer, &self.length, |_| true) {
            Ok(Some(len)) => {
                let (frame, scratch) = buffer.split_at_mut(len);
                verify_request(frame, scratch, stage)
            }
            _ => ControlResult::InvalidRequest,
        };
        self.result.store(result as u8, Relaxed);
        self.completed.store(wake, Release);
    }
}

fn verify_request(frame: &[u8], scratch: &mut [u8], stage: impl FnOnce(&[u8]) -> bool) -> ControlResult {
    let mut image = frame;
    let Some(request) = super::take_blob(&mut image).and_then(decode_launch) else {
        return ControlResult::InvalidRequest;
    };
    match request.source {
        LaunchSource::Run(digest) | LaunchSource::FreezeWhenReady(digest) => {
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
                        Ok(bytes) if stage(bytes) => ControlResult::Verified,
                        Ok(_) => ControlResult::Unsupported,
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
