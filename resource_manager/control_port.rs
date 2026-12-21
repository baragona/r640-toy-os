// SPDX-License-Identifier: GPL-2.0-only
//! Single-producer deployment port. Process a private snapshot of each frame.
use core::sync::atomic::{AtomicU8, AtomicU32, Ordering::{Acquire, Release, Relaxed}};
use toy_abi::resource_manager_calls::{ContainerId, CONTROL_BYTES, CONTROL_HEADER, IMPORT_BYTES};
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
    Continue,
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

/// A producer can abandon a transfer. Only offset zero starts a new one.
/// All partially received bytes are private to the manager.
pub struct ControlUpload<'a> {
    storage: &'a mut [u8],
    received: usize,
    total: usize,
}

impl<'a> ControlUpload<'a> {
    pub fn new(storage: &'a mut [u8]) -> Self {
        Self { storage, received: 0, total: 0 }
    }

    fn reset(&mut self) {
        self.storage[..self.received].fill(0);
        self.received = 0;
        self.total = 0;
    }

    fn append(&mut self, frame: &[u8]) -> Option<()> {
        use zerocopy::{byteorder::little_endian::U64, FromBytes};
        // Only borrow the private snapshot, never the live peer page.
        let ([offset, total], bytes) = <[U64; 2]>::ref_from_prefix(frame).ok()?;
        let offset = usize::try_from(offset.get()).ok()?;
        let total = usize::try_from(total.get()).ok()?;
        if offset == 0 {
            self.reset();
            self.total = total;
        }
        let end = offset.checked_add(bytes.len())?;
        if bytes.is_empty() || offset != self.received || total != self.total
            || end > total || total > self.storage.len() {
            return None;
        }
        self.storage.get_mut(offset..end)?.copy_from_slice(bytes);
        self.received = end;
        Some(())
    }

    fn accept(&mut self, frame: &[u8], dispatch: impl FnOnce(ControlRequest<'_>) -> ControlResult) -> ControlResult {
        if self.append(frame).is_none() {
            self.reset();
            return ControlResult::InvalidRequest;
        }
        if self.received < self.total { return ControlResult::Continue; }
        let (message, scratch) = self.storage.split_at_mut(self.total);
        let result = verify_request(message, scratch, dispatch);
        self.storage.fill(0);
        self.received = 0;
        self.total = 0;
        result
    }
}

impl ControlPort {
    pub const EMPTY: Self = Self {
        wake: AtomicU8::new(0), completed: AtomicU8::new(0), result: AtomicU8::new(0),
        accepted: AtomicU8::new(0), token: AtomicU32::new(0), published: AtomicU32::new(0), acknowledged: AtomicU32::new(0),
        length: AtomicU32::new(0), bytes: [const { AtomicU8::new(0) }; CONTROL_BYTES],
    };

    pub fn receive(&self, upload: &mut ControlUpload<'_>, dispatch: impl FnOnce(ControlRequest<'_>) -> ControlResult) {
        let wake = self.wake.load(Acquire);
        if wake == self.completed.load(Relaxed) { return; }
        self.accepted.store(wake, Release);
        self.token.store(0, Relaxed);
        let reader = RingReader {
            bytes: &self.bytes, published: &self.published, acknowledged: &self.acknowledged,
        };
        let mut frame = [0; CONTROL_BYTES];
        let len = reader.read_frame(&mut frame, &self.length, |_| true)
            .ok().flatten().unwrap_or(0);
        let result = upload.accept(&frame[..len], dispatch);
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
                    let mut records = [ImageRecord::default(); IMPORT_BYTES / 512];
                    let limits = toy_abi::image_handoff::ImageLimits {
                        memory_pages: request.budget.memory_pages.get(),
                        writable_pages: request.budget.writable_pages,
                        writable_files: request.budget.writable_files.unwrap_or(u64::try_from(toy_abi::guest_layout::RUNTIME_TMPFS_FILES).expect("file count fits the launch ABI")),
                        vcpus: request.budget.vcpus.get(),
                        listen_port: request.network.as_ref().and_then(|link| link.listen_port),
                        ipv4: request.network.map_or([0; 4], |link| link.ipv4),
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
