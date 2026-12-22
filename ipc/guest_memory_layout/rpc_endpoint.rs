// SPDX-License-Identifier: GPL-2.0-only
#![forbid(unsafe_code)]
// RPC endpoint over a request/reply byte ring pair: send, receive, reply
// arming, cancellation and private-Ethernet frame receive.
use super::*;

#[derive(Debug, PartialEq, Eq)]
pub enum ReceiveResult {
    Empty,
    Invalid,
    Message(usize),
}

pub struct RpcEndpoint<'a> {
    pub outbound: RpcDirection,
    pub own: &'a RpcPage,
    pub peer: &'a RpcPage,
}
impl<'a> RpcEndpoint<'a> {
    /// The monitor publishes descriptor identity and lifecycle on the call page.
    /// Service EPTs grant read access only. Linux EPTs omit both socket pages.
    pub fn socket_control(&self) -> &'a RpcPage {
        match self.outbound {
            RpcDirection::SocketCall => self.own,
            RpcDirection::SocketReturn => self.peer,
            RpcDirection::Rx | RpcDirection::Tx | RpcDirection::Request
                | RpcDirection::Response | RpcDirection::AuxiliaryRequest
                | RpcDirection::AuxiliaryResponse => unreachable!("socket metadata requires a socket endpoint"),
        }
    }

    // Store before sampling publication. The sender publishes before checking
    // the flag, so one side observes the other even across physical sockets.
    pub fn arm_for_reply(&self) -> bool {
        reply_wait::arm(&self.own.waiting_for_reply, || self.unread())
    }
    /// The caller has parked the queue claim. A continuously scanning
    /// scheduler observes the position directly, even after this recheck.
    pub fn park_for_reply(&self, polled: bool) -> bool {
        if !polled { return self.arm_for_reply(); }
        self.own.waiting_for_reply.store(0, core::sync::atomic::Ordering::Release);
        !self.unread()
    }
    pub fn peer_armed(&self) -> bool {
        reply_wait::needs_wake(&self.peer.waiting_for_reply)
    }
    fn incoming(&self) -> byte_ring::RingReader<'_> {
        byte_ring::RingReader { bytes: &self.peer.payload, published: &self.peer.published, acknowledged: &self.own.acknowledged }
    }
    pub fn unread(&self) -> bool { self.incoming().frame_pending() }

    // Admission hint only. send() validates credit again at publication.
    pub fn has_send_credit(&self) -> bool {
        self.own.published.load(Relaxed) == self.peer.acknowledged.load(Acquire)
    }

    pub fn interrupt_read(&self) {
        self.own.interrupted.store((1u64 << 32) | u64::from(self.own.published.load(Acquire)), Release);
    }
    pub fn cancel_call(&self) {
        self.own.interrupted.store((2u64 << 32) | u64::from(self.own.published.load(Acquire)), Release);
    }
    pub fn call_cancelled(&self) -> bool {
        self.peer.interrupted.load(Acquire) == (2u64 << 32) | u64::from(self.own.acknowledged.load(Relaxed))
    }
    pub fn read_interrupted(&self) -> bool {
        self.peer.interrupted.load(Acquire) == (1u64 << 32) | u64::from(self.own.acknowledged.load(Relaxed))
    }
    pub fn send(&self, bytes: &[u8]) -> bool {
        if !self.outbound.permits(bytes.len()) {
            return false;
        }
        let tx = byte_ring::RingWriter {
            bytes: &self.own.payload, published: &self.own.published, readers: [&self.peer.acknowledged],
        };
        let sent = tx.write_frame(bytes, &self.own.length, || self.own.interrupted.store(0, Relaxed));
        if !sent { core::hint::spin_loop(); }
        sent
    }
    pub fn receive(&self, dst: &mut [u8]) -> ReceiveResult {
        let result = self.try_receive(dst);
        if result == ReceiveResult::Empty {
            core::hint::spin_loop();
        }
        result
    }

    // A dispatcher checking several endpoint bank yields once after the pass.
    pub fn try_receive(&self, dst: &mut [u8]) -> ReceiveResult {
        self.receive_from(dst, self.outbound.reverse())
    }

    /// Acknowledge only after the caller has pinned or rejected the payload.
    pub fn consume_reply<T>(&self, dst: &mut [u8], consume: impl FnOnce(&[u8]) -> T)
        -> Result<Option<T>, byte_ring::InvalidRingPosition>
    {
        let source = self.outbound.reverse();
        self.incoming().consume_frame(dst, &self.peer.length, |len| source.permits(len), consume)
    }

    // Both endpoints of a private Ethernet pair publish raw transmit frames.
    // Physical NIC receive messages additionally carry the local MAC prefix.
    pub fn receive_ethernet_peer(&self, dst: &mut [u8]) -> ReceiveResult {
        if !matches!(self.outbound, RpcDirection::Tx) { return ReceiveResult::Invalid; }
        self.receive_from(dst, RpcDirection::Tx)
    }

    fn receive_from(&self, dst: &mut [u8], source: RpcDirection) -> ReceiveResult {
        match self.incoming().read_frame(dst, &self.peer.length, |len| source.permits(len)) {
            Ok(None) => ReceiveResult::Empty,
            Ok(Some(n)) => ReceiveResult::Message(n),
            Err(_) => ReceiveResult::Invalid,
        }
    }
}
