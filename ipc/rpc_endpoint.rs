// SPDX-License-Identifier: GPL-2.0-only
#![forbid(unsafe_code)]
// Mailbox endpoint over a request/reply lane pair: send, receive, reply
// arming, cancellation and private-Ethernet frame receive.
use super::*;

#[derive(Debug, PartialEq, Eq)]
pub enum Received {
    Empty,
    Invalid,
    Message(usize),
}

pub struct Endpoint<'a> {
    pub outbound: Direction,
    pub own: &'a Page,
    pub peer: &'a Page,
}
impl<'a> Endpoint<'a> {
    /// The monitor publishes descriptor identity and lifecycle on the call page.
    /// Service EPTs grant read access only. Linux EPTs omit both socket pages.
    pub fn socket_control(&self) -> &'a Page {
        match self.outbound {
            Direction::SocketCall => self.own,
            Direction::SocketReturn => self.peer,
            _ => unreachable!("socket metadata requires a socket endpoint"),
        }
    }

    // Store before sampling publication. The sender publishes before checking
    // the flag, so one side observes the other even across physical sockets.
    pub fn arm_for_reply(&self) -> bool {
        reply_wait::arm(&self.own.waiting_for_reply, || self.unread())
    }
    pub fn peer_armed(&self) -> bool {
        reply_wait::needs_wake(&self.peer.waiting_for_reply)
    }
    fn incoming(&self) -> lane::Consumer<'_> {
        lane::Consumer { bytes: &self.peer.payload, head: &self.peer.published, cursor: &self.own.acknowledged }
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
        let tx = lane::Producer {
            bytes: &self.own.payload, head: &self.own.published, readers: [&self.peer.acknowledged],
        };
        let sent = tx.write_frame(bytes, &self.own.length, || self.own.interrupted.store(0, Relaxed));
        if !sent { core::hint::spin_loop(); }
        sent
    }
    pub fn receive(&self, dst: &mut [u8]) -> Received {
        let result = self.try_receive(dst);
        if result == Received::Empty {
            core::hint::spin_loop();
        }
        result
    }

    // A dispatcher checking several mailboxes yields once after the pass.
    pub fn try_receive(&self, dst: &mut [u8]) -> Received {
        self.receive_from(dst, self.outbound.reverse())
    }

    // Both endpoints of a private Ethernet pair publish raw transmit frames.
    // Physical NIC receive messages additionally carry the local MAC prefix.
    pub fn receive_ethernet_peer(&self, dst: &mut [u8]) -> Received {
        if !matches!(self.outbound, Direction::Tx) { return Received::Invalid; }
        self.receive_from(dst, Direction::Tx)
    }

    fn receive_from(&self, dst: &mut [u8], source: Direction) -> Received {
        match self.incoming().read_frame(dst, &self.peer.length, |len| source.permits(len)) {
            Ok(None) => Received::Empty,
            Ok(Some(n)) => Received::Message(n),
            Err(_) => Received::Invalid,
        }
    }
}
