#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-2.0-only
// TCP: a small TCP implementation for the service's listener and outbound connections, including the request handler.
use crate::shared_memory_mappings::{
    guest_memory_layout::{TOKEN_BYTES, REQUEST_LIMIT_BYTES},
    SharedMappings,
};
use crate::ethernet_ipv4_udp::{checksum, local_ipv4};

const IP: usize = 14;
const TCP: usize = IP + 20;
const DATA: usize = TCP + 20;

const FIN: u8 = 1;
const SYN: u8 = 2;
const RST: u8 = 4;
const PSH: u8 = 8;
const ACK: u8 = 16;

fn word(p: &[u8], i: usize) -> u16 {
    u16::from_be_bytes([p[i], p[i + 1]])
}
fn seq(p: &[u8], i: usize) -> u32 {
    u32::from_be_bytes(p[i..i + 4].try_into().unwrap())
}
fn tcp_sum(src: &[u8], dst: &[u8], segment: &[u8]) -> u16 {
    let mut pseudo = [0; 12];
    pseudo[..4].copy_from_slice(src);
    pseudo[4..8].copy_from_slice(dst);
    pseudo[9] = 6;
    pseudo[10..].copy_from_slice(&(segment.len() as u16).to_be_bytes());
    let sum = u32::from(!checksum(&pseudo)) + u32::from(!checksum(segment));
    !((sum as u16).wrapping_add((sum >> 16) as u16))
}
#[derive(PartialEq, Eq, Clone, Copy)]
enum TcpState {
    Idle,
    Resolving,
    Connecting,
    Handshake,
    Reading,
    Dispatch,
    Waiting,
    Closing,
}

#[derive(Clone, Copy, PartialEq)]
enum TcpConsumer {
    RequestHandler,
    SocketListener,
    OutboundSocket,
}
pub(crate) struct TcpServer {
    consumer: TcpConsumer,
    phase: TcpState,
    local_port: u16,
    eof: bool,
    local_mac: [u8; 6],
    peer_mac: [u8; 6],
    peer_ip: [u8; 4],
    port: u16,
    token: u64,
    initial_rx: u32,
    rx: u32,
    tx: u32,
    message: [u8; TOKEN_BYTES + REQUEST_LIMIT_BYTES],
    used: usize,
    unacked: [u8; REQUEST_LIMIT_BYTES],
    in_flight: usize,
    peer_window: usize,
    retry_at: u64,
    unanswered_retries: u8,
}
impl TcpServer {
    pub(crate) fn request_handler(port: u16) -> Self {
        Self { consumer: TcpConsumer::RequestHandler, ..Self::new(port) }
    }

    pub(crate) fn new(local_port: u16) -> Self {
        Self {
            consumer: TcpConsumer::SocketListener,
            phase: TcpState::Idle,
            local_port,
            eof: false,
            local_mac: [0; 6],
            peer_mac: [0; 6],
            peer_ip: [0; 4],
            port: 0,
            token: 0,
            initial_rx: 0,
            rx: 0,
            tx: 0,
            message: [0; TOKEN_BYTES + REQUEST_LIMIT_BYTES],
            used: 0,
            unacked: [0; REQUEST_LIMIT_BYTES],
            in_flight: 0,
            peer_window: 0,
            retry_at: 0,
            unanswered_retries: 0,
        }
    }
    pub(crate) fn local_address(ip: [u8; 4]) -> bool {
        ip == [0; 4] || ip[0] == 127 || ip == local_ipv4()
    }
    pub(crate) fn dial(&mut self, ip: [u8; 4], port: u16, entropy: u64) {
        *self = Self::new(49152 | ((entropy >> 32) as u16 & 0x3fff));
        self.consumer = TcpConsumer::OutboundSocket;
        self.token = 1;
        self.peer_ip = if Self::local_address(ip) { local_ipv4() } else { ip };
        self.port = port;
        self.tx = entropy as u32;
        self.phase = if self.peer_ip == local_ipv4() { TcpState::Connecting } else { TcpState::Resolving };
    }
    pub(crate) fn local_dial(&self) -> bool { self.peer_ip == local_ipv4() }
    fn next_hop(&self) -> [u8; 4] {
        crate::ipv4_route_config::next_hop(self.peer_ip, crate::ethernet_ipv4_udp::GATEWAY, 24)
    }
    pub(crate) fn dial_packet(&mut self, mac: [u8; 6], now: u64, out: &mut [u8]) -> Option<usize> {
        if now < self.retry_at {
            return None;
        }
        if self.local_dial() {
            self.local_mac = mac;
            self.peer_mac = mac;
        }
        let n = match self.phase {
            TcpState::Resolving => crate::ipv4_route_config::who_has(out, mac, self.next_hop()),
            TcpState::Connecting => self.emit(out, self.tx.wrapping_sub(1), SYN, &[]),
            TcpState::Idle | TcpState::Handshake | TcpState::Reading
                | TcpState::Dispatch | TcpState::Waiting | TcpState::Closing => None,
        }?;
        self.local_mac = mac;
        self.retry_at = now.saturating_add(500);
        Some(n)
    }
    fn emit(&self, out: &mut [u8], sequence: u32, flags: u8, body: &[u8]) -> Option<usize> {
        let n = DATA + body.len();
        let p = out.get_mut(..n)?;
        p[..DATA].fill(0);
        p[..6].copy_from_slice(&self.peer_mac);
        p[6..12].copy_from_slice(&self.local_mac);
        p[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        p[IP] = 0x45;
        p[IP + 2..IP + 4].copy_from_slice(&((n - IP) as u16).to_be_bytes());
        p[IP + 8] = 64;
        p[IP + 9] = 6;
        p[IP + 12..IP + 16].copy_from_slice(&local_ipv4());
        p[IP + 16..TCP].copy_from_slice(&self.peer_ip);
        let sum = checksum(&p[IP..TCP]);
        p[IP + 10..IP + 12].copy_from_slice(&sum.to_be_bytes());
        let t = &mut p[TCP..];
        t[..2].copy_from_slice(&self.local_port.to_be_bytes());
        t[2..4].copy_from_slice(&self.port.to_be_bytes());
        t[4..8].copy_from_slice(&sequence.to_be_bytes());
        t[8..12].copy_from_slice(&self.rx.to_be_bytes());
        t[12] = 5 << 4;
        t[13] = flags;
        let window = if self.phase == TcpState::Reading && self.consumer != TcpConsumer::RequestHandler {
            REQUEST_LIMIT_BYTES - self.used
        } else {
            REQUEST_LIMIT_BYTES
        };
        t[14..16].copy_from_slice(&(window as u16).to_be_bytes());
        t[20..].copy_from_slice(body);
        let sum = tcp_sum(&local_ipv4(), &self.peer_ip, t);
        t[16..18].copy_from_slice(&sum.to_be_bytes());
        Some(n)
    }
    fn response(&self, out: &mut [u8]) -> Option<usize> {
        self.emit(
            out,
            self.tx,
            ACK | PSH | FIN,
            &self.message[TOKEN_BYTES..TOKEN_BYTES + self.used],
        )
    }
    pub(crate) fn receive(&mut self, p: &[u8], mac: &[u8; 6], out: &mut [u8]) -> Option<usize> {
        if self.phase == TcpState::Resolving {
            self.peer_mac = crate::ipv4_route_config::resolved(p, *mac, self.next_hop())?;
            self.phase = TcpState::Connecting;
            self.retry_at = 0;
            return self.dial_packet(*mac, 0, out);
        }
        if p.len() < DATA
            || p[..6] != *mac
            || word(p, 12) != 0x0800
            || p[IP] != 0x45
            || p[IP + 9] != 6
            || p[IP + 16..TCP] != local_ipv4()
            || word(p, IP + 6) & 0x3fff != 0
            || checksum(&p[IP..TCP]) != 0
        {
            return None;
        }
        let t = p.get(TCP..IP + usize::from(word(p, IP + 2)))?;
        if t.len() < 20 || word(t, 2) != self.local_port {
            return None;
        }
        let hdr = usize::from(t[12] >> 4) * 4;
        if hdr < 20 || tcp_sum(&p[IP + 12..IP + 16], &local_ipv4(), t) != 0 {
            return None;
        }
        let bytes = t.get(hdr..)?;
        let src = word(t, 0);
        let sequence = seq(t, 4);
        let ack = seq(t, 8);
        let flags = t[13];
        let peer = self.port == src && self.peer_ip == p[IP + 12..IP + 16];
        if self.phase == TcpState::Connecting {
            if !peer || ack != self.tx || flags & ACK == 0 {
                return None;
            }
            if flags & RST != 0 {
                self.phase = TcpState::Idle;
                return Some(0);
            }
            if flags & SYN == 0 {
                return None;
            }
            self.rx = sequence.wrapping_add(1);
            self.peer_window = word(t, 14) as usize;
            self.phase = TcpState::Reading;
            return self.emit(out, self.tx, ACK, &[]);
        }
        if flags & (SYN | ACK | RST | FIN) == SYN && self.consumer != TcpConsumer::OutboundSocket {
            if !(self.phase == TcpState::Handshake && peer && sequence == self.initial_rx) {
                self.token = self.token.wrapping_add(1);
                self.tx = (self.token as u32)
                    .wrapping_mul(65537)
                    .wrapping_add(sequence.rotate_left(13));
                self.phase = TcpState::Handshake;
                self.initial_rx = sequence;
                self.rx = sequence.wrapping_add(1);
                self.used = 0;
                self.in_flight = 0;
                self.retry_at = 0;
                self.eof = false;
                self.message[..TOKEN_BYTES].copy_from_slice(&self.token.to_le_bytes());
                self.local_mac = *mac;
                self.peer_mac.copy_from_slice(&p[6..12]);
                self.peer_ip.copy_from_slice(&p[IP + 12..IP + 16]);
                self.port = src;
            }
            return self.emit(out, self.tx.wrapping_sub(1), SYN | ACK, &[]);
        }
        if !peer || self.phase == TcpState::Idle {
            return Some(0);
        }
        if flags & RST != 0 {
            if sequence == self.rx {
                self.phase = TcpState::Idle;
            }
            return Some(0);
        }
        if flags & ACK == 0 || flags & SYN != 0 {
            return Some(0);
        }
        if self.phase == TcpState::Closing {
            let end = self.tx.wrapping_add(self.used as u32 + 1);
            if ack == end {
                if flags & FIN != 0 {
                    self.eof = true;
                    if sequence == self.rx {
                        self.rx = self.rx.wrapping_add(1);
                    }
                    return self.emit(out, end, ACK, &[]);
                }
                return Some(0);
            }
            if !bytes.is_empty() || flags & FIN != 0 {
                return self.response(out);
            }
            return Some(0);
        }
        if self.consumer != TcpConsumer::RequestHandler && self.in_flight != 0 {
            let consumed = ack.wrapping_sub(self.tx) as usize;
            if consumed <= self.in_flight {
                self.unacked.copy_within(consumed..self.in_flight, 0);
                self.in_flight -= consumed;
                self.tx = ack;
            }
        }
        if ack != self.tx {
            return Some(0);
        }
        if matches!(self.phase, TcpState::Dispatch | TcpState::Waiting) {
            return Some(0);
        }
        if sequence != self.rx {
            return self.emit(out, self.tx, ACK, &[]);
        }
        self.unanswered_retries = 0;
        self.peer_window = word(t, 14) as usize;
        if self.phase == TcpState::Handshake {
            self.phase = TcpState::Reading;
        }
        if self.phase != TcpState::Reading {
            return Some(0);
        }
        if bytes.is_empty() && flags & FIN == 0 {
            return Some(0);
        }
        if self.used + bytes.len() > REQUEST_LIMIT_BYTES {
            if self.consumer != TcpConsumer::RequestHandler {
                return self.emit(out, self.tx.wrapping_add(self.in_flight as u32), ACK, &[]);
            }
            self.phase = TcpState::Idle;
            return self.emit(out, self.tx, RST | ACK, &[]);
        }
        let start = TOKEN_BYTES + self.used;
        self.message[start..start + bytes.len()].copy_from_slice(bytes);
        self.used += bytes.len();
        self.rx = self
            .rx
            .wrapping_add(bytes.len() as u32 + u32::from(flags & FIN != 0));
        if self.consumer != TcpConsumer::RequestHandler {
            self.eof |= flags & FIN != 0;
            return self.emit(out, self.tx, ACK, &[]);
        }
        if self.message[TOKEN_BYTES..TOKEN_BYTES + self.used]
            .windows(4)
            .any(|s| s == b"\r\n\r\n")
        {
            self.phase = TcpState::Dispatch;
            // The response also acknowledges the final request bytes. A lost
            // response causes the client to retransmit, which replays it.
            return Some(0);
        }
        if flags & FIN != 0 {
            self.phase = TcpState::Idle;
            return self.emit(out, self.tx, RST | ACK, &[]);
        }
        self.emit(out, self.tx, ACK, &[])
    }
    pub(crate) fn matches_peer(&self, frame: &[u8]) -> bool {
        frame.len() >= DATA
            && self.phase != TcpState::Idle
            && self.peer_ip == frame[IP + 12..IP + 16]
            && self.port == word(frame, TCP)
    }
    pub(crate) fn is_idle(&self) -> bool { self.phase == TcpState::Idle }

    pub(crate) fn reusable(&self) -> bool {
        matches!(self.phase, TcpState::Idle | TcpState::Closing)
    }
    pub(crate) fn address(&self, peer: bool) -> [u8; 16] {
        let (ip, port) = if peer {
            (self.peer_ip, self.port)
        } else {
            (local_ipv4(), self.local_port)
        };
        let mut addr = [0; 16];
        addr[..2].copy_from_slice(&2u16.to_ne_bytes());
        addr[2..4].copy_from_slice(&port.to_be_bytes());
        addr[4..8].copy_from_slice(&ip);
        addr
    }
    pub(crate) fn connection_token(&self) -> Option<u64> {
        (self.phase == TcpState::Reading).then_some(self.token)
    }
    pub(crate) fn closing(&self) -> bool {
        self.phase == TcpState::Closing
    }
    pub(crate) fn readable(&self) -> bool {
        (self.phase == TcpState::Reading && self.used != 0) || self.eof || self.phase == TcpState::Idle
    }
    pub(crate) fn readiness(&self) -> u32 {
        if self.phase == TcpState::Idle {
            return 1 | 8 | 16; // EOF, POLLERR and POLLHUP also wake writers after reset.
        }
        u32::from(self.readable()) | (u32::from(self.writable() != 0) * 4)
    }
    pub(crate) fn stream_peek(&self, out: &mut [u8]) -> Option<usize> {
        if self.used == 0 && !self.eof && !out.is_empty() {
            return None;
        }
        let n = out.len().min(self.used);
        out[..n].copy_from_slice(&self.message[TOKEN_BYTES..TOKEN_BYTES + n]);
        Some(n)
    }
    pub(crate) fn stream_read(&mut self, out: &mut [u8]) -> Option<usize> {
        let n = self.stream_peek(out)?;
        self.message
            .copy_within(TOKEN_BYTES + n..TOKEN_BYTES + self.used, TOKEN_BYTES);
        self.used -= n;
        Some(n)
    }
    pub(crate) fn window_update(&self, out: &mut [u8]) -> Option<usize> {
        self.emit(out, self.tx.wrapping_add(self.in_flight as u32), ACK, &[])
    }
    pub(crate) fn connecting(&self) -> bool {
        matches!(self.phase, TcpState::Resolving | TcpState::Connecting)
    }
    pub(crate) fn writable(&self) -> usize {
        if self.phase != TcpState::Reading { return 0; }
        REQUEST_LIMIT_BYTES.min(self.peer_window).saturating_sub(self.in_flight)
    }
    pub(crate) fn stream_write(&mut self, body: &[u8], now: u64, out: &mut [u8]) -> Option<usize> {
        let end = self.in_flight.checked_add(body.len())?;
        let packet = self.emit(
            out,
            self.tx.wrapping_add(self.in_flight as u32),
            PSH | ACK,
            body,
        )?;
        self.unacked
            .get_mut(self.in_flight..end)?
            .copy_from_slice(body);
        self.in_flight = end;
        self.retry_at = now.saturating_add(250);
        Some(packet)
    }
    pub(crate) fn retransmit(&mut self, clock: impl FnOnce() -> u64, out: &mut [u8]) -> Option<usize> {
        if self.phase != TcpState::Reading || (self.in_flight == 0 && self.peer_window != 0) {
            return None;
        }
        let now = clock();
        if now < self.retry_at { return None; }
        // At a 250 ms retry interval, give a silent peer 30 seconds. Replies
        // that continue to advertise a closed window keep the connection alive.
        if self.unanswered_retries == 120 {
            self.phase = TcpState::Idle;
            return Some(0);
        }
        self.unanswered_retries += 1;
        self.retry_at = now.saturating_add(250);
        if self.in_flight == 0 {
            // Recover a lost window update. An out-of-window sequence prompts
            // the receiver to acknowledge its current receive window.
            return self.emit(out, self.tx.wrapping_sub(1), ACK, &[]);
        }
        self.emit(out, self.tx, PSH | ACK, &self.unacked[..self.in_flight])
    }
    pub(crate) fn stream_close(&mut self, out: &mut [u8]) -> Option<usize> {
        let body = &self.unacked[..self.in_flight];
        self.message
            .get_mut(TOKEN_BYTES..TOKEN_BYTES + body.len())?
            .copy_from_slice(body);
        self.used = body.len();
        self.phase = TcpState::Closing;
        self.response(out)
    }
    pub(crate) fn poll(&mut self, request_handler: &mut SharedMappings, out: &mut [u8]) -> Option<usize> {
        if self.phase == TcpState::Dispatch && request_handler.send(&self.message[..TOKEN_BYTES + self.used]) {
            self.phase = TcpState::Waiting;
        }
        let (token, body) = request_handler.receive()?.split_first_chunk::<TOKEN_BYTES>()?;
        if self.phase != TcpState::Waiting || *token != self.token.to_le_bytes() || body.len() > 512 {
            return None;
        }
        self.message[TOKEN_BYTES..TOKEN_BYTES + body.len()].copy_from_slice(body);
        self.used = body.len();
        self.phase = TcpState::Closing;
        self.response(out)
    }
}

#[test]
fn only_pending_tcp_retries_read_the_clock() {
    let mut tcp = TcpServer::new(80);
    let mut out = [0; DATA + 1];
    assert_eq!(tcp.retransmit(|| panic!("idle"), &mut out), None);
    tcp.phase = TcpState::Reading;
    tcp.peer_window = 1;
    assert_eq!(tcp.retransmit(|| panic!("nothing in flight"), &mut out), None);

    assert_eq!(tcp.stream_write(b"x", 10, &mut out), Some(DATA + 1));
    assert_eq!(tcp.retransmit(|| 259, &mut out), None);
    assert_eq!(tcp.retransmit(|| 260, &mut out), Some(DATA + 1));
    assert_eq!(out[DATA], b'x');

    tcp.in_flight = 0;
    tcp.peer_window = 0;
    assert_eq!(tcp.retransmit(|| 509, &mut out), None);
    assert_eq!(tcp.retransmit(|| 510, &mut out), Some(DATA));
}

#[test]
fn tcp_receive_window_depends_on_consumer_not_port() {
    for port in [80, 8080, 55000] {
        for (mut connection, remaining) in [
            (TcpServer::new(port), REQUEST_LIMIT_BYTES - 17),
            (TcpServer::request_handler(port), REQUEST_LIMIT_BYTES),
        ] {
            connection.phase = TcpState::Reading;
            connection.used = 17;
            let mut out = [0; DATA];
            assert_eq!(connection.emit(&mut out, 1, ACK, &[]), Some(DATA));
            assert_eq!(usize::from(word(&out, TCP + 14)), remaining);
        }
    }
}
