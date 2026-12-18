// SPDX-License-Identifier: GPL-2.0-only
use super::*;

impl SocketService<'_> {
    pub(super) fn tcp_operation(
        &mut self,
        request: &DescriptorRequest,
        effects: &mut ReplyEffects,
        out: &mut [u8],
        now: &mut impl FnMut() -> u64,
    ) -> Option<CallOutcome> {
        let DescriptorRequest { nr, fd, b, c, process, body, .. } = *request;
        let StreamTarget { listener_fd, index, outbound, .. } = request.stream;
        let result = match nr {
            GETSOCKNAME | GETPEERNAME => {
                effects.copied = SOCKADDR_BYTES;
                self.reply[8..8 + effects.copied]
                    .copy_from_slice(&self.streams[index].tcp.address(nr == GETPEERNAME));
                0
            }
            SHUTDOWN if b != 1 => -22,
            SHUTDOWN => {
                let s = &mut self.streams[index];
                if s.tcp.closing() {
                    0
                } else if s.client != s.tcp.stream_id() {
                    -107
                } else {
                    effects.frame = s.tcp.stream_close(out);
                    0
                }
            }
            READ if self.streams[index].tcp.closing() => {
                if self.streams[index].tcp.readable() {
                    0
                } else {
                    return Some(CallOutcome::would_block(
                        self.streams[index].nonblocking || b & MSG_DONTWAIT != 0,
                    ));
                }
            }
            CLOSE => {
                self.descriptors[process].streams[index] = None;
                if fd == listener_fd {
                    Self::release_listener(&mut self.descriptors, &mut self.listener, process);
                }
                if self.descriptors.iter().all(|d| !d.owns(index)) {
                    self.events.forget(fd);
                    effects.frame = self.streams[index].release(out, outbound);
                }
                0
            }
            READ | WRITE if outbound && self.streams[index].tcp.connecting() => -11,
            READ | WRITE if self.streams[index].client != self.streams[index].tcp.stream_id() => {
                -104
            }
            READ if c == 0 => 0,
            READ => {
                let max = (c as usize).min(LIMIT);
                let s = &mut self.streams[index];
                let destination = &mut self.reply[8..8 + max];
                let peek = b & MSG_PEEK != 0;
                let received = if peek {
                    s.tcp.stream_peek(destination)
                } else {
                    s.tcp.stream_read(destination)
                };
                let Some(n) = received else {
                    return Some(CallOutcome::would_block(
                        self.streams[index].nonblocking || b & MSG_DONTWAIT != 0,
                    ));
                };
                if n != 0 && !peek {
                    effects.frame = self.streams[index].tcp.window_update(out);
                }
                if !self.streams[index].tcp.readable() {
                    self.events.drained(fd, 1);
                }
                effects.copied = n;
                effects.copied as i64
            }
            WRITE if body.len() as u64 != c => -22,
            WRITE => {
                let s = &mut self.streams[index];
                let n = body.len().min(s.tcp.writable());
                if n == 0 && !body.is_empty() {
                    let nonblocking = s.nonblocking || b == MSG_DONTWAIT;
                    return Some(CallOutcome::would_block(nonblocking));
                }
                if n != 0 {
                    effects.frame = s.tcp.stream_write(&body[..n], now(), out);
                    if s.tcp.writable() == 0 {
                        self.events.drained(fd, 4);
                    }
                }
                n as i64
            }
            _ => -38,
        };
        Some(CallOutcome::Complete(result))
    }

    pub(super) fn stream_operation(
        &mut self,
        request: &DescriptorRequest,
        effects: &mut ReplyEffects,
        out: &mut [u8],
        now: &mut impl FnMut() -> u64,
    ) -> Option<CallOutcome> {
        let DescriptorRequest { nr, fd, b, c, process, body, .. } = *request;
        let StreamTarget { listener_fd, owns_listener, index, outbound, extra, state, .. } =
            request.stream;
        let grant = match state {
            LocalConnectionState::Connected(g) => Some(g),
            _ => None,
        };
        let native = grant.is_some();
        let result = match nr {
            GETSOCKNAME | GETPEERNAME if native => {
                effects.copied = SOCKADDR_BYTES;
                self.reply[8..8 + effects.copied]
                    .copy_from_slice(&grant?.address(outbound || extra, nr == GETPEERNAME)?);
                0
            }
            GETSOCKNAME if fd == listener_fd && self.listener != ListenerState::Closed => {
                effects.copied = SOCKADDR_BYTES;
                self.reply[8..8 + effects.copied]
                    .copy_from_slice(&self.streams[0].tcp.address(false));
                self.reply[12..16].copy_from_slice(&self.bound_address);
                0
            }
            READ | WRITE if matches!(state, LocalConnectionState::Connecting(_)) => -11,
            READ | WRITE if matches!(state, LocalConnectionState::Refused) => -111,
            READ | WRITE if native && (nr == READ || c == body.len() as u64) => {
                use crate::shared_memory_mappings::guest_memory_layout::local_stream::StreamError;
                let stream = grant?.stream();
                let socket = &mut self.streams[index];
                let result = if nr == READ {
                    let max = (c as usize).min(LIMIT);
                    socket.incoming.read(&stream, &mut self.reply[8..8 + max], b & MSG_PEEK != 0)
                } else {
                    stream.write_with_credit(body).map(|write| {
                        if write.exhausted_credit { self.events.drained(fd, 4); }
                        write.bytes
                    })
                };
                match result {
                    Ok(n) => {
                        if nr == READ {
                            effects.copied = n;
                            if socket.incoming.readiness(&stream) & 1 == 0 {
                                self.events.drained(fd, 1);
                            }
                        }
                        n as i64
                    }
                    Err(StreamError::WouldBlock) => {
                        self.events.drained(fd, if nr == READ { 1 } else { 4 });
                        let nonblocking = socket.nonblocking || b & MSG_DONTWAIT != 0;
                        return Some(CallOutcome::would_block(nonblocking));
                    }
                    Err(StreamError::BrokenPipe) => -32,
                    Err(StreamError::InvalidCursor) => -5,
                }
            }
            SHUTDOWN if native && b <= 2 => {
                if b != 1 {
                    self.streams[index].incoming.clear();
                    grant?.stream().shutdown_read();
                }
                if b != 0 {
                    grant?.stream().shutdown_write();
                }
                0
            }
            CLOSE if fd == listener_fd && !outbound && owns_listener => {
                Self::release_listener(&mut self.descriptors, &mut self.listener, process);
                0
            }
            GETPEERNAME | GETSOCKNAME | CLOSE | READ | WRITE | SHUTDOWN
                if !self.descriptors[process].owns(index)
                    || self.streams[index].client.is_none() =>
            {
                -9
            }
            _ => return self.tcp_operation(request, effects, out, now),
        };
        Some(CallOutcome::Complete(result))
    }
}
