// SPDX-License-Identifier: GPL-2.0-only
use super::*;

impl SocketService<'_> {
    pub(super) fn select_descriptors(
        &mut self,
        request: &DescriptorRequest,
        effects: &mut ReplyEffects,
    ) -> Option<CallOutcome> {
        let DescriptorRequest { nr, fd, b, c, process, body, .. } = *request;
        let StreamTarget { listener_fd, owns_listener, .. } = request.stream;
        let result = match nr {
            SELECT if body.len() % 16 != 0 || body.len() > 2 * (FD_SET_BYTES - 8) => -22,
            SELECT => {
                let accept_ready = self.events.loopback_pending() || self.pending_accept().is_some();
                let tail = body.len() / 2;
                let width = (8 + tail).max(SELECT_MIN_BYTES);
                let mut requested: SelectSets = [[0; FD_SET_BYTES]; 2];
                for (index, low) in [fd, b].into_iter().enumerate() {
                    requested[index][..8].copy_from_slice(&low.to_le_bytes());
                    requested[index][8..8 + tail].copy_from_slice(&body[index * tail..][..tail]);
                }
                let mut invalid = false;
                let mut n = 0;
                self.reply[8..8 + 2 * width].fill(0);
                'sets: for byte in 0..width {
                    let read = requested[0][byte];
                    let write = requested[1][byte];
                    let mut watched = read | write;
                    while watched != 0 {
                        let shift = watched.trailing_zeros();
                        let i = (byte * 8) as u64 + u64::from(shift);
                        let bit = 1u8 << shift;
                        watched &= !bit;
                        let state = if let Some(state) =
                            self.files.fifo_readiness(i).or_else(|| self.events.readiness(i))
                        {
                            state
                        } else if !LAUNCH.auxiliary.has_stream_writer() && matches!(i, 1 | 2) {
                            4 // Console output is always writable.
                        } else if HAS_INPUT && i == 0 {
                            1
                        } else if i == listener_fd
                            && owns_listener
                            && matches!(
                                self.listener,
                                ListenerState::Created | ListenerState::Bound
                            )
                        {
                            // A full loopback backlog leaves the socket open for a retry.
                            0
                        } else if i == listener_fd
                            && owns_listener
                            && self.listener == ListenerState::Listening
                        {
                            u32::from(accept_ready)
                        } else if i == listener_fd
                            && owns_listener
                            && self.listener == ListenerState::Dialing
                        {
                            self.streams[DIAL_STREAM_INDEX].readiness()
                        } else if let Some(stream) =
                            self.descriptors[process].stream(&self.streams, i)
                        {
                            stream.readiness()
                        } else if LAUNCH.auxiliary.has_stream_writer() && i <= 1 {
                            let tcp = &self.streams[0].tcp;
                            u32::from(tcp.readable()) | (u32::from(tcp.writable() != 0) * 4)
                        } else if self.has_stream_bridge && i == STREAM_BRIDGE_FD {
                            self.stream_bridge.ready()
                        } else {
                            invalid = true;
                            break 'sets;
                        };
                        if state & (1 | 8 | 16) != 0 && read & bit != 0 {
                            self.reply[8 + byte] |= bit;
                            n += 1;
                        }
                        if state & 4 != 0 && write & bit != 0 {
                            self.reply[8 + width + byte] |= bit;
                            n += 1;
                        }
                    }
                }
                if invalid {
                    -9
                } else {
                    if n == 0 && !self.deadline_reached(c) {
                        return Some(CallOutcome::Park);
                    }
                    effects.copied = 2 * width;
                    n
                }
            }
            _ => -38,
        };
        Some(CallOutcome::Complete(result))
    }

    pub(super) fn poll_descriptors(
        &mut self,
        request: &DescriptorRequest,
        effects: &mut ReplyEffects,
    ) -> Option<CallOutcome> {
        let DescriptorRequest { nr, c, process, body, packages, .. } = *request;
        let StreamTarget { listener_fd, owns_listener, .. } = request.stream;
        let result = match nr {
            POLL if body.len() % POLLFD_BYTES != 0 => -22,
            POLL => {
                let accept_ready = self.events.loopback_pending() || self.pending_accept().is_some();
                let count = body.len() / POLLFD_BYTES;
                let mut hits = 0;
                for (i, entry) in body.as_chunks::<POLLFD_BYTES>().0.iter().enumerate() {
                    let spec = u64::from_le_bytes(*entry);
                    let target = spec as i32;
                    let requested = (spec >> 32) as u16;
                    let state = if target < 0 {
                        0
                    } else if let Some(state) = self
                        .files
                        .fifo_readiness(target as u64)
                        .or_else(|| self.events.readiness(target as u64))
                    {
                        state
                    } else if self.files.status_flags(target as u64).is_some()
                        || packages.lookup(target as u64).is_some()
                    {
                        1 | 4 // Regular file I/O can proceed immediately, including reads at EOF.
                    } else if target as u64 == listener_fd
                        && owns_listener
                        && self.listener == ListenerState::Listening
                    {
                        u32::from(accept_ready)
                    } else if target as u64 == listener_fd
                        && owns_listener
                        && self.listener == ListenerState::Dialing
                    {
                        let tcp = &self.streams[DIAL_STREAM_INDEX].tcp;
                        if !matches!(
                            self.streams[DIAL_STREAM_INDEX].native,
                            LocalConnectionState::Inactive
                        ) {
                            self.streams[DIAL_STREAM_INDEX].readiness()
                        } else if tcp.connection_token().is_some() {
                            u32::from(tcp.readable()) | (u32::from(tcp.writable() != 0) * 4)
                        } else if tcp.reusable() {
                            8 | 16
                        } else {
                            0
                        }
                    } else if let Some(stream) =
                        self.descriptors[process].stream(&self.streams, target as u64)
                    {
                        stream.readiness()
                    } else {
                        32 // POLLNVAL
                    };
                    let ready = state as u16 & (requested | 8 | 16 | 32);
                    hits += i64::from(ready != 0);
                    self.reply[8 + i * 2..10 + i * 2].copy_from_slice(&ready.to_ne_bytes());
                }
                if hits == 0 && !self.deadline_reached(c) {
                    return Some(CallOutcome::Park);
                }
                effects.copied = 2 * count;
                hits
            }
            _ => -38,
        };
        Some(CallOutcome::Complete(result))
    }

    // A ready target can be added or rearmed without another I/O event.
    // The same epoll description can be inherited by a different process.
    fn notify_epoll_waiters(&mut self, ep: u64) {
        for (index, pending) in self.waiting.iter().enumerate() {
            let Some(PendingMessage::Call(header, _)) = pending else { continue };
            if self.notified[index] || word(header, 0) != Some(EPOLL_PWAIT) { continue; }
            let Some(fd) = word(header, 1) else { continue };
            let process = SharedMappings::socket_endpoint(index)
                .socket_control().file_table.load(core::sync::atomic::Ordering::Acquire);
            if self.events.shares_description(ep, usize::from(process), fd) {
                self.notified[index] = true;
            }
        }
    }

    pub(super) fn epoll_call(
        &mut self,
        request: &DescriptorRequest,
        effects: &mut ReplyEffects,
    ) -> Option<CallOutcome> {
        let DescriptorRequest { nr, fd, b, c, process, body, stream_writer, .. } = *request;
        let StreamTarget { listener_fd, owns_listener, .. } = request.stream;
        // Console writes always accept the full buffer. Redirected descriptors
        // get readiness from their backing object instead.
        let console_output = |target: u64| {
            matches!(target, 1 | 2)
                && !(LAUNCH.auxiliary.has_stream_writer() && !stream_writer && target == 1)
                && matches!(
                    self.descriptors[process].stdio[target as usize],
                    Some(StandardDescriptor { backing: DescriptorBacking::Console, .. })
                )
        };
        let result = match nr {
            EPOLL_CTL => self.events.ctl(
                fd,
                b,
                c,
                body,
                console_output(c)
                    || (c == listener_fd
                        && owns_listener
                        && self.listener != ListenerState::Closed)
                    || self.descriptors[process].stream(&self.streams, c).is_some(),
            ),
            EPOLL_PWAIT if !(1..=i32::MAX as u64).contains(&b) => -22,
            EPOLL_PWAIT => {
                let accept_ready = self.events.loopback_pending() || self.pending_accept().is_some();
                let count = (b as usize).min(LIMIT / EPOLL_EVENT_BYTES);
                let n = self.events.wait_at_head(
                    fd,
                    &mut self.reply[8..8 + count * EPOLL_EVENT_BYTES],
                    |target| {
                        if console_output(target) {
                            return (4, 0);
                        } // EPOLLOUT
                        if target == listener_fd && owns_listener {
                            return if self.listener == ListenerState::Dialing {
                                self.streams[DIAL_STREAM_INDEX].readiness_with_position()
                            } else {
                                (u32::from(accept_ready), 0)
                            };
                        }
                        self.descriptors[process]
                            .stream(&self.streams, target)
                            .map_or((0, 0), SocketStream::readiness_with_position)
                    },
                );
                if n == 0 && !self.deadline_reached(c) {
                    return Some(CallOutcome::Park);
                }
                if n > 0 {
                    effects.copied = n as usize * EPOLL_EVENT_BYTES;
                }
                n
            }
            _ => -38,
        };
        if nr == EPOLL_CTL && result == 0 && matches!(b, 1 | 3) {
            self.notify_epoll_waiters(fd);
        }
        Some(CallOutcome::Complete(result))
    }
}
