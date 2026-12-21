// SPDX-License-Identifier: GPL-2.0-only
use super::*;

impl SocketService<'_> {
    pub(super) fn connect_socket(&mut self, request: &DescriptorRequest) -> Option<CallOutcome> {
        let DescriptorRequest { nr, fd, process, body, .. } = *request;
        let StreamTarget { listener_fd, owns_listener, dial, outbound, extra, state, .. } =
            request.stream;
        let native = matches!(state, LocalConnectionState::Connected(_));
        let result = match nr {
            CONNECT
                if LAUNCH.auxiliary.has_stream_writer()
                    && self.has_stream_bridge
                    && fd == STREAM_BRIDGE_FD
                    && body.get(..2) == Some(&[2, 0])
                    && body.get(4..8) == Some(&LOOPBACK)
                    && LAUNCH.auxiliary.bridge_port().is_some_and(|port|
                        body[2..4] == port.to_be_bytes()) =>
            {
                self.stream_bridge.attach()
            }
            CONNECT if LAUNCH.auxiliary.has_stream_writer() => -13,
            CONNECT
                if (fd == listener_fd && !outbound && !extra && !owns_listener)
                    || ((fd == DIAL_FD || extra) && !self.descriptors[process].owns(dial)) =>
            {
                -9
            }
            CONNECT
                if ((fd == listener_fd && self.listener == ListenerState::Created)
                    || ((fd == DIAL_FD || extra) && self.streams[dial].client == Some(0)))
                    && body.len() == 16
                    && body[..2] == [2, 0] =>
            {
                return self.start_connection(request);
            }
            CONNECT if matches!(state, LocalConnectionState::Connecting(_)) => -114,
            CONNECT if matches!(state, LocalConnectionState::Refused) => -111,
            CONNECT if native => -106,
            CONNECT
                if outbound && !self.streams[DIAL_STREAM_INDEX].nonblocking && body.is_empty() =>
            {
                let tcp = &self.streams[DIAL_STREAM_INDEX].tcp;
                if tcp.connection_token().is_some() {
                    0
                } else if tcp.reusable() {
                    -111
                } else {
                    return Some(CallOutcome::Park);
                }
            }
            CONNECT if outbound && body.len() == 16 && body[..2] == [2, 0] => {
                let tcp = &self.streams[DIAL_STREAM_INDEX].tcp;
                if tcp.connecting() {
                    -114
                }
                // EALREADY
                else if tcp.connection_token().is_some() {
                    if core::mem::take(&mut self.dial_completion_pending) {
                        0
                    } else {
                        -106
                    }
                } else {
                    -111
                }
            }
            CONNECT => -22,
            _ => -38,
        };
        Some(CallOutcome::Complete(result))
    }

    fn start_connection(&mut self, request: &DescriptorRequest) -> Option<CallOutcome> {
        let DescriptorRequest { fd, b, process, body, .. } = *request;
        let StreamTarget { listener_fd, dial, extra, .. } = request.stream;
        let ip: [u8; 4] = body[4..8].try_into().ok()?;
        let port = u16::from_be_bytes([body[2], body[3]]);
        let route = StreamGrant::route(ip, port);
        // An exact peer grant takes precedence over service-local listeners.
        let direct = route.is_some();
        if !direct {
            if crate::event_loop_descriptors::PRIVATE_INET
                && ip == crate::ethernet_ipv4_udp::LOOPBACK
            {
                return Some(CallOutcome::Complete(self.loopback_socket(
                    process,
                    fd,
                    crate::event_loop_descriptors::LoopbackOperation::Connect(port),
                )));
            }
            if TcpServer::local_address(ip) {
                if self.listener != ListenerState::Listening || port != listen_port() {
                    return Some(CallOutcome::Complete(-111));
                }
            } else if [
                crate::ethernet_ipv4_udp::STREAM_PEER,
                crate::ethernet_ipv4_udp::UPSTREAM_STREAM_PEER,
            ]
            .contains(&Some(ip))
            {
                return Some(CallOutcome::Complete(-111));
            } else if crate::ethernet_ipv4_udp::has_only_local_routes() {
                return Some(CallOutcome::Complete(-101));
            }
        }
        let dial = if INDEPENDENT_DIALS && fd == listener_fd && self.streams[dial].client.is_some()
        {
            let Some(i) = self.spare_dial() else {
                return Some(CallOutcome::Complete(-24));
            };
            i
        } else {
            dial
        };
        if let Some(grant) = route {
            let state = self.connect_local(grant, dial);
            if matches!(state, LocalConnectionState::Refused) {
                return Some(CallOutcome::Complete(-111));
            }
            if matches!(state, LocalConnectionState::Connecting(_)) {
                let nonblocking = if fd == listener_fd {
                    self.listener_nonblocking
                } else {
                    self.streams[dial].nonblocking
                };
                if !nonblocking {
                    return Some(CallOutcome::Park);
                }
            }
            self.streams[dial].native = state;
        } else {
            if extra {
                return Some(CallOutcome::Complete(-101));
            }
            self.streams[dial].tcp.dial(ip, port, b);
        }
        self.streams[dial].client = Some(1);
        if fd == listener_fd {
            self.descriptors[process].streams[dial] = self.descriptors[process].listener;
            self.streams[dial].nonblocking = self.listener_nonblocking;
            if INDEPENDENT_DIALS && direct {
                // Transfer the provisional descriptor to its stream. The
                // published port remains available for a later bind.
                self.streams[dial].fd = fd;
                self.streams[dial].outgoing = true;
                self.release_listener(process);
                self.listener_fd = LISTENER;
            } else {
                self.listener = ListenerState::Dialing;
            }
        }
        if direct {
            return Some(CallOutcome::Complete(
                if matches!(self.streams[dial].native, LocalConnectionState::Connecting(_)) {
                    -115
                } else {
                    0
                },
            ));
        }
        self.dial_completion_pending = self.streams[dial].nonblocking;
        if self.dial_completion_pending {
            Some(CallOutcome::Complete(-115))
        } else {
            Some(CallOutcome::AwaitTcpConnect)
        }
    }

    pub(super) fn open_socket(&mut self, request: &DescriptorRequest) -> Option<CallOutcome> {
        let DescriptorRequest { nr, fd, b, c, process, .. } = *request;
        let result = match nr {
            SOCKET
                if LAUNCH.auxiliary.has_stream_writer()
                    && fd == 2
                    && b & !(SOCK_CLOEXEC | SOCK_NONBLOCK) == 1
                    && matches!(c, 0 | 6)
                    && !self.has_stream_bridge =>
            {
                self.has_stream_bridge = true;
                STREAM_BRIDGE_FD as i64
            }
            SOCKET if LAUNCH.auxiliary.has_stream_writer() => -24,
            SOCKET
                if fd != 2 || b & !(SOCK_CLOEXEC | SOCK_NONBLOCK) != 1 || !matches!(c, 0 | 6) =>
            {
                -97
            }
            SOCKET
                if matches!(self.listener, ListenerState::Listening | ListenerState::Dialing)
                    || (crate::event_loop_descriptors::PRIVATE_INET
                        && matches!(self.listener, ListenerState::Created | ListenerState::Bound))
                    || (REACHABILITY.connect.is_some()
                        && self.listener == ListenerState::Created) =>
            {
                if let Some((stream_index, number)) = self.outbound_socket() {
                    if stream_index != DIAL_STREAM_INDEX {
                        self.events.forget(number);
                    }
                    let stream = &mut self.streams[stream_index];
                    stream.fd = number;
                    stream.outgoing = stream_index != DIAL_STREAM_INDEX;
                    if stream_index == DIAL_STREAM_INDEX {
                        stream.tcp = TcpServer::new(0);
                    }
                    stream.client = Some(0);
                    stream.nonblocking = b & SOCK_NONBLOCK != 0;
                    self.descriptors[process].streams[stream_index] = Some(b & SOCK_CLOEXEC != 0);
                    number as i64
                } else {
                    -24
                }
            }
            SOCKET if self.listener != ListenerState::Closed => -24,
            SOCKET => 'open: {
                let occupied = |fd| SocketStream::index(&self.streams, fd).is_some();
                let listener_fd =
                    if self.events.kind(LISTENER) != EventKind::Other || occupied(LISTENER) {
                        let Some(fd) = self.events.free_socket_number(occupied) else {
                            break 'open -24;
                        };
                        fd
                    } else {
                        LISTENER
                    };
                self.listener_fd = listener_fd;
                self.events.forget(listener_fd);
                self.listener = ListenerState::Created;
                self.bound_address = [0; 4];
                self.listener_nonblocking = b & SOCK_NONBLOCK != 0;
                self.descriptors[process].listener = Some(b & SOCK_CLOEXEC != 0);
                listener_fd as i64
            }
            _ => -38,
        };
        Some(CallOutcome::Complete(result))
    }

    pub(super) fn configure_listener(
        &mut self,
        request: &DescriptorRequest,
    ) -> Option<CallOutcome> {
        let DescriptorRequest { nr, fd, c, process, body, .. } = *request;
        let StreamTarget { listener_fd, dial, extra, .. } = request.stream;
        let result = match nr {
            BIND if crate::event_loop_descriptors::PRIVATE_INET
                && c == 16
                && body.len() == 16
                && ((fd == listener_fd && self.listener == ListenerState::Created)
                    || ((fd == DIAL_FD || extra) && self.streams[dial].client == Some(0)))
                && body[..2] == [2, 0]
                && body[4..8] == crate::ethernet_ipv4_udp::LOOPBACK
                && body[2..4] != listen_port().to_be_bytes() =>
            {
                let port = u16::from_be_bytes([body[2], body[3]]);
                self.loopback_socket(
                    process,
                    fd,
                    crate::event_loop_descriptors::LoopbackOperation::Bind(port),
                )
            }
            BIND | LISTEN if fd != listener_fd || self.listener == ListenerState::Closed => -9,
            BIND if self.listener != ListenerState::Created || c != 16 || body.len() != 16 => -22,
            BIND if body[..2] != [2, 0]
                || body[2..4] != listen_port().to_be_bytes()
                || !REACHABILITY.permits_bind(&body[4..8]) =>
            {
                -99
            }
            BIND => {
                self.bound_address.copy_from_slice(&body[4..8]);
                self.listener = ListenerState::Bound;
                0
            }
            LISTEN if !matches!(self.listener, ListenerState::Bound | ListenerState::Listening) => {
                -22
            }
            LISTEN => {
                if crate::event_loop_descriptors::PRIVATE_INET
                    && (self.bound_address == [0; 4] || self.bound_address == LOOPBACK)
                {
                    if let Err(error) = self.events.listen_on_loopback(listen_port(), request.b) {
                        return Some(CallOutcome::Complete(error));
                    }
                }
                #[cfg(not(test))]
                let first = self.listener == ListenerState::Bound;
                self.listener = ListenerState::Listening;
                if INBOUND.accepts() {
                    INBOUND.set_listening(true);
                }
                // The grant follows the published listener. A forked process
                // can bind it or finish listening on an inherited descriptor.
                #[cfg(not(test))]
                if first && crate::shared_memory_mappings::guest_memory_layout::EXEC_AFTER_LISTEN {
                    SharedMappings::signal(
                        crate::shared_memory_mappings::guest_memory_layout::LISTENER_READY_SIGNAL,
                    );
                }
                0
            }
            _ => -38,
        };
        Some(CallOutcome::Complete(result))
    }

    pub(super) fn accept_socket(
        &mut self,
        request: &DescriptorRequest,
        effects: &mut ReplyEffects,
    ) -> Option<CallOutcome> {
        let DescriptorRequest { nr, fd, b, c, process, .. } = *request;
        let StreamTarget { listener_fd, .. } = request.stream;
        let result = match nr {
            ACCEPT if fd != listener_fd || self.listener == ListenerState::Closed => -9,
            ACCEPT if self.listener != ListenerState::Listening => -22,
            ACCEPT if self.events.loopback_pending() => {
                let accepted = self.events.accept_loopback(fd, c);
                if accepted >= 0 && b != 0 {
                    effects.copied = self.events.local_address(accepted as u64, true, &mut self.reply[8..]).ok()?;
                }
                accepted
            }
            ACCEPT => {
                let Some((i, incoming_native)) = self.pending_accept() else {
                    return Some(CallOutcome::would_block(self.listener_nonblocking));
                };
                // A peer can withdraw between observing readiness and accepting.
                // Do not install a descriptor unless the handshake succeeded.
                if incoming_native.is_some_and(|link| !link.stream().accept()) {
                    return Some(CallOutcome::would_block(self.listener_nonblocking));
                }
                let stream = &mut self.streams[i];
                stream.fd = STREAM_FDS[i];
                if let Some(link) = incoming_native {
                    stream.native = LocalConnectionState::Connected(link);
                    stream.client = Some(1);
                } else {
                    stream.client = stream.tcp.connection_token();
                }
                stream.nonblocking = c & SOCK_NONBLOCK != 0;
                self.descriptors[process].streams[i] = Some(c & SOCK_CLOEXEC != 0);

                if b == 1 {
                    effects.copied = SOCKADDR_BYTES;
                    let address = if let LocalConnectionState::Connected(grant) = stream.native {
                        grant.address(false, true)?
                    } else {
                        stream.tcp.address(true)
                    };
                    self.reply[8..8 + effects.copied].copy_from_slice(&address);
                }
                if self.streams.iter().all(|s| s.client.is_some() || s.tcp.connection_token().is_none()) {
                    self.events.drained(listener_fd, 1);
                }
                STREAM_FDS[i] as i64
            }
            _ => -38,
        };
        Some(CallOutcome::Complete(result))
    }

    pub(super) fn get_socket_option(
        &mut self,
        request: &DescriptorRequest,
        effects: &mut ReplyEffects,
    ) -> Option<CallOutcome> {
        let DescriptorRequest { nr, fd, b, c, process, .. } = *request;
        let StreamTarget { listener_fd, owns_listener, index, outbound, state, .. } =
            request.stream;
        let native = matches!(state, LocalConnectionState::Connected(_));
        let DescriptorTarget { is_local, .. } = request.descriptor;
        let result = match nr {
            GETSOCKOPT if b == SOL_SOCKET && c == SO_PASSCRED => {
                if let Some((enabled, _)) = self.events.packet_options(fd) {
                    self.reply[8..12].copy_from_slice(&i32::from(enabled).to_le_bytes());
                    effects.copied = 4;
                    0
                } else {
                    -92
                }
            }
            GETSOCKOPT => {
                let socket = is_local
                    || (fd == listener_fd
                        && self.listener != ListenerState::Closed
                        && owns_listener)
                    || (fd == STREAM_BRIDGE_FD && self.has_stream_bridge)
                    || self.streams.get(index).is_some_and(|stream| {
                        stream.client.is_some() && self.descriptors[process].owns(index)
                    });
                match (b, c) {
                    (SOL_SOCKET, SO_TYPE | SO_ERROR | SO_ACCEPTCONN) if !socket => -9,
                    (SOL_SOCKET, SO_TYPE | SO_ERROR | SO_ACCEPTCONN) => {
                        let value: i32 = if c == SO_TYPE {
                            if self.events.packet_options(fd).is_some() {
                                5
                            } else {
                                1
                            }
                        } else if c == SO_ACCEPTCONN {
                            i32::from(
                                self.events.local_listening(fd)
                                    || (fd == listener_fd
                                        && self.listener == ListenerState::Listening),
                            )
                        } else if matches!(state, LocalConnectionState::Connecting(_)) {
                            115
                        } else if matches!(state, LocalConnectionState::Refused) {
                            111
                        } else if native {
                            0
                        } else if outbound && self.streams[DIAL_STREAM_INDEX].tcp.reusable() {
                            111
                        } else {
                            0
                        }; // SO_ERROR
                        self.reply[8..12].copy_from_slice(&value.to_le_bytes());
                        effects.copied = 4;
                        0
                    }
                    _ => -92,
                }
            }
            _ => -38,
        };
        Some(CallOutcome::Complete(result))
    }
    pub(super) fn set_socket_option(&mut self, request: &DescriptorRequest) -> Option<CallOutcome> {
        let DescriptorRequest { nr, fd, b, c, process, body, .. } = *request;
        let StreamTarget { listener_fd, owns_listener, index, state, .. } = request.stream;
        let native = matches!(state, LocalConnectionState::Connected(_));
        let result = match nr {
            SETSOCKOPT if b == SOL_SOCKET && c == SO_PASSCRED => {
                self.events.set_passcred(fd, body != [0; 4])
            }
            // Loopback clients configure keepalive before connect. A peer
            // grant has no wire path to probe, even while the dial is pending.
            SETSOCKOPT
                if matches!(
                    (b, c),
                    (SOL_SOCKET, SO_KEEPALIVE) | (IPPROTO_TCP, TCP_KEEPIDLE | TCP_KEEPINTVL)
                ) =>
            {
                let pending = (fd == listener_fd
                        && owns_listener
                        && self.listener == ListenerState::Created)
                        || self.streams.get(index).is_some_and(|s| {
                            s.client == Some(0) && self.descriptors[process].owns(index)
                        });
                if !pending
                    && !native
                    && !matches!(state, LocalConnectionState::Connecting(_))
                    && self.events.private_port(fd).is_none()
                {
                    -92
                } else if b == SOL_SOCKET {
                    0
                } else {
                    let seconds = i32::from_ne_bytes(body.try_into().ok()?);
                    if (1..=32767).contains(&seconds) {
                        0
                    } else {
                        -22
                    }
                }
            }
            // Closed ports are immediately reusable and writes are sent immediately.
            SETSOCKOPT
                if matches!((b, c), (SOL_SOCKET, SO_REUSEADDR) | (IPPROTO_TCP, TCP_NODELAY)) =>
            {
                if self.events.private_port(fd).is_some()
                    || fd == listener_fd && owns_listener && self.listener != ListenerState::Closed
                    || self.streams.get(index).is_some_and(|s| {
                        s.client.is_some() && self.descriptors[process].owns(index)
                    })
                {
                    0
                } else {
                    -9
                }
            }
            SETSOCKOPT => -92,
            _ => -38,
        };
        Some(CallOutcome::Complete(result))
    }
}
