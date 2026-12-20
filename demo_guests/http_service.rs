#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-2.0-only
// Demo HTTP guest: answers GET / and /echo/<token> with plain-text HTTP/1.1 replies.
// It sees only request bytes and an opaque token; the network and file service owns the TCP connection.
use crate::shared_memory_mappings::{
    guest_memory_layout::{TOKEN_BYTES, REQUEST_LIMIT_BYTES},
    SharedMappings,
};

// Only application bytes and an opaque request token cross this boundary.
fn respond(request: &[u8], out: &mut [u8]) -> Option<usize> {
    let line = request.split(|&c| c == b'\r').next()?;
    let mut parts = line.split(|&c| c == b' ');
    let method = parts.next();
    let path = parts.next().unwrap_or_default();
    let valid = matches!(parts.next(), Some(b"HTTP/1.0" | b"HTTP/1.1")) && parts.next().is_none();
    let (status, body): (&[u8], &[u8]) = if !valid {
        (b"400 Bad Request", b"Bad request\n")
    } else if method != Some(b"GET") {
        (b"405 Method Not Allowed", b"GET only\n")
    } else if path == b"/" {
        (b"200 OK", b"Hello from the R640 userspace HTTP task.\n")
    } else if let Some(token) = path
        .strip_prefix(b"/echo/")
        .filter(|v| !v.is_empty() && v.len() <= 64 && v.iter().all(u8::is_ascii_alphanumeric))
    {
        (b"200 OK", token)
    } else {
        (b"404 Not Found", b"Not found\n")
    };
    let mut digits = [0u8; 3];
    let mut n = body.len();
    let mut i = digits.len();
    loop {
        i -= 1;
        digits[i] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    let mut used = 0;
    for part in [
        b"HTTP/1.1 ".as_slice(),
        status,
        if status.starts_with(b"405") {
            b"\r\nAllow: GET"
        } else {
            b""
        },
        b"\r\nConnection: close\r\nContent-Type: text/plain\r\nContent-Length: ",
        &digits[i..],
        b"\r\n\r\n",
        body,
    ] {
        out.get_mut(used..used + part.len())?.copy_from_slice(part);
        used += part.len();
    }
    Some(used)
}
pub(crate) fn run() -> ! {
    let mut service = SharedMappings::component_endpoint();
    let mut reply = [0; TOKEN_BYTES + REQUEST_LIMIT_BYTES];
    loop {
        if let Some((token, request)) = service
            .receive()
            .and_then(|m| m.split_first_chunk::<TOKEN_BYTES>())
        {
            reply[..TOKEN_BYTES].copy_from_slice(token);
            if let Some(n) = respond(request, &mut reply[TOKEN_BYTES..]) {
                while !service.send(&reply[..TOKEN_BYTES + n]) {
                    core::hint::spin_loop();
                }
            }
        } else {
            crate::shared_memory_mappings::park_until_request();
        }
    }
}
