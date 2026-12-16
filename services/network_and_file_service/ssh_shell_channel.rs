#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-2.0-only
// SSH shell channel: one private duplex channel between the SSH session and the shell VM.
pub struct ShellIo {
    input: Buffer,
    output: Buffer,
    attached: bool,
    input_closed: bool,
    output_closed: bool,
}
struct Buffer {
    bytes: [u8; 1024],
    used: usize,
}
impl Buffer {
    const fn new() -> Self {
        Self {
            bytes: [0; 1024],
            used: 0,
        }
    }
    fn write(&mut self, bytes: &[u8]) -> i64 {
        let n = bytes.len().min(self.bytes.len() - self.used);
        if n == 0 && !bytes.is_empty() {
            return -11;
        }
        self.bytes[self.used..self.used + n].copy_from_slice(&bytes[..n]);
        self.used += n;
        n as i64
    }
    fn read(&mut self, out: &mut [u8], closed: bool) -> i64 {
        if self.used == 0 && !out.is_empty() && !closed {
            return -11;
        }
        let n = self.used.min(out.len());
        out[..n].copy_from_slice(&self.bytes[..n]);
        self.bytes.copy_within(n..self.used, 0);
        self.used -= n;
        n as i64
    }
}
impl ShellIo {
    pub const fn new() -> Self {
        Self {
            input: Buffer::new(),
            output: Buffer::new(),
            attached: false,
            input_closed: false,
            output_closed: false,
        }
    }
    pub fn attach(&mut self) -> i64 {
        if self.attached {
            return -106;
        }
        self.attached = true;
        0
    }
    pub fn read(&mut self, shell: bool, buf: &mut [u8]) -> i64 {
        if shell {
            self.input.read(buf, self.input_closed)
        } else {
            self.output.read(buf, self.output_closed)
        }
    }
    pub fn write(&mut self, shell: bool, bytes: &[u8]) -> i64 {
        if shell {
            self.output.write(bytes)
        } else if self.input_closed {
            -32
        } else {
            self.input.write(bytes)
        }
    }
    pub fn half_close(&mut self, shell: bool) {
        if shell {
            self.output_closed = true
        } else {
            self.input_closed = true
        }
    }
    pub fn output_closed(&self) -> bool {
        self.output_closed
    }
    pub fn ready(&self) -> u32 {
        u32::from(self.output.used != 0 || self.output_closed)
            | 4 * u32::from(self.input.used < self.input.bytes.len() && !self.input_closed)
    }
}
