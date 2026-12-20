// SPDX-License-Identifier: GPL-2.0-only
// Keep at most one page of argv per worker, private to its service bank.
// Follow the argument offsets: script interpreters can append arguments
// physically after the environment, so the string arena is not an argv slice.
pub(crate) struct CommandLine {
    bytes: [u8; super::PAGE],
    len: usize,
    pid: u32,
}
impl CommandLine {
    pub(crate) const fn new() -> Self { Self { bytes: [0; super::PAGE], len: 0, pid: 0 } }

    pub(crate) fn replace(&mut self, pid: u32, offsets: &[usize], strings: &[u8]) {
        self.pid = pid;
        self.len = 0;
        for &offset in offsets {
            let tail = &strings[offset..];
            let Some(end) = tail.iter().position(|&b| b == 0) else { break; };
            let n = (end + 1).min(self.bytes.len() - self.len);
            self.bytes[self.len..self.len+n].copy_from_slice(&tail[..n]);
            self.len += n;
            if self.len == self.bytes.len() { break; }
        }
    }

    pub(crate) fn read(&self, pid: u32, offset: usize, out: &mut [u8]) -> Option<usize> {
        if pid != self.pid { return None; }
        let rest = self.bytes[..self.len].get(offset..).unwrap_or_default();
        let n = rest.len().min(out.len());
        out[..n].copy_from_slice(&rest[..n]);
        Some(n)
    }
}
