#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-2.0-only
// In-memory database file: a fixed-size writable file backing.

use core::sync::atomic::{AtomicU8, Ordering::Relaxed};

// The service vCPU serializes filesystem calls. Keep file contents off its stack.
pub(crate) struct DatabaseStorage<const N: usize>([AtomicU8; N]);

impl<const N: usize> DatabaseStorage<N> {
    pub(crate) const fn new() -> Self {
        Self([const { AtomicU8::new(0) }; N])
    }
    pub(crate) fn read(&self, length: usize, offset: usize, out: &mut [u8]) -> usize {
        let count = length.saturating_sub(offset).min(out.len());
        if count != 0 {
            for (dest, src) in out.iter_mut().zip(&self.0[offset..offset + count]) {
                *dest = src.load(Relaxed);
            }
        }
        count
    }
    pub(crate) fn resize(&self, length: &mut usize, next: usize) -> Result<(), i64> {
        if next > N {
            return Err(-28);
        }
        if next > *length {
            for byte in &self.0[*length..next] {
                byte.store(0, Relaxed);
            }
        }
        *length = next;
        Ok(())
    }
    pub(crate) fn write(&self, length: &mut usize, offset: usize, data: &[u8]) -> Result<usize, i64> {
        if data.is_empty() {
            return Ok(0);
        }
        let end = offset.checked_add(data.len()).filter(|&v| v <= N).ok_or(-28)?;
        if offset > *length {
            self.resize(length, offset)?;
        }
        for (dest, &byte) in self.0[offset..end].iter().zip(data) {
            dest.store(byte, Relaxed);
        }
        *length = (*length).max(end);
        Ok(data.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn growth_zeroes_holes_and_failed_writes_preserve_data() {
        let file = DatabaseStorage::<6>::new();
        let mut len = 0;
        file.write(&mut len, 0, b"abcdef").unwrap();
        file.resize(&mut len, 1).unwrap();
        file.write(&mut len, 4, b"z").unwrap();
        assert_eq!(file.write(&mut len, 5, b"no"), Err(-28));
        let mut result = [0; 6];
        assert_eq!(file.read(len, 0, &mut result), 5);
        assert_eq!(&result[..5], b"a\0\0\0z");
        assert_eq!(file.read(len, usize::MAX, &mut result), 0);
    }
}
