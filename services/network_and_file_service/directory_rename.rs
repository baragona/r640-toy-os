// SPDX-License-Identifier: GPL-2.0-only
// Directory rename: moves a tmpfs subtree by rewriting the absolute names of every file under it.
#![forbid(unsafe_code)]
use super::*;

fn in_tree(path: &[u8], root: &[u8]) -> bool {
    path.strip_prefix(root).is_some_and(|tail| tail.is_empty() || tail.starts_with(b"/"))
}

pub(super) fn rebase(name: &mut [u8], len: &mut usize, source: &[u8], dest: &[u8], apply: bool) -> bool {
    if !in_tree(&name[..*len], source) { return true; }
    let end = dest.len() + (*len - source.len());
    if end > name.len() { return false; }
    if apply {
        name.copy_within(source.len()..*len, dest.len());
        name[..dest.len()].copy_from_slice(dest);
        *len = end;
    }
    true
}

impl Files {
    // Temporary directory and file names are absolute. Keep their slot numbers
    // intact so cwd, open descriptions and inherited handles follow the move.
    pub(super) fn rename_tree(&mut self, source: &[u8], dest: &[u8], events: &crate::event_loop_descriptors::Events) -> i64 {
        if mount_for_child(source) != mount_for_child(dest) { return -18; }
        if in_tree(dest, source) { return -22; }
        if self.temporary_index(dest).is_some() { return -20; }
        if [extra_mount(), runtime_directory()].into_iter().flatten()
            .any(|root| in_tree(root, source) || in_tree(root, dest))
            || events.named_paths().any(|(_, path)| in_tree(path, source) || in_tree(path, dest))
            || self.image.first_child(source).is_some() { return -16; }

        // The service owns both tables throughout both passes. Check all lengths
        // before touching a single name, even if only a deep child is too long.
        for apply in [false, true] {
            for dir in &mut self.temporary_directories {
                if !rebase(&mut dir.name, &mut dir.length, source, dest, apply) { return -36; }
            }
            for file in &mut self.temporary {
                if !file.rebase(source, dest, apply) { return -36; }
            }
        }
        0
    }
}

#[test]
fn move_tree_preserves_handles_and_checks_every_path_before_commit() {
    let mut files = Files::new();
    let events = crate::event_loop_descriptors::Events::new();
    for path in [b"/tmp/a".as_slice(), b"/tmp/a/sub", b"/tmp/ab"] {
        assert_eq!(files.mkdir(path, 0o700), 0);
    }
    assert_eq!(files.change_directory(b"/tmp/a/sub"), 0);
    let cwd = u64::from(AT_FDCWD);
    let fd = files.create_temp(cwd, b"/tmp/a/sub/data", 0x42, 0o600).unwrap() as u64;
    assert_eq!(files.write(fd, b"A"), Ok(1));
    assert_eq!(files.rename(b"/tmp/a\0/tmp/a/sub/nested\0", &events), -22);
    let long = [b"/tmp/a\0/tmp/".as_slice(), &[b'x'; DIRECTORY_BYTES - 5], &[0]].concat();
    assert_eq!(files.rename(&long, &events), -36);
    assert_eq!(files.directory(), b"/tmp/a/sub");
    assert!(files.temporary_index(b"/tmp/a/sub/data").is_some());
    assert_eq!(files.rename(b"/tmp/a\0/tmp/moved\0", &events), 0);
    assert_eq!(files.directory(), b"/tmp/moved/sub");
    assert!(files.temporary_index(b"/tmp/a/sub/data").is_none());
    assert!(files.temporary_index(b"/tmp/moved/sub/data").is_some());
    assert_eq!(files.write(fd, b"B"), Ok(1));
    let new = files.create_temp(cwd, b"/tmp/moved/sub/data", 0, 0).unwrap() as u64;
    let mut data = [0; 2];
    assert_eq!(files.pread(new, 0, &mut data), Ok(2));
    assert_eq!(&data, b"AB");
    assert_eq!(files.change_directory(b"/tmp/ab"), 0);
}
