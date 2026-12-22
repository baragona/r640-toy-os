// SPDX-License-Identifier: GPL-2.0-only
// execve support: captures argv/envp from guest memory, resolves packaged executables and #! interpreters, and serves /proc/self/exe and cmdline.
#![forbid(unsafe_code)]
#[cfg(test)]
use crate::guest_memory_layout::LaunchGrants;
use super::guest_memory::{launch_packet_limits, GuestRam, BOOT_INFO};

const SELF_EXE: &[u8] = b"/proc/self/exe";

fn matches_path(ram: &GuestRam, path: usize, expected: &[u8]) -> Result<bool, i32> {
    for (i, expected) in expected.iter().copied().chain([0]).enumerate() {
        let mut byte = [0];
        ram.copy_in(path.checked_add(i).ok_or(14)?, &mut byte)?;
        if byte[0] != expected { return Ok(false); }
    }
    Ok(true)
}

fn program_index(grants: &[&str], current: &[u8], cwd: &[u8], mut name: &[u8]) -> Option<usize> {
    if name.starts_with(b"/") {
        let target = if name == SELF_EXE { current } else { name };
        return grants.iter().position(|path| path.as_bytes() == target);
    }
    if !cwd.starts_with(b"/") { return None; }
    while let Some(rest) = name.strip_prefix(b"./") { name = rest; }
    if name.is_empty() { return None; }

    // The service supplies only the parent directory. Always launch the
    // immutable grant selected by the exact path components.
    let parent = if cwd == b"/" { &[][..] } else { cwd };
    grants.iter().position(|path| {
        path.as_bytes().strip_prefix(parent).and_then(|s| s.strip_prefix(b"/")) == Some(name)
    })
}

/// Read the immutable exec path recorded by the monitor. Ordinary filesystem
/// symlinks continue through the service guest's pathname handling.
pub(crate) fn read_exe_link(ram: &GuestRam, path: usize, dst: usize, capacity: usize, executable: &str) -> Option<i64> {
    match matches_path(ram, path, SELF_EXE) {
        Ok(true) => {}
        Ok(false) => return None,
        Err(errno) => return Some(-i64::from(errno)),
    }
    if capacity == 0 { return Some(-22); }
    let n = capacity.min(executable.len());
    if !ram.user_range(dst, n, true) || !ram.write(dst, &executable.as_bytes()[..n]) { return Some(-14); }
    Some(n as i64)
}

const STRINGS: usize = launch_packet_limits::INITIAL_SP + launch_packet_limits::STRING_OFFSET;

/// Copy every user pointer before replacing the old address space.
pub(crate) struct ExecArguments {
    counts: [usize; 2],
    offsets: [usize; launch_packet_limits::EXEC_POINTERS],
    strings: [u8; launch_packet_limits::INITIAL_STACK_END - STRINGS],
    used: usize,
    filename_offset: usize,
    session: [u8; 8],
}

impl ExecArguments {
    pub(crate) fn publish(&self, pid: u32, cmd: &mut super::guest_memory::CommandLine) {
        cmd.replace(pid, &self.offsets[..self.counts[0]], &self.strings[..self.used]);
    }

    pub(crate) const fn new() -> Self {
        Self { counts: [0; 2], offsets: [0; launch_packet_limits::EXEC_POINTERS], strings: [0; launch_packet_limits::INITIAL_STACK_END - STRINGS],
            used: 0, filename_offset: 0, session: [0; 8] }
    }

    /// Resolve immutable script headers entirely within the selected container image.
    pub(crate) fn executable<'a>(&mut self, paths: &[&str], files: &[(&str, &'a [u8])], mut index: usize)
        -> Result<(usize, &'a [u8]), i32>
    {
        for depth in 0..=4 {
            let path = *paths.get(index).ok_or(2)?;
            let data = files.iter().find(|(name, _)| *name == path).ok_or(2)?.1;
            if data.starts_with(b"\x7fELF") { return Ok((index, data)); }
            if depth == 4 { return Err(40); }
            index = self.interpreter(paths, path, data)?;
        }
        Err(40)
    }

    pub(crate) fn capture_script(&mut self, source: &GuestRam, grants: &[&str], path: &[u8],
        header: &[u8], vectors: [usize; 2]) -> Result<usize, i32> {
        self.capture_vectors(source, path, vectors)?;
        self.interpreter(grants, core::str::from_utf8(path).map_err(|_| 8)?, header)
    }

    // A writable file can supply an interpreter line only. Its contents are
    // never passed to the ELF loader, even if the service returns ELF magic.
    fn interpreter(&mut self, paths: &[&str], path: &str, data: &[u8]) -> Result<usize, i32> {
        let header = data.strip_prefix(b"#!").ok_or(8)?;
        let line_end = header.iter().take(254).position(|&c| c == b'\n')
            .or_else(|| (header.len() < 254).then_some(header.len())).ok_or(8)?;
        let line = core::str::from_utf8(&header[..line_end]).map_err(|_| 8)?.trim_matches([' ', '\t']);
        if line.as_bytes().contains(&0) { return Err(8); }
        let (interpreter, option) = line.split_once([' ', '\t']).unwrap_or((line, ""));
        if !interpreter.starts_with('/') { return Err(8); }
        let index = paths.iter().position(|&p| p == interpreter).ok_or(2)?;
        let option = option.trim_start_matches([' ', '\t']);
        let prefix = [interpreter, option, path];
        let count = if option.is_empty() { 2 } else { 3 };
        let skip = usize::from(self.counts[0] != 0);
        let end = self.counts.iter().sum::<usize>();
        if end - skip + count > self.offsets.len() { return Err(7); }
        self.offsets.copy_within(skip..end, count);
        for (i, arg) in prefix.into_iter().filter(|s| !s.is_empty()).enumerate() {
            let next = self.used.checked_add(arg.len()).ok_or(7)?;
            self.strings.get_mut(self.used..next).ok_or(7)?.copy_from_slice(arg.as_bytes());
            *self.strings.get_mut(next).ok_or(7)? = 0;
            self.offsets[i] = self.used;
            self.used = next + 1;
        }
        self.counts[0] = self.counts[0] - skip + count;
        Ok(index)
    }

    pub(crate) fn capture(&mut self, source: &GuestRam, allowed: &[u8], path: usize, vectors: [usize; 2]) -> Result<(), i32> {
        if !matches_path(source, path, allowed)? { return Err(2); }
        self.capture_vectors(source, allowed, vectors)
    }

    /// A proc link can select only the current executable, and only when that
    /// executable is also in this image's explicit exec grants.
    pub(crate) fn capture_program(&mut self, source: &GuestRam, grants: &[&str], current: &[u8], cwd: &[u8],
        path: usize, vectors: [usize; 2]) -> Result<usize, i32> {
        // Snapshot the name once for the whole search. Reuse argument storage
        // until a grant is selected, keeping PATH_MAX off the monitor stack.
        const PATH_MAX: usize = 4096;
        let buffer = self.strings.get_mut(..PATH_MAX).ok_or(7)?;
        let length = super::guest_memory::copy_cstr(source, path, buffer)?;
        let name = buffer.get(..length).and_then(|s| s.strip_suffix(&[0])).ok_or(14)?;
        let index = program_index(grants, current, cwd, name).ok_or(2)?;
        self.capture_vectors(source, grants.get(index).ok_or(2)?.as_bytes(), vectors)?;
        Ok(index)
    }

    fn capture_vectors(&mut self, source: &GuestRam, allowed: &[u8], vectors: [usize; 2]) -> Result<(), i32> {
        self.used = 0;
        let mut count = 0;
        for (group, vector) in vectors.into_iter().enumerate() {
            let start = count;
            if vector != 0 {
                loop {
                    let mut pointer = [0; 8];
                    source.copy_in(vector.checked_add((count - start) * 8).ok_or(14)?, &mut pointer)?;
                    let addr = usize::from_ne_bytes(pointer);
                    if addr == 0 { break; }
                    *self.offsets.get_mut(count).ok_or(7)? = self.used;
                    // Vector storage exhaustion is E2BIG, not a pathname length error.
                    let remaining = self.strings.get_mut(self.used..).ok_or(7)?;
                    self.used += super::guest_memory::copy_cstr(source, addr, remaining)
                        .map_err(|errno| if errno == 36 { 7 } else { errno })?;
                    count += 1;
                }
            }
            self.counts[group] = count - start;
        }
        self.filename_offset = self.used;
        let end = self.used.checked_add(allowed.len()).ok_or(7)?;
        self.strings.get_mut(self.used..end).ok_or(7)?.copy_from_slice(allowed);
        *self.strings.get_mut(end).ok_or(7)? = 0;
        self.used = end + 1;
        source.read(super::guest_memory::SESSION_LEADER, &mut self.session).then_some(()).ok_or(14)
    }

    /// Snapshot the frame length once. The grant selects the executable.
    pub(crate) fn capture_launch(&mut self, source: &GuestRam, at: usize, executable: &[u8]) -> Result<(), i32> {
        let mut header = [0; 4];
        let payload = at.checked_add(header.len()).ok_or(14)?;
        if !source.read(at, &mut header) { return Err(14); }
        self.decode_launch(executable, u32::from_le_bytes(header) as usize, |offset| {
            let mut byte = [0];
            source.read(payload.checked_add(offset)?, &mut byte).then_some(byte[0])
        })
    }

    pub(crate) fn capture_image_launch(&mut self, packet: &[u8], executable: &[u8]) -> Result<(), i32> {
        self.decode_launch(executable, packet.len(), |offset| packet.get(offset).copied())
    }

    fn decode_launch(&mut self, executable: &[u8], length: usize,
        fetch: impl Fn(usize) -> Option<u8>) -> Result<(), i32> {
        if length > 2 + self.strings.len() { return Err(7); }
        let read = |offset| if offset < length { fetch(offset) } else { None };
        let counts = [read(0).ok_or(14)?, read(1).ok_or(14)?];
        let [argc, envc] = counts.map(usize::from);
        if argc == 0 || argc + envc > self.offsets.len() { return Err(7); }
        self.used = 0;
        for offset in &mut self.offsets[..argc + envc] {
            *offset = self.used;
            loop {
                let byte = self.strings.get_mut(self.used).ok_or(7)?;
                *byte = read(2 + self.used).ok_or(14)?;
                self.used += 1;
                if *byte == 0 { break; }
            }
        }
        if length != 2 + self.used { return Err(22); }
        self.filename_offset = self.used;
        let end = self.used.checked_add(executable.len()).ok_or(7)?;
        self.strings.get_mut(self.used..end).ok_or(7)?.copy_from_slice(executable);
        *self.strings.get_mut(end).ok_or(7)? = 0;
        self.used = end + 1;
        self.counts = [argc, envc];
        self.session = [0; 8];
        Ok(())
    }

    pub(crate) fn install(&self, dest: &GuestRam, ids: u64) -> Result<(), i32> {
        let record = |offset, value: u64| dest.write(BOOT_INFO + offset, &value.to_ne_bytes()).then_some(()).ok_or(14);
        for (index, &offset) in self.offsets[..self.counts.iter().sum()].iter().enumerate() {
            dest.write(launch_packet_limits::INITIAL_SP + index * 8, &(STRINGS + offset).to_ne_bytes()).then_some(()).ok_or(14)?;
        }
        for (group, count) in self.counts.into_iter().enumerate() {
            record(core::mem::offset_of!(launch_packet_limits::LaunchPacket, exec_counts) + group * 8, count as u64)?;
        }
        record(core::mem::offset_of!(launch_packet_limits::LaunchPacket, exec_filename), (STRINGS + self.filename_offset) as u64)?;
        dest.write(STRINGS, &self.strings[..self.used]).then_some(()).ok_or(14)?;
        dest.write(super::guest_memory::SESSION_LEADER, &self.session).then_some(()).ok_or(14)?;
        record(core::mem::offset_of!(launch_packet_limits::LaunchPacket, exec_pid), ids)
    }
}

pub(crate) fn prepare(source: &GuestRam, dest: &GuestRam, allowed: &[u8], path: usize, vectors: [usize; 2], ids: u64) -> Result<(), i32> {
    static CAPTURE: super::monitor_lock::MonitorLock<ExecArguments> = super::monitor_lock::MonitorLock::new(ExecArguments::new());
    CAPTURE.wait(|args| {
        args.capture(source, allowed, path, vectors)?;
        args.install(dest, ids)
    })
}

#[test]
fn exec_copies_user_strings_and_rebases_the_pointers_into_child_memory() {
    use super::guest_memory::{ExtendedPageTable, LinuxPages};
    static HIGH: LinuxPages = LinuxPages::new();
    static SOURCE: GuestRam = GuestRam::with_linux_pages(&HIGH);
    static CHILD_RAM: GuestRam = GuestRam::new();
    ExtendedPageTable::new().init(&SOURCE, super::guest_memory_layout::DomainKind::Process(LaunchGrants::APPLICATION), crate::TEST_PROGRAM).unwrap();
    let base = launch_packet_limits::INITIAL_STACK_END - 256;
    assert!(SOURCE.user_range(base, 256, true));
    assert!(SOURCE.write(base, &[0; 256]));
    assert!(SOURCE.write(base, b"/proc/self/exe\0"));
    assert!(SOURCE.write(base + 32, b"......"));
    assert_eq!(read_exe_link(&SOURCE, base, base + 32, 4, "/bin/tool"), Some(4));
    let mut truncated = [0; 6];
    assert!(SOURCE.read(base + 32, &mut truncated));
    assert_eq!(truncated, *b"/bin..");
    assert_eq!(read_exe_link(&SOURCE, base, usize::MAX, 4, "/bin/tool"), Some(-14));
    assert_eq!(read_exe_link(&SOURCE, base, base + 32, 0, "/bin/tool"), Some(-22));
    SOURCE.write(base, b"/bin/tool\0arg\0KEY=value\0");
    assert_eq!(read_exe_link(&SOURCE, base, base + 32, 4, "/bin/tool"), None);
    SOURCE.write(base + 48, &(base as u64).to_le_bytes());
    SOURCE.write(base + 56, &(base as u64 + 10).to_le_bytes());
    SOURCE.write(base + 80, &(base as u64 + 14).to_le_bytes());
    let vecs = [base + 48, base + 80];
    let mut args = ExecArguments::new();
    let grants = ["/bin/other", "/bin/tool"];
    assert!(SOURCE.write(base + 112, b"/proc/self/exe\0"));
    assert_eq!(args.capture_program(&SOURCE, &grants, b"/bin/tool", b"", base + 112, vecs), Ok(1));
    assert_eq!(&args.strings[args.filename_offset..args.used], b"/bin/tool\0");
    assert_eq!(args.capture_program(&SOURCE, &grants[..1], b"/bin/tool", b"", base + 112, vecs), Err(2));
    assert_eq!(args.capture_program(&SOURCE, &grants, b"/bin/other", b"", base, vecs), Ok(1));
    assert_eq!(args.capture_program(&SOURCE, &grants, b"/bin/tool", b"", usize::MAX, vecs), Err(14));
    assert!(SOURCE.write(base + 112, b"./tool\0"));
    assert_eq!(args.capture_program(&SOURCE, &grants, b"", b"/bin", base + 112, vecs), Ok(1));
    for cwd in [b"/bi".as_slice(), b"/other", b"", b"bin"] {
        assert_eq!(args.capture_program(&SOURCE, &grants, b"", cwd, base + 112, vecs), Err(2));
    }
    assert!(SOURCE.write(base + 112, b"./bin/tool\0"));
    assert_eq!(args.capture_program(&SOURCE, &grants, b"", b"/", base + 112, vecs), Ok(1));
    assert_eq!(prepare(&SOURCE, &CHILD_RAM, b"/bin/other", base, vecs, 27), Err(2));
    assert_eq!(prepare(&SOURCE, &CHILD_RAM, b"/bin/tool", base, [usize::MAX, 0], 27), Err(14));
    prepare(&SOURCE, &CHILD_RAM, b"/bin/tool", base, vecs, 27).unwrap();
    let mut counts = [0; 16];
    CHILD_RAM.read(BOOT_INFO + core::mem::offset_of!(launch_packet_limits::LaunchPacket, exec_counts), &mut counts);
    assert_eq!(counts[..8], 2u64.to_le_bytes());
    assert_eq!(counts[8..], 1u64.to_le_bytes());
    let strings = launch_packet_limits::INITIAL_SP + launch_packet_limits::STRING_OFFSET;
    for (index, offset) in [0, 10, 14].into_iter().enumerate() {
        let mut address = [0; 8];
        CHILD_RAM.read(launch_packet_limits::INITIAL_SP + 8 * index, &mut address);
        assert_eq!(usize::from_ne_bytes(address), strings + offset);
    }
    let mut contents = [0; 24];
    CHILD_RAM.read(strings, &mut contents);
    assert_eq!(&contents, b"/bin/tool\0arg\0KEY=value\0");
    let mut filename = [0; 8];
    assert!(CHILD_RAM.read(BOOT_INFO + core::mem::offset_of!(launch_packet_limits::LaunchPacket, exec_filename), &mut filename));
    let mut path = [0; 10];
    assert!(CHILD_RAM.read(usize::from_ne_bytes(filename), &mut path));
    assert_eq!(&path, b"/bin/tool\0");
    // In-place exec discards all the old user pages between validation and installation.
    let mut captured = ExecArguments::new();
    captured.capture(&SOURCE, b"/bin/tool", base, vecs).unwrap();
    assert!(SOURCE.write(base, &[0; 96]));
    captured.install(&SOURCE, 27).unwrap();
    assert!(SOURCE.read(strings, &mut contents));
    assert_eq!(&contents, b"/bin/tool\0arg\0KEY=value\0");
}

#[test]
fn exec_installs_long_vectors_on_the_child_stack_without_packet_count_limits() {
    static HIGH: super::guest_memory::LinuxPages = super::guest_memory::LinuxPages::new();
    static SOURCE: GuestRam = GuestRam::with_linux_pages(&HIGH);
    static CHILD_RAM: GuestRam = GuestRam::new();
    super::guest_memory::ExtendedPageTable::new().init(&SOURCE, super::guest_memory_layout::DomainKind::Process(LaunchGrants::APPLICATION), crate::TEST_PROGRAM).unwrap();
    let argc = 320;
    let base = launch_packet_limits::INITIAL_SP;
    let arg = base + 4096;
    let env = base + (argc + 1) * 8;
    assert!(SOURCE.write(arg, b"/tool\0K=value\0"));
    for i in 0..argc {
        assert!(SOURCE.write(base + i * 8, &arg.to_ne_bytes()));
    }
    assert!(SOURCE.write(base + argc * 8, &[0; 8]));
    assert!(SOURCE.write(env, &(arg + 6).to_ne_bytes()));
    assert!(SOURCE.write(env + 8, &[0; 8]));
    prepare(&SOURCE, &CHILD_RAM, b"/tool", arg, [base, env], 1).unwrap();
    let word = |addr| {
        let mut bytes = [0; 8];
        assert!(CHILD_RAM.read(addr, &mut bytes));
        u64::from_ne_bytes(bytes)
    };
    let counts = BOOT_INFO + core::mem::offset_of!(launch_packet_limits::LaunchPacket, exec_counts);
    let mut info = launch_packet_limits::LaunchPacket {
        variant: launch_packet_limits::EXEC,
        exec_counts: [word(counts), word(counts + 8)],
        exec_filename: word(BOOT_INFO + core::mem::offset_of!(launch_packet_limits::LaunchPacket, exec_filename)),
        ..Default::default()
    };
    info.header.0.copy_from_slice(&crate::TEST_PROGRAM[..64]);
    let mut words = core::array::from_fn(|i| word(base + i * 8));
    crate::initial_user_stack::prepare(&info, Default::default(), STRINGS, 0, &mut [], &mut words).unwrap();
    assert_eq!(words[0], argc as u64);
    for i in 0..argc { assert_eq!(words[i + 1], (STRINGS + 6 * i) as u64); }
    assert_eq!(&words[argc + 1..argc + 4], &[0, (STRINGS + 6 * argc) as u64, 0]);
}

#[test]
fn exec_copies_a_large_single_argument_across_pages() {
    static HIGH: super::guest_memory::LinuxPages = super::guest_memory::LinuxPages::new();
    static SOURCE: GuestRam = GuestRam::with_linux_pages(&HIGH);
    static CHILD_RAM: GuestRam = GuestRam::new();
    super::guest_memory::ExtendedPageTable::new().init(&SOURCE, super::guest_memory_layout::DomainKind::Process(LaunchGrants::APPLICATION), crate::TEST_PROGRAM).unwrap();
    let base = launch_packet_limits::INITIAL_SP;
    let arg = base + 4096;
    assert!(SOURCE.write(base + 16, b"/tool\0"));
    let mut script = vec![b'x'; 56 * 1024];
    script.push(0);
    assert!(SOURCE.write(base, &arg.to_ne_bytes()));
    assert!(SOURCE.write(base + 8, &[0; 8]));
    assert!(SOURCE.write(arg, &script));
    prepare(&SOURCE, &CHILD_RAM, b"/tool", base + 16, [base, 0], 1).unwrap();
    let mut copied = vec![0; script.len()];
    assert!(CHILD_RAM.read(STRINGS, &mut copied));
    assert_eq!(copied, script);
}

#[test]
fn exec_path_limit_applies_to_the_whole_name_including_the_terminator() {
    use super::guest_memory::{ExtendedPageTable, LinuxPages, PAGE};
    static HIGH: LinuxPages = LinuxPages::new();
    static RAM: GuestRam = GuestRam::with_linux_pages(&HIGH);
    ExtendedPageTable::new().init(&RAM, super::guest_memory_layout::DomainKind::Process(LaunchGrants::APPLICATION), crate::TEST_PROGRAM).unwrap();
    let base = RAM.map_anonymous(2 * PAGE, 3).unwrap();
    RAM.change_anonymous(base + PAGE, PAGE, None).unwrap();
    let mut args = ExecArguments::new();
    let grants = ["/bin/other", "/bin/x"];
    let mut lookup = |addr| args.capture_program(&RAM, &grants, b"", b"/bin", addr, [0, 0]);
    let mut path = b"./".repeat(2047);
    path.extend_from_slice(b"x\0");
    assert!(RAM.write(base, &path));
    assert_eq!(lookup(base), Ok(1));
    assert!(RAM.write(base + PAGE - 1, b"y"));
    assert_eq!(lookup(base), Err(36));
    assert_eq!(lookup(base + 2), Err(14));
}

#[test]
fn exec_string_stops_before_an_unmapped_page() {
    use super::guest_memory::{ExtendedPageTable, LinuxPages, PAGE};
    static HIGH: LinuxPages = LinuxPages::new();
    static RAM: GuestRam = GuestRam::with_linux_pages(&HIGH);
    ExtendedPageTable::new().init(&RAM, super::guest_memory_layout::DomainKind::Process(LaunchGrants::APPLICATION), crate::TEST_PROGRAM).unwrap();
    let base = RAM.map_anonymous(2 * PAGE, 3).unwrap();
    RAM.change_anonymous(base + PAGE, PAGE, None).unwrap();
    let arg = base + PAGE - 2;
    assert!(RAM.write(base, &arg.to_ne_bytes()));
    assert!(RAM.write(base + 8, &[0; 8]));
    let mut args = ExecArguments::new();
    assert!(RAM.write(arg, b"ab"));
    assert_eq!(args.capture_vectors(&RAM, b"/tool", [base, 0]), Err(14));
    assert!(RAM.write(arg, b"a\0"));
    args.capture_vectors(&RAM, b"/tool", [base, 0]).unwrap();
    assert_eq!(&args.strings[..2], b"a\0");
}

#[test]
fn launch_strings_end_before_the_fixed_elf_page() {
    static DEST: GuestRam = GuestRam::new();
    let mut args = ExecArguments::new();
    let mut packet = b"\x01\x01tool\0K=".to_vec();
    packet.resize(2 + args.strings.len() - b"\0/tool\0".len(), b'x');
    packet.push(0);
    args.capture_image_launch(&packet, b"/tool").unwrap();
    assert_eq!(args.used, args.strings.len());
    assert!(DEST.write(launch_packet_limits::INITIAL_STACK_END, &[42]));
    args.install(&DEST, 1).unwrap();
    let mut tail = [0; 7];
    assert!(DEST.read(launch_packet_limits::INITIAL_STACK_END - 6, &mut tail));
    assert_eq!(&tail, b"/tool\0*");
    packet.insert(2, b'x');
    assert_eq!(args.capture_image_launch(&packet, b"/tool"), Err(7));
}

#[test]
fn manager_launch_copies_empty_arguments_and_rejects_invalid_vectors() {
    static SOURCE: GuestRam = GuestRam::new();
    let source = &SOURCE;
    let mut args = ExecArguments::new();
    let blob = b"\x03\x01tool\0\0ping\0K=V\0";
    let length = blob.len() as u32;
    assert!(source.write(4, blob));
    for (size, expected) in [(length - 1, 14), (length + 1, 22), (u32::MAX, 7)] {
        assert!(source.write(0, &size.to_le_bytes()));
        assert_eq!(args.capture_launch(source, 0, b"/tool"), Err(expected));
    }
    assert!(source.write(0, &length.to_le_bytes()));
    args.capture_launch(source, 0, b"/tool").unwrap();
    assert_eq!(args.counts, [3, 1]);
    assert_eq!(&args.offsets[..4], &[0, 5, 6, 11]);
    assert_eq!(&args.strings[..args.used], b"tool\0\0ping\0K=V\0/tool\0");
    for header in [[0, 1], [255, 255]] {
        assert!(source.write(4, &header));
        assert_eq!(args.capture_launch(source, 0, b"/tool"), Err(7));
    }
    assert_eq!(args.capture_launch(source, usize::MAX, b"/tool"), Err(14));
}

#[test]
fn script_exec_preserves_tail_and_environment_through_nested_headers() {
    let paths = ["/script", "/env", "/tool"];
    let files: [(&str, &[u8]); 3] = [("/script", b"#!/env bash\n"), ("/env", b"#!/tool a b\n"), ("/tool", b"\x7fELF")];
    let mut args = ExecArguments::new();
    args.capture_image_launch(b"\x03\x01ignored\0\0last\0K=V\0", b"/script").unwrap();
    assert_eq!(args.executable(&paths, &files, 0).unwrap().0, 2);
    assert_eq!(args.counts, [7, 1]);
    for (i, expected) in ["/tool", "a b", "/env", "bash", "/script", "", "last", "K=V"].iter().enumerate() {
        assert_eq!(args.strings[args.offsets[i]..].split(|&c| c == 0).next(), Some(expected.as_bytes()));
    }
}

#[test]
fn interpreter_prefix_shares_the_pointer_budget_with_the_environment() {
    let files: [(&str, &[u8]); 2] = [("/script", b"#!/tool option\n"), ("/tool", b"\x7fELF")];
    for envc in [237, 238] {
        let mut packet = vec![240, envc];
        for _ in 0..240 { packet.extend_from_slice(b"arg\0"); }
        for _ in 0..envc { packet.extend_from_slice(b"K=V\0"); }
        let mut args = ExecArguments::new();
        args.capture_image_launch(&packet, b"/script").unwrap();
        let result = args.executable(&["/script", "/tool"], &files, 0);
        if envc == 237 {
            assert_eq!(result.unwrap().0, 1);
            assert_eq!(args.counts, [242, 237]);
        } else {
            assert_eq!(result, Err(7));
        }
    }
}

#[test]
fn script_exec_rejects_an_ungranted_interpreter_and_cycles() {
    let mut args = ExecArguments::new();
    args.capture_image_launch(b"\x01\x00script\0", b"/script").unwrap();
    let files: [(&str, &[u8]); 2] = [("/script", b"#!/tool\n"), ("/tool", b"\x7fELF")];
    assert_eq!(args.executable(&["/script"], &files, 0), Err(2));
    let cycle: [(&str, &[u8]); 1] = [("/script", b"#!/script\n")];
    assert_eq!(args.executable(&["/script"], &cycle, 0), Err(40));
}

#[test]
fn fork_vm_cmdline_uses_only_argv_and_follows_script_rewrites() {
    use super::guest_memory_layout::{MAX_FORK_VMS_PER_BANK, EXEC_GENERATION, fork_vm_endpoint_index};
    use super::guest_memory::RpcEndpointTable;
    use core::sync::atomic::Ordering::Release;
    if !super::guest_memory_layout::LAUNCH.has_fork_pool() || MAX_FORK_VMS_PER_BANK == 0 { return; }
    static RPC_ENDPOINTS: RpcEndpointTable = RpcEndpointTable::new();
    static OTHER: RpcEndpointTable = RpcEndpointTable::new();
    let mut args = ExecArguments::new();
    args.capture_image_launch(b"\x03\x01old\0\0last\0PRIVATE=value\0", b"/script").unwrap();
    args.executable(&["/script", "/sh"], &[("/script", b"#!/sh -e\n"), ("/sh", b"\x7fELF")], 0).unwrap();
    let generation = &RPC_ENDPOINTS.socket_endpoint(fork_vm_endpoint_index(0)).unwrap().socket_control().fork_generation;
    RPC_ENDPOINTS.fork_vm_commands[0].wait(|cmd| args.publish(42, cmd));
    let mut out = [0xaa; 64];
    assert_eq!(RPC_ENDPOINTS.read_command(42, 0, &mut out), None);
    generation.store(42 | EXEC_GENERATION, Release);
    assert_eq!(OTHER.read_command(42, 0, &mut out), None);
    let expected = b"/sh\0-e\0/script\0\0last\0";
    assert_eq!(RPC_ENDPOINTS.read_command(42, 0, &mut out), Some(expected.len()));
    assert_eq!(&out[..expected.len()], expected);
    assert_eq!(out[expected.len()], 0xaa);
    assert_eq!(RPC_ENDPOINTS.read_command(42, 4, &mut out[..2]), Some(2));
    assert_eq!(&out[..2], b"-e");
    assert_eq!(RPC_ENDPOINTS.read_command(42, usize::MAX, &mut out), Some(0));
    use super::guest_memory::{ExtendedPageTable, LinuxPages, STACK_TOP, workload::FILES};
    use super::guest_memory_layout::{DomainKind, command_index};
    use super::service_request_encoding::READ;
    static HIGH: LinuxPages = LinuxPages::new();
    static RAM: GuestRam = GuestRam::with_test_bank(&HIGH, FILES, &RPC_ENDPOINTS);
    ExtendedPageTable::new().init(&RAM, DomainKind::Process(LaunchGrants::APPLICATION), crate::TEST_PROGRAM).unwrap();
    let descriptors = RPC_ENDPOINTS.packages().table(0).unwrap();
    let fd = descriptors.open(command_index(42).unwrap() as u64, false).unwrap();
    let dst = STACK_TOP - 64;
    let read = |n| super::workload_package::syscall(&RAM, &descriptors, READ, [fd, dst as u64, n, 0, 0, 0]);
    assert_eq!(read(4), Some(Ok(4)));
    assert_eq!(read(64), Some(Ok(expected.len() - 4)));
    assert!(RAM.read(dst, &mut out[..expected.len()-4]));
    assert_eq!(&out[..expected.len()-4], &expected[4..]);
    assert_eq!(read(64), Some(Ok(0)));
    generation.store(0, Release);
    assert_eq!(read(64), Some(Err(3)));
    assert_eq!(RPC_ENDPOINTS.read_command(42, 0, &mut out), None);
    generation.store(43 | EXEC_GENERATION, Release);
    assert_eq!(RPC_ENDPOINTS.read_command(43, 0, &mut out), None);
}

#[test]
fn script_header_selects_only_a_granted_interpreter() {
    let mut args = ExecArguments::new();
    let grants = ["/bin/sh"];
    for data in [b"\x7fELF".as_slice(), b"#!relative", b"#!/bin/sh\0", &[b'x'; 256]] {
        assert_eq!(args.interpreter(&grants, "./tool", data), Err(8));
    }
    assert_eq!(args.interpreter(&grants, "./tool", b"#!/other"), Err(2));
    args.capture_image_launch(b"\x02\x01old\0last\0K=V\0", b"./tool").unwrap();
    assert_eq!(args.interpreter(&grants, "./tool", b"#!/bin/sh -e\nbody"), Ok(0));
    assert_eq!(args.counts, [4, 1]);
    for (i, expected) in ["/bin/sh", "-e", "./tool", "last", "K=V"].iter().enumerate() {
        assert_eq!(args.strings[args.offsets[i]..].split(|&c| c == 0).next(), Some(expected.as_bytes()));
    }
}
