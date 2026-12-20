// SPDX-License-Identifier: GPL-2.0-only
#![forbid(unsafe_code)]
// Builds the argc/argv/envp/auxv header at the start of a Linux user stack
// from staged pointer arrays (initial launch and exec).

const AT_SYSINFO_EHDR: u64 = 33;
const AT_CLKTCK: u64 = 17;

pub const STACK_WORDS: usize = super::launch_packet_limits::EXEC_POINTERS + super::launch_packet_limits::STACK_FIXED_WORDS;

/// The monitor (exec) or guest kernel (initial launch) stages consecutive argv and
/// envp pointers at the start of the user stack. Insert argc and both nulls
/// in place, moving the environment first so overlapping copies are safe.
pub fn initialize(out: &mut [u64; STACK_WORDS], image: [u64; 4], random: u64, counts: [u64; 2], filename: u64) -> Option<()> {
    let [phdr, phnum, interpreter, entry] = image;
    let [argc, envc] = counts.map(|n| n as usize);
    let total = argc.checked_add(envc)?;
    if total > super::launch_packet_limits::EXEC_POINTERS { return None; }
    let vector = 3 + total;
    let user_id = u64::from(super::guest_kernel_local_syscalls::USER_ID);
    let aux = [
        [3, phdr], [4, 56], [5, phnum], [6, 4096], [7, interpreter],
        [9, entry], [25, random], [11, user_id], [12, user_id],
        [13, user_id], [14, user_id], [AT_SYSINFO_EHDR, super::guest_kernel_local_syscalls::VDSO as u64],
        [AT_CLKTCK, super::guest_kernel_local_syscalls::CLOCK_TICKS_PER_SECOND], [31, filename], [0, 0],
    ];
    if vector + aux.len() * 2 > out.len() { return None; }
    for i in (0..total).rev() {
        *out.get_mut(i + if i < argc { 1 } else { 2 })? = *out.get(i)?;
    }
    out[0] = argc as u64;
    *out.get_mut(argc + 1)? = 0;
    *out.get_mut(vector - 1)? = 0;
    out.get_mut(vector..vector + aux.len() * 2)?.copy_from_slice(aux.as_flattened());
    Some(())
}

#[test]
fn full_stack_keeps_environment_and_auxiliary_vector_within_the_header() {
    let mut out = [u64::MAX; STACK_WORDS];
    let argc = super::launch_packet_limits::EXEC_POINTERS - 1;
    out[argc] = 0x1234;
    out[..argc].fill(0x9876);
    assert_eq!(initialize(&mut out, [0; 4], 0, [argc as u64, 1], 0x4567), Some(()));
    assert_eq!(out[0], argc as u64);
    assert_eq!(&out[argc + 1..argc + 4], &[0, 0x1234, 0]);
    assert_eq!(&out[STACK_WORDS - 8..], &[33, super::guest_kernel_local_syscalls::VDSO as u64, 17, 100, 31, 0x4567, 0, 0]);
    for count in [argc as u64 + 1, u64::MAX] {
        let original = out;
        assert_eq!(initialize(&mut out, [0; 4], 0, [count, 1], 0x4567), None);
        assert_eq!(out, original);
    }
}

#[test]
fn environment_vector_ends_before_auxiliary_entries() {
    for environment in [&[][..], &[0x3000, 0x4000][..]] {
        let mut out = [u64::MAX; STACK_WORDS];
        out[0] = 0x2000;
        out[1..1 + environment.len()].copy_from_slice(environment);
        initialize(&mut out, [0; 4], 0, [1, environment.len() as u64], 0x4567).unwrap();
        assert_eq!(&out[..3], &[1, 0x2000, 0]);
        assert_eq!(&out[3..3 + environment.len()], environment);
        assert_eq!(&out[3 + environment.len()..5 + environment.len()], &[0, 3]);
    }
}
