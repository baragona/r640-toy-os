// SPDX-License-Identifier: GPL-2.0-only
#![forbid(unsafe_code)]

const AT_CLKTCK: u64 = 17;

// The loader places the image facts, environment count,
// argument count and argument pointers in the private shim boot page.
pub const HEADER_WORDS: usize = 7;
pub const BOOT_WORDS: usize = HEADER_WORDS + super::boot::EXEC_POINTERS;
pub const STACK_WORDS: usize = super::boot::EXEC_POINTERS + 3 + 28; // argc, terminators and 14 auxiliary pairs

pub fn initialize(out: &mut [u64; STACK_WORDS], boot: &[u64; BOOT_WORDS], filename: u64) -> Option<()> {
    let [phdr, phnum, interpreter, entry, random, envc, argc] = *boot.first_chunk::<HEADER_WORDS>()?;
    let argc = usize::try_from(argc).ok()?;
    let args = boot.get(HEADER_WORDS..HEADER_WORDS.checked_add(argc)?)?;
    let env_slots = usize::try_from(envc).ok()?;
    let start = HEADER_WORDS + argc;
    let env = boot.get(start..start.checked_add(env_slots)?)?;
    let vector = 3 + args.len() + env_slots;
    let user_id = u64::from(super::shim_syscalls::USER_ID);
    let aux = [
        [3, phdr], [4, 56], [5, phnum], [6, 4096], [7, interpreter],
        [9, entry], [25, random], [11, user_id], [12, user_id],
        [13, user_id], [14, user_id], [AT_CLKTCK, super::shim_syscalls::CLOCK_TICKS_PER_SECOND], [31, filename], [0, 0],
    ];
    if vector + aux.len() * 2 > out.len() { return None; }
    out[0] = argc as u64;
    for (slot, &arg) in out[1..].iter_mut().zip(args) { *slot = arg; }
    *out.get_mut(argc + 1)? = 0;
    for (slot, value) in out.get_mut(argc + 2..vector - 1)?.iter_mut().zip(env) { *slot = *value; }
    *out.get_mut(vector - 1)? = 0;
    out.get_mut(vector..vector + aux.len() * 2)?.copy_from_slice(aux.as_flattened());
    Some(())
}

#[test]
fn full_stack_keeps_environment_and_auxiliary_vector_within_the_header() {
    let mut boot = [0; BOOT_WORDS];
    let mut out = [u64::MAX; STACK_WORDS];
    boot[5] = 1;
    let argc = super::boot::EXEC_POINTERS - 1;
    boot[HEADER_WORDS + argc] = 0x1234;
    boot[6] = argc as u64;
    boot[HEADER_WORDS..HEADER_WORDS + argc].fill(0x9876);
    assert_eq!(initialize(&mut out, &boot, 0x4567), Some(()));
    assert_eq!(out[0], argc as u64);
    assert_eq!(&out[argc + 1..argc + 4], &[0, 0x1234, 0]);
    assert_eq!(&out[STACK_WORDS - 6..], &[17, 100, 31, 0x4567, 0, 0]);
    for count in [argc as u64 + 1, u64::MAX] {
        boot[6] = count;
        let original = out;
        assert_eq!(initialize(&mut out, &boot, 0x4567), None);
        assert_eq!(out, original);
    }
}

#[test]
fn environment_vector_ends_before_auxiliary_entries() {
    for environment in [&[][..], &[0x3000, 0x4000][..]] {
        let mut boot = [0; BOOT_WORDS];
        boot[5] = environment.len() as u64;
        boot[6] = 1;
        boot[7] = 0x2000;
        boot[8..8 + environment.len()].copy_from_slice(environment);
        let mut out = [u64::MAX; STACK_WORDS];
        initialize(&mut out, &boot, 0x4567).unwrap();
        assert_eq!(&out[..3], &[1, 0x2000, 0]);
        assert_eq!(&out[3..3 + environment.len()], environment);
        assert_eq!(&out[3 + environment.len()..5 + environment.len()], &[0, 3]);
    }
}
