#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-2.0-only
use super::{
    channel::{Direction, Endpoint, Received, Role},
    linux_syscalls::Process,
    memory::{self, Ept, Ram, PAGE, STACK_TOP},
    kernel_requests::{HEADER, LIMIT},
    threads::Threads,
    vmx::Registers,
};

struct Generator(u64);

impl Generator {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn argument(&mut self) -> u64 {
        let size = [0, 1, 4, 8, 12, 16, 32, 64, 1024, 1025, 4095, 4096];
        match self.next() % 4 {
            0 => self.next(),
            1 => size[self.next() as usize % size.len()],
            2 => (STACK_TOP as u64).wrapping_sub(self.next() % 65),
            _ => [0, memory::GDT as u64, u64::MAX, (STACK_TOP - PAGE) as u64]
                [self.next() as usize % 4],
        }
    }
}

#[test]
fn generated_linux_syscalls_preserve_private_memory_and_bound_ipc() {
    static HIGH: memory::LinuxPages = memory::LinuxPages::new();
    static RAM: Ram = Ram::with_linux_pages(&HIGH);
    let mut ept = Ept::new();
    ept.init(&RAM, Role::Linux, include_bytes!(env!("LINUX_HTTPD")))
        .unwrap();
    let mut protected = [0; 32];
    assert!(RAM.read(memory::GDT, &mut protected));
    assert!(!RAM.user_range(memory::GDT, protected.len(), true));

    // Other parallel host tests use mailbox slots 0, 2 and 3.
    let endpoint = memory::socket_endpoint(1).unwrap();
    let kernel = Endpoint {
        outbound: Direction::SocketReturn,
        own: endpoint.peer,
        peer: endpoint.own,
    };
    let mut process = Process::new(1);
    let seed = std::env::var("TOY_FUZZ_SEED").map_or(0x640, |s| s.parse().unwrap());
    assert_ne!(seed, 0);
    let mut rng = Generator(seed);
    let numbers = [
        0,
        1,
        2,
        3,
        4,
        5,
        7,
        8,
        9,
        10,
        11,
        12,
        13,
        14,
        16,
        19,
        20,
        23,
        39,
        41,
        43,
        44,
        45,
        46,
        47,
        48,
        49,
        50,
        51,
        54,
        56,
        60,
        72,
        79,
        82,
        89,
        102,
        104,
        107,
        108,
        158,
        186,
        202,
        217,
        218,
        228,
        231,
        233,
        257,
        262,
        270,
        271,
        281,
        288,
        290,
        291,
        293,
        302,
        318,
        u64::MAX,
    ];
    for round in 0..1024 {
        let mut threads = Threads::new();
        for nr in numbers {
            let mut regs = Registers::new();
            for i in [5, 4, 3, 9, 7, 8] {
                regs.gpr[i] = rng.argument();
            }
            regs.gpr[0] = nr;
            let context = (seed, round, nr, regs.gpr);
            if threads.call(&RAM, &mut regs).is_none() {
                let alive = process.call(&RAM, &mut regs.gpr);
                assert_eq!(alive, Some(!matches!(nr, 60 | 231)), "{context:?}");
            }
            let mut packet = [0; HEADER + LIMIT];
            match kernel.receive(&mut packet) {
                Received::Empty => (),
                Received::Message(n) => {
                    assert!((HEADER..=packet.len()).contains(&n), "{context:?}");
                    assert!(!process.ready(&RAM, &mut regs.gpr[0]), "{context:?}");
                    // A peer errno must complete exactly this call without copying data.
                    assert!(kernel.send(&(-9i64).to_le_bytes()));
                    assert!(process.ready(&RAM, &mut regs.gpr[0]), "{context:?}");
                    assert_eq!(regs.gpr[0] as i64, -9, "{context:?}");
                }
                Received::Invalid => panic!("invalid outgoing IPC: {context:?}"),
            }
            ept.check_isolation(&RAM, Role::Linux);
            let mut after = [0; 32];
            assert!(RAM.read(memory::GDT, &mut after));
            assert_eq!(after, protected, "{context:?}");
        }
    }
}
