// SPDX-License-Identifier: GPL-2.0-only
#![forbid(unsafe_code)]
// Lays out the initial userspace stack (argv, envp, auxv, strings, random
// seed) for the embedded workload before the first CPL3 entry.
#[allow(dead_code)]
mod workload {
    include!(env!("WORKLOAD_FILES"));
}

const STRING_BYTES: usize = super::launch_packet_limits::LAUNCH_BYTES - super::launch_packet_limits::STRING_OFFSET;

/// The initial userspace stack pages, laid out before entering CPL3.
#[repr(C)]
pub struct InitialStack {
    header: [u64; super::argv_environment_staging::STACK_WORDS],
    seed: [u64; super::launch_packet_limits::SEED_WORDS],
    strings: [u8; STRING_BYTES],
}
const _: () = assert!(core::mem::size_of::<InitialStack>() == super::launch_packet_limits::LAUNCH_BYTES);
const _: () = assert!(core::mem::offset_of!(InitialStack, strings) == super::launch_packet_limits::STRING_OFFSET);

impl InitialStack {
    pub fn initialize(&mut self, boot: &super::launch_packet_limits::LaunchPacket) -> Option<()> {
        let strings = self.strings.as_ptr() as usize;
        let random = self.seed.as_ptr() as u64;
        prepare(boot, strings, random, &mut self.strings, &mut self.header)?;
        self.seed = boot.entropy;
        Some(())
    }
}

pub fn prepare(
    boot: &super::launch_packet_limits::LaunchPacket,
    strings_base: usize,
    random: u64,
    strings: &mut [u8],
    header: &mut [u64; super::argv_environment_staging::STACK_WORDS],
) -> Option<()> {
    // The shim chooses argv and envp for the supplied executable variant.
    use super::launch_packet_limits::{MAIN, STREAM_WRITER, RECOVERY_CLIENT, STORAGE_WRITER};
    let role = boot.variant;
    if role == super::launch_packet_limits::EXEC {
        return super::argv_environment_staging::initialize(header, boot.aux_image()?, random, boot.exec_counts, boot.exec_filename);
    }
    let args: &[&[u8]] = if role == MAIN && !workload::ARGS.is_empty() {
        workload::ARGS
    } else {
        match option_env!("LINUX_EXECUTABLE") {
                Some("dropbearmulti") if role == STREAM_WRITER => &[b"/bin/bash", b"--noprofile", b"--norc", b"-s"],
                Some("dropbearmulti") => &[b"dropbear", b"-i", b"-E", b"-m", b"-s", b"-w", b"-k", b"-z", b"-R", b"-D", b"/auth"],
                Some("openssl") if option_env!("LINUX_MODE") == Some("tls-server") => &[
                    b"/openssl", b"s_server", b"-4", b"-accept", b"8080", b"-cert", b"/identity.pem",
                    b"-key", b"/identity.pem", b"-WWW",
                ],
                Some("openssl") => &[
                    b"/openssl", b"s_client", b"-4", b"-quiet", b"-connect", b"192.168.1.9:8080",
                    b"-CAfile", b"/ca.pem", b"-verify_return_error", b"-verify_hostname",
                    if option_env!("LINUX_MODE") == Some("tls-client-wrong") { b"wrong.test" } else { b"r640.test" },
                ],
                Some("memcached") => &[
                    b"/memcached", b"-l", env!("LINUX_BIND").as_bytes(), b"-p", b"8080",
                    b"-m", b"4", b"-c", b"48", b"-o", b"no_modern,no_hashexpand", b"-t",
                    if option_env!("LINUX_MODE") == Some("memcached-two") { b"2" } else { b"1" },
                ],
                Some("haproxy") => &[b"/haproxy", b"-db", b"-f", b"/haproxy.cfg"],
                Some("nginx") => &[b"/nginx", b"-p", b"/", b"-e", b"stderr", b"-c", b"/nginx.conf", b"-g", b"pid /nginx.pid;"],
                Some("redis-server") => &[
                    b"/redis-server", b"--port", b"8080", b"--bind", env!("LINUX_BIND").as_bytes(),
                    b"--save", b"", b"--appendonly", b"no", b"--maxclients", b"2",
                    b"--maxmemory", b"8mb",
                ],
                Some("bash") => &[b"/bin/bash", b"--noprofile", b"--norc", b"-c",
                    br#"for n in 6 7; do ((sum+=n)); done; printf 'bash %s sum=%d\n' "$BASH_VERSION" "$sum""#],
                Some("sqlite3") if option_env!("LINUX_MODE") == Some("sqlite-contention") && role == STORAGE_WRITER => &[
                    b"/sqlite3", b"-batch", b"/db", b"BEGIN IMMEDIATE; UPDATE t SET v=99;", b".read /hold",
                ],
                Some("sqlite3") if option_env!("LINUX_MODE") == Some("sqlite-contention") && role == RECOVERY_CLIENT => &[
                    b"/sqlite3", b"-batch", b"/db", b".read /contend.sql",
                ],
                Some("sqlite3") if option_env!("LINUX_MODE") == Some("sqlite-contention") => &[
                    b"/sqlite3", b"-batch", b"/db", b"CREATE TABLE t(v); INSERT INTO t VALUES(17);",
                ],
                Some("sqlite3") if role == STORAGE_WRITER => &[
                    b"/sqlite3", b"-batch", b"/db",
                    b"SELECT 'fresh='||v FROM t WHERE k=1; PRAGMA cache_size=2; BEGIN IMMEDIATE; UPDATE t SET v=99 WHERE k=1; INSERT INTO t SELECT k+100,zeroblob(700) FROM t; COMMIT;",
                ],
                Some("sqlite3") if role == RECOVERY_CLIENT => &[
                    b"/sqlite3", b"-batch", b"/db",
                    b"SELECT 'recovered='||v||' count='||(SELECT count(*) FROM t) FROM t WHERE k=1; PRAGMA integrity_check;",
                ],
                Some("sqlite3") if option_env!("LINUX_MODE") == Some("sqlite-file") => &[
                    b"/sqlite3", b"-batch", b"/db",
                    b"PRAGMA page_size=1024; CREATE TABLE t(k INTEGER PRIMARY KEY,v); INSERT INTO t VALUES(1,17); WITH RECURSIVE n(x) AS (VALUES(2) UNION ALL SELECT x+1 FROM n WHERE x<12) INSERT INTO t SELECT x,zeroblob(700) FROM n; SELECT 'committed='||v FROM t WHERE k=1;",
                ],
                Some("sqlite3") => &[
                    b"/sqlite3", b"-batch", b":memory:",
                    b"CREATE TABLE t(x); INSERT INTO t VALUES(6),(7); BEGIN; INSERT INTO t VALUES(100); ROLLBACK; SELECT min(x)*max(x) FROM t;",
                ],
                Some("node") => &[
                    b"/node",
                    if option_env!("LINUX_DIAGNOSTIC") == Some("1") {
                        b"--allow-natives-syntax"
                    } else {
                        b"--no-concurrent-recompilation"
                    },
                    b"--v8-pool-size=1",
                    b"--max-old-space-size=12",
                    b"-e",
                    if option_env!("LINUX_DIAGNOSTIC") == Some("1") && option_env!("LINUX_MODE") == Some("jit-bench") {
                        include_bytes!("../workloads/node/jit_bench.js")
                    } else if option_env!("LINUX_DIAGNOSTIC") == Some("1") {
                        concat!(
                            include_str!("../workloads/node/jit_check.js"),
                            "\n",
                            include_str!("../workloads/node/http.js")
                        )
                        .as_bytes()
                    } else {
                        include_bytes!("../workloads/node/http.js")
                    },
                ],
                Some("python") => match option_env!("LINUX_MODE") {
                    Some("socket") => &[
                        b"/python",
                        b"-I",
                        b"-S",
                        b"-c",
                        include_bytes!("../workloads/python/socket_http.py"),
                    ],
                    Some("file") => &[
                        b"/python",
                        b"-I",
                        b"-S",
                        b"-c",
                        include_bytes!("../workloads/python/single_http.py"),
                        env!("LINUX_BIND").as_bytes(),
                    ],
                    Some("threaded") => &[
                        b"/python",
                        b"-m",
                        b"http.server",
                        b"8080",
                        b"--bind",
                        env!("LINUX_BIND").as_bytes(),
                        b"--directory",
                        b"/www",
                    ],
                    _ => &[b"/python", b"-I", b"-S", b"-c", b"print(6 * 7)"],
                },
                _ => &[env!("LINUX_EXECUTABLE").as_bytes()],
            }
    };

    let env: Option<&[u8]> = match (option_env!("LINUX_EXECUTABLE"), option_env!("LINUX_MODE")) {
        (Some("node"), _) => Some(b"PKG_EXECPATH=PKG_INVOKE_NODEJS"),
        (_, Some("threaded")) if include_bytes!(env!("PYTHON_ZIP")).is_empty() => {
            Some(b"GLIBC_TUNABLES=glibc.malloc.arena_max=1")
        }
        (_, Some("threaded")) => Some(b"PYTHONHOME=/"),
        _ => None,
    };
    let mut cursor = 0usize;
    let mut copy = |arg: &[u8]| {
        let start = cursor;
        let end = start.checked_add(arg.len())?;
        strings.get_mut(start..end)?.copy_from_slice(arg);
        *strings.get_mut(end)? = 0;
        cursor = end + 1;
        strings_base
            .checked_add(start)
            .map(|p| p as u64)
    };
    let pointers = &mut header[..super::launch_packet_limits::EXEC_POINTERS];
    let mut envc = 0;
    for (i, arg) in args.iter().enumerate() {
        *pointers.get_mut(i)? = copy(arg)?;
    }
    let default = env.into_iter();
    let custom = workload::ENVIRONMENT.iter().copied().filter(|_| role == MAIN);
    let environment = custom.chain(default.filter(|_| role != MAIN || workload::ENVIRONMENT.is_empty()));
    for (index, value) in environment.enumerate() {
        *pointers.get_mut(args.len() + index)? = copy(value)?;
        envc += 1;
    }
    let filename = pointers[0];
    super::argv_environment_staging::initialize(header, boot.aux_image()?, random, [args.len() as u64, envc], filename)
}

#[cfg(test)]
#[test]
fn auxiliary_vector_points_to_this_process_entropy() {
    let mut stack = InitialStack { header: [0; super::argv_environment_staging::STACK_WORDS], seed: [0; 2],
        strings: [0; STRING_BYTES] };
    let mut boot = super::launch_packet_limits::LaunchPacket { entropy: [0x1234, 0x5678], ..Default::default() };
    boot.header.0.copy_from_slice(&include_bytes!(env!("LINUX_HTTPD"))[..64]);
    stack.initialize(&boot).unwrap();
    let argc = stack.header[0] as usize;
    let env = &stack.header[argc + 2..];
    let aux = &env[env.iter().position(|&value| value == 0).unwrap() + 1..];
    assert_eq!(aux.chunks_exact(2).find(|pair| pair[0] == 25).unwrap()[1], stack.seed.as_ptr() as u64);
    assert_eq!(stack.seed, boot.entropy);
}
