# SPDX-License-Identifier: GPL-2.0-only
"""Workload recipes for executable tags and multi-process command lines."""


def fork_programs(entry):
    # Tags are stable diagnostic IDs. Zero and one select built-in images.
    return [(entry, 2), ("/usr/bin/ruby3.3", 3), ("/opt/venv/bin/python3.14", 4),
            ("/bin/sh", 5), ("/usr/bin/id", 6), ("/usr/bin/rm", 7),
            ("/usr/bin/env", 8), ("/usr/bin/chmod", 9)]


def launch_arguments(executable, mode, args):
    """Return the main, writer and reader argv, preserving explicit main argv."""
    if not args and mode != "container":
        if executable == "nginx":
            args = [b"/nginx", b"-p", b"/", b"-e", b"stderr", b"-c", b"/nginx.conf", b"-g", b"pid /tmp/nginx.pid;"]
        elif executable == "haproxy":
            args = [b"/haproxy", b"-db", b"-f", b"/haproxy.cfg"]
        elif executable == "openssl" and mode == "tls-server":
            args = b"/openssl s_server -4 -accept 8080 -cert /identity.pem -key /identity.pem -WWW".split()
        elif executable == "openssl":
            args = b"/openssl s_client -4 -quiet -connect 192.168.1.9:8080 -CAfile /ca.pem -verify_return_error -verify_hostname".split()
            args.append(b"wrong.test" if mode == "tls-client-wrong" else b"r640.test")
    if executable != "sqlite3":
        return args, [], []
    if mode == "sqlite-contention":
        writer = [b'/sqlite3', b'-batch', b'/tmp/db', b'BEGIN IMMEDIATE; UPDATE t SET v=99;', b'.read /hold']
        reader = [b'/sqlite3', b'-batch', b'/tmp/db', b'.read /contend.sql']
        main = [b'/sqlite3', b'-batch', b'/tmp/db', b'CREATE TABLE t(v); INSERT INTO t VALUES(17);']
    else:
        writer = [b'/sqlite3', b'-batch', b'/tmp/db', b"SELECT 'fresh='||v FROM t WHERE k=1; PRAGMA cache_size=2; BEGIN IMMEDIATE; UPDATE t SET v=99 WHERE k=1; INSERT INTO t SELECT k+100,zeroblob(700) FROM t; COMMIT;"]
        reader = [b'/sqlite3', b'-batch', b'/tmp/db', b"SELECT 'recovered='||v||' count='||(SELECT count(*) FROM t) FROM t WHERE k=1; PRAGMA integrity_check;"]
        if mode == "sqlite-file":
            main = [b'/sqlite3', b'-batch', b'/tmp/db', b"PRAGMA page_size=1024; CREATE TABLE t(k INTEGER PRIMARY KEY,v); INSERT INTO t VALUES(1,17); WITH RECURSIVE n(x) AS (VALUES(2) UNION ALL SELECT x+1 FROM n WHERE x<12) INSERT INTO t SELECT x,zeroblob(700) FROM n; SELECT 'committed='||v FROM t WHERE k=1;"]
        else:
            main = [b'/sqlite3', b'-batch', b':memory:', b'CREATE TABLE t(x); INSERT INTO t VALUES(6),(7); BEGIN; INSERT INTO t VALUES(100); ROLLBACK; SELECT min(x)*max(x) FROM t;']
    return args or main, writer, reader


def static_files(executable, mode, output, env):
    """Supply image entries only for standalone server binaries."""
    from pathlib import Path
    recipes = Path(__file__).parent.resolve() / "server_binaries"
    files = {}
    if executable == "nginx":
        files["/nginx.conf"] = recipes / "nginx.conf"
    elif executable == "haproxy":
        files["/haproxy.cfg"] = recipes / "haproxy.cfg"
    elif executable == "dropbearmulti":
        files["/auth/authorized_keys"] = env["AUTHORIZED_KEYS"]
        for name, data in (("shells", b"/bin/bash\n"),
                           ("passwd", b"toy:x:65534:65534:Toy user:/auth:/bin/bash\n")):
            source = output.with_suffix("." + name)
            source.write_bytes(data)
            files["/etc/" + name] = source
    elif executable == "sqlite3" and mode == "sqlite-contention":
        files["/contend.sql"] = recipes / "lock_contention.sql"
    elif executable == "openssl":
        if mode == "tls-server":
            files["/identity.pem"] = env["TLS_IDENTITY"]
        elif mode and mode.startswith("tls-client"):
            files["/ca.pem"] = env["TLS_CA"]
    if executable == "nginx" or (executable == "openssl" and mode == "tls-server"):
        transfer = output.with_suffix(".transfer")
        transfer.write_bytes(transfer_bytes())
        files["/www/transfer.bin" if executable == "nginx" else "/transfer.bin"] = transfer
    return [(name, str(path)) for name, path in files.items()]


def standalone_command(name, mode, root, env):
    """The command, environment and optional stream producer for a bare ELF."""
    from pathlib import Path
    sources = Path(__file__).resolve().parent
    bind = env.get("LINUX_BIND", "10.0.2.15").encode()
    port = env.get("LINUX_LISTEN_PORT", "8080").encode()
    args, environment, producer = [], [], []
    if name == "dropbearmulti":
        args = b"dropbear -i -E -m -s -w -k -z -R -D /auth".split()
        producer = b"/bin/bash --noprofile --norc -s".split()
    elif name == "memcached":
        args = [b"/memcached", b"-l", bind, b"-p", port,
                *b"-m 4 -c 48 -o no_modern,no_hashexpand -t".split(),
                b"2" if mode == "memcached-two" else b"1"]
    elif name == "redis-server":
        args = [b"/redis-server", b"--port", port, b"--bind", bind, b"--save", b"",
                *b"--appendonly no --maxclients 2 --maxmemory 8mb".split()]
    elif name == "bash":
        args = [b"/bin/bash", b"--noprofile", b"--norc", b"-c",
                b'for n in 6 7; do ((sum+=n)); done; printf \'bash %s sum=%d\\n\' "$BASH_VERSION" "$sum"']
    elif name == "node":
        diagnostic = env.get("LINUX_DIAGNOSTIC") == "1"
        scripts = sources / "node"
        script = (scripts / "http.js").read_bytes()
        if diagnostic and mode == "jit-bench":
            script = (scripts / "jit_bench.js").read_bytes()
        elif diagnostic:
            script = (scripts / "jit_check.js").read_bytes() + b"\n" + script
        args = [b"/node", b"--allow-natives-syntax" if diagnostic else b"--no-concurrent-recompilation",
                b"--v8-pool-size=1", b"--max-old-space-size=12", b"-e", script]
        environment = [b"PKG_EXECPATH=PKG_INVOKE_NODEJS"]
    elif name == "python":
        args = b"/python -I -S -c".split()
        if mode == "socket":
            args.append((sources / "python/socket_http.py").read_bytes())
        elif mode == "file":
            args.extend([(sources / "python/single_http.py").read_bytes(), bind])
        elif mode == "threaded":
            args = [b"/python", b"-m", b"http.server", port, b"--bind", bind, b"--directory", b"/www"]
        else:
            args.append(b"print(6 * 7)")
    if mode == "threaded" and not environment:
        library = root / "python312.zip"
        environment = [b"PYTHONHOME=/" if library.exists() and library.stat().st_size
                       else b"GLIBC_TUNABLES=glibc.malloc.arena_max=1"]
    return args, environment, producer


def transfer_bytes():
    return b"".join((i * 0x9e3779b1 & 0xffffffff).to_bytes(4, "little")
                    for i in range(128 * 1024 // 4))


def console_files(name, mode, output):
    if name != "openssl" or mode not in ("tls-client", "tls-client-wrong"):
        return None
    stdin, stdout = output.with_suffix(".stdin"), output.with_suffix(".stdout")
    stdin.write_bytes(b"GET /transfer.bin HTTP/1.0\r\n\r\n")
    stdout.write_bytes(b"HTTP/1.0 200 ok\r\nContent-type: text/plain\r\n\r\n" + transfer_bytes())
    return stdin, stdout
