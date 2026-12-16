# SPDX-License-Identifier: GPL-2.0-only
"""Workload recipes for executable tags and multi-process command lines."""


def fork_programs(entry):
    # Tags are stable diagnostic IDs. Zero and one select built-in images.
    return [(entry, 2), ("/usr/bin/ruby3.3", 3), ("/opt/venv/bin/python3.14", 4),
            ("/bin/sh", 5), ("/usr/bin/id", 6), ("/usr/bin/rm", 7),
            ("/usr/bin/env", 8), ("/usr/bin/chmod", 9)]


def launch_arguments(executable, mode, args):
    """Return the main, writer and reader argv, preserving explicit main argv."""
    if executable != "sqlite3":
        return args, [], []
    if mode == "sqlite-contention":
        writer = [b'/sqlite3', b'-batch', b'/db', b'BEGIN IMMEDIATE; UPDATE t SET v=99;', b'.read /hold']
        reader = [b'/sqlite3', b'-batch', b'/db', b'.read /contend.sql']
        main = [b'/sqlite3', b'-batch', b'/db', b'CREATE TABLE t(v); INSERT INTO t VALUES(17);']
    else:
        writer = [b'/sqlite3', b'-batch', b'/db', b"SELECT 'fresh='||v FROM t WHERE k=1; PRAGMA cache_size=2; BEGIN IMMEDIATE; UPDATE t SET v=99 WHERE k=1; INSERT INTO t SELECT k+100,zeroblob(700) FROM t; COMMIT;"]
        reader = [b'/sqlite3', b'-batch', b'/db', b"SELECT 'recovered='||v||' count='||(SELECT count(*) FROM t) FROM t WHERE k=1; PRAGMA integrity_check;"]
        if mode == "sqlite-file":
            main = [b'/sqlite3', b'-batch', b'/db', b"PRAGMA page_size=1024; CREATE TABLE t(k INTEGER PRIMARY KEY,v); INSERT INTO t VALUES(1,17); WITH RECURSIVE n(x) AS (VALUES(2) UNION ALL SELECT x+1 FROM n WHERE x<12) INSERT INTO t SELECT x,zeroblob(700) FROM n; SELECT 'committed='||v FROM t WHERE k=1;"]
        else:
            main = [b'/sqlite3', b'-batch', b':memory:', b'CREATE TABLE t(x); INSERT INTO t VALUES(6),(7); BEGIN; INSERT INTO t VALUES(100); ROLLBACK; SELECT min(x)*max(x) FROM t;']
    return args or main, writer, reader
