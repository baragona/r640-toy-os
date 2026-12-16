# SPDX-License-Identifier: GPL-2.0-only
# Supply the verified fetch_server_binaries.sh output as the binaries build context.
FROM scratch AS redis
COPY --from=binaries /redis-server /
ENTRYPOINT ["/redis-server", "--port", "8080", "--save", "", "--appendonly", "no", "--maxclients", "2", "--maxmemory", "8mb"]
CMD ["--bind", "127.0.0.1"]

FROM scratch AS memcached
COPY --from=binaries /memcached /
ENTRYPOINT ["/memcached", "-p", "8080", "-m", "4", "-c", "48", "-o", "no_modern,no_hashexpand"]
CMD ["-l", "127.0.0.1", "-t", "1"]

FROM scratch AS haproxy
COPY --from=binaries /haproxy /
COPY haproxy.cfg /
ENTRYPOINT ["/haproxy", "-db", "-f", "/haproxy.cfg"]

FROM scratch AS nginx
COPY --from=binaries /nginx /
COPY --from=binaries /transfer.bin /www/
COPY nginx.conf /
ENTRYPOINT ["/nginx", "-p", "/", "-e", "stderr", "-c", "/nginx.conf", "-g", "pid /tmp/nginx.pid;"]

FROM scratch AS bash
COPY --from=binaries /bash /bin/bash
ENTRYPOINT ["/bin/bash", "--noprofile", "--norc", "-c"]
CMD ["for n in 6 7; do ((sum+=n)); done; printf 'bash %s sum=%d\\n' \"$BASH_VERSION\" \"$sum\""]

FROM scratch AS sqlite3
COPY --from=binaries /sqlite3 /
ENTRYPOINT ["/sqlite3", "-batch", ":memory:"]
CMD ["CREATE TABLE t(x); INSERT INTO t VALUES(6),(7); BEGIN; INSERT INTO t VALUES(100); ROLLBACK; SELECT min(x)*max(x) FROM t;"]

FROM scratch AS curl
COPY --from=binaries /curl /
ENTRYPOINT ["/curl"]
CMD ["-q", "-4", "--noproxy", "*", "--max-time", "15", "--http1.0", "--fail-early", "-sSI", "-w", "%{remote_ip} %{http_code}\\n", "-o", "/dev/null", "http://1.1.1.1/", "-o", "/dev/null", "http://1.0.0.1/"]
