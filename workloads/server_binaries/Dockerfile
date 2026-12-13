# SPDX-License-Identifier: GPL-2.0-only
# Supply the verified fetch.sh output as the binaries build context.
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
