# SPDX-License-Identifier: GPL-2.0-only
# Repackage the pinned Debian redis:5.0 server and CLI with their glibc loader and
# libraries into a scratch image that runs redis-server without persistence.
FROM redis:5.0@sha256:fc5ecd863862f89f04334b7cbb57e93c9790478ea8188a49f6e57b0967d38c75 AS redis
RUN mkdir /libs && cd /lib/x86_64-linux-gnu && cp -L libc.so.6 libm.so.6 libpthread.so.0 libdl.so.2 /libs/ && cp -L /lib64/ld-linux-x86-64.so.2 /loader
FROM scratch
COPY --from=redis /usr/local/bin/redis-server /usr/local/bin/redis-cli /usr/local/bin/
COPY --from=redis /loader /lib64/ld-linux-x86-64.so.2
COPY --from=redis /libs/ /lib/x86_64-linux-gnu/
WORKDIR /data
ENTRYPOINT ["/usr/local/bin/redis-server"]
CMD ["--save", "", "--appendonly", "no"]
