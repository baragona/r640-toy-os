# SPDX-License-Identifier: GPL-2.0-only
# Cross-build static x86-64 CPython 3.12 plus the syscall probes; stages produce
# the http-python server image and the arithmetic-python probe image.
FROM --platform=$BUILDPLATFORM debian:bookworm-slim AS build
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential gcc-x86-64-linux-gnu libc6-dev-amd64-cross \
    ca-certificates curl xz-utils python3 && rm -rf /var/lib/apt/lists/*
WORKDIR /src
RUN curl -fsSLo python.tar.xz https://www.python.org/ftp/python/3.12.8/Python-3.12.8.tar.xz && \
    echo 'c909157bb25ec114e5869124cc2a9c4a4d4c1e957ca4ff553f1edc692101154e  python.tar.xz' | sha256sum -c - && \
    tar -xf python.tar.xz --strip-components=1 && rm python.tar.xz
# Regenerate the stock frozen-module tables with the startup codecs included.
RUN sed -i "s/#'<encodings\.\*>',/'<encodings>', 'encodings.aliases', 'encodings.utf_8', 'encodings.ascii',/" Tools/build/freeze_modules.py && \
    python3 Tools/build/freeze_modules.py
RUN mkdir /native && cd /native && /src/configure --without-ensurepip && make -j6 python
WORKDIR /target
RUN mkdir -p Modules && printf '%s\n' '*static*' '_socket socketmodule.c' 'select selectmodule.c' > Modules/Setup.local
RUN sed -i s@/usr/lib/x86_64-linux-gnu/@/usr/x86_64-linux-gnu/lib/@g /usr/x86_64-linux-gnu/lib/libm.a
COPY syscall_probes/probe_brk.S /tmp/
RUN x86_64-linux-gnu-gcc -nostdlib -static -Wl,-Ttext-segment=0x100000 /tmp/probe_brk.S -o probe-brk
RUN CC=x86_64-linux-gnu-gcc ac_cv_file__dev_ptmx=no ac_cv_file__dev_ptc=no \
    /src/configure --build="$(gcc -dumpmachine)" --host=x86_64-linux-gnu \
    --disable-ipv6 --with-build-python=/native/python --disable-shared --without-ensurepip --without-pymalloc && \
    make -j6 LINKFORSHARED=-static python && x86_64-linux-gnu-strip python && ! readelf -lW python | grep -q INTERP
COPY syscall_probes/probe_relro.S /tmp/
RUN x86_64-linux-gnu-gcc -nostdlib -static -Wl,-Ttext-segment=0x100000 /tmp/probe_relro.S -o probe-relro
COPY syscall_probes/probe_clock.c /tmp/
RUN x86_64-linux-gnu-gcc -static -Os -s /tmp/probe_clock.c -o probe-clock
COPY syscall_probes/probe_poll.c /tmp/
RUN x86_64-linux-gnu-gcc -static -Os -s /tmp/probe_poll.c -o probe-poll
COPY syscall_probes/probe_threads.c /tmp/
RUN x86_64-linux-gnu-gcc -static -pthread -Os -s /tmp/probe_threads.c -o probe-threads
COPY syscall_probes/probe_map.c /tmp/
RUN x86_64-linux-gnu-gcc -static -Os -s /tmp/probe_map.c -o probe-map
COPY syscall_probes/probe_file.c /tmp/
RUN x86_64-linux-gnu-gcc -static -Os -s /tmp/probe_file.c -o probe-file
COPY syscall_probes/probe_random.S /tmp/
RUN x86_64-linux-gnu-gcc -nostdlib -static -Wl,-Ttext-segment=0x100000 /tmp/probe_random.S -o probe-random
FROM build AS server-build
RUN cd /native && printf "%s\n" "*static*" "_struct _struct.c" > Modules/Setup.local && make -j6 python
WORKDIR /src
COPY freeze_http.py /tmp/
RUN python3 /tmp/freeze_http.py && python3 Tools/build/freeze_modules.py
WORKDIR /target
RUN awk '$1 ~ /^(array|math|_datetime|_struct|binascii|_random|_sha2|_bisect|_heapq|fcntl|_opcode|unicodedata)$/ {print}' Modules/Setup.stdlib >> Modules/Setup.local && \
    make -j6 LINKFORSHARED=-static python && x86_64-linux-gnu-strip python
FROM scratch AS http-python
COPY http_document_root/hello.txt /www/
COPY --from=server-build /target/python /python
ENV GLIBC_TUNABLES=glibc.malloc.arena_max=1
ENTRYPOINT ["/python", "-m", "http.server"]
CMD ["8080", "--bind", "0.0.0.0", "--directory", "/www"]
FROM scratch AS arithmetic-python
COPY --from=build /target/python /python
COPY --from=build /target/probe-brk /probe-brk
COPY --from=build /target/probe-random /probe-random
COPY --from=build /target/probe-relro /probe-relro
COPY --from=build /target/probe-file /probe-file
COPY --from=build /target/probe-clock /probe-clock
COPY --from=build /target/probe-poll /probe-poll
COPY --from=build /target/probe-threads /probe-threads
COPY --from=build /target/probe-map /probe-map
