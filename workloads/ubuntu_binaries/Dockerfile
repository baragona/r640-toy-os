# SPDX-License-Identifier: GPL-2.0-only
# Extract Ubuntu 24.04 grep, sed and mawk with their loader and shared libraries
# into scratch images (grep, sed, syscall-benchmark) that read /www/hello.txt.
FROM --platform=linux/amd64 ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391 AS ubuntu
RUN mkdir /payload && cp -L /usr/bin/grep /usr/bin/sed /lib64/ld-linux-x86-64.so.2 /lib/x86_64-linux-gnu/libc.so.6 /lib/x86_64-linux-gnu/libpcre2-8.so.0 /lib/x86_64-linux-gnu/libselinux.so.1 /lib/x86_64-linux-gnu/libacl.so.1 /payload/
FROM ubuntu AS bench
RUN mkdir /benchmark && cp -L /usr/bin/mawk /lib64/ld-linux-x86-64.so.2 /lib/x86_64-linux-gnu/libc.so.6 /lib/x86_64-linux-gnu/libm.so.6 /benchmark/
FROM scratch AS runtime
COPY python/http_document_root/hello.txt /www/
COPY --from=ubuntu /payload/ld-linux-x86-64.so.2 /lib64/
COPY --from=ubuntu /payload/libc.so.6 /lib/x86_64-linux-gnu/
FROM runtime AS syscall-benchmark
COPY --from=bench /benchmark/libm.so.6 /lib/x86_64-linux-gnu/
COPY --from=bench /benchmark/mawk /usr/bin/
ENTRYPOINT ["/usr/bin/mawk"]
CMD ["BEGIN { p=\"/www/hello.txt\"; for(i=0;i<20000;i++){ if ((getline row <p)!=1 || row!=\"Hello from the R640 Python server.\") exit 3; close(p) } print i }"]
FROM runtime AS sed
COPY --from=ubuntu /payload/sed /usr/bin/
COPY --from=ubuntu /payload/libpcre2-8.so.0 /payload/libselinux.so.1 /payload/libacl.so.1 /lib/x86_64-linux-gnu/
ENTRYPOINT ["/usr/bin/sed"]
CMD ["s/Python/Ubuntu/", "/www/hello.txt"]
FROM runtime AS grep
COPY --from=ubuntu /payload/grep /usr/bin/
COPY --from=ubuntu /payload/libpcre2-8.so.0 /lib/x86_64-linux-gnu/
ENTRYPOINT ["/usr/bin/grep"]
CMD ["-oP", "(?<=the )R[0-9]+", "/www/hello.txt"]
