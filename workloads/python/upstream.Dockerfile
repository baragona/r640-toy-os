# SPDX-License-Identifier: GPL-2.0-only
# Package the pinned python-build-standalone musl CPython 3.12 executable and a
# zipped stdlib subset into a scratch image serving /www via http.server.
FROM --platform=linux/amd64 debian:bookworm-slim AS package
ARG URL=https://github.com/astral-sh/python-build-standalone/releases/download/20241016/cpython-3.12.7%2B20241016-x86_64-unknown-linux-musl-install_only_stripped.tar.gz
ADD --checksum=sha256:9314cb4d5aa525f2dc9f8d6ac204bebcfdfa8eb0dd4d3788af68769184355484 ${URL} /upstream.tar.gz
RUN mkdir /out && tar -xzf /upstream.tar.gz && cp /python/bin/python3.12 /out/python && cp /python/lib/python3.12/LICENSE.txt /out/PYTHON-LICENSE.txt && echo '5d65244413b3828072a1d004999529b03ab9b5adece1987f083adc074e8ba898  /out/python' | sha256sum -c -
COPY upstream_stdlib.py /tmp/
RUN /python/bin/python3.12 -I -S /tmp/upstream_stdlib.py
FROM scratch
COPY http_document_root/hello.txt /www/
COPY --from=package /out/python /out/PYTHON-LICENSE.txt /
COPY --from=package /out/python312.zip /lib/python312.zip
ENV PYTHONHOME=/
ENTRYPOINT ["/python", "-m", "http.server"]
CMD ["8080", "--bind", "0.0.0.0", "--directory", "/www"]
