# SPDX-License-Identifier: GPL-2.0-only
# Scratch image with the pinned static Node.js v22 executable, http.js and
# hello.txt; runs the HTTP demo on port 8080 with a small V8 heap.
FROM scratch
ADD --chmod=0755 --checksum=sha256:0e23c2b0b18cb6b566bf986e38009fca3c9afba55cf6b8ab5688f895459e6e2c https://github.com/yao-pkg/pkg-fetch/releases/download/v3.6/node-v22.23.5-linuxstatic-x64 /node
COPY node/http.js /http.js
COPY python/http_document_root/hello.txt /www/
ENV PKG_EXECPATH=PKG_INVOKE_NODEJS
ENTRYPOINT ["/node", "--no-concurrent-recompilation", "--v8-pool-size=1", "--max-old-space-size=12"]
CMD ["-e", "require('/http.js')"]
