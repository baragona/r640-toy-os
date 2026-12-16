#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Run sequentially to keep peak memory down. BuildKit reuses unchanged checks.
set -eu
cd "$(dirname "$0")"
for target in local-check production-check; do
    docker buildx build --progress=plain --target "$target" .
done
