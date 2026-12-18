# SPDX-License-Identifier: GPL-2.0-only
# Source after resolving the image entry point and before building any guest.
if [ "${LINUX_MODE:-}" = python-prefork ]; then export LAUNCH_FORK_GROUP=1; fi
if [ -n "${LINUX_EXEC_CHILD:-}" ]; then export LAUNCH_EXEC=1; fi
if [ "${LINUX_MODE:-}" = sqlite-contention ]; then export LAUNCH_CONTENTION=1; fi
case "${LINUX_MODE:-}" in
    sqlite-contention|sqlite-file)
        if [ "${LINUX_SQLITE_FILE:-}" = 1 ]; then export GRANT_RAM_FILES=1; fi
if [ "${LINUX_EXECUTABLE:-}" = sqlite3 ] && [ "${LINUX_DIAGNOSTIC:-}" = 1 ]; then
            export LAUNCH_RECOVERY=1
        fi ;;
esac
if [ "${LINUX_EXECUTABLE:-}" = nginx ] && [ "${LINUX_MODE:-}" != container ]; then
    export WORKLOAD_RUNTIME_DIR=/tmp
fi
if [ "${LINUX_EXECUTABLE:-}" = dropbearmulti ] && [ "${LINUX_MODE:-}" != container ]; then
    export WORKLOAD_RUNTIME_DIR=/usr/local/crosware/etc/dropbear
fi
if [ "${LINUX_SQLITE_FILE:-}" = 1 ]; then export GRANT_RAM_FILES=1; fi
if [ "${LINUX_EXECUTABLE:-}" = sqlite3 ] && [ "${LINUX_MODE:-}" != container ]; then export GRANT_RAM_FILES=1; fi
case "${LINUX_MODE:-}" in
    container) export IMAGE_CONTAINER=1 ;;
    python-web) export IMAGE_MEMORY_MIB=128 ;;
esac
if [ "${LINUX_MODE:-}" != container ]; then
    case "${LINUX_EXECUTABLE:-}" in
        dropbearmulti) export STREAM_WRITER_GRANTED=1 ;;
        mawk) export IMAGE_HEAP_PAGES=2048 ;;
        redis-server|haproxy|memcached) export IMAGE_MEMORY_MIB=64 ;;
    esac
fi
if [ -n "${WORKLOAD_RUNTIME_DIR:-}" ]; then export CONTAINER_RUNTIME_DIR=$WORKLOAD_RUNTIME_DIR; fi
if [ -s /tmp/extra-linux/python312.zip ] && [ -z "${IMAGE_MEMORY_MIB:-}" ]; then export IMAGE_MEMORY_MIB=48; fi
