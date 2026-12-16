# SPDX-License-Identifier: GPL-2.0-only
# Source after resolving the image entry point and before building any guest.
if [ "${LINUX_MODE:-}" = python-prefork ]; then export LAUNCH_FORK_GROUP=1; fi
if [ -n "${LINUX_EXEC_CHILD:-}" ]; then export LAUNCH_EXEC=1; fi
if [ "${LINUX_MODE:-}" = sqlite-contention ]; then export LAUNCH_CONTENTION=1; fi
case "${LINUX_MODE:-}" in
    sqlite-contention|sqlite-file)
        if [ "${LINUX_EXECUTABLE:-}" = sqlite3 ] && [ "${LINUX_DIAGNOSTIC:-}" = 1 ]; then
            export LAUNCH_RECOVERY=1
        fi ;;
esac
