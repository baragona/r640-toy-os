# SPDX-License-Identifier: GPL-2.0-only
# Resolve one service's local bind address and remote destination. A pair
# normally grants both directions. A directed link grants only one side
# the listener, optionally on a separate region alongside other routes.
grant_streams() {
    unset STREAM_CONNECT_IPV4 STREAM_LISTEN_IPV4
    [ "${PRIVATE_STREAM:-0}" = 1 ] || return 0
    case "$1" in
        accept) expected=${TOY_IPV4:?} ;;
        connect) expected=${STREAM_PEER_IPV4:?} ;;
        pair) expected= ;;
        *) return 1 ;;
    esac
    if [ -n "$expected" ] && [ "${STREAM_TARGET_IPV4:-}" != "$expected" ] &&
        [ "${STREAM_TARGET_IPV4:-}" != 0x7f000001 ]; then
        echo "Stream destination must match the listener address or its loopback alias" >&2
        return 1
    fi
    case "$1" in
        pair)
            export STREAM_CONNECT_IPV4=${STREAM_PEER_IPV4:?}
            export STREAM_LISTEN_IPV4=${TOY_IPV4:?} ;;
        accept)
            export STREAM_LISTEN_IPV4=${STREAM_TARGET_IPV4:?}
            if [ -n "${LOOPBACK_IMAGE_FILES:-}" ]; then
                export STREAM_CONNECT_IPV4=${STREAM_PEER_IPV4:?}
            fi ;;
        connect)
            export STREAM_CONNECT_IPV4=${STREAM_TARGET_IPV4:?} ;;
        *) return 1 ;;
    esac
}
