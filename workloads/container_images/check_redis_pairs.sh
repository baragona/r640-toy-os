#!/bin/bash
# Reference for native deployments: identical service names in isolated networks.
set -euo pipefail
client_image=${1:?supply a local image containing Python and the redis package}
python=${2:-python3}
redis_image=${3:-redis:5.0}
project="toy-redis-$(cat /proc/sys/kernel/random/uuid)"
cleanup() {
    for instance in a b; do
        docker rm -fv "$project-$instance-server" >/dev/null 2>&1 || true
        docker network rm "$project-$instance" >/dev/null 2>&1 || true
    done
}
trap cleanup EXIT
for instance in a b; do
    docker network create --internal "$project-$instance" >/dev/null
    docker run -d --pull=never --name "$project-$instance-server" \
        --network "$project-$instance" --network-alias redis \
        "$redis_image" redis-server --save '' --appendonly no >/dev/null
    for ((attempt=0; attempt<50; attempt++)); do
        if [[ $(docker exec "$project-$instance-server" redis-cli ping 2>/dev/null) == PONG ]]; then break; fi
        sleep 0.1
    done
    [[ $(docker exec "$project-$instance-server" redis-cli ping) == PONG ]]
done
client() {
    docker run --rm -i --pull=never --network "$project-$1" "$client_image" "$python" - "$1" "$2" <<'PY'
import sys
from redis import Redis
instance, action = sys.argv[1:]
client = Redis(host="redis", port=6379, socket_timeout=5)
if action == "set":
    assert client.set("same-key", instance)
assert client.get("same-key") == instance.encode()
PY
}
client a set
client b set
client a get
docker rm -fv "$project-a-server" >/dev/null
docker network rm "$project-a" >/dev/null
client b get
echo 'Both isolated pairs passed; the surviving pair retained its own value.'
