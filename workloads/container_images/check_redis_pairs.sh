#!/bin/bash
# Reference for native deployments: identical service names in isolated networks.
set -euo pipefail
client_image=${1:?supply a local image containing Python and the redis package}
python=${2:-python3}
redis_image=${3:-redis:5.0}
project="toy-redis-$(cat /proc/sys/kernel/random/uuid)"
hosts_dir=$(mktemp -d)
script_dir=$(dirname "$(realpath "$0")")
cleanup() {
    rm -rf "$hosts_dir"
    for instance in a b; do
        docker rm -fv "$project-$instance-server" >/dev/null 2>&1 || true
        docker network rm "$project-$instance" >/dev/null 2>&1 || true
    done
}
trap cleanup EXIT
for instance in a b; do
    docker network create --internal "$project-$instance" >/dev/null
    docker run -d --pull=never --name "$project-$instance-server" \
        --network "$project-$instance" \
        "$redis_image" redis-server --save '' --appendonly no >/dev/null
    docker inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}} redis'         "$project-$instance-server" > "$hosts_dir/$instance.records"
    PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$script_dir" python3 - "$hosts_dir" "$instance" <<'PYHOSTS'
from pathlib import Path
import sys
from service_hosts import add_service_hosts

directory, instance = Path(sys.argv[1]), sys.argv[2]
add_service_hosts([], directory / (instance + ".records"), directory / instance)
PYHOSTS
    for ((attempt=0; attempt<50; attempt++)); do
        if [[ $(docker exec "$project-$instance-server" redis-cli ping 2>/dev/null) == PONG ]]; then break; fi
        sleep 0.1
    done
    [[ $(docker exec "$project-$instance-server" redis-cli ping) == PONG ]]
done
client_script=$(realpath "$(dirname "$0")/check_redis_client.py")
client() {
    docker run --rm --pull=never --network "$project-$1" \
        --mount "type=bind,src=$hosts_dir/$1,dst=/etc/hosts,readonly" \
        --mount "type=bind,src=$client_script,dst=/redis-check.py,readonly" \
        --entrypoint "$python" "$client_image" /redis-check.py "$1" "$2"
}
client a set
client b set
client a get
docker rm -fv "$project-a-server" >/dev/null
docker network rm "$project-a" >/dev/null
client b get
echo 'Both isolated pairs passed; the surviving pair retained its own value.'
