# Native Redis health check

On the R640, Redis 5.0.14 logged `Ready to accept connections`. The resource
manager launched the image's `redis-cli ping` in another process VM in the
same container. The client printed `PONG` and exited with status 0. Both
binaries used the kernel guest's loopback path. Redis used four available
thread slots and the client had a separate socket mailbox.

To reproduce the payload, run the following from the repository root with
a local Linux/amd64 Redis 5.0.14 image and a new staging directory.

```bash
stage=$(mktemp -d)
tools=workloads/container_images
python3 "$tools/export_image.py" redis:5.0 "$stage/bundle" redis-server --save '' --appendonly no
python3 "$tools/package_files.py" "$stage/bundle" "$stage/payload" \
  /usr/local/bin/redis-server /usr/local/bin/redis-cli /usr/local/bin/docker-entrypoint.sh \
  /bin/sh /lib64/ld-linux-x86-64.so.2 /lib/x86_64-linux-gnu/{libc.so.6,libdl.so.2,libm.so.6,libpthread.so.0} \
  --executable /usr/local/bin/redis-server --argv redis-server --save '' --appendonly no
printf '%s\n' redis-cli ping > "$stage/payload/container-exec.argv"
docker buildx build --build-context linux-payload="$stage/payload" \
  --build-arg LINUX_MODE=container --build-arg LINUX_EXECUTABLE=redis-server \
  --build-arg LINUX_EXEC_CHILD=/usr/local/bin/redis-cli --build-arg LINUX_LISTEN_PORT=6379 \
  --build-arg CONTAINER_EXEC_AFTER_LISTEN=1 --build-arg WORKLOAD_NETWORK=loopback \
  --build-arg LINUX_DIAGNOSTIC=1 --target test-image -o type=local,dest="$stage/efi" .
```

Set the existing `TOY_IPV4`, `TOY_GATEWAY` and `LINUX_BIND` build arguments
for the test machine's LAN when using the diagnostic interface. The UDP
diagnostics report the console (`stdout`, padded to 256 bytes) and exit
records (`process-exits`, padded to 128 bytes). Check for both the client's
reply and its exit record. Build artifacts contain the selected image files.

This run selects the Redis executable directly. It covers native exec inside
one container. The two-container Python SET/GET and duplicate-deployment
tests still need their own native runs.

For a client image, put one IPv4 address and service name per line in a
`service-hosts` file in its payload directory, for example
`10.78.0.2 redis`. Use the address assigned on that deployment's network.
The build adds the records to that image's `/etc/hosts` and rejects duplicate
names. Each deployment can use the name `redis` independently. The network
attachment and routing for that address must be configured separately.
