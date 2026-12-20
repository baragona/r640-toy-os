# Container images

Tools that turn local OCI images into native toy OS payloads (merged rootfs,
launch configuration, files.list), plus the Redis checks.

## Files

- [deployment.py](deployment.py) applies runtime mounts and launch overrides to a private view of the image.
- [oci.md](oci.md): how to package an OCI image for the toy OS.
- [redis_health_check.md](redis_health_check.md): native Redis health-check results and procedure.
- [package_oci.py](package_oci.py): convert an OCI layout or archive into a native Linux/amd64 payload.
- [export_image.py](export_image.py): export a local image as a merged rootfs tar and launch configuration.
- [package_files.py](package_files.py): package selected image files for the files.list loader.
- [image_files.py](image_files.py): read image files with guest path semantics without extracting.
- [launch_config.py](launch_config.py): resolve the image-owned part of a native launch.
- [service_hosts.py](service_hosts.py): build an image-local `/etc/hosts` from deployment records.
- [test_package_oci.py](test_package_oci.py): offline integration tests (needs skopeo and umoci).
- [check_redis_client.py](check_redis_client.py): Redis client using the service name and a shared key.
- [check_redis_pairs.sh](check_redis_pairs.sh): reference native run of identical service names in isolated networks.

- [file_payload.py](file_payload.py) writes a separate, deduplicated file payload for the monitor reader.
- [stream_oci.py](stream_oci.py) streams an OCI layout by manifest digest to the resource manager import decoder. It needs neither Docker nor a build directory.
