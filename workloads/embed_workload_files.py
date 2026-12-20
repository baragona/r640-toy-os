# SPDX-License-Identifier: GPL-2.0-only
"""Embed optional read-only workload files listed as guest-path / payload-filename."""
from bisect import bisect_left
import argparse
import filecmp
import json
import os
import pathlib
import struct

from launch_programs import fork_programs, launch_arguments, static_files, standalone_command, console_files
from container_images.service_hosts import add_service_hosts

parser = argparse.ArgumentParser()
parser.add_argument("root", type=pathlib.Path)
parser.add_argument("output", type=pathlib.Path)
parser.add_argument("program")
parser.add_argument("--mount", nargs=2, action="append", metavar=("SOURCE", "TARGET"))
parser.add_argument("--env-json", type=pathlib.Path)
parser.add_argument("--working-directory")
options = parser.parse_args()
root, output = options.root, options.output
program = root / options.program
manifest = root / "files.list"
rows = []
producer = []
console = None
writer_args = reader_args = []
args = []
environment = []
# Launch packet limits shared with abi/launch_packet_limits.rs. The monitor
# owns the auxiliary vector and reserves space for it separately.
EXEC_POINTERS = 479
STRING_BYTES = 64 * 1024
image_request = os.environ.get("IMAGE_LAUNCH_REQUEST")

def needs_interpreter(path):
    if not path.is_file():
        return False
    elf = path.read_bytes()
    if elf[:5] != b"\x7fELF\x02":
        return False
    offset, = struct.unpack_from("<Q", elf, 32)
    stride, count = struct.unpack_from("<HH", elf, 54)
    return any(struct.unpack_from("<I", elf, offset + i * stride)[0] == 3 for i in range(count))


if image_request or (root / (program.name + ".path")).exists() or needs_interpreter(program) or os.environ.get("LINUX_EXEC_CHILD"):
    arguments = root / (program.name + ".argv")
    if arguments.exists():
        args = arguments.read_bytes().splitlines()
    envfile = root / (program.name + ".env")
    if envfile.exists():
        environment = envfile.read_bytes().splitlines()
        names = [item.partition(b"=")[0] for item in environment]
        if (len(names) != len(set(names))
                or any(not key or b"=" not in item or b"\0" in item
                       for key, item in zip(names, environment))):
            raise ValueError("invalid workload environment")
    for line in manifest.read_text().splitlines():
        guest, source = line.rsplit(None, 1)
        if not guest.startswith("/") or pathlib.Path(source).name != source:
            raise ValueError(line)
        rows.append((guest, str(root / source)))
elif os.environ.get("LINUX_MODE") != "container":
    mode = os.environ.get("LINUX_MODE")
    console = console_files(program.name, mode, output)
    rows = static_files(program.name, mode, output, os.environ)
    if program.name == "python":
        archive = root / "python312.zip"
        if archive.exists() and archive.stat().st_size:
            rows.append(("/lib/python312.zip", str(archive)))
        if mode in ("file", "threaded"):
            document = pathlib.Path(__file__).resolve().parent / "python/http_document_root/hello.txt"
            rows.append(("/www/hello.txt", str(document)))
    if program.name == "node":
        rows.append(("/node", str(program)))
    args, environment, producer = standalone_command(program.name, mode, root, os.environ)
    args, writer_args, reader_args = launch_arguments(program.name, mode, args)
if not args and not image_request:
    args = [program.name.encode()]


if len(dict(rows)) != len(rows):
    raise ValueError("duplicate guest path")
link_file = root / "symlinks.json"
links = json.loads(link_file.read_text()) if link_file.exists() else {}

executable_list = root / "executables.list"
programs = executable_list.read_text().splitlines() if executable_list.exists() else []
directory_file = root / "directories.list"
directories = set(directory_file.read_text().splitlines()) if directory_file.exists() else set()
cwd_file = root / "working-directory"
cwd = cwd_file.read_text() if cwd_file.is_file() else "/"
if options.mount or options.env_json or options.working_directory is not None:
    from container_images.deployment import merge_environment, snapshot_mounts
    if not (root / "oci").is_dir():
        parser.error("deployment overrides require an OCI package")
    if options.mount:
        rows, directories, links, programs = snapshot_mounts(
            options.mount, rows, directories, links, programs,
            (root / (program.name + ".path")).read_text(),
        )
    if options.env_json:
        environment = merge_environment(environment, json.loads(options.env_json.read_text()))
    if options.working_directory is not None:
        cwd = options.working_directory


def stack_strings(items, extra_bytes=0):
    if len(items) > EXEC_POINTERS or any(b"\0" in item for item in items):
        raise ValueError("invalid container launch arguments")
    strings = b"".join(item + b"\0" for item in items)
    if len(strings) + extra_bytes > STRING_BYTES:
        raise ValueError("container launch arguments exceed the initial stack")
    return strings


def launch_request(command, environment, executable):
    if not command or not command[0] or max(len(command), len(environment)) > 255:
        raise ValueError("invalid container launch arguments")
    strings = stack_strings(command + environment, len(executable.encode()) + 1)
    return bytes([len(command), len(environment)]) + strings


if not image_request:
    # Primary startup uses argv[0] for AT_EXECFN instead of another copy.
    stack_strings(args + environment)


request_path = os.environ.get("CONTAINER_EXEC_REQUEST")
if request_path:
    command_file = root / "container-exec.argv"
    request = b""
    if command_file.exists():
        executable = os.environ.get("LINUX_EXEC_CHILD")
        if not executable or executable not in dict(rows):
            raise ValueError("container exec requires a packaged secondary executable")
        request = launch_request(command_file.read_bytes().splitlines(), environment, executable)
        request = len(request).to_bytes(4, "little") + request
    pathlib.Path(request_path).write_bytes(request)

# The manager starts a peer from its own image configuration. Keep this
# independent of the health-check command in the primary container.
path_file = root / (program.name + ".path")
configured = path_file.read_text() if path_file.exists() else None
executable_path = (configured or "").encode()
launch_packet = b""
if image_request:
    if not args:
        raise ValueError("container image has no initial command")
    # Older packages record only the executable basename. Infer the guest path
    # only if exactly one matching manifest entry contains this executable.
    candidates = [guest for guest, source in rows
                  if (guest == configured if configured is not None else pathlib.PurePosixPath(guest).name == program.name)
                  and filecmp.cmp(program, source, shallow=False)]
    if len(candidates) != 1:
        raise ValueError(f"specify the packaged executable's exact guest path in {path_file.name}")
    executable_path = candidates[0].encode()
    launch_packet = launch_request(args, environment, candidates[0])
    pathlib.Path(image_request).write_bytes(launch_packet)

rows = add_service_hosts(rows, root / "service-hosts", output.with_suffix(".hosts"))
# Keep descendants contiguous so getdents64 can group direct subdirectories.
rows.sort()
if not cwd.startswith("/") or "\0" in cwd or len(cwd.encode()) >= 256 or ".." in cwd.split("/"):
    raise ValueError("invalid image working directory")
cwd = "/" + "/".join(part for part in cwd.split("/") if part not in ("", "."))
names = [name for name, _ in rows]
file_names = set(names)
empty_dirs = []
directories.add(cwd)
for directory in sorted(directories - {"/"}):
    if not directory.startswith("/") or any(part in ("", ".", "..") for part in directory[1:].split("/")):
        raise ValueError("invalid packaged directory")
    path = pathlib.PurePosixPath(directory)
    if directory in file_names or any(str(parent) in file_names for parent in path.parents):
        raise ValueError("image directory crosses a packaged file")
    index = bisect_left(names, directory + "/")
    if index == len(names) or not names[index].startswith(directory + "/"):
        empty_dirs.append(directory + "/")


def byte_literal(value):
    return "&[" + ",".join(map(str, os.fsencode(value))) + "]"


def image_links():
    for path, target in sorted(links.items(), key=lambda pair: os.fsencode(pair[0])):
        if not path.startswith("/") or any(p in ("", ".", "..") for p in path[1:].split("/")):
            raise ValueError("invalid image link path")
        if not target or "\0" in path or "\0" in target:
            raise ValueError("invalid image link")
        yield f"    ({byte_literal(path)}, {byte_literal(target)}),\n"


if image_request and not file_names.issuperset(programs):
    raise ValueError("executable absent from image manifest")
# Emit one byte array per payload, including hard-linked applets.
blobs = {path: i for i, path in enumerate(dict.fromkeys(path for _, path in rows))}


def literal(text):
    return json.dumps(text, ensure_ascii=False)


def encode_args(name, items):
    values = ", ".join("&[" + ",".join(map(str, arg)) + "]" for arg in items)
    return f"pub(crate) const {name}: &[&[u8]] = &[{values}];\n"


entry = os.environ.get("LINUX_EXEC_CHILD", "")
fork_images = fork_programs(entry)
def console_data(index):
    return f"include_bytes!({literal(str(console[index]))})" if console else "&[]"


# Primary OCI content travels on the boot volume. The host tests still
# consume the same rows directly, including any deployment hosts overlay.
payload_bytes = 0
if (root / "oci").is_dir():
    from container_images.file_payload import write_payload
    payload = output.with_suffix(".bin")
    write_payload([(name, pathlib.Path(source)) for name, source in rows], payload)
    payload_bytes = payload.stat().st_size
embed = 'not(any(target_os = "none", target_os = "uefi"))' if payload_bytes else 'not(target_os = "none")'

output.write_text(
    f"pub(crate) const STDIN: &[u8] = {console_data(0)};\n" +
    f"pub(crate) const EXPECTED_STDOUT: &[u8] = {console_data(1)};\n" +
    # Only the UEFI monitor and host tests consume file bytes. Bare-metal
    # guests need the index and launch data, even for multi-GiB images.
    f"pub(crate) const PAYLOAD_BYTES: usize = {payload_bytes};\n" +
    f"#[cfg({embed})]\nmod payload {{\n" +
    "".join(
    f"static CONTENT_{i}: &[u8] = include_bytes!({literal(path)});\n" for path, i in blobs.items()) +
    "pub(crate) const FILES: &[(&str, &[u8])] = &[\n" + "".join(
    f"    ({literal(name)}, CONTENT_{blobs[path]}),\n"
    for name, path in rows) + "];\n" +
    f"}}\n#[cfg({embed})]\npub(crate) use self::payload::FILES;\n" +
    ('#[cfg(target_os = "uefi")]\npub(crate) const FILES: &[(&str, &[u8])] = &[];\n' if payload_bytes else '') +
    "pub(crate) const LAUNCH_PACKET: &[u8] = &[" + ",".join(map(str, launch_packet)) + "];\n" +
    "pub(crate) const EXECUTABLES: &[&str] = &[" + ",".join(map(literal, programs)) + "];\n" +
    "pub(crate) const EXECUTABLE_PATH: &[u8] = &[" + ",".join(map(str, executable_path)) + "];\n" +
    "pub(crate) const WORKING_DIRECTORY: &[u8] = &[" + ",".join(map(str, cwd.encode())) + "];\n" +
    "pub(crate) const IMAGE_LINKS: &[(&[u8], &[u8])] = &[\n" + "".join(image_links()) + "];\n" +
    "pub(crate) const EMPTY_DIRECTORIES: &[(usize, &str)] = &[\n" + "".join(
        f"    ({bisect_left(names, name) + index}, {literal(name)}),\n" for index, name in enumerate(sorted(empty_dirs))) + "];\n" +
    "pub(crate) const ENVIRONMENT: &[&[u8]] = &[" + ", ".join(
    "&[" + ",".join(map(str, item)) + "]" for item in environment) + "];\n" +
    "pub(crate) const PACKAGE_META: &[(&str, u64)] = &[" + ", ".join(
        f"({literal(name)}, {pathlib.Path(path).stat().st_size})" for name, path in rows) + "];\n" +
    f"pub(crate) const EXEC_PROGRAM_PATH: &str = {literal(entry)};\n" +
    f"pub(crate) const FORK_PROGRAMS: [(&str, u32); {len(fork_images)}] = [" +
    ", ".join(f"({literal(path)}, {tag})" for path, tag in fork_images) + "];\n" +
    encode_args("STREAM_ARGS", producer) +
    encode_args("ARGS", args) + encode_args("WRITER_ARGS", writer_args) +
    encode_args("READER_ARGS", reader_args))
