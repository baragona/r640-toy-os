# SPDX-License-Identifier: GPL-2.0-only
"""Read the Linux task report from a LINUX_DIAGNOSTIC=1 toy image."""
import argparse
import socket
import struct

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("address")
parser.add_argument("--threads", action="store_true", help="show last syscall in each thread context")
parser.add_argument("--endpoint", type=int, choices=range(36), help="inspect an individual service RPC endpoint wait and its epoll interests")
parser.add_argument("--socket-history", type=int, choices=range(36), help="show recent socket calls for one service RPC endpoint")
parser.add_argument("--core-threads", type=int, choices=(15, 16, 17), default=15, help="Passenger core contexts reserved by this image")
parser.add_argument("--core-calls", action="store_true", help="show latest dispatched calls of the Passenger core threads")
parser.add_argument("--fork-vm-allocation", type=int, choices=range(8), help="show the latest refused brk or mmap for a fork VM")
parser.add_argument("--fork-vm-calls", type=int, choices=range(8), help="show recent dispatched syscalls and immediate errors for one fork VM")
parser.add_argument("--fork-vms", action="store_true", help="show PID, executable and latest syscall for fork VMs")
parser.add_argument("--exits", action="store_true", help="show recent process exit statuses and vCPU faults")
parser.add_argument("--processes", action="store_true", help="show recent fork VM and subprocess creation, redirection and exit calls")
parser.add_argument("--files", action="store_true", help="show the last open and stat calls")
parser.add_argument("--mappings", action="store_true", help="show the latest memory and thread setup calls")
parser.add_argument("--sockets", action="store_true", help="show completed service socket calls, last fd and result")
parser.add_argument("--scheduler", action="store_true", help="show guest runtime and scheduler counters")
parser.add_argument("--jit", action="store_true", help="show JIT page flips and completed table checks")
parser.add_argument("--vcpus", action="store_true", help="show initialized vCPUs per VM")
parser.add_argument("--unsupported", action="store_true", help="show the most recent syscalls returning ENOSYS in the dispatcher")
parser.add_argument("--startup-stderr", action="store_true", help="read the first 4096 bytes of standard error")
args = parser.parse_args()
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
    client.settimeout(3)
    client.connect((args.address, 6400))
    client.send(b"linux-status-v01")
    report = client.recv(17)
    client.send(b"linux-detail-v02")
    try:
        rip, interrupt = struct.unpack("<QQ", client.recv(17))
        if rip:
            client.send(b"linux-fault-v01".ljust(64, b"\0"))
            try:
                words = struct.unpack("<8Q", client.recv(65))
                print("qualification rsp rdi rsi rdx rcx stack[0] stack[1]:", *(hex(v) for v in words))
            except socket.timeout:
                pass
            print(f"last fault at guest RIP {rip:#x}, interruption info {interrupt:#x}")
    except socket.timeout:
        pass
    if args.vcpus:
        client.send(b"vm-count")
        counts = struct.unpack("<8B", client.recv(9))
        print("vCPUs per image:", *counts[:5])
        print("runtime manager waited, queried counts, updated quantum:", *counts[5:])
    if args.scheduler:
        client.send(b"run-time")
        ms, = struct.unpack("<Q", client.recv(9))
        client.send(b"scheduler-v1".ljust(32, b"\0"))
        counts = struct.unpack("<4Q", client.recv(33))
        print(f"Linux elapsed milliseconds: {ms}")
        for label, value in zip(("socket parks", "socket bells", "MWAIT returns", "INVEPT"), counts):
            print(f"{label}: {value}")
    if args.jit:
        client.send(b"jit-counts-v1".ljust(32, b"\0"))
        publish, reopen, checks, _ = struct.unpack("<4Q", client.recv(33))
        print(f"JIT RW->RX: {publish}, RX->RW: {reopen}, completed table walks: {checks}")
    if args.core_calls:
        size = args.core_threads * 16
        client.send(b"core-calls".ljust(size, b"\0"))
        for thread_index, (site, detail) in enumerate(struct.iter_unpack("<QQ", client.recv(size + 1))):
            if site:
                print(f"core thread {thread_index}: syscall {(site >> 32) & 0xffff}, errno {site >> 48}, RIP {site & 0xffffffff:#x}, argument {detail & 0xffffffff:#x}, futex operation {detail >> 32:#x}")
    if args.fork_vm_allocation is not None:
        client.send((b"worker-alloc" + bytes([args.fork_vm_allocation])).ljust(64, b"\0"))
        nr, a, b, c, result, heap, free, largest = struct.unpack("<4Qq3Q", client.recv(65))
        print(f"allocation syscall {nr}({a:#x}, {b:#x}, {c:#x}) returned {result:#x}; brk={heap:#x} free={free:#x} largest={largest:#x}")
    if args.mappings:
        client.send(b"linux-allocation".ljust(32, b"\0"))
        base, heap, free, largest = struct.unpack("<4Q", client.recv(33))
        print(f"at mmap ENOMEM: initial brk={base:#x} current brk={heap:#x} free={free:#x} largest run={largest:#x}")
        client.send(b"linux-mappings".ljust(128, b"\0"))
        records = struct.iter_unpack("<QQQq", client.recv(129))
        for name, (a, b, c, result) in zip(("mmap", "mprotect", "clone", "arch_prctl"), records):
            print(f"{name}({a:#x}, {b:#x}, {c:#x}) = {result:#x}")
    if args.unsupported:
        client.send(b"unsupported-calls".ljust(128, b"\0"))
        records = sorted(struct.unpack("<16Q", client.recv(129)))
        print("Recent ENOSYS syscalls:", [record & 0xffffffff for record in records if record])
    if args.endpoint is not None:
        client.send((b"endpoint-wait" + bytes([args.endpoint])).ljust(256, b"\0"))
        data = client.recv(257)
        nr, fd, count, deadline = struct.unpack_from("<4Q", data)
        table, notified, owners, listening, ready = data[32:37]
        owners |= data[37] << 8
        print(f"endpoint {args.endpoint}, table {table}, pending {nr} fd {fd} count {count} deadline {deadline}, notified {notified}, listener owners {owners:#x}, listening {listening}, waiting connections {ready}")
        for watch, mask, delivered in struct.iter_unpack("<QII", data[64:]):
            if mask:
                print(f"watch fd {watch}, mask {mask:#x}, delivered {delivered:#x}")
    if args.socket_history is not None:
        client.send((b"socket-history" + bytes([args.socket_history])).ljust(256, b"\0"))
        for result, fd, tag in struct.iter_unpack("<iHH", client.recv(257)):
            if tag >> 15:
                print(f"socket call {tag & 0x7fff}, fd or family {fd}, result {result}")
    if args.fork_vm_calls is not None:
        client.send((b"worker-calls" + bytes([args.fork_vm_calls])).ljust(256, b"\0"))
        for record in sorted(struct.unpack("<32Q", client.recv(257))):
            if record:
                print(f"dispatch {record >> 32}, syscall {record & 0xffff}, immediate errno {(record >> 16) & 0xffff}")
    if args.fork_vms:
        client.send(b"worker-slots".ljust(256, b"\0"))
        try:
            records = client.recv(257)
        except socket.timeout:
            client.send(b"worker-slots".ljust(160, b"\0"))
            records = client.recv(161)
        for vm_index, (pid, image, syscall, result, fault) in enumerate(struct.iter_unpack("<IIQqQ", records)):
            if pid:
                executable = {1: "nginx", 2: "PassengerAgent", 3: "Ruby", 4: "Python", 5: "sh", 6: "id", 7: "rm", 8: "env", 9: "chmod"}.get(image, "unknown")
                print(f"fork VM {vm_index}: PID {pid}, {executable}, syscall {syscall}, register {result}, VM exit fault {fault - 1 if fault else None}")
    if args.exits:
        client.send(b"process-exits".ljust(128, b"\0"))
        for label, rip in sorted(struct.iter_unpack("<QQ", client.recv(129))):
            if label:
                source = label >> 40 & 0xff
                role = {0: "Linux parent", 1: "exec child", 2: "fork child"}.get(source, f"fork VM {source - 3}")
                code = label & 0xffffffff
                outcome = f"vCPU retired on VM exit {code} at {rip:#x}" if label >> 32 & 1 else f"process exited with status {code}"
                print(f"{label >> 48} {role}: {outcome}")
    if args.processes:
        client.send(b"process-calls".ljust(256, b"\0"))
        for label, result in sorted(struct.iter_unpack("<Qq", client.recv(257))):
            if label:
                process = (label >> 16) & 0xffff
                role = {0: "fork child", 1: "exec child"}.get(process, f"fork VM {process - 2}")
                print(f"{label >> 32} {role} syscall {label & 0xffff}, dispatcher register {result}")
    if args.sockets:
        client.send(b"socket-counts".ljust(192, b"\0"))
        records = struct.iter_unpack("<IIq", client.recv(193))
        calls = "socket bind listen accept connect getsockopt read write close epoll_ctl epoll_pwait shutdown".split()
        for name,(count,fd,result) in zip(calls,records):
            print(f"{name}: {count} calls, last fd {fd}, result {result}")
    if args.files:
        client.send(b"last-file".ljust(128, b"\0"))
        for name, (fd, flags, result, path) in zip(
            ("openat", "newfstatat"), struct.iter_unpack("<QQq40s", client.recv(129))
        ):
            print(name, fd, hex(flags), path.rstrip(b"\0"), result)
    if args.threads:
        client.send(b"vm-cores-v2".ljust(32,b"\0"))
        try:
            masks = struct.unpack("<8I", client.recv(33))
            if len(masks) == 8:
                print("cores seen by vCPU:", dict(zip(("app", "service", "nic", "responder", "linux0", "linux1", "linux2", "linux3"), map(hex, masks))))
        except socket.timeout:
            pass
        client.send(b"vm-quies")
        try:
            stops, mask = struct.unpack("<II", client.recv(9))
            print(f"completed rendezvous with active peers: {stops}, peer core mask {mask:#x}")
        except socket.timeout:
            pass
        client.send(b"linux-threads-v1".ljust(64, b"\0"))
        sample = client.recv(65)
        for i, (number, result) in enumerate(struct.iter_unpack("<Qq", sample)):
            print(f"thread {i}: syscall {number}, dispatcher register {result}")
    if args.startup_stderr:
        chunks = []
        for page in range(16):
            client.send((b"startup-stderr" + bytes([page])).ljust(256, b"\0"))
            chunk = client.recv(257)
            if len(chunk) != 256:
                raise ValueError("incomplete startup stderr response")
            chunks.append(chunk)
        print("startup stderr:", repr(b"".join(chunks).rstrip(b"\0")))
    for stream in (b"stdout", b"stderr"):
        client.send(stream.ljust(256, b"\0"))
        try:
            data = client.recv(257).rstrip(b"\0")
        except socket.timeout:
            continue
        print(stream.decode() + ":", repr(data))
seen, syscall, result, exited, status, reason = struct.unpack("<BIiBIH", report)
print("first unsupported syscall:", (syscall, result) if seen else "none recorded")
print("process exit:", status if exited else "none recorded")
if reason:
    print("unhandled VM exit reason:", reason)
