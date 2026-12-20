# SPDX-License-Identifier: GPL-2.0-only
"""Check child termination and reuse from a single-threaded Python parent."""
import os
import subprocess
import sys

for attempt in range(3):
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(600)"])
    os.kill(child.pid, 0)
    try:
        child.wait(timeout=0.05)
    except subprocess.TimeoutExpired:
        child.kill()
    else:
        raise AssertionError("child exited before timeout")
    status = child.wait(timeout=10)
    assert status == -9, status
    subprocess.run([sys.executable, "-c", "pass"], check=True)
    print(f"timeout and restart {attempt + 1} passed", flush=True)

# A worker may be preempted inside the syscall guest kernel when killed. Make sure
# it has reached user code before terminating it and reusing its VMCS.
busy = "import os\nos.write(1, b'!')\nwhile True: os.getpid()"
for attempt in range(3):
    with subprocess.Popen([sys.executable, "-c", busy], stdout=subprocess.PIPE) as child:
        try:
            assert child.stdout.read(1) == b"!"
        finally:
            child.kill()
        assert child.wait(timeout=10) == -9
    subprocess.run([sys.executable, "-c", "import os; assert os.getpid() > 0"], check=True)
    print(f"busy worker restart {attempt + 1} passed", flush=True)
