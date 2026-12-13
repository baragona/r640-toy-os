# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the actual image packager with an initial command and environment."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


class LaunchPacket(unittest.TestCase):
    def package(self, args, env):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "files.list").write_text("/bin/tool tool\n")
            (root / "tool").write_bytes(b"test")
            (root / "tool.argv").write_text("\n".join(args))
            (root / "tool.env").write_text("\n".join(env))
            packet = root / "launch"
            subprocess.run(
                [sys.executable, Path(__file__).with_name("embed_workload_files.py"),
                 root, root / "image.rs", "tool"],
                env={"IMAGE_LAUNCH_REQUEST": str(packet), "PATH": os.environ["PATH"]},
                check=True, capture_output=True)
            return packet.read_bytes()

    def test_arguments_and_environment_share_the_stack_pointer_budget(self):
        args = ["tool"] + [f"file{i}" for i in range(54)]
        env = [f"K{i}=x" for i in range(9)]
        self.assertEqual(self.package(args, env),
                         bytes([55, 9]) + ("\0".join(args + env) + "\0").encode())
        with self.assertRaises(subprocess.CalledProcessError) as error:
            self.package(args + ["extra"], env)
        self.assertIn(b"invalid container launch arguments", error.exception.stderr)
