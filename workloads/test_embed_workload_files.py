# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the actual image packager with an initial command and environment."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


class LaunchPacket(unittest.TestCase):
    def package(self, args, env, primary=False):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "files.list").write_text("/bin/tool tool\n")
            (root / "tool").write_bytes(b"test")
            (root / "tool.argv").write_text("\n".join(args))
            (root / "tool.env").write_text("\n".join(env))
            packet = root / "launch"
            settings = {"LINUX_EXEC_CHILD": "/bin/sh"} if primary else {"IMAGE_LAUNCH_REQUEST": str(packet)}
            subprocess.run(
                [sys.executable, Path(__file__).with_name("embed_workload_files.py"),
                 root, root / "image.rs", "tool"],
                env={**settings, "PATH": os.environ["PATH"]},
                check=True, capture_output=True)
            return (root / "image.rs" if primary else packet).read_bytes()

    def test_primary_uses_the_same_pointer_and_string_storage(self):
        args = ["tool"] + ["arg"] * 44
        env = [f"K{i}=x" for i in range(19)]
        self.assertIn(b"pub const ARGS", self.package(args, env, primary=True))
        for invalid in (args + ["extra"], ["tool", "x" * 7168]):
            with self.assertRaises(subprocess.CalledProcessError):
                self.package(invalid, env, primary=True)

    def test_arguments_and_environment_share_the_stack_pointer_budget(self):
        args = ["tool"] + [f"file{i}" for i in range(54)]
        env = [f"K{i}=x" for i in range(9)]
        self.assertEqual(self.package(args, env),
                         bytes([55, 9]) + ("\0".join(args + env) + "\0").encode())
        with self.assertRaises(subprocess.CalledProcessError) as error:
            self.package(args + ["extra"], env)
        self.assertIn(b"invalid container launch arguments", error.exception.stderr)
