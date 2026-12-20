# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the actual image packager with an initial command and environment."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


class LaunchPacket(unittest.TestCase):
    def package(self, args, env, primary=False, command=None):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "files.list").write_text("/bin/tool tool\n")
            (root / "tool").write_bytes(b"test")
            (root / "tool.argv").write_text("\n".join(args))
            (root / "tool.env").write_text("\n".join(env))
            packet = root / "launch"
            settings = {"LINUX_EXEC_CHILD": "/bin/sh"} if primary else {"IMAGE_LAUNCH_REQUEST": str(packet)}
            if command is not None:
                (root / "container-exec.argv").write_bytes(command)
                settings = {"LINUX_EXEC_CHILD": "/bin/tool", "CONTAINER_EXEC_REQUEST": str(packet)}
            subprocess.run(
                [sys.executable, Path(__file__).with_name("embed_workload_files.py"),
                 root, root / "image.rs", "tool"],
                env={**settings, "PATH": os.environ["PATH"]},
                check=True, capture_output=True)
            return (root / "image.rs" if primary else packet).read_bytes()

    def test_launch_strings_include_terminators_and_separate_exec_filename(self):
        for primary in (True, False):
            overhead = len(b"tool\0K=\0") + (0 if primary else len(b"/bin/tool\0"))
            value = "K=" + "x" * (64 * 1024 - overhead)
            self.package(["tool"], [value], primary=primary)
            with self.assertRaises(subprocess.CalledProcessError) as error:
                self.package(["tool"], [value + "x"], primary=primary)
            self.assertIn(b"exceed the initial stack", error.exception.stderr)

    def test_primary_uses_the_same_pointer_and_string_storage(self):
        args = ["tool"] + ["arg"] * 459
        env = [f"K{i}=x" for i in range(19)]
        self.assertIn(b"pub(crate) const ARGS", self.package(args, env, primary=True))
        for invalid in (args + ["extra"], ["tool", "x" * (64 * 1024)]):
            with self.assertRaises(subprocess.CalledProcessError):
                self.package(invalid, env, primary=True)

    def test_arguments_and_environment_share_the_stack_pointer_budget(self):
        args = ["tool"] + [f"file{i}" for i in range(239)]
        env = [f"K{i}=x" for i in range(239)]
        self.assertEqual(self.package(args, env),
                         bytes([240, 239]) + ("\0".join(args + env) + "\0").encode())
        with self.assertRaises(subprocess.CalledProcessError) as error:
            self.package(args + ["extra"], env)
        self.assertIn(b"invalid container launch arguments", error.exception.stderr)

    def test_manager_exec_bounds_the_complete_argument_packet(self):
        packet = self.package(["tool"], ["K=V"], command=b"tool\n\nping\n")
        payload = b"\x03\x01tool\0\0ping\0K=V\0"
        self.assertEqual(packet, len(payload).to_bytes(4, "little") + payload)
