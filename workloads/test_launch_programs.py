# SPDX-License-Identifier: GPL-2.0-only
import os
from pathlib import Path
import subprocess
import unittest

from launch_programs import fork_programs, launch_arguments


class LaunchRecipeTests(unittest.TestCase):
    def test_stable_program_tags(self):
        programs = fork_programs("/bin/server")
        self.assertEqual(dict(programs)["/bin/server"], 2)
        self.assertEqual(dict(programs)["/bin/sh"], 5)
        self.assertEqual([tag for _, tag in programs], list(range(2, 10)))

    def test_commands_follow_image_and_preserve_explicit_arguments(self):
        args = [b"/usr/bin/app", b"--flag"]
        self.assertEqual(launch_arguments("app", "sqlite-file", args), (args, [], []))
        main, writer, reader = launch_arguments("sqlite3", "sqlite-contention", args)
        self.assertEqual(main, args)
        self.assertEqual(writer[-1], b".read /hold")
        self.assertEqual(reader[-1], b".read /contend.sql")
        main, writer, reader = launch_arguments("sqlite3", "sqlite-file", [])
        self.assertIn(b"committed=", main[-1])
        self.assertIn(b"fresh=", writer[-1])
        self.assertIn(b"recovered=", reader[-1])

    def test_launch_flags(self):
        recipe = Path(__file__).with_name("launch_profile.sh").resolve()
        for mode, executable, diagnostic, entry, expected in [
            ("arithmetic", "httpd", "0", "", set()),
            ("container", "app", "0", "/app", {"EXEC"}),
            ("python-prefork", "python", "0", "/app", {"FORK_GROUP", "EXEC"}),
            ("sqlite-file", "sqlite3", "0", "", set()),
            ("sqlite-file", "sqlite3", "1", "", {"RECOVERY"}),
            ("sqlite-contention", "sqlite3", "1", "", {"RECOVERY", "CONTENTION"}),
        ]:
            with self.subTest(mode=mode, diagnostic=diagnostic):
                output = subprocess.check_output(
                    ["sh", "-ec", '. "$1"; env', "sh", str(recipe)], text=True,
                    env=dict(PATH=os.defpath, LINUX_MODE=mode, LINUX_EXECUTABLE=executable,
                             LINUX_DIAGNOSTIC=diagnostic, LINUX_EXEC_CHILD=entry))
                self.assertEqual({line.split("=")[0][7:] for line in output.splitlines()
                                  if line.startswith("LAUNCH_")}, expected)
