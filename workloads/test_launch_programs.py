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

    def test_stream_grants(self):
        recipe = Path(__file__).with_name("stream_grants.sh").resolve()
        local, remote = "0x0a000002", "0x0a000003"
        for grant, destination, additional, expected in [
            ("pair", "", "", (remote, local)),
            ("accept", local, "", ("", local)),
            ("connect", remote, "", (remote, "")),
            ("accept", "0x7f000001", "image", (remote, "0x7f000001")),
        ]:
            with self.subTest(grant=grant, destination=destination):
                output = subprocess.check_output(
                    ["sh", "-ec", '. "$1"; grant_streams "$2"; echo "${STREAM_CONNECT_IPV4-}:${STREAM_LISTEN_IPV4-}"',
                     "sh", str(recipe), grant], text=True,
                    env=dict(PATH=os.defpath, PRIVATE_STREAM="1", TOY_IPV4=local,
                             STREAM_PEER_IPV4=remote, STREAM_TARGET_IPV4=destination,
                             LOOPBACK_IMAGE_FILES=additional, STREAM_CONNECT_IPV4="stale",
                             STREAM_LISTEN_IPV4="stale"))
                self.assertEqual(output.strip(), ":".join(expected))

        for grant in ("accept", "connect"):
            result = subprocess.run(
                ["sh", "-ec", '. "$1"; grant_streams "$2"', "sh", str(recipe), grant],
                env=dict(PATH=os.defpath, PRIVATE_STREAM="1", TOY_IPV4=local,
                         STREAM_PEER_IPV4=remote, STREAM_TARGET_IPV4="0x0a000004"),
                capture_output=True)
            self.assertNotEqual(result.returncode, 0)

    def test_launch_flags(self):
        recipe = Path(__file__).with_name("launch_profile.sh").resolve()
        for mode, executable, diagnostic, entry, expected in [
            ("arithmetic", "httpd", "0", "", set()),
            ("", "dropbearmulti", "0", "", {"AUXILIARY_GRANT=stream-writer", "LAUNCH_BRIDGE_PORT=8081"}),
            ("sqlite-contention", "sqlite3", "0", "", set()),
            ("container", "app", "0", "/app", {"LAUNCH_EXEC=1"}),
            ("python-prefork", "python", "0", "/app", {"AUXILIARY_GRANT=fork-group", "LAUNCH_EXEC=1"}),
            ("sqlite-file", "sqlite3", "0", "", set()),
            ("sqlite-file", "sqlite3", "1", "", {"AUXILIARY_GRANT=storage-pair"}),
            ("sqlite-contention", "sqlite3", "1", "", {"AUXILIARY_GRANT=storage-pair", "STORAGE_BARRIER=/hold"}),
        ]:
            with self.subTest(mode=mode, diagnostic=diagnostic):
                output = subprocess.check_output(
                    ["sh", "-ec", '. "$1"; env', "sh", str(recipe)], text=True,
                    env=dict(PATH=os.defpath, LINUX_MODE=mode, LINUX_EXECUTABLE=executable,
                             LINUX_DIAGNOSTIC=diagnostic, LINUX_EXEC_CHILD=entry))
                self.assertEqual({line for line in output.splitlines()
                                  if line.startswith(("LAUNCH_", "AUXILIARY_GRANT=", "STORAGE_BARRIER="))}, expected)

    def test_static_recipe_supplies_command_and_environment(self):
        from launch_programs import standalone_command
        root = Path(__file__).parent
        env = {"LINUX_BIND": "127.0.0.1", "LINUX_LISTEN_PORT": "9300"}
        command, environment, producer = standalone_command("python", "threaded", root, env)
        self.assertEqual(command, b"/python -m http.server 9300 --bind 127.0.0.1 --directory /www".split())
        self.assertEqual(environment, [b"GLIBC_TUNABLES=glibc.malloc.arena_max=1"])
        self.assertEqual(producer, [])
        command, _, producer = standalone_command("dropbearmulti", "", root, env)
        self.assertEqual(command[-1], b"/auth")
        self.assertEqual(producer, b"/bin/bash --noprofile --norc -s".split())

    def test_static_server_files(self):
        import tempfile
        from launch_programs import static_files, console_files
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory) / "image.rs"
            env = {"TLS_IDENTITY": "/run/secrets/identity", "TLS_CA": "/run/secrets/ca"}
            files = dict(static_files("nginx", "", out, env))
            self.assertEqual(set(files), {"/nginx.conf", "/www/transfer.bin"})
            payload = Path(files["/www/transfer.bin"]).read_bytes()
            self.assertEqual(len(payload), 128 * 1024)
            self.assertEqual(payload[4:8], bytes.fromhex("b179379e"))
            server = dict(static_files("openssl", "tls-server", out, env))
            self.assertEqual(server["/identity.pem"], env["TLS_IDENTITY"])
            client = dict(static_files("openssl", "tls-client", out, env))
            self.assertEqual(client, {"/ca.pem": env["TLS_CA"]})
            stdin, stdout = console_files("openssl", "tls-client", out)
            self.assertIn(b"/transfer.bin", stdin.read_bytes())
            self.assertTrue(stdout.read_bytes().endswith(payload))
