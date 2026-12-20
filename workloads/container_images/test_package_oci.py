# SPDX-License-Identifier: GPL-2.0-only
"""Offline integration tests. Requires skopeo and umoci."""
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest

from deployment import snapshot_mounts, merge_environment
from package_oci import import_image
from package_files import package
from file_payload import package_rows, write_payload


def layer(entries):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        for name, value in entries.items():
            info = tarfile.TarInfo(name)
            info.mode = 0o755
            if isinstance(value, bytes):
                info.size = len(value)
                tar.addfile(info, io.BytesIO(value))
            else:
                info.type, info.linkname = value
                tar.addfile(info)
    return buf.getvalue()


def layout(root, arch="amd64", command="start"):
    blobs = root / "blobs/sha256"
    blobs.mkdir(parents=True)

    def blob(kind, value):
        data = value if isinstance(value, bytes) else json.dumps(value).encode()
        digest = hashlib.sha256(data).hexdigest()
        (blobs / digest).write_bytes(data)
        return dict(mediaType="application/vnd.oci.image." + kind,
                    digest="sha256:" + digest, size=len(data))

    elf = b"\x7fELF\x02\x01" + bytes(12) + b"\x3e\x00"
    layers = [blob("layer.v1.tar", layer(entries)) for entries in [
        {"app/old": b"old", "app/start": b"old"},
        {"app/.wh.old": b"", "app/start": b"#!/bin/run -q\n",
         "usr/bin/run": elf, "usr/bin/tool": (tarfile.LNKTYPE, "usr/bin/run"),
         "cycle": (tarfile.SYMTYPE, "cycle"),
         "bin": (tarfile.SYMTYPE, "usr/bin"), "dangling": (tarfile.SYMTYPE, "missing"), "app/café file": b"data",
         "empty": (tarfile.DIRTYPE, "")},
    ]]
    config = blob("config.v1+json", dict(
        os="linux", architecture=arch,
        rootfs=dict(type="layers", diff_ids=[item["digest"] for item in layers]),
        config=dict(Entrypoint=[command], Cmd=["default"], WorkingDir="/app", Env=["PATH=.:/bin"])))
    manifest = blob("manifest.v1+json", dict(schemaVersion=2, config=config, layers=layers))
    manifest["annotations"] = {"org.opencontainers.image.ref.name": "test"}
    (root / "index.json").write_text(json.dumps(dict(schemaVersion=2, manifests=[manifest])))
    (root / "oci-layout").write_text('{"imageLayoutVersion":"1.0.0"}')


class ImageImport(unittest.TestCase):
    def test_deployment_snapshot_keeps_source_and_image_separate(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            layout(root / "image", command="/usr/bin/run")
            out = root / "payload"
            import_image(root / "image", out, "test")
            before = {p.name: p.read_bytes() for p in out.iterdir() if p.is_file()}
            source = root / "checkout"
            source.mkdir()
            (source / "sub").mkdir()
            tool = source / "tool"
            tool.write_bytes(b"mounted")
            tool.chmod(0o755)
            (source / "link").symlink_to("/outside")
            env = root / "env.json"
            env.write_text(json.dumps({"PATH": "/bin", "NEW": "yes"}))
            embed = Path(__file__).resolve().parents[1] / "embed_workload_files.py"
            packet = root / "launch"
            subprocess.run([
                sys.executable, "-B", embed, out, root / "peer.rs", "image-init",
                "--mount", source, "/app", "--env-json", env, "--working-directory", "/app/sub",
            ], env=dict(os.environ, IMAGE_LAUNCH_REQUEST=str(packet)), check=True)
            contents = (root / "peer.rs").read_text()
            self.assertNotIn("/app/start", contents)
            self.assertNotIn("/app/café file", contents)
            self.assertIn('"/app/tool"', contents)
            self.assertIn('"/app/sub/"', contents)
            self.assertIn("&[47,111,117,116,115,105,100,101]", contents)
            self.assertIn(b"mounted", (root / "peer.bin").read_bytes())
            self.assertIn(b"PATH=/bin", packet.read_bytes())
            self.assertIn(b"NEW=yes", packet.read_bytes())
            self.assertNotIn(b"PATH=.:/bin", packet.read_bytes())
            self.assertEqual(before, {p.name: p.read_bytes() for p in out.iterdir() if p.is_file()})
            self.assertEqual(tool.read_bytes(), b"mounted")

    def test_mount_boundaries(self):
        with tempfile.TemporaryDirectory() as tmp:
            for targets in [("/run/../etc",), ("/",), ("/bin/sub",), ("/app", "/app/sub"), ("/usr",)]:
                with self.subTest(targets=targets), self.assertRaises(ValueError):
                    snapshot_mounts([(tmp, t) for t in targets], [], set(), {"/bin": "/usr/bin"},
                                    [], "/usr/bin/run")
            with self.assertRaises(ValueError):
                merge_environment([], {"bad=name": "value"})

    def test_layers_and_launch(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            layout(root / "image")
            out = root / "payload"
            import_image(root / "image", out, "test", ["override"])
            self.assertEqual(json.loads((out / "symlinks.json").read_text()),
                             {"/cycle": "cycle", "/bin": "usr/bin", "/dangling": "missing"})
            files = dict(line.rsplit(" ", 1) for line in (out / "files.list").read_text().splitlines())
            self.assertNotIn("/app/old", files)
            self.assertEqual(files["/bin/run"], files["/usr/bin/tool"])
            self.assertEqual((out / "image-init.argv").read_text().splitlines(),
                             ["/bin/run", "-q", "/app/start", "override"])
            self.assertEqual((out / "image-init.env").read_text(), "PATH=.:/bin\n")
            self.assertEqual((out / "working-directory").read_text(), "/app")
            embed = Path(__file__).resolve().parents[1] / "embed_workload_files.py"
            subprocess.run([sys.executable, "-B", embed, out, root / "files.rs", "image-init"], check=True)
            contents = (root / "files.rs").read_text()
            self.assertIn("pub(crate) const EXECUTABLE_PATH: &[u8] = &[47,98,105,110,47,114,117,110];", contents)
            self.assertIn("/app/café file", contents)
            self.assertIn("/empty/", contents)
            self.assertIn("(&[47,98,105,110], &[117,115,114,47,98,105,110])", contents)
            self.assertEqual(contents.count("include_bytes!"), 3)
            companion = root / "files.bin"
            self.assertIn(f"PAYLOAD_BYTES: usize = {companion.stat().st_size};", contents)
            subprocess.run(
                [sys.executable, "-B", embed, out, root / "peer-files.rs", "image-init"],
                env=dict(os.environ, IMAGE_LAUNCH_REQUEST=str(root / "peer-launch")), check=True,
            )
            self.assertEqual((root / "peer-files.bin").read_bytes(), companion.read_bytes())
            self.assertTrue((root / "peer-launch").read_bytes())
            write_payload(package_rows(out), root / "expected.bin")
            self.assertEqual(companion.read_bytes(), (root / "expected.bin").read_bytes())

    def test_preserves_original_layers_and_launch_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source, out = root / "image", root / "out"
            layout(source)
            original = {p.name: p.read_bytes() for p in (source / "blobs/sha256").iterdir()}
            import_image(source, out, "test", ["override"])
            retained = out / "oci"
            for folder in (source, retained):
                blobs = folder / "blobs/sha256"
                self.assertEqual({p.name: p.read_bytes() for p in blobs.iterdir()}, original)
            self.assertEqual(json.loads((out / "launch.json").read_text())["argv"],
                             ["start", "override"])

    def test_direct_import_matches_archive_loader_view(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            layout(root / "image")
            direct, legacy = root / "direct", root / "legacy"
            import_image(root / "image", direct, "test")
            subprocess.run(["umoci", "unpack", "--rootless", "--image",
                            f"{root}/image:test", root / "bundle"], check=True)
            with tarfile.open(root / "rootfs.tar", "w", dereference=False) as archive:
                archive.add(root / "bundle/rootfs", arcname=".")
            (root / "launch.json").write_bytes((direct / "launch.json").read_bytes())
            package(root, legacy, None)
            self.assertEqual({p.name: p.read_bytes() for p in legacy.iterdir()},
                             {p.name: p.read_bytes() for p in direct.iterdir()
                              if p.name not in {"launch.json", "oci"}})

    def test_external_payload_preserves_aliases_and_rejects_changed_content(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            layout(root / "image")
            import_image(root / "image", root / "out", "test")
            rows = package_rows(root / "out")
            write_payload(rows, root / "payload")
            packed = (root / "payload").read_bytes()
            data = packed[16 * len(rows):]
            offsets = {}
            for i, (_, source) in enumerate(rows):
                offset = int.from_bytes(packed[i * 16:i * 16 + 8], "little")
                length = int.from_bytes(packed[i * 16 + 8:i * 16 + 16], "little")
                self.assertEqual(offset, offsets.setdefault(source, offset))
                self.assertEqual(data[offset:offset + length], source.read_bytes())
            self.assertEqual(len(data), sum(p.stat().st_size for p in offsets))
            rows[0][1].write_bytes(b"changed")
            with self.assertRaisesRegex(ValueError, "digest mismatch"):
                write_payload(rows, root / "invalid")
            self.assertFalse((root / "invalid").exists())

    def test_archive_defaults(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            layout(root / "image")
            with tarfile.open(root / "image.tar", "w") as tar:
                tar.add(root / "image", arcname=".")
            import_image(root / "image.tar", root / "out", "test")
            self.assertEqual((root / "out/image-init.argv").read_text().splitlines()[-1], "default")

    def test_missing_command(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            layout(root / "image", command="missing")
            with self.assertRaisesRegex(ValueError, "executable"):
                import_image(root / "image", root / "out", "test")
            self.assertFalse((root / "out").exists())

    def test_wrong_platform(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            layout(root / "image", "arm64")
            with self.assertRaisesRegex(ValueError, "linux/amd64"):
                import_image(root / "image", root / "payload", "test")
            self.assertFalse((root / "payload").exists())
