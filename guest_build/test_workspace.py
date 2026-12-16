# SPDX-License-Identifier: GPL-2.0-only
"""Check direct Cargo edges, including build and target-specific dependencies."""
import json
from pathlib import Path
import subprocess
import unittest


class WorkspaceLayers(unittest.TestCase):
    def test_local_dependencies_only_point_down(self):
        root = Path(__file__).resolve().parents[1]
        metadata = json.loads(subprocess.check_output(
            ["cargo", "metadata", "--format-version=1", "--no-deps", "--locked", "--offline"],
            cwd=root,
        ))
        packages = {Path(p["manifest_path"]).parent: p for p in metadata["packages"]}
        abi = root / "abi"
        primitives = {root / "ipc", root / "linux_abi"}
        self.assertTrue({abi, *primitives} <= packages.keys())
        for path, package in packages.items():
            allowed = {abi, *primitives}
            if path in primitives:
                allowed = {abi}
            elif path == abi:
                allowed = set()
            for dep in package["dependencies"]:
                if "path" in dep:
                    with self.subTest(package=package["name"], dependency=dep["name"]):
                        self.assertIn(Path(dep["path"]), allowed)


if __name__ == "__main__":
    unittest.main()
