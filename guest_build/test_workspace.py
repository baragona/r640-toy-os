# SPDX-License-Identifier: GPL-2.0-only
"""Check direct Cargo edges, including build and target-specific dependencies."""
from graphlib import TopologicalSorter
import json
import re
from pathlib import Path
import subprocess
import unittest


class WorkspaceLayers(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = Path(__file__).resolve().parents[1]
        metadata = json.loads(subprocess.check_output(
            ["cargo", "metadata", "--format-version=1", "--no-deps", "--locked", "--offline"],
            cwd=root,
        ))
        packages = {Path(p["manifest_path"]).parent: p for p in metadata["packages"]}
        cls.root = root
        cls.packages = packages

    def test_module_references_are_acyclic(self):
        # Source convention: each production module has a unique file stem.
        # Scan qualified paths and grouped imports across all runtime roles.
        for package in self.packages:
            with self.subTest(package=package.name):
                dirs = [package] if package != self.root else [package / "src", package / "monitor"]
                modules = {}
                for folder in dirs:
                    for path in folder.rglob("*.rs"):
                        if {"tests", "loom_models", "target"} & set(path.relative_to(folder).parts):
                            continue
                        if path.stem.endswith(("_tests", "_fuzz")):
                            continue
                        self.assertNotIn(path.stem, modules, path)
                        modules[path.stem] = path
                graph = TopologicalSorter()
                for name, path in modules.items():
                    source = re.sub(r"//[^\n]*", "", path.read_text())
                    source = re.sub(
                        r"#\[(?:test|cfg\(test\))\]\s*(?:#\[[^\]]*\]\s*)*"
                        r"(?:mod|fn)\b[^{};]*(?:;|\{.*?^})", "", source, flags=re.S | re.M,
                    )
                    refs = set(re.findall(r"\b(\w+)::", source))
                    for imports in re.findall(r"\buse\s+([^;]+);", source):
                        refs.update(re.findall(r"\b\w+\b", imports))
                    graph.add(name, *sorted((refs & modules.keys()) - {name}))
                graph.prepare()

    def test_local_dependencies_only_point_down(self):
        root, packages = self.root, self.packages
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
