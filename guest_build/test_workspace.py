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

    def allowed_dependencies(self, package):
        abi = self.root / "abi"
        primitives = {self.root / "ipc", self.root / "linux_abi"}
        if package == abi:
            return set()
        return {abi} if package in primitives else {abi, *primitives}

    def check_source_paths(self, package, path, source, modules):
        # Literal source includes bypass Cargo. Guest entry and linker mappings
        # are compiled into each guest, so check them in that guest's graph.
        source = re.sub(r"//[^\n]*", "", source)
        for relative in re.findall(r'(?:#\[path\s*=\s*|include!\(\s*)"([^"]+)"', source):
            target = (path.parent / relative).resolve()
            if target.parent == self.root / "guest_build":
                self.assertNotIn(package, {self.root, *self.allowed_dependencies(self.root)})
                self.assertIn(target.name, {"shared_memory_mappings.rs", "guest_entry.rs"})
                if target.stem not in modules:
                    modules[target.stem] = target
                    self.check_source_paths(package, target, target.read_text(), modules)
                self.assertEqual(modules[target.stem], target)
                continue
            owner = next((p for p in target.parents if p in self.packages), None)
            self.assertIn(owner, {package, *self.allowed_dependencies(package)}, (path, target))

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
                for path in list(modules.values()):
                    self.check_source_paths(package, path, path.read_text(), modules)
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

    def test_leaf_cannot_include_driver_source(self):
        manager = self.root / "resource_manager"
        for source in ('#[path = "../drivers/i350_nic/driver.rs"] mod driver;',
                       'include!("../drivers/i350_nic/driver.rs");'):
            with self.assertRaises(AssertionError):
                self.check_source_paths(manager, manager / "main.rs", source, {})

    def test_local_dependencies_only_point_down(self):
        root, packages = self.root, self.packages
        self.assertTrue(self.allowed_dependencies(root) <= packages.keys())
        for path, package in packages.items():
            allowed = self.allowed_dependencies(path)
            for dep in package["dependencies"]:
                if "path" in dep:
                    with self.subTest(package=package["name"], dependency=dep["name"]):
                        self.assertIn(Path(dep["path"]), allowed)


if __name__ == "__main__":
    unittest.main()
