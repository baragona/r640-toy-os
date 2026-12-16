# SPDX-License-Identifier: GPL-2.0-only
"""Check workspace layering, documentation, and Rust naming conventions."""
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

    def test_documented_sources_and_local_links(self):
        for doc in self.root.rglob("README.md"):
            if {"target", "out"} & set(doc.relative_to(self.root).parts):
                continue
            text = doc.read_text()
            for path in doc.parent.iterdir():
                if path.suffix in {".rs", ".S", ".sh", ".py"}:
                    with self.subTest(source=path):
                        self.assertIn(path.name, text)
            for link in re.findall(r"\]\(([^)# ]+)", text):
                if ":" not in link:
                    with self.subTest(readme=doc, link=link):
                        self.assertTrue((doc.parent / link).exists())
        for package in self.packages:
            self.assertTrue((package / "README.md").is_file(), package)

    def retired_names(self):
        glossary = (self.root / "GLOSSARY.md").read_text()
        rows = [row.split("|") for row in glossary.splitlines() if row.startswith("| ")][2:]
        terms = [row[1].strip() for row in rows]
        self.assertEqual(len(terms), len(set(terms)), "duplicate glossary term")
        rules = {word for row in rows for word in row[3].split()}
        self.assertTrue({"mailbox", "lane", "kernel", "=slot"} <= rules)
        return rules

    @staticmethod
    def naming_errors(source, rules):
        # Only identifiers count. Comments and strings can describe an external ABI.
        code = re.sub(r'//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\])*"', ' ', source, flags=re.S)
        def parts(name):
            return re.findall(r'[A-Z]+(?=[A-Z][a-z]|[0-9_]|$)|[A-Z]?[a-z]+|[0-9]+', name)

        errors = set()
        for name in set(re.findall(r'\b[A-Za-z_]\w*', code)):
            if '=' + name.strip('_').lower() in rules or any(
                    part.lower() in rules for part in parts(name)):
                errors.add(name)
        for name in re.findall(r'\bpub\s+(?:struct|enum|trait|union|type)\s+(\w+)', code):
            if len(parts(name)) < 2:
                errors.add(name)
        return errors

    def test_naming_examples(self):
        source = """
            pub struct Page;
            pub struct RingReader;
            fn reserve_slot_index() { let slot = RPC_MAILBOXES; }
            mod kernel_service;
            type StreamLane = usize;
            // Linux kernel
            const LABEL: &str = "mailbox";
        """
        self.assertEqual(self.naming_errors(source, self.retired_names()),
                         {"Page", "slot", "RPC_MAILBOXES", "kernel_service", "StreamLane"})

    def test_project_vocabulary(self):
        rules = self.retired_names()
        for path in self.root.rglob("*.rs"):
            relative = path.relative_to(self.root)
            if {"target", "out", "workloads"} & set(relative.parts):
                continue
            with self.subTest(source=relative):
                self.assertEqual(self.naming_errors(path.stem, rules), set())
                self.assertEqual(self.naming_errors(path.read_text(), rules), set())

    def test_rust_source_whitespace(self):
        for path in self.root.rglob("*.rs"):
            if {"target", "out"} & set(path.relative_to(self.root).parts):
                continue
            with self.subTest(source=path):
                data = path.read_bytes()
                self.assertTrue(data.endswith(b"\n"))
                self.assertNotRegex(data, rb"(?m)[ \t]+$|\r|^\t")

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
        # Source convention: each module has a unique file stem.
        # Scan qualified paths and grouped imports across all runtime roles.
        for package in self.packages:
            with self.subTest(package=package.name):
                modules = {}
                for path in package.rglob("*.rs"):
                    if {"loom_models", "target"} & set(path.relative_to(package).parts):
                        continue
                    self.assertNotIn(path.stem, modules, path)
                    modules[path.stem] = path
                graph = TopologicalSorter()
                for path in list(modules.values()):
                    if not path.stem.endswith(("_tests", "_fuzz")) and "tests" not in path.relative_to(package).parts:
                        self.check_source_paths(package, path, path.read_text(), modules)
                for name, path in modules.items():
                    source = re.sub(r"//[^\n]*", "", path.read_text())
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
        self.assertTrue({root / "monitor", *self.allowed_dependencies(root)} <= packages.keys())
        for path, package in packages.items():
            allowed = self.allowed_dependencies(path)
            for dep in package["dependencies"]:
                if "path" in dep:
                    with self.subTest(package=package["name"], dependency=dep["name"]):
                        self.assertIn(Path(dep["path"]), allowed)


if __name__ == "__main__":
    unittest.main()
