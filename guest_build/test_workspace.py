# SPDX-License-Identifier: GPL-2.0-only
"""Check workspace layering, documentation, and Rust naming conventions."""
from graphlib import TopologicalSorter
from collections import defaultdict
import io
import tokenize
import tomllib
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

    def test_workspace_safety_policy(self):
        workspace = tomllib.loads((self.root / "Cargo.toml").read_text())
        lints = workspace["workspace"]["lints"]
        clippy = tomllib.loads((self.root / "clippy.toml").read_text())
        self.assertEqual(clippy["too-many-lines-threshold"], 80)
        for tool, required in {
            "rust": ("unsafe_code", "unsafe_op_in_unsafe_fn", "unused_must_use", "unreachable_pub"),
            "clippy": ("undocumented_unsafe_blocks", "missing_safety_doc",
                       "multiple_unsafe_ops_per_block", "large_stack_frames", "wildcard_enum_match_arm"),
        }.items():
            for name in required:
                self.assertIn(lints[tool][name], ("deny", "forbid"), name)
        for tool, required in {
            "rust": ("missing_debug_implementations", "unused_qualifications"),
            "clippy": ("arithmetic_side_effects", "indexing_slicing", "cast_possible_truncation",
                       "unwrap_used", "panic", "as_conversions", "too_many_lines",
                       "cognitive_complexity"),
        }.items():
            for name in required:
                self.assertIn(lints[tool][name], ("warn", "deny", "forbid"), name)
        profiles = workspace["profile"]
        self.assertEqual(profiles["release"]["panic"], "abort")
        self.assertTrue(profiles["release"]["overflow-checks"])
        for name, profile in profiles.items():
            with self.subTest(profile=name):
                self.assertTrue(profile.get("overflow-checks", True))
                if name not in ("dev", "test", "bench", "release"):
                    self.assertEqual(profile["inherits"], "release")
                    self.assertEqual(profile.get("panic", "abort"), "abort")
                for override in [profile.get("build-override", {}), *profile.get("package", {}).values()]:
                    self.assertTrue(override.get("overflow-checks", True))
        for profile in ("guest", "guest_kernel"):
            settings = workspace["profile"][profile]
            self.assertEqual(settings["inherits"], "release")
            self.assertNotIn("overflow-checks", settings)
        for package in self.packages:
            with self.subTest(package=package):
                manifest = tomllib.loads((package / "Cargo.toml").read_text())
                self.assertEqual(manifest["lints"], {"workspace": True})

    def test_clean_lints_are_denied_at_crate_roots(self):
        workspace = tomllib.loads((self.root / "Cargo.toml").read_text())["workspace"]
        budget = json.loads((self.root / "guest_build/lint_budget.json").read_text())
        # These two depend on which capacities the launch configuration sets to zero.
        variable = {"absurd_extreme_comparisons", "reversed_empty_ranges"}
        warned = {
            ("clippy::" if tool == "clippy" else "") + name
            for tool, rules in workspace["lints"].items()
            for name, level in rules.items() if level == "warn" and name not in variable
        }
        for package in self.packages.values():
            for target in package["targets"]:
                if not {"lib", "bin"}.intersection(target["kind"]):
                    continue
                crate = target["name"]
                runs = [counts for key, counts in budget.items() if key.endswith("/" + crate)]
                self.assertTrue(runs, f"Missing lint budget for {crate}")
                source = Path(target["src_path"]).read_text()
                rules = re.findall(r"#!\[(?:cfg_attr\(not\(test\),\s*)?(?:deny|forbid)\(([^)]*)\)", source)
                denied = {name.strip() for rule in rules for name in rule.split(",")}
                missing = warned.difference(denied, *runs)
                # Stream pages and descriptor arrays grow with launch budgets.
                # They exceed 16 KiB in larger builds. Keep the default build
                # at zero via the ratchet and deny large stack frames everywhere.
                if crate in {"toy_ipc", "network-and-file-service"}:
                    missing.discard("clippy::large_stack_arrays")
                self.assertFalse(missing, f"Promote clean lints in {crate} to deny: {sorted(missing)}")

    def test_warning_budget_is_per_target_and_lint(self):
        from lint_budget import regressions
        previous = {"app/a": {"one": 1}, "app/b": {}}
        self.assertEqual(list(regressions(previous, previous)), [])
        changed = {"app/a": {"two": 1}, "app/b": {"one": 1}}
        messages = list(regressions(previous, changed))
        self.assertIn("app/a two increased from 0 to 1", messages)
        self.assertIn("app/b one increased from 0 to 1", messages)
        self.assertIn("Lower app/a one budget from 1 to 0", messages)
        self.assertEqual(len(list(regressions(previous, {}))), 2)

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

    def vocabulary(self):
        glossary = (self.root / "GLOSSARY.md").read_text()
        rows = [row.split("|") for row in glossary.splitlines() if row.startswith("| ")][2:]
        terms = [row[1].strip() for row in rows]
        self.assertEqual(len(terms), len(set(terms)), "duplicate glossary term")
        rules = {word for row in rows for word in row[3].split()}
        self.assertTrue({"mailbox", "lane", "=kernel", "shim", "slot*", "worker*"} <= rules)
        planned = {row[1].strip(): row[4].strip() for row in rows if row[4].strip()}
        return set(terms), rules, planned

    def mixed_names(self, used, planned):
        conflicts = {}
        for old, new in planned.items():
            target = "_".join(part.lower() for part in self.parts(new))
            if old in used and target in used and old != target:
                conflicts[old] = new
        return conflicts

    def test_serde_name_exception_is_local_to_trait_impl(self):
        _, rules, _ = self.vocabulary()
        source = "impl<'de> Visitor<'de> for LayerVisitor { type Value = (); }"
        self.assertEqual(self.naming_errors(source, rules), set())
        self.assertEqual(self.naming_errors(source + """ b'"' ; type Value = ();""", rules), {"Value"})

    def test_planned_renames_cannot_coexist(self):
        planned = {"old_name": "NewName", "old_field": "new_field"}
        self.assertEqual(self.mixed_names({"old_name", "new_field"}, planned), {})
        names = {"old_name", "new_name", "old_field", "new_field"}
        self.assertEqual(self.mixed_names(names, planned), planned)

    def test_ring_fields_are_scoped_to_ring_types(self):
        _, rules, _ = self.vocabulary()
        source = """
            struct RingReader<'a> { pub cursor: &'a AtomicU32, pub head: &'a AtomicU32 }
            struct FileList { head: usize, cursor: usize }
            mod guest_kernel;
            mod kernel;
        """
        self.assertEqual(self.naming_errors(source, rules),
                         {"RingReader.cursor", "RingReader.head", "kernel"})

    @staticmethod
    def parts(name):
        return re.findall(r'[A-Z]+(?=[A-Z][a-z]|[0-9_]|$)|[A-Z]?[a-z]+|[0-9]+', name)

    def retired(self, names, rules):
        prefixes = tuple(rule[:-1] for rule in rules if rule.endswith("*") and not rule.endswith("_*"))
        order_words = {rule[:-2] for rule in rules if rule.endswith("_*")}
        errors = set()
        for name in set(names):
            words = [part.lower() for part in self.parts(name)]
            if ("=" + name.strip("_").lower() in rules
                    or any(word in rules or word.startswith(prefixes) for word in words)
                    or (len(words) > 1 and words[0] in order_words)
                    or any(name.lower().startswith(rule[1:-1]) for rule in rules if rule.startswith("=") and rule.endswith("*"))):
                errors.add(name)
        return errors

    @staticmethod
    def rust_code(source):
        # External wire spellings and vendor names can appear in strings and comments.
        # A byte literal containing a quote must not hide later declarations.
        source = source.replace("""b'"'""", " ")
        source = re.sub(r'\b(?:br|r)(#+)".*?"\1', " ", source, flags=re.S)
        # Serde prescribes the associated type name on these two traits.
        source = re.sub(r"(impl[^{};]*\b(?:Visitor|DeserializeSeed)<'de> for [^{};]+\{\s*)type Value =",
                        r"\1", source)
        return re.sub(r'//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\])*"', ' ', source, flags=re.S)

    def naming_errors(self, source, rules):
        code = self.rust_code(source)
        errors = self.retired(re.findall(r'\b[A-Za-z_]\w*', code), rules)
        # Field rules apply to the named struct only. A filesystem list head
        # and a scheduler cursor remain valid outside byte rings.
        for owner, body in re.findall(r'\bstruct\s+(\w+)[^{;]*\{([^}]*)}', code):
            for field in re.findall(r'\b(\w+)\s*:(?!:)', body):
                if f"{owner}.{field}" in rules:
                    errors.add(f"{owner}.{field}")
        for kind, name in re.findall(r'\b(struct|enum|trait|union|type)\s+(\w+)', code):
            # Deref::Target has a name prescribed by Rust. Fd and Generation<T> are canonical glossary types.
            if (kind, name) in {("type", "Target"), ("struct", "Fd"), ("struct", "Generation")}:
                continue
            if len(self.parts(name)) < 2:
                errors.add(name)
        return errors

    def test_naming_examples(self):
        source = """
            pub struct Page;
            pub struct RingReader;
            pub(crate) enum Run {}
            pub(super) struct Watch;
            struct Word;
            fn reserve_slot_index() { let slot = RPC_MAILBOXES; }
            mod kernel_service;
            type PrimaryProcess = usize;
            const SECOND_SERVICE: u32 = 2;
            fn nested_exec() {}
            pub(crate) struct V8Reservation;
            type StreamLane = usize;
            const DIAL_SLOT: usize = 0;
            let fork = WorkerQueues::new();
            let slots = PackageSlots::new();
            // Linux kernel
            const LABEL: &str = "mailbox";
        """
        self.assertEqual(self.naming_errors(source, self.vocabulary()[1]),
                         {"Page", "Run", "Watch", "Word", "reserve_slot_index", "slot",
                          "RPC_MAILBOXES", "kernel_service", "StreamLane", "DIAL_SLOT",
                          "WorkerQueues", "slots", "PackageSlots",
                          "PrimaryProcess", "SECOND_SERVICE", "nested_exec", "V8Reservation"})

    def check_workload_references(self, relative, text):
        # "node" is also a filesystem term. Match the executable literal only.
        pattern = r'nginx|haproxy|openssl|dropbear|crosware|sqlite|python312|tls-server|"(?:/)?node"'
        if not relative.name.endswith("_tests.rs"):
            pattern += r'|"(?:/)?python"'
        pattern += r'|LAUNCH\s*\.\s*linux_(?:executable|mode)'
        hits = defaultdict(set)
        for match in re.finditer(pattern, text, re.I):
            hits[match.group().lower()].add(text.count("\n", 0, match.start()) + 1)
        for term, lines in hits.items():
            locations = ",".join(map(str, sorted(lines)))
            self.fail(f"workload reference {term} in {relative}:{locations}")

    def test_project_vocabulary(self):
        terms, rules, planned = self.vocabulary()
        width = max(len(self.parts(term)) for term in [*terms, *planned.values()])
        used = set()
        declarations = defaultdict(list)
        for path in self.root.rglob("*"):
            relative = path.relative_to(self.root)
            if {"target", "out", "workloads", ".git"} & set(relative.parts):
                continue
            if path.suffix not in {".md", ".rs", ".py", ".S", ".sh"} or path.name == "GLOSSARY.md":
                continue
            with self.subTest(source=relative):
                self.assertEqual(self.retired([path.stem], rules), set())
                text = path.read_text()
                if path.suffix == ".rs":
                    self.check_workload_references(relative, text)
                    self.assertEqual(self.naming_errors(text, rules), set())
                    code = self.rust_code(text)
                    for name in re.findall(r'(?m)^\s*(?:pub(?:\([^)]*\))? )?(?:struct|enum|trait|union|type) (\w+)', code):
                        declarations[name].append(str(relative))
                    names = set(re.findall(r'\b[A-Za-z_]\w*', self.rust_code(text)))
                elif path.suffix == ".py" and relative.parts[0] == "diagnostics":
                    names = {t.string for t in tokenize.generate_tokens(io.StringIO(text).readline)
                             if t.type == tokenize.NAME}
                    self.assertEqual(self.retired(names, rules), set())
                elif path.suffix == ".md":
                    self.assertNotRegex(text, r'(?i)\b(?:mailboxes|mailbox|lanes?|workers?|slots?)\b')
                    # The Docker-compatible control plane is still a design goal.
                    if "control plane" in text.lower():
                        used.add("control_plane")
                    continue
                else:
                    continue
                for name in names:
                    words = [part.lower() for part in self.parts(name)]
                    for start in range(len(words)):
                        for end in range(start + 1, min(start + width, len(words)) + 1):
                            used.add("_".join(words[start:end]))
        # Associated types, VMX test doubles and host/guest aliases share one contract.
        shared = {
            "Target": ["ipc/guest_memory_layout.rs", "monitor/guest_memory/test_backing.rs"],
            "GuestRegisters": ["monitor/monitor_tests.rs", "monitor/vmx.rs"],
            "UserState": ["monitor/monitor_tests.rs", "monitor/vmx.rs"],
            "FileBacking": ["services/network_and_file_service/file_storage.rs"] * 2,
        }
        for name, paths in declarations.items():
            if len(paths) > 1:
                self.assertEqual(sorted(paths), shared.get(name), name)
        self.assertEqual(self.mixed_names(used, planned), {}, "unfinished glossary rename")
        self.assertEqual(terms - used, set(), "unused glossary terms")

    def test_launch_inputs_have_one_owner(self):
        owner = self.root / "abi" / "launch_config.rs"
        for path in self.root.rglob("*.rs"):
            if path == owner or {"target", "out"} & set(path.relative_to(self.root).parts):
                continue
            self.assertNotRegex(self.rust_code(path.read_text()), r"\boption_env\s*!", str(path))

    def test_no_path_modules(self):
        for path in self.root.rglob("*.rs"):
            if {"target", "out"} & set(path.relative_to(self.root).parts):
                continue
            self.assertNotRegex(path.read_text(), r"(?m)^\s*#\s*\[\s*path\s*=", str(path))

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
        mappings = self.root / "guest_build"
        if package == mappings:
            return {self.root / "ipc"}
        if package in primitives:
            return {abi}
        allowed = {abi, *primitives}
        if package.name in {"demo_guests", "resource_manager", "network_and_file_service", "i350_nic"}:
            allowed.add(mappings)
        return allowed

    def check_source_paths(self, package, path, source, modules):
        # Literal source includes bypass Cargo. Check the shared entry point
        # in the graph of each guest that compiles it.
        source = re.sub(r"//[^\n]*", "", source)
        for relative in re.findall(r'(?:#\[path\s*=\s*|include!\(\s*)"([^"]+)"', source):
            target = (path.parent / relative).resolve()
            if target.parent == self.root / "guest_build":
                self.assertNotIn(package, {self.root, *self.allowed_dependencies(self.root)})
                self.assertEqual(target.name, "guest_entry.rs")
                if target.stem not in modules:
                    modules[target.stem] = target
                    self.check_source_paths(package, target, target.read_text(), modules)
                self.assertEqual(modules[target.stem], target)
                continue
            self.fail(f"{path} must use a Cargo dependency for {target}")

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
