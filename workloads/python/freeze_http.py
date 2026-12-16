# SPDX-License-Identifier: GPL-2.0-only
"""Add the pure-Python imports for the stdlib HTTP CLI to CPython's freezer."""
import argparse
import encodings.idna
import encodings.latin_1
import encodings.unicode_escape
import encodings.punycode
import calendar
import locale
import gettext
import http.server
import pathlib
import sys
import sysconfig
import threading
import runpy

root = pathlib.Path("/src")
stdlib = pathlib.Path(sysconfig.get_path("stdlib"))
freezer = root / "Tools/build/freeze_modules.py"
sys.path.insert(0, str(freezer.parent))
existing = {name for mod in runpy.run_path(str(freezer))["parse_frozen_specs"]() for name in (mod.name, mod.orig)}
specs = []
for name, module in sorted(sys.modules.items()):
    if name in existing or name == "__main__":
        continue
    path = getattr(module, "__file__", None)
    if not path or not path.endswith(".py") or not pathlib.Path(path).is_relative_to(stdlib):
        continue
    target = root / "Lib" / pathlib.Path(*name.split("."))
    if (target / "__init__.py").exists():
        specs.append(f"<{name}>")
    elif target.with_suffix(".py").exists():
        specs.append(name)
freezer = root / "Tools/build/freeze_modules.py"
source = freezer.read_text()
marker = "    (TESTS_SECTION, ["
assert source.count(marker) == 1
freezer.write_text(source.replace(marker, "    ('HTTP server', " + repr(specs) + "),\n" + marker))
