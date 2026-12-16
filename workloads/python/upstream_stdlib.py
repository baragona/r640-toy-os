# SPDX-License-Identifier: GPL-2.0-only
"""Package upstream Python sources needed by the HTTP demo, without compiling Python."""
import argparse
import calendar
import encodings.idna
import gettext
import http.server
import locale
import mimetypes
import pathlib
import runpy
import sys
import threading
import zipfile

root = pathlib.Path("/python/lib/python3.12")
sources = {pathlib.Path(m.__file__) for m in list(sys.modules.values())
           if getattr(m, "__file__", "").endswith(".py")}
sources.update((root / "encodings").glob("*.py"))
with zipfile.ZipFile("/out/python312.zip", "w", compression=zipfile.ZIP_DEFLATED) as archive:
    for path in sorted(sources):
        if path.is_relative_to(root):
            archive.write(path, path.relative_to(root))
