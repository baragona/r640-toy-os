# SPDX-License-Identifier: GPL-2.0-only
from functools import partial
from http.server import HTTPServer, SimpleHTTPRequestHandler
import sys

handler = partial(SimpleHTTPRequestHandler, directory="/www")
with HTTPServer((sys.argv[1], 8080), handler) as server:
    server.serve_forever()
