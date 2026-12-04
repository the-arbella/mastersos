#!/usr/bin/env python3
"""A GitHub release served on 127.0.0.1, for the installer tests.

    fake-release.py <DIR> <PORT FILE>

Serves the files under DIR (<DIR>/<tag>/<asset>, like github.com/<repo>/releases/download), and
/releases/latest like the GitHub API's latest release: <DIR>/latest.json.
Writes the port it listens on to PORT FILE once it is ready.
"""
import functools
import http.server
import os
import sys
import urllib.parse


class Handler(http.server.SimpleHTTPRequestHandler):
    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        if url.path == "/releases/latest":
            self.send_json(open(os.path.join(self.directory, "latest.json"), "rb").read())
            return
        super().do_GET()

    def send_json(self, body):
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def main():
    root, port_file = sys.argv[1], sys.argv[2]
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(Handler, directory=root))
    tmp = port_file + ".tmp"
    with open(tmp, "w") as f:
        f.write(str(server.server_address[1]))
    os.replace(tmp, port_file)
    server.serve_forever()


if __name__ == "__main__":
    main()
