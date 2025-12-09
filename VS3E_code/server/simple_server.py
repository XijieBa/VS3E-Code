#!/usr/bin/env python3
import json
import argparse
from http.server import HTTPServer, BaseHTTPRequestHandler
from datetime import datetime


class SimpleHandler(BaseHTTPRequestHandler):
    def _set_headers(self, status=200, content_type="application/json"):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.end_headers()

    def do_GET(self):
        if self.path.startswith("/api/status"):
            payload = {
                "status": "running",
                "initialized": False,
                "num_posting_lists": 0,
                "ptr_counter": 0,
                "timestamp": datetime.now().isoformat(),
                "mode": "fallback-simple-server",
            }
            self._set_headers(200)
            self.wfile.write(json.dumps(payload).encode("utf-8"))
        else:
            self._set_headers(404)
            self.wfile.write(b'{"status":"error","message":"not found"}')

    def do_POST(self):
        # Minimal stub for health-only mode
        self._set_headers(501)
        self.wfile.write(b'{"status":"error","message":"not implemented"}')


def main():
    parser = argparse.ArgumentParser(description="Fallback simple HTTP server for VS3E")
    parser.add_argument("--host", default="0.0.0.0", help="Bind address")
    parser.add_argument("--port", type=int, default=8000, help="Port")
    args = parser.parse_args()

    httpd = HTTPServer((args.host, args.port), SimpleHandler)
    httpd.serve_forever()


if __name__ == "__main__":
    main()



