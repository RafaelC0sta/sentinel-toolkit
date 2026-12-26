"""Helpers shared by the acceptance tests: paths and small local servers.

The servers run on 127.0.0.1 so the tests work offline, without the lab.
"""

import http.server
import os
import socket
import ssl
import sys
import threading

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_DIR = os.path.dirname(TESTS_DIR)
FIXTURES = os.path.join(TESTS_DIR, "fixtures")
TLS_CERT = os.path.join(FIXTURES, "tls", "cert.pem")
TLS_KEY = os.path.join(FIXTURES, "tls", "key.pem")

if PROJECT_DIR not in sys.path:
    sys.path.insert(0, PROJECT_DIR)


def fixture(name):
    """Return the full path of a file in tests/fixtures."""
    return os.path.join(FIXTURES, name)


def free_port():
    """Return a TCP port on 127.0.0.1 that nothing is listening on."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class BannerServer:
    """TCP server on 127.0.0.1 that sends a banner (or nothing) to each client."""

    def __init__(self, banner=b""):
        self.banner = banner
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(20)
        self.port = self.sock.getsockname()[1]
        self.running = True
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        while self.running:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                break
            with conn:
                if self.banner:
                    try:
                        conn.sendall(self.banner)
                    except OSError:
                        pass
                conn.settimeout(0.5)
                try:
                    conn.recv(16)
                except OSError:
                    pass

    def close(self):
        self.running = False
        self.sock.close()


class _Handler(http.server.BaseHTTPRequestHandler):
    server_header = "Apache/2.4.58 (Ubuntu)"

    def version_string(self):
        return self.server_header

    def do_GET(self):
        body = b"<html><body>CERBERUS lab</body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class HTTPSServer:
    """HTTPS server on 127.0.0.1 with the self-signed test certificate.

    Accepts TLS 1.2 and 1.3 only and answers every GET with a Server header.
    """

    def __init__(self, server_header="Apache/2.4.58 (Ubuntu)"):
        handler = type("Handler", (_Handler,), {"server_header": server_header})
        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(TLS_CERT, TLS_KEY)
        self.httpd.socket = context.wrap_socket(self.httpd.socket, server_side=True)
        self.httpd.handle_error = lambda *args: None
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()
