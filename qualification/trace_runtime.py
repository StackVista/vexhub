"""One-off reachability evidence using only loopback in the published image."""

import collections
import http.server
import json
import sys
import threading

import requests
from pyVmomi import SoapAdapter, vim

hits = collections.Counter()
targets = {
    ("http.client", "begin"),
    ("http.client", "_read_next_chunk_size"),
    ("socket", "getaddrinfo"),
    ("http.cookiejar", "_cookie_from_cookie_tuple"),
    ("http.cookies", "__setitem__"),
    ("pyVmomi.SoapAdapter", "InvokeMethod"),
}


def profile(frame, event, arg):
    key = (frame.f_globals.get("__name__"), frame.f_code.co_name)
    if event == "call" and key in targets:
        hits[key] += 1


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        self.send_response(200)
        self.send_header("Transfer-Encoding", "chunked")
        self.send_header("Set-Cookie", "session=x; Domain=localhost; Max-Age=0")
        self.end_headers()
        self.wfile.write(b"2\r\nOK\r\n0\r\n\r\n")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", "0")))
        body = (
            b'<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/">'
            b'<soapenv:Body><CurrentTimeResponse xmlns="urn:vim25">'
            b'<returnval>2026-12-11T00:00:00Z</returnval>'
            b'</CurrentTimeResponse></soapenv:Body></soapenv:Envelope>'
        )
        self.send_response(200)
        self.send_header(
            "Set-Cookie", 'vmware_soap_session="benign"; Path=/; SameSite=Strict'
        )
        self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()
        self.wfile.write(f"{len(body):x}\r\n".encode() + body + b"\r\n0\r\n\r\n")


server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
thread = threading.Thread(target=server.serve_forever, daemon=True)
thread.start()
sys.setprofile(profile)
try:
    session = requests.Session()
    session.trust_env = False
    assert session.get(f"http://localhost:{server.server_port}/").text == "OK"
    stub = SoapAdapter.SoapStubAdapter(
        host="localhost", port=-server.server_port, path="/sdk",
        version="vim.version.version9", httpConnectionTimeout=5,
    )
    assert vim.ServiceInstance("ServiceInstance", stub).CurrentTime().year == 2026
finally:
    sys.setprofile(None)
    server.shutdown()
for target in sorted(targets):
    assert hits[target] > 0, target
print(json.dumps({".".join(key): value for key, value in sorted(hits.items())}, indent=2))
print("The bundled HTTP, DNS, cookie-jar and vSphere Morsel paths are reachable.")
