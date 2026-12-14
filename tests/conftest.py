"""
Fixture bersama. Semua tes di folder ini OFFLINE:

  - koneksi socket ke alamat selain loopback digagalkan
  - resolusi DNS untuk nama selain localhost digagalkan
  - eksekusi tool eksternal digagalkan, kecuali curl ke loopback pada tes
    bertanda @pytest.mark.real_curl

Jadi kalau ada jalur kode yang mencoba menyentuh jaringan sungguhan, tesnya
gagal dengan pesan jelas, bukan diam-diam mengirim request.
"""

import http.server
import os
import socket
import sys
import threading

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

os.environ["NO_PROXY"] = os.environ["no_proxy"] = "127.0.0.1,localhost"
for _var in ("RECON_POLICY", "RECON_DENY_TOOLS"):
    os.environ.pop(_var, None)

_LOOPBACK = {"127.0.0.1", "::1", "localhost"}


def pytest_configure(config):
    config.addinivalue_line("markers", "real_curl: tes memakai curl sungguhan ke server loopback")


@pytest.fixture(autouse=True)
def offline(monkeypatch, request):
    from core import guard, utils

    real_connect = socket.socket.connect
    real_getaddrinfo = socket.getaddrinfo

    def connect(self, address, *a, **kw):
        host = address[0] if isinstance(address, tuple) else address
        if host not in _LOOPBACK:
            raise AssertionError(f"tes mencoba koneksi keluar ke {address!r}")
        return real_connect(self, address, *a, **kw)

    def getaddrinfo(host, *a, **kw):
        if host not in _LOOPBACK:
            raise socket.gaierror(f"DNS diblokir di tes: {host}")
        return real_getaddrinfo(host, *a, **kw)

    monkeypatch.setattr(socket.socket, "connect", connect)
    monkeypatch.setattr(socket, "getaddrinfo", getaddrinfo)

    real_exec = utils._exec
    allow_curl = request.node.get_closest_marker("real_curl") is not None

    def _exec(cmd, timeout, shell=False, input_data=None):
        if allow_curl and not shell and os.path.basename(str(cmd[0])).lower().startswith("curl"):
            url = cmd[-1]
            if guard.host_of(url) in _LOOPBACK:
                return real_exec(cmd, timeout, shell=shell, input_data=input_data)
        raise AssertionError(f"tes mencoba menjalankan tool sungguhan: {cmd!r}")

    monkeypatch.setattr(utils, "_exec", _exec)

    # state global yang bisa bocor antar-tes
    guard.set_defaults(None, None)
    monkeypatch.setattr(utils, "_url_cache", {})
    monkeypatch.setattr(guard, "_active", None)
    utils.reset_cancel()
    yield


class _Handler(http.server.BaseHTTPRequestHandler):
    def _respond(self, head_only: bool):
        srv = self.server
        srv.hits.append((self.headers.get("Host", ""), self.path, self.command,
                         self.headers.get("Origin", "")))
        route = srv.routes.get(self.path.split("?")[0], srv.fallback)
        if route is None:
            status, headers, body = 404, {}, b"tidak ada"
        elif callable(route):
            status, headers, body = route(self)
        else:
            status, headers, body = route
        headers = {k: v.replace("{port}", str(srv.server_port)) for k, v in headers.items()}
        self.send_response(status)
        for k, v in headers.items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if not head_only:
            self.wfile.write(body)

    def do_GET(self):
        self._respond(False)

    def do_HEAD(self):
        self._respond(True)

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        self._respond(False)

    def log_message(self, *a):
        pass


@pytest.fixture
def server():
    """Server HTTP di 127.0.0.1. `srv.routes[path] = (status, headers, body)`;
    "{port}" di nilai header diganti port server. `srv.hits` mencatat
    (Host, path, method, Origin) tiap request yang benar-benar sampai."""
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    srv.routes, srv.hits = {}, []
    srv.fallback = None                                  # jawaban untuk path tak terdaftar (soft 404)
    srv.base = f"http://127.0.0.1:{srv.server_port}"
    srv.other = f"http://localhost:{srv.server_port}"   # host lain, mesin yang sama
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield srv
    srv.shutdown()
    srv.server_close()


class FakeTools:
    """Pengganti core.utils.run: mencatat tiap perintah beserta isi file daftar
    yang dibacanya, dan menjalankan handler per-tool untuk menulis output palsu."""

    def __init__(self):
        self.calls: list[dict] = []
        self.handlers: dict = {}

    def __call__(self, cmd, timeout=60, silent=True, input_data=None):
        cmd = [str(c) for c in cmd]
        name = os.path.splitext(os.path.basename(cmd[0]))[0].lower()
        lists = {}
        for flag in ("-l", "-list", "--targets", "-i"):
            if flag in cmd:
                path = cmd[cmd.index(flag) + 1]
                if os.path.exists(path):
                    with open(path, encoding="utf-8") as f:
                        lists[flag] = [l.strip() for l in f if l.strip()]
        self.calls.append({"tool": name, "cmd": cmd, "lists": lists, "stdin": input_data})
        handler = self.handlers.get(name)
        if handler:
            out = handler(cmd, input_data)
            if out is not None:
                return out
        return 0, "", ""

    def of(self, tool: str) -> list[dict]:
        return [c for c in self.calls if c["tool"] == tool]

    def everything_sent(self) -> str:
        """Semua argumen dan isi daftar yang diserahkan ke tool, untuk dicek."""
        parts = []
        for c in self.calls:
            parts += c["cmd"]
            for lines in c["lists"].values():
                parts += lines
            if c["stdin"]:
                parts.append(c["stdin"])
        return "\n".join(parts)


@pytest.fixture
def tools(monkeypatch):
    from core import utils
    fake = FakeTools()
    monkeypatch.setattr(utils, "run", fake)
    # guard.usable()/missing() memanggil utils.tool_available saat dipakai
    monkeypatch.setattr(utils, "tool_available", lambda n: True)
    # modul yang masih mengimpor tool_available per nama ditambal di tiap modul
    import importlib
    for name in ("subdomain", "dns", "ports", "fingerprint", "urls", "js",
                 "params", "security", "dirbrute", "api", "buckets", "verify"):
        mod = importlib.import_module(f"modules.{name}")
        if hasattr(mod, "tool_available"):
            monkeypatch.setattr(mod, "tool_available", lambda n: True)
    return fake


def out_arg(cmd: list[str], flag: str) -> str:
    return cmd[cmd.index(flag) + 1]
