"""Jaminan struktural: modul fase tidak punya jalan pintas ke jaringan.

Kalau tes ini gagal setelah menambah tool baru, jalankan tool itu lewat
guard.current().run_tool / urlopen / resolve dan daftarkan di guard.TOOL_POLICY.
"""

import ast
import glob
import os

import pytest

from core import guard

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# semua modul fase, ditambah validator bukti (juga mengirim request ke target)
MODULES = sorted(p for p in glob.glob(os.path.join(ROOT, "modules", "*.py"))
                 if not p.endswith("__init__.py")) + [os.path.join(ROOT, "core", "validate.py")]

# (modul, atribut) yang membuka koneksi atau proses tanpa lewat guard
FORBIDDEN_CALLS = {
    ("urllib.request", "urlopen"), ("urllib.request", "urlretrieve"),
    ("urllib.request", "build_opener"), ("request", "urlopen"),
    ("socket", "getaddrinfo"), ("socket", "create_connection"),
    ("socket", "gethostbyname"), ("socket", "socket"),
    ("subprocess", "run"), ("subprocess", "Popen"), ("subprocess", "check_output"),
    ("subprocess", "call"), ("os", "system"), ("os", "popen"),
    ("utils", "run"), ("utils", "run_shell"), ("core.utils", "run"),
}
FORBIDDEN_IMPORTS = {
    "core.utils": {"run", "run_shell", "_exec"},
    "urllib.request": {"urlopen", "urlretrieve", "build_opener"},
    "socket": {"getaddrinfo", "create_connection", "gethostbyname"},
    "subprocess": {"run", "Popen", "check_output", "call"},
}
FORBIDDEN_MODULES = {"requests", "httpx", "aiohttp", "http.client", "subprocess"}


def _dotted(node) -> str:
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    return ".".join(reversed(parts))


@pytest.mark.parametrize("path", MODULES, ids=[os.path.basename(p) for p in MODULES])
def test_modul_tidak_menyentuh_jaringan_langsung(path):
    tree = ast.parse(open(path, encoding="utf-8").read())
    pelanggaran = []
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            banned = FORBIDDEN_IMPORTS.get(node.module or "", set())
            for alias in node.names:
                if alias.name in banned:
                    pelanggaran.append(f"baris {node.lineno}: from {node.module} import {alias.name}")
            if (node.module or "") in FORBIDDEN_MODULES:
                pelanggaran.append(f"baris {node.lineno}: from {node.module} import ...")
        elif isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name in FORBIDDEN_MODULES:
                    pelanggaran.append(f"baris {node.lineno}: import {alias.name}")
        elif isinstance(node, ast.Call):
            name = _dotted(node.func)
            mod, _, attr = name.rpartition(".")
            if (mod, attr) in FORBIDDEN_CALLS:
                pelanggaran.append(f"baris {node.lineno}: {name}(...)")
    assert pelanggaran == []


@pytest.mark.parametrize("path", MODULES, ids=[os.path.basename(p) for p in MODULES])
def test_nama_tool_di_modul_terdaftar(path):
    """Argumen pertama run_tool / urlopen / filter(tool=) harus literal yang
    ada di TOOL_POLICY, supaya kebijakan tidak bisa dilewati lewat salah ketik."""
    tree = ast.parse(open(path, encoding="utf-8").read())
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)):
            continue
        if node.func.attr in ("run_tool", "urlopen", "allow"):
            assert node.args, f"baris {node.lineno}: {node.func.attr} tanpa nama tool"
            first = node.args[0]
            assert isinstance(first, ast.Constant) and isinstance(first.value, str), \
                f"baris {node.lineno}: nama tool harus literal string"
            assert first.value in guard.TOOL_POLICY, \
                f"baris {node.lineno}: tool {first.value!r} belum ada di TOOL_POLICY"


def test_run_tool_selalu_mendeklarasikan_sasaran():
    """Tiap run_tool untuk tool yang menyentuh jaringan harus membawa hosts=
    atau list_file= (tanpanya guard menolak saat jalan; ini menangkapnya lebih awal)."""
    for path in MODULES:
        tree = ast.parse(open(path, encoding="utf-8").read())
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
                    and node.func.attr == "run_tool":
                tool = node.args[0].value
                if guard.TOOL_POLICY[tool][1] in ("local", "infra"):
                    continue
                kws = {k.arg for k in node.keywords}
                assert kws & {"hosts", "list_file"}, \
                    f"{os.path.basename(path)}:{node.lineno}: run_tool({tool!r}) tanpa hosts/list_file"
