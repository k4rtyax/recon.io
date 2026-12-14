"""Keputusan guard: scope, kebijakan tool, audit log, dan fail-closed."""

import json
import os
import urllib.error

import pytest

from core import guard
from core.scope import Scope


def _audit(tmp_path):
    path = tmp_path / guard.AUDIT_FILE
    if not path.exists():
        return []
    return [json.loads(l) for l in path.read_text(encoding="utf-8").splitlines()]


# ── aturan scope ─────────────────────────────────────────────────

@pytest.mark.parametrize("host,expected", [
    ("example.com", True),
    ("api.example.com", True),
    ("https://api.example.com:8443/x?y=1", True),
    ("user:pw@api.example.com", True),
    ("evilexample.com", False),
    ("example.com.evil.net", False),
    ("cdn.thirdparty.net", False),
    ("", False),
])
def test_tanpa_scope_pagar_target_dan_subdomain(host, expected):
    assert guard.host_in_scope(None, host, "example.com")[0] is expected


def test_pola_deny_menang_walau_tanpa_pola_allow():
    scope = Scope.from_lines(["!blog.example.com"])
    assert guard.host_in_scope(scope, "blog.example.com", "example.com")[0] is False
    assert guard.host_in_scope(scope, "api.example.com", "example.com")[0] is True


def test_pola_allow_menggantikan_pagar_target():
    scope = Scope.from_lines(["app.example.com", "*.example.org"])
    assert guard.host_in_scope(scope, "app.example.com", "app.example.com")[0] is True
    # saudara target tidak otomatis in-scope
    assert guard.host_in_scope(scope, "www.example.com", "app.example.com")[0] is False
    assert guard.host_in_scope(scope, "x.example.org", "app.example.com")[0] is True


# ── kebijakan tool ───────────────────────────────────────────────

def test_tool_tak_terdaftar_ditolak():
    g = guard.Guard("example.com")
    ok, why = g.check("sqlmap", "example.com")
    assert not ok and "tidak terdaftar" in why


@pytest.mark.parametrize("level,tool,expected", [
    ("passive", "subfinder", True),
    ("passive", "httpx", False),
    ("passive", "nmap", False),
    ("active", "httpx", True),
    ("active", "ffuf", False),
    ("intrusive", "ffuf", True),
])
def test_batas_policy(level, tool, expected):
    g = guard.Guard("example.com", level=level)
    assert g.check(tool, "example.com")[0] is expected


def test_deny_tools_menolak_walau_kelasnya_diizinkan():
    g = guard.Guard("example.com", deny_tools={"nmap"})
    assert g.check("nmap", "example.com")[0] is False
    assert g.check("naabu", "example.com")[0] is True


def test_default_dari_cli_dan_env(monkeypatch):
    monkeypatch.setenv("RECON_POLICY", "passive")
    monkeypatch.setenv("RECON_DENY_TOOLS", "whois, dig")
    g = guard.Guard("example.com")
    assert g.level == "passive" and g.deny_tools == {"whois", "dig"}
    guard.set_defaults("active", ["ffuf"])      # CLI menang atas env
    g = guard.Guard("example.com")
    assert g.level == "active" and g.deny_tools == {"ffuf"}
    with pytest.raises(ValueError):
        guard.set_defaults("ngawur")


def test_semua_tool_config_punya_kebijakan():
    from config import TOOLS
    assert guard.unknown_tools(TOOLS) == []


# ── fail-closed ──────────────────────────────────────────────────

def test_tanpa_sesi_semua_ditolak(tools):
    g = guard.current()
    assert g.check("subfinder", "example.com")[0] is False
    rc, out, errout = g.run_tool("httpx", ["httpx", "-u", "example.com"], hosts=["example.com"])
    assert rc == -1 and "diblokir guard" in errout
    assert tools.calls == []
    with pytest.raises(guard.GuardDenied):
        g.urlopen("http", "http://example.com/")
    with pytest.raises(guard.GuardDenied):
        g.resolve("example.com")


def test_sesi_bersarang_memulihkan_sesi_luar(tmp_path):
    with guard.session("a.com", str(tmp_path)) as outer:
        with guard.session("b.com", str(tmp_path)) as inner:
            assert guard.current() is inner
        assert guard.current() is outer
    assert guard.current().check("subfinder", "a.com")[0] is False


# ── run_tool ─────────────────────────────────────────────────────

def test_run_tool_menolak_host_luar_scope_tanpa_menjalankan(tools, tmp_path):
    with guard.session("example.com", str(tmp_path)) as g:
        rc, _, errout = g.run_tool("httpx", ["httpx", "-u", "evil.net"], hosts=["evil.net"])
        assert rc == -1 and "evil.net" in errout
        assert tools.calls == []
        assert g.run_tool("httpx", ["httpx", "-u", "a.example.com"], hosts=["a.example.com"])[0] == 0
        assert len(tools.calls) == 1
    recs = [r for r in _audit(tmp_path) if r["action"] == "exec"]
    assert [r["decision"] for r in recs] == ["deny", "allow"]
    assert recs[0]["hosts"] == ["evil.net"] and recs[0]["class"] == "active"


def test_run_tool_wajib_mendeklarasikan_host(tools, tmp_path):
    with guard.session("example.com", str(tmp_path)) as g:
        rc, _, errout = g.run_tool("nuclei", ["nuclei", "-u", "https://example.com"])
        assert rc == -1 and "tidak dideklarasikan" in errout
        # tool lokal tidak butuh host
        assert g.run_tool("alterx", ["alterx", "-l", "x"])[0] == 0
    assert [c["tool"] for c in tools.calls] == ["alterx"]


def test_run_tool_memeriksa_seluruh_isi_file_daftar(tools, tmp_path):
    lst = tmp_path / "hosts.txt"
    lst.write_text("a.example.com\nhttps://b.example.com/x\nevil.net\n", encoding="utf-8")
    with guard.session("example.com", str(tmp_path)) as g:
        rc, _, errout = g.run_tool("httpx", ["httpx", "-l", str(lst)], list_file=str(lst))
        assert rc == -1 and "1 host di luar scope" in errout and tools.calls == []
        clean = g.scoped_file(str(lst))
        assert clean != str(lst) and "evil.net" not in open(clean, encoding="utf-8").read()
        assert g.run_tool("httpx", ["httpx", "-l", clean], list_file=clean)[0] == 0
    assert "evil.net" in lst.read_text(encoding="utf-8")      # file asli tidak diubah


def test_scoped_file_tidak_menulis_ulang_bila_bersih(tools, tmp_path):
    lst = tmp_path / "hosts.txt"
    lst.write_text("a.example.com\nexample.com\n", encoding="utf-8")
    with guard.session("example.com", str(tmp_path)) as g:
        assert g.scoped_file(str(lst)) == str(lst)
    assert not (tmp_path / "hosts.scoped.txt").exists()


def test_token_disamarkan_di_audit(tools, tmp_path):
    with guard.session("example.com", str(tmp_path)) as g:
        g.run_tool("github-subdomains", ["github-subdomains", "-d", "example.com", "-t", "ghp_RAHASIA"],
                   hosts=["example.com"], secrets=("ghp_RAHASIA",))
    raw = (tmp_path / guard.AUDIT_FILE).read_text(encoding="utf-8")
    assert "ghp_RAHASIA" not in raw and "***" in raw
    assert "ghp_RAHASIA" in tools.calls[0]["cmd"]             # tool tetap menerima token asli


def test_filter_mencatat_satu_entri_ringkas(tmp_path):
    items = [f"h{i}.evil.net" for i in range(500)] + ["a.example.com"]
    with guard.session("example.com", str(tmp_path)) as g:
        assert g.filter(items) == ["a.example.com"]
    recs = _audit(tmp_path)
    assert len(recs) == 1 and recs[0]["total"] == 500 and len(recs[0]["sample"]) == 20


def test_filter_dengan_tool_terlarang_mengosongkan_daftar(tmp_path):
    with guard.session("example.com", str(tmp_path), level="passive") as g:
        assert g.filter(["a.example.com"], tool="arjun") == []
        assert g.filter(["a.example.com"]) == ["a.example.com"]


# ── urllib ───────────────────────────────────────────────────────

def test_urlopen_menolak_sebelum_membuka_koneksi(tmp_path, monkeypatch):
    import urllib.request
    monkeypatch.setattr(urllib.request, "build_opener",
                        lambda *a: pytest.fail("opener dibuat untuk host luar scope"))
    with guard.session("example.com", str(tmp_path)) as g:
        with pytest.raises(guard.GuardDenied):
            g.urlopen("http", "https://cdn.thirdparty.net/favicon.ico")
    assert _audit(tmp_path)[0]["decision"] == "deny"


def test_urlopen_redirect_keluar_scope_tidak_diikuti(server, tmp_path):
    server.routes["/keluar"] = (302, {"Location": "http://localhost:{port}/rahasia"}, b"")
    server.routes["/rahasia"] = (200, {}, b"isi")
    with guard.session("127.0.0.1", str(tmp_path)) as g:
        with pytest.raises(urllib.error.HTTPError) as exc:
            g.urlopen("http", server.base + "/keluar", timeout=5)
        assert exc.value.code == 302
    assert [h[1] for h in server.hits] == ["/keluar"]          # hop kedua tidak pernah dikirim
    assert any(r["action"] == "redirect" and r["decision"] == "deny" and r["host"] == "localhost"
               for r in _audit(tmp_path))


def test_urlopen_redirect_dalam_scope_diikuti(server, tmp_path):
    server.routes["/pindah"] = (302, {"Location": "/akhir"}, b"")
    server.routes["/akhir"] = (200, {}, b"sampai")
    with guard.session("127.0.0.1", str(tmp_path)) as g:
        with g.urlopen("http", server.base + "/pindah", timeout=5) as resp:
            assert resp.read() == b"sampai"
    assert [h[1] for h in server.hits] == ["/pindah", "/akhir"]


def test_urlopen_subject_mengecek_domain_bukan_host_penyedia(server, tmp_path):
    server.routes["/bucket"] = (200, {}, b"<ListBucketResult>")
    with guard.session("example.com", str(tmp_path)) as g:
        # host URL (127.0.0.1) bukan bagian scope, tapi subjeknya in-scope
        with g.urlopen("bucket-probe", server.base + "/bucket", subject="example.com", timeout=5) as r:
            assert b"ListBucketResult" in r.read()
        with pytest.raises(guard.GuardDenied):
            g.urlopen("bucket-probe", server.base + "/bucket", subject="lain.net", timeout=5)


# ── DNS ──────────────────────────────────────────────────────────

def test_resolve_menolak_host_luar_scope_tanpa_query(tmp_path, monkeypatch):
    import socket
    asked = []
    monkeypatch.setattr(socket, "getaddrinfo", lambda h, *a, **k: asked.append(h) or [])
    with guard.session("example.com", str(tmp_path)) as g:
        with pytest.raises(guard.GuardDenied):
            g.resolve("evil.net")
        g.resolve("wc-abc.example.com")
    assert asked == ["wc-abc.example.com"]


# ── curl per hop ─────────────────────────────────────────────────

@pytest.mark.real_curl
def test_curl_head_mengikuti_redirect_in_scope_dan_berhenti_di_luar(server, tmp_path):
    server.routes["/a"] = (301, {"Location": "/b", "X-Hop": "1"}, b"")
    server.routes["/b"] = (302, {"Location": "http://localhost:{port}/sso"}, b"")
    server.routes["/sso"] = (200, {"X-Pihak-Ketiga": "ya"}, b"")
    with guard.session("127.0.0.1", str(tmp_path)) as g:
        rc, raw = g.curl_head(server.base + "/a", max_time=5, timeout=10)
    assert rc == 0
    assert [h[1] for h in server.hits] == ["/a", "/b"]
    blocks = [b for b in raw.replace("\r\n", "\n").split("\n\n") if b.strip()]
    assert len(blocks) == 2 and " 301 " in blocks[0] and " 302 " in blocks[1]
    assert "X-Pihak-Ketiga" not in raw


@pytest.mark.real_curl
def test_curl_head_tanpa_follow(server, tmp_path):
    server.routes["/a"] = (301, {"Location": "/b"}, b"")
    server.routes["/b"] = (200, {}, b"")
    with guard.session("127.0.0.1", str(tmp_path)) as g:
        rc, raw = g.curl_head(server.base + "/a", follow=False, max_time=5, timeout=10)
    assert rc == 0 and [h[1] for h in server.hits] == ["/a"]


@pytest.mark.real_curl
def test_curl_get_body_dan_redirect(server, tmp_path):
    server.routes["/app.js"] = (302, {"Location": "/v2/app.js"}, b"pindah")
    server.routes["/v2/app.js"] = (200, {}, 'var k = "é";'.encode("utf-8"))
    server.routes["/luar.js"] = (302, {"Location": "http://localhost:{port}/cdn.js"}, b"")
    server.routes["/cdn.js"] = (200, {}, b"cdn")
    server.routes["/hilang.js"] = (404, {}, b"tidak ada")
    with guard.session("127.0.0.1", str(tmp_path)) as g:
        assert g.curl_get(server.base + "/app.js", max_time=5, timeout=10) == (0, 'var k = "é";')
        rc, body = g.curl_get(server.base + "/luar.js", max_time=5, timeout=10)
        assert rc != 0 and body == ""
        rc, body = g.curl_get(server.base + "/hilang.js", max_time=5, timeout=10)
        assert rc != 0 and body == ""
    assert "/cdn.js" not in [h[1] for h in server.hits]


@pytest.mark.real_curl
def test_working_url_tidak_mengikuti_redirect(server, tmp_path, monkeypatch):
    # https ke port http gagal -> jatuh ke http; tidak ada request lain yang keluar
    with guard.session("127.0.0.1", str(tmp_path)) as g:
        assert g.working_url(f"127.0.0.1:{server.server_port}", timeout=3).startswith("http://")


def test_curl_tidak_jalan_bila_policy_passive(tools, tmp_path):
    with guard.session("example.com", str(tmp_path), level="passive") as g:
        assert g.curl_head("https://example.com") == (-1, "")
        assert g.curl_get("https://example.com/a.js") == (-1, "")
        assert g.working_url("example.com") == "http://example.com"
    assert tools.calls == []


# ── tag nuclei ───────────────────────────────────────────────────

def test_vet_nuclei_tags():
    good, bad = guard.vet_nuclei_tags(
        ["CVE", "springboot", "dos", "fuzz", "-t /tmp/x", "a,b", "exposure; rm -rf", "", "cve"])
    assert good == ["cve", "springboot"]
    assert set(bad) == {"dos", "fuzz", "-t /tmp/x", "a,b", "exposure; rm -rf"}


# ── scope untuk crawler ──────────────────────────────────────────

def test_crawl_scope_args_default_target_dan_subdomain():
    import re
    args = guard.Guard("api.example.com").crawl_scope_args()
    assert args[0] == "-cs" and len(args) == 2
    rx = re.compile(args[1])
    assert rx.search("https://api.example.com/login")
    assert rx.search("http://v2.api.example.com:8080")
    assert not rx.search("https://www.example.com/")
    assert not rx.search("https://evil.net/?u=https://api.example.com/")


def test_crawl_scope_args_dengan_deny():
    import re
    scope = Scope.from_lines(["*.example.com", "!blog.example.com", "!*.dev.example.com"])
    args = guard.Guard("example.com", scope=scope).crawl_scope_args()
    assert args[0] == "-cs" and args[2] == "-cos"
    cos = re.compile(args[3])
    assert cos.search("https://blog.example.com/post")
    assert cos.search("https://x.dev.example.com/")
    assert not cos.search("https://shop.example.com/blog.example.com")


def test_crawl_scope_args_scope_raksasa_jatuh_ke_fqdn():
    scope = Scope([f"host{i}.example-yang-panjang-sekali.com" for i in range(400)])
    assert guard.Guard("host1.example-yang-panjang-sekali.com", scope=scope).crawl_scope_args() == ["-fs", "fqdn"]
