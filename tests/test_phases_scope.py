"""Tiap fase dijalankan dengan tool palsu: host di luar scope tidak boleh
sampai ke baris perintah, file daftar, maupun request HTTP mana pun."""

import json
import os
import urllib.error
import urllib.request

import pytest

from conftest import out_arg
from core import guard
from core.scope import Scope

TARGET = "example.com"
IN_SCOPE = {"example.com", "a.example.com", "c.example.com", "d.example.com",
            "e.example.com", "perm.example.com", "gh.example.com"}
DENIED = "blog.example.com"
OUTSIDE = ["evil.net", "x.other.org", "thirdparty.net", "cdn.other.net", "sso.thirdparty.net"]


def _scope():
    return Scope.from_lines(["*.example.com", "!" + DENIED])


def _dirs(tmp_path):
    for d in ("subdomain", "dns", "ports", "fingerprint", "urls", "js", "params",
              "security", "dirbrute", "api", "buckets", "report"):
        (tmp_path / d).mkdir(exist_ok=True)
    return str(tmp_path)


def _write(path, lines):
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")


def _hosts_handed_over(tools) -> set[str]:
    """Host dari semua file daftar dan argumen URL/host yang diterima tool."""
    hosts = set()
    for c in tools.calls:
        for lines in c["lists"].values():
            hosts |= {guard.host_of(l) for l in lines}
        for arg in c["cmd"][1:]:
            if arg.startswith(("http://", "https://")):
                hosts.add(guard.host_of(arg))
    return hosts


def _assert_clean(tools):
    hosts = _hosts_handed_over(tools)
    assert DENIED not in hosts, f"host yang dikecualikan diserahkan ke tool: {hosts}"
    bocor = [h for h in hosts if h and not (h == TARGET or h.endswith("." + TARGET))]
    assert bocor == [], f"host luar scope diserahkan ke tool: {bocor}"


def _audit(target_dir):
    path = os.path.join(target_dir, guard.AUDIT_FILE)
    with open(path, encoding="utf-8") as f:
        return [json.loads(l) for l in f if l.strip()]


@pytest.fixture
def curl(tools):
    """curl palsu: `heads[url]` untuk -sI, `bodies[url]` untuk unduhan."""
    state = {"heads": {}, "bodies": {}}

    def handler(cmd, stdin):
        url = cmd[-1]
        if "%{http_code} %{redirect_url}" in cmd:
            with open(out_arg(cmd, "-o"), "w", encoding="utf-8") as f:
                f.write(state["bodies"].get(url, ""))
            return (0, "200 ", "") if url in state["bodies"] else (22, "", "404")
        if "-sI" in cmd:
            return 0, state["heads"].get(url, "HTTP/1.1 200 OK\r\nServer: palsu\r\n\r\n"), ""
        return 0, "200 10", ""

    tools.handlers["curl"] = handler
    return state


@pytest.fixture
def opened(monkeypatch):
    """Catat tiap URL yang dibuka urllib, lalu gagalkan (tidak ada jaringan)."""
    urls = []

    def fake_open(self, req, data=None, timeout=None):
        urls.append(req.full_url if hasattr(req, "full_url") else str(req))
        raise urllib.error.URLError("offline")

    monkeypatch.setattr(urllib.request.OpenerDirector, "open", fake_open)
    return urls


# ── subdomain ────────────────────────────────────────────────────

def _subdomain_tools(tools, monkeypatch):
    from core import apikeys

    def subfinder(cmd, _):
        _write(out_arg(cmd, "-o"), ["a.example.com", DENIED, "evil.net", "x.other.org"])

    def amass(cmd, _):
        if "-version" in cmd:
            return 0, "v4.2.0", ""
        _write(out_arg(cmd, "-o"), ["c.example.com", DENIED])

    def github(cmd, _):
        _write(out_arg(cmd, "-o"), ["gh.example.com", "thirdparty.net"])

    def tlsx(cmd, _):
        with open(out_arg(cmd, "-o"), "w", encoding="utf-8") as f:
            f.write(json.dumps({"subject_an": ["e.example.com", DENIED, "cdn.other.net"]}) + "\n")

    def alterx(cmd, _):
        _write(out_arg(cmd, "-o"), ["perm.example.com", DENIED, "perm.evil.net"])

    def dnsx(cmd, _):
        with open(out_arg(cmd, "-l"), encoding="utf-8") as f:
            _write(out_arg(cmd, "-o"), [l.strip() for l in f if l.strip()])

    def httpx(cmd, _):
        if "-l" not in cmd:
            return None
        with open(out_arg(cmd, "-l"), encoding="utf-8") as f, \
                open(out_arg(cmd, "-o"), "w", encoding="utf-8") as out:
            for h in (l.strip() for l in f if l.strip()):
                out.write(json.dumps({"url": f"https://{h}", "status_code": 200, "title": h}) + "\n")

    tools.handlers.update(subfinder=subfinder, amass=amass, tlsx=tlsx, alterx=alterx,
                          dnsx=dnsx, httpx=httpx)
    tools.handlers["github-subdomains"] = github
    monkeypatch.setattr(apikeys, "passive_subdomains",
                        lambda t: ["d.example.com", DENIED, "thirdparty.net"])
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_TOKENRAHASIA")


def test_subdomain_tidak_menyerahkan_host_luar_scope(tools, tmp_path, monkeypatch):
    from modules import subdomain
    _subdomain_tools(tools, monkeypatch)
    d = _dirs(tmp_path)
    with guard.session(TARGET, d, _scope()):
        subdomain.run(TARGET, d)

    _assert_clean(tools)
    assert {c["tool"] for c in tools.calls} >= {"subfinder", "amass", "tlsx", "alterx", "dnsx", "httpx"}
    alive = (tmp_path / "subdomain" / "alive_subdomains.txt").read_text(encoding="utf-8")
    semua = (tmp_path / "subdomain" / "all_subdomains.txt").read_text(encoding="utf-8").split()
    assert set(semua) == {"a.example.com", "c.example.com", "d.example.com", "e.example.com",
                          "gh.example.com", "perm.example.com"}
    assert DENIED not in alive and "evil.net" not in alive
    # token GitHub sampai ke tool tapi tidak ke audit
    assert "ghp_TOKENRAHASIA" in tools.of("github-subdomains")[0]["cmd"]
    assert "ghp_TOKENRAHASIA" not in (tmp_path / guard.AUDIT_FILE).read_text(encoding="utf-8")
    assert any(r["decision"] == "deny" and r["reason"] == "di luar scope" for r in _audit(d))


def test_subdomain_policy_passive_tidak_menyentuh_target(tools, tmp_path, monkeypatch):
    from modules import subdomain
    _subdomain_tools(tools, monkeypatch)
    d = _dirs(tmp_path)
    with guard.session(TARGET, d, _scope(), level="passive"):
        subdomain.run(TARGET, d)
    jalan = {c["tool"] for c in tools.calls}
    assert "tlsx" not in jalan and "httpx" not in jalan
    assert {"subfinder", "amass", "dnsx"} <= jalan
    # hasil pasif tetap tersimpan
    assert "a.example.com" in (tmp_path / "subdomain" / "all_subdomains.txt").read_text(encoding="utf-8")


def test_subdomain_tanpa_file_scope_memakai_pagar_target(tools, tmp_path, monkeypatch):
    from modules import subdomain
    _subdomain_tools(tools, monkeypatch)
    d = _dirs(tmp_path)
    with guard.session(TARGET, d, None):
        subdomain.run(TARGET, d)
    hosts = _hosts_handed_over(tools)
    assert not [h for h in hosts if not (h == TARGET or h.endswith("." + TARGET))]
    assert DENIED in hosts          # tanpa pola deny, blog adalah subdomain biasa


# ── dns ──────────────────────────────────────────────────────────

def test_dns_menyaring_ulang_file_alive_dari_run_lama(tools, tmp_path):
    from modules import dns
    d = _dirs(tmp_path)
    _write(tmp_path / "subdomain" / "alive_subdomains.txt",
           ["https://a.example.com", f"https://{DENIED}", "https://evil.net:8443"])
    tools.handlers["dig"] = lambda cmd, _: (0, "ns1.provider.net.\n", "") if "NS" in cmd else None
    with guard.session(TARGET, d, _scope()):
        dns.run(TARGET, d)
    assert tools.of("dnsx")[0]["lists"]["-l"] == ["a.example.com"]
    axfr = [c for c in tools.of("dig") if "AXFR" in c["cmd"]]
    assert axfr and "@ns1.provider.net" in axfr[0]["cmd"]
    assert any(r["tool"] == "dig-axfr" and r.get("note") == "ns=ns1.provider.net" for r in _audit(d))


def test_dns_policy_passive_melewati_axfr(tools, tmp_path):
    from modules import dns
    d = _dirs(tmp_path)
    tools.handlers["dig"] = lambda cmd, _: (0, "ns1.provider.net.\n", "") if "NS" in cmd else None
    with guard.session(TARGET, d, _scope(), level="passive"):
        dns.run(TARGET, d)
    assert not [c for c in tools.of("dig") if "AXFR" in c["cmd"]]
    assert [c for c in tools.of("dig") if "NS" in c["cmd"]]


# ── ports / dirbrute: kebijakan ──────────────────────────────────

def test_ports_tidak_jalan_di_bawah_intrusive(tools, tmp_path):
    from modules import ports
    d = _dirs(tmp_path)
    with guard.session(TARGET, d, None, level="active"):
        ports.run(TARGET, d)
    assert tools.calls == []
    with guard.session(TARGET, d, None):
        ports.run(TARGET, d)
    assert tools.of("naabu")


def test_deny_tools_ffuf(tools, curl, tmp_path, monkeypatch):
    from modules import dirbrute
    d = _dirs(tmp_path)
    wl = tmp_path / "wl.txt"
    wl.write_text("admin\n", encoding="utf-8")
    monkeypatch.setattr(dirbrute, "_find_wordlist", lambda: str(wl))
    with guard.session(TARGET, d, None, deny_tools={"ffuf"}):
        dirbrute.run(TARGET, d)
    assert tools.of("ffuf") == []
    with guard.session(TARGET, d, None):
        dirbrute.run(TARGET, d)
    assert "https://example.com/FUZZ" in tools.of("ffuf")[0]["cmd"]


def test_unduhan_wordlist_lewat_guard(tmp_path, opened, monkeypatch):
    from modules import dirbrute
    monkeypatch.setattr(dirbrute, "_WORDLIST_BUNDLED", str(tmp_path / "wordlists" / "common.txt"))
    assert dirbrute._download_wordlist() is None and opened == []      # tanpa sesi: ditolak
    with guard.session(TARGET, str(tmp_path), None):
        assert dirbrute._download_wordlist() is None                     # dicoba, jaringan mati
    assert opened == [dirbrute._WORDLIST_URL]


# ── urls ─────────────────────────────────────────────────────────

def test_katana_dibatasi_ke_scope(tools, curl, tmp_path):
    import re
    from modules import urls
    d = _dirs(tmp_path)
    tools.handlers["katana"] = lambda cmd, _: _write(out_arg(cmd, "-o"), ["https://example.com/a?id=1"])
    with guard.session(TARGET, d, _scope()):
        urls.run(TARGET, d)
    cmd = tools.of("katana")[0]["cmd"]
    cs, cos = re.compile(out_arg(cmd, "-cs")), re.compile(out_arg(cmd, "-cos"))
    assert cs.search("https://a.example.com/") and not cs.search("https://evil.net/")
    assert cos.search(f"https://{DENIED}/post")
    assert tools.of("gau")[0]["cmd"][1] == TARGET


# ── js ───────────────────────────────────────────────────────────

def test_js_hanya_mengunduh_dari_host_in_scope(tools, curl, tmp_path):
    from modules import js
    d = _dirs(tmp_path)
    _write(tmp_path / "urls" / "all_urls.txt", [
        "https://a.example.com/app.js", f"https://{DENIED}/blog.js",
        "https://cdn.other.net/lib.js", "/static/main.js", "https://a.example.com/page.html",
    ])
    curl["bodies"]["https://a.example.com/app.js"] = 'var cfg = {aws: "AKIAIOSFODNN7ABCDEFG"}; path: "/api/v1/users"'
    with guard.session(TARGET, d, _scope()):
        js.run(TARGET, d)

    unduh = [c["cmd"][-1] for c in tools.of("curl") if "-o" in c["cmd"]]
    assert sorted(unduh) == ["https://a.example.com/app.js", "https://example.com/static/main.js"]
    daftar = (tmp_path / "js" / "js_files.txt").read_text(encoding="utf-8")
    assert DENIED not in daftar and "cdn.other.net" not in daftar
    assert "AKIAIOSFODNN7ABCDEFG" in (tmp_path / "js" / "js_secrets.txt").read_text(encoding="utf-8")
    assert "/api/v1/users" in (tmp_path / "js" / "js_endpoints.txt").read_text(encoding="utf-8")
    _assert_clean(tools)


# ── params ───────────────────────────────────────────────────────

def test_arjun_hanya_menerima_url_in_scope(tools, tmp_path):
    from modules import params
    d = _dirs(tmp_path)
    _write(tmp_path / "urls" / "params_urls.txt", [
        "https://a.example.com/s?q=1", f"https://{DENIED}/p?id=2", "https://cdn.other.net/x?u=3"])
    _write(tmp_path / "urls" / "ssrf_prone.txt", ["https://example.com/go?url=x"])
    with guard.session(TARGET, d, _scope()):
        params.run(TARGET, d)
    assert sorted(tools.of("arjun")[0]["lists"]["-i"]) == [
        "https://a.example.com/s?q=1", "https://example.com/go?url=x"]
    _assert_clean(tools)


# ── security ─────────────────────────────────────────────────────

def test_security_menyaring_alive_dan_tidak_mengikuti_redirect_keluar(tools, curl, tmp_path):
    from modules import security
    d = _dirs(tmp_path)
    _write(tmp_path / "subdomain" / "alive_subdomains.txt",
           ["https://a.example.com", f"https://{DENIED}", "https://evil.net"])
    curl["heads"]["https://example.com"] = (
        "HTTP/1.1 302 Found\r\nLocation: https://sso.thirdparty.net/login\r\n"
        "X-Frame-Options: DENY\r\n\r\n")
    with guard.session(TARGET, d, _scope()):
        security.run(TARGET, d)

    _assert_clean(tools)
    assert not [c for c in tools.calls if "sso.thirdparty.net" in " ".join(c["cmd"])]
    for tool in ("nuclei", "subzy"):
        assert tools.of(tool)[0]["lists"] and all(
            lines == ["https://a.example.com"] for lines in tools.of(tool)[0]["lists"].values())
    # file asli tidak diubah; yang dipakai tool adalah salinan tersaring
    assert DENIED in (tmp_path / "subdomain" / "alive_subdomains.txt").read_text(encoding="utf-8")
    assert any(r["action"] == "redirect" and r["decision"] == "deny"
               and r["host"] == "sso.thirdparty.net" for r in _audit(d))
    # header dinilai dari respons in-scope terakhir (302), bukan dari halaman SSO
    analisis = (tmp_path / "security" / "security_analysis.txt").read_text(encoding="utf-8")
    assert "present    X-Frame-Options" in analisis


# ── api ──────────────────────────────────────────────────────────

def test_api_tidak_mem_probe_host_luar_scope(tools, curl, opened, tmp_path):
    from modules import api
    d = _dirs(tmp_path)
    _write(tmp_path / "urls" / "all_urls.txt", [
        "https://a.example.com/graphql", f"https://{DENIED}/graphql",
        "https://api.other.net/graphql", "https://cdn.other.net/swagger.json"])
    with guard.session(TARGET, d, _scope()):
        api.run(TARGET, d)
    hosts = {guard.host_of(u) for u in opened}
    assert hosts == {"example.com", "a.example.com"}
    assert "https://a.example.com/graphql" in opened


# ── fingerprint ──────────────────────────────────────────────────

def test_favicon_di_cdn_luar_scope_tidak_diambil(opened, tmp_path):
    from modules import fingerprint
    with guard.session(TARGET, str(tmp_path), _scope()) as g:
        assert fingerprint._fetch("https://cdn.other.net/favicon.ico") is None
        assert opened == []
        fingerprint._fetch("https://example.com/favicon.ico")
        assert opened == ["https://example.com/favicon.ico"]
        assert g.denied == 1


# ── buckets ──────────────────────────────────────────────────────

def test_bucket_probe_mengikuti_scope_target(opened, tmp_path, monkeypatch):
    from modules import buckets
    monkeypatch.setenv("RECON_BUCKET_MAX", "3")
    d = _dirs(tmp_path)
    with guard.session(TARGET, d, None, deny_tools={"bucket-probe"}):
        buckets.run(TARGET, d)
    assert opened == []
    with guard.session(TARGET, d, None):
        buckets.run(TARGET, d)
    assert opened and all("example" in u for u in opened)
    assert all(r["class"] == "active" for r in _audit(d) if r["tool"] == "bucket-probe")


# ── verify ───────────────────────────────────────────────────────

def test_tag_nuclei_usulan_ai_disaring(tmp_path, monkeypatch):
    from core import ai
    from modules import verify
    d = _dirs(tmp_path)
    monkeypatch.setattr(ai, "suggest_nuclei_tags",
                        lambda ctx: ["springboot", "dos", "fuzz", "-t /tmp/evil.yaml", "a,b"])
    with guard.session(TARGET, d, None):
        cands = verify._build_candidates(d)
    ai_tags = [c["tags"] for c in cands if c["label"].startswith("AI:")]
    assert ai_tags == ["springboot"]
    ditolak = [r for r in _audit(d) if r["action"] == "ai-suggest"]
    assert ditolak and set(ditolak[0]["tags"]) == {"dos", "fuzz", "-t /tmp/evil.yaml", "a,b"}


def test_perintah_nuclei_verifikasi_mengecualikan_tag_destruktif():
    from modules import verify
    cmd = verify._nuclei_cmd("https://example.com", "cve")
    etags = out_arg(cmd, "-etags").split(",")
    assert {"dos", "fuzz", "intrusive"} <= set(etags)


def test_verify_probe_hanya_ke_host_in_scope(tools, curl, tmp_path):
    from modules import verify
    d = _dirs(tmp_path)
    log = str(tmp_path / "log.txt")
    urls = ["https://a.example.com/actuator/env", f"https://{DENIED}/actuator",
            "https://cdn.other.net/actuator"]
    with guard.session(TARGET, d, _scope()):
        hits, _ = verify._run_exposed_tool(urls, d, _scope(), TARGET, log)
        verify._run_open_redirect(["https://a.example.com/go?next=x", "https://evil.net/go?url=x"],
                                  d, _scope(), TARGET, log)
    assert hits == ["[200] ACCESSIBLE: https://a.example.com/actuator/env"]
    _assert_clean(tools)
    probe = [c for c in tools.of("curl") if "-o" in c["cmd"]][0]["cmd"]
    assert out_arg(probe, "-o") == os.devnull


def test_fingerprint_jalan_penuh_dan_tidak_mengikuti_redirect_keluar(tools, curl, opened, tmp_path):
    from modules import fingerprint
    d = _dirs(tmp_path)
    curl["heads"]["https://example.com"] = (
        "HTTP/1.1 301 Moved\r\nLocation: https://sso.thirdparty.net/\r\nServer: nginx\r\n\r\n")
    with guard.session(TARGET, d, _scope()):
        fingerprint.run(TARGET, d)
    assert {c["tool"] for c in tools.calls} >= {"httpx", "wafw00f", "curl"}
    assert "Server: nginx" in (tmp_path / "fingerprint" / "headers.txt").read_text(encoding="utf-8")
    assert not [c for c in tools.calls if "sso.thirdparty.net" in " ".join(c["cmd"])]
    assert all(guard.host_of(u) == "example.com" for u in opened)
