"""Validator bukti: tiap kelas diuji terhadap server loopback atau tool palsu.

Yang dijaga di sini bukan hanya kasus positif, tapi terutama kasus yang TIDAK
boleh dinyatakan terbukti: allowlist CORS, soft 404, listing kosong, JWT
kedaluwarsa, query DNS yang gagal, dan pantulan yang sudah di-encode.
"""

import base64
import html
import json
import os
import time
from urllib.parse import parse_qs, urlparse

import pytest

from conftest import out_arg
from core import findings, guard, utils, validate
from core.validate import Ctx, analyze_reflection

TARGET = "127.0.0.1"


def _run_dir(tmp_path, files=None):
    d = tmp_path / "out" / TARGET / "recon_01_01_2026"
    for rel, lines in (files or {}).items():
        p = d / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(lines if isinstance(lines, str) else "\n".join(lines) + "\n", encoding="utf-8")
    d.mkdir(parents=True, exist_ok=True)
    return str(d)


def _one(d, kind, target=TARGET):
    found = [f for f in findings.triage(findings.collect(target, d)) if f.kind == kind]
    assert found, f"tidak ada temuan {kind}"
    return found[0]


# ── CORS ─────────────────────────────────────────────────────────

CORS_FILE = {"security/cors_results.txt": [
    "[CRITICAL] Origin reflection: https://evil.com → ACAO: https://evil.com | ACAC: true"]}


@pytest.mark.real_curl
def test_cors_refleksi_origin_acak_terbukti_sebagian(server, tmp_path, monkeypatch):
    def route(h):
        origin = h.headers.get("Origin")
        hdr = {"Access-Control-Allow-Origin": origin, "Access-Control-Allow-Credentials": "true"} if origin else {}
        return 200, hdr, b"ok"

    server.routes["/"] = route
    monkeypatch.setattr(utils, "get_working_url", lambda t, *a: server.base + "/")
    d = _run_dir(tmp_path, CORS_FILE)
    with guard.session(TARGET, d) as g:
        res = validate._v_cors(_one(d, "cors"), Ctx(g, TARGET, d))
    assert res.status == "sebagian" and "recon-canary.example" in res.proof[0]
    assert "kontrol tanpa Origin -> ACAO: tidak ada" in res.proof[2]
    origins = [h[3] for h in server.hits]
    assert len(origins) == 3 and origins[2] == "" and origins[0] != origins[1]
    assert "evil.com" not in "".join(origins)          # diuji dengan origin acak, bukan origin terkenal


@pytest.mark.real_curl
def test_cors_allowlist_terbantah(server, tmp_path, monkeypatch):
    def route(h):
        ok = h.headers.get("Origin") == "https://evil.com"
        hdr = {"Access-Control-Allow-Origin": "https://evil.com",
               "Access-Control-Allow-Credentials": "true"} if ok else {}
        return 200, hdr, b"ok"

    server.routes["/"] = route
    monkeypatch.setattr(utils, "get_working_url", lambda t, *a: server.base + "/")
    d = _run_dir(tmp_path, CORS_FILE)
    with guard.session(TARGET, d) as g:
        res = validate._v_cors(_one(d, "cors"), Ctx(g, TARGET, d))
    assert res.status == "terbantah"


@pytest.mark.real_curl
def test_cors_origin_dipantulkan_tanpa_kredensial_terbantah(server, tmp_path, monkeypatch):
    server.routes["/"] = lambda h: (200, {"Access-Control-Allow-Origin": h.headers.get("Origin") or "*"}, b"ok")
    monkeypatch.setattr(utils, "get_working_url", lambda t, *a: server.base + "/")
    d = _run_dir(tmp_path, CORS_FILE)
    with guard.session(TARGET, d) as g:
        assert validate._v_cors(_one(d, "cors"), Ctx(g, TARGET, d)).status == "terbantah"


@pytest.mark.real_curl
def test_cors_target_mati_tidak_pasti(tmp_path, monkeypatch):
    monkeypatch.setattr(utils, "get_working_url", lambda t, *a: "http://127.0.0.1:9/")
    d = _run_dir(tmp_path, CORS_FILE)
    with guard.session(TARGET, d) as g:
        assert validate._v_cors(_one(d, "cors"), Ctx(g, TARGET, d)).status == "tidak-pasti"


def test_cors_tanpa_kredensial_tidak_divalidasi(tools, tmp_path):
    d = _run_dir(tmp_path, {"security/cors_results.txt": [
        "[MEDIUM] Origin reflection: null → ACAO: null | ACAC: not set"]})
    with guard.session(TARGET, d) as g:
        assert validate._v_cors(_one(d, "cors"), Ctx(g, TARGET, d)) is None
    assert tools.calls == []


# ── takeover ─────────────────────────────────────────────────────

def _dig(status="NOERROR", answer=""):
    out = f";; ->>HEADER<<- opcode: QUERY, status: {status}, id: 4242\n;; flags: qr rd ra;\n\n"
    return out + (answer + "\n" if answer else "")


def _fake_http(tools, pages: dict):
    """curl palsu untuk curl_fetch: pages[url] = (status, {header}, body)."""
    def handler(cmd, _):
        url = cmd[-1]
        if url not in pages or "-o" not in cmd:
            return 7, "", "tidak terhubung"
        status, headers, body = pages[url]
        with open(out_arg(cmd, "-o"), "w", encoding="utf-8") as f:
            f.write(body)
        with open(out_arg(cmd, "-D"), "w", encoding="utf-8") as f:
            f.write(f"HTTP/1.1 {status} X\r\n" + "".join(f"{k}: {v}\r\n" for k, v in headers.items()) + "\r\n")
        return 0, f"{status} ", ""
    tools.handlers["curl"] = handler


def _takeover(tmp_path, tools, monkeypatch, dig, pages=None, dig_ok=True, dnsx=None):
    host = "old.example.com"
    d = _run_dir(tmp_path, {"security/takeover.txt": [f"[x-takeover] [http] [high] https://{host}"]})
    monkeypatch.setattr(validate, "tool_available", lambda name: dig_ok if name == "dig" else True)
    tools.handlers["dig"] = dig
    if dnsx:
        tools.handlers["dnsx"] = dnsx
    _fake_http(tools, pages or {})
    with guard.session("example.com", d) as g:
        f = _one(d, "takeover", "example.com")
        return validate._v_takeover(f, Ctx(g, "example.com", d))


CNAME_GH = "old.example.com.\t300\tIN\tCNAME\texample-org.github.io."


def test_takeover_cname_dan_fingerprint_terverifikasi(tools, tmp_path, monkeypatch):
    res = _takeover(tmp_path, tools, monkeypatch,
                    dig=lambda cmd, _: (0, _dig(answer=CNAME_GH), ""),
                    pages={"https://old.example.com/": (404, {}, "<h1>404</h1> There isn't a GitHub Pages site here.")})
    assert res.status == "terverifikasi"
    assert "example-org.github.io (GitHub Pages)" in res.proof[0] and "HTTP 404" in res.proof[1]


def test_takeover_layanan_masih_diklaim_terbantah(tools, tmp_path, monkeypatch):
    res = _takeover(tmp_path, tools, monkeypatch,
                    dig=lambda cmd, _: (0, _dig(answer=CNAME_GH), ""),
                    pages={"https://old.example.com/": (200, {}, "<h1>Selamat datang di blog kami</h1>")})
    assert res.status == "terbantah"


def test_takeover_tanpa_cname_tidak_pasti(tools, tmp_path, monkeypatch):
    res = _takeover(tmp_path, tools, monkeypatch, dig=lambda cmd, _: (0, _dig(), ""))
    assert res.status == "tidak-pasti" and "tidak punya CNAME" in res.proof[0]
    assert tools.of("curl") == []


def test_takeover_azure_nxdomain_terverifikasi(tools, tmp_path, monkeypatch):
    def dig(cmd, _):
        if "CNAME" in cmd:
            return 0, _dig(answer="old.example.com.\t300\tIN\tCNAME\tapp-lama.azurewebsites.net."), ""
        return 0, _dig(status="NXDOMAIN"), ""
    res = _takeover(tmp_path, tools, monkeypatch, dig=dig)
    assert res.status == "terverifikasi" and "NXDOMAIN" in res.proof[1]


def test_takeover_azure_masih_resolve_terbantah(tools, tmp_path, monkeypatch):
    def dig(cmd, _):
        if "CNAME" in cmd:
            return 0, _dig(answer="old.example.com.\t300\tIN\tCNAME\tapp.azurewebsites.net."), ""
        return 0, _dig(answer="app.azurewebsites.net.\t60\tIN\tA\t20.1.2.3"), ""
    assert _takeover(tmp_path, tools, monkeypatch, dig=dig).status == "terbantah"


def test_takeover_query_dns_gagal_tidak_pernah_dianggap_nxdomain(tools, tmp_path, monkeypatch):
    def dig(cmd, _):
        if "CNAME" in cmd:
            return 0, _dig(answer="old.example.com.\t300\tIN\tCNAME\tapp.azurewebsites.net."), ""
        return -1, "", "timeout"            # query A gagal: bukan bukti nama menggantung
    assert _takeover(tmp_path, tools, monkeypatch, dig=dig).status == "tidak-pasti"
    assert _takeover(tmp_path, tools, monkeypatch, dig=lambda c, _: (-1, "", "x")).status == "tidak-pasti"


def test_takeover_lewat_dnsx_butuh_nxdomain_eksplisit(tools, tmp_path, monkeypatch):
    def dnsx(nx):
        def handler(cmd, stdin):
            if "-cname" in cmd:
                return 0, "app-lama.azurewebsites.net\n", ""
            if "-rcode" in cmd:
                return 0, ("app-lama.azurewebsites.net [NXDOMAIN]\n" if nx else ""), ""
            return 0, "", ""                # -a: tidak ada jawaban
        return handler

    res = _takeover(tmp_path, tools, monkeypatch, dig=None, dig_ok=False, dnsx=dnsx(True))
    assert res.status == "terverifikasi"
    res = _takeover(tmp_path, tools, monkeypatch, dig=None, dig_ok=False, dnsx=dnsx(False))
    assert res.status == "tidak-pasti"       # jawaban kosong saja tidak cukup


def test_takeover_layanan_tak_dikenal_tidak_pasti(tools, tmp_path, monkeypatch):
    res = _takeover(tmp_path, tools, monkeypatch,
                    dig=lambda cmd, _: (0, _dig(answer="old.example.com.\t300\tIN\tCNAME\tlb.vendor-kecil.net."), ""))
    assert res.status == "tidak-pasti" and "lb.vendor-kecil.net" in res.proof[0]


# ── bucket ───────────────────────────────────────────────────────

LISTING = ("<ListBucketResult><IsTruncated>true</IsTruncated>"
           "<Contents><Key>backup/db-2026.sql.gz</Key></Contents>"
           "<Contents><Key>invoice/1.pdf</Key></Contents></ListBucketResult>")


def _bucket(server, tmp_path, body, status=200, refs=None):
    server.routes["/bucket/"] = (status, {}, body.encode())
    url = server.base + "/bucket/"
    files = {"buckets/open_buckets.txt": [f"s3 {url} [terbuka]"]}
    if refs:
        files["urls/all_urls.txt"] = refs
    d = _run_dir(tmp_path, files)
    with guard.session("example.com", d) as g:
        return validate._v_bucket(_one(d, "bucket", "example.com"), Ctx(g, "example.com", d))


@pytest.mark.real_curl
def test_bucket_berisi_dan_dirujuk_target_terverifikasi(server, tmp_path):
    ref = f"https://example.com/unduh?src=http://127.0.0.1:{server.server_port}/bucket/invoice/1.pdf"
    res = _bucket(server, tmp_path, LISTING, refs=["https://example.com/", ref])
    assert res.status == "terverifikasi"
    assert "2+ objek" in res.proof[0] and "backup/db-2026.sql.gz" in res.proof[0]
    assert "dirujuk aset target" in res.proof[1]


@pytest.mark.real_curl
def test_bucket_berisi_tanpa_rujukan_sebagian(server, tmp_path):
    res = _bucket(server, tmp_path, LISTING, refs=["https://example.com/lain"])
    assert res.status == "sebagian" and "milik target" in res.next


@pytest.mark.real_curl
def test_bucket_kosong_terbantah(server, tmp_path):
    assert _bucket(server, tmp_path, "<ListBucketResult></ListBucketResult>").status == "terbantah"


@pytest.mark.real_curl
def test_bucket_tidak_lagi_terbuka_tidak_pasti(server, tmp_path):
    assert _bucket(server, tmp_path, "<Error>AccessDenied</Error>", status=403).status == "tidak-pasti"


# ── exposed tool ─────────────────────────────────────────────────

def _exposed(server, tmp_path, path):
    url = server.base + path
    d = _run_dir(tmp_path, {"verify/exposed_tool.txt": [f"[200] ACCESSIBLE: {url}"]})
    with guard.session(TARGET, d) as g:
        return validate._v_exposed(_one(d, "exposed-tool"), Ctx(g, TARGET, d))


@pytest.mark.real_curl
def test_exposed_env_dengan_tanda_khas_dan_kontrol_404(server, tmp_path):
    server.routes["/actuator/env"] = (200, {"Content-Type": "application/json"},
                                      b'{"activeProfiles":["prod"],"propertySources":[{"name":"x"}]}')
    res = _exposed(server, tmp_path, "/actuator/env")
    assert res.status == "terverifikasi" and "kontrol /actuator/rcn" in res.proof[1] and "HTTP 404" in res.proof[1]
    assert len(server.hits) == 2 and server.hits[1][1].startswith("/actuator/rcn")


@pytest.mark.real_curl
def test_exposed_soft_404_terbantah(server, tmp_path):
    halaman = b"<html><body><h1>Aplikasi kami</h1>" + b"<p>konten beranda</p>" * 50 + b"</body></html>"
    server.fallback = (200, {"Content-Type": "text/html"}, halaman)
    res = _exposed(server, tmp_path, "/actuator/env")
    assert res.status == "terbantah" and "soft 404" in res.proof[0]


@pytest.mark.real_curl
def test_exposed_200_tanpa_tanda_khas_tidak_pasti(server, tmp_path):
    server.routes["/actuator/env"] = (200, {}, b"<html>halaman login</html>")
    assert _exposed(server, tmp_path, "/actuator/env").status == "tidak-pasti"


@pytest.mark.real_curl
def test_exposed_sudah_ditutup_terbantah(server, tmp_path):
    server.routes["/actuator/env"] = (403, {}, b"forbidden")
    res = _exposed(server, tmp_path, "/actuator/env")
    assert res.status == "terbantah" and "HTTP 403" in res.proof[0]


@pytest.mark.real_curl
def test_exposed_indeks_actuator_hanya_sebagian(server, tmp_path):
    server.routes["/actuator"] = (200, {}, b'{"_links":{"self":{"href":"/actuator"}}}')
    assert _exposed(server, tmp_path, "/actuator").status == "sebagian"


def test_exposed_dokumentasi_api_terbantah_tanpa_request(tools, tmp_path):
    d = _run_dir(tmp_path, {"verify/exposed_tool.txt": [
        "[200] ACCESSIBLE: http://127.0.0.1/api/swagger", "[200] ACCESSIBLE: http://127.0.0.1/health"]})
    with guard.session(TARGET, d) as g:
        hasil = [validate._v_exposed(f, Ctx(g, TARGET, d))
                 for f in findings.collect(TARGET, d)]
    assert [r.status for r in hasil] == ["terbantah", "terbantah"] and tools.calls == []


@pytest.mark.real_curl
def test_exposed_heapdump_hanya_head(server, tmp_path):
    server.routes["/actuator/heapdump"] = (200, {"Content-Type": "application/octet-stream"}, b"x" * 4096)
    res = _exposed(server, tmp_path, "/actuator/heapdump")
    assert res.status == "sebagian" and "application/octet-stream" in res.proof[0]
    assert [h[2] for h in server.hits] == ["HEAD"]             # isinya tidak pernah diunduh


# ── secret ───────────────────────────────────────────────────────

def _jwt(payload: dict) -> str:
    def enc(obj):
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()
    return f"{enc({'alg': 'HS256', 'typ': 'JWT'})}.{enc(payload)}.tandatangan_palsu_1234567890"


def _secret(tmp_path, snippet, now=None):
    d = _run_dir(tmp_path, {"js/js_secrets.txt": [f"[https://example.com/app.js] {snippet}"]})
    with guard.session("example.com", d) as g:
        return validate._v_secret(_one(d, "secret", "example.com"), Ctx(g, "example.com", d), now=now)


def test_jwt_kedaluwarsa_terbantah(tmp_path):
    res = _secret(tmp_path, "token=" + _jwt({"sub": "u1", "exp": 1_600_000_000}), now=1_700_000_000)
    assert res.status == "terbantah" and "2020-09-13" in res.proof[0]


def test_jwt_masih_berlaku_sebagian(tmp_path):
    res = _secret(tmp_path, "token=" + _jwt({"sub": "u1", "role": "admin", "exp": 1_800_000_000}),
                  now=1_700_000_000)
    assert res.status == "sebagian" and "2027-01-15" in res.proof[0] and "role" in res.proof[1]


def test_jwt_tanpa_exp_sebagian(tmp_path):
    res = _secret(tmp_path, "token=" + _jwt({"sub": "u1", "iat": 1_600_000_000}))
    assert res.status == "sebagian" and "tanpa klaim exp" in res.proof[0]


def test_kunci_entropi_rendah_terbantah_dan_kunci_wajar_dibiarkan(tmp_path):
    assert _secret(tmp_path / "a", 'api_key: "aaaaaaaaaabbbbbbbbbb"').status == "terbantah"
    assert _secret(tmp_path / "b", 'api_key: "Zk9xQ2mP7vLw3RtY8nBd"') is None


def test_bukti_secret_tidak_memuat_nilainya(tmp_path):
    token = _jwt({"sub": "u1", "exp": 1_800_000_000})
    res = _secret(tmp_path, "token=" + token, now=1_700_000_000)
    assert token not in json.dumps(res.proof) and token.split(".")[2] not in json.dumps(res.proof)


# ── XSS: analisis pantulan ───────────────────────────────────────

M = "rcnabc1234"
RAW = M + "<a\"b'c>d"


@pytest.mark.parametrize("body,context", [
    (f"<p>hasil untuk {RAW}</p>", "html"),
    (f'<input name="q" value="{RAW}">', "attr-dq"),
    (f"<input name='q' value='{RAW}'>", "attr-sq"),
    (f"<input name=q value={RAW}>", "attr-unq"),
    (f"<script>var q = '{RAW}';</script>", "script"),
])
def test_pantulan_mentah_terdeteksi_per_konteks(body, context):
    got = analyze_reflection(body, M)
    assert got and got["context"] == context


@pytest.mark.parametrize("body", [
    f"<p>hasil untuk {M}&lt;a&quot;b&#39;c&gt;d</p>",
    f"<p>hasil untuk {M}&#60;a&#34;b&#x27;c&#62;d</p>",
    f'<input value="{M}&lt;a&quot;b&#x27;c&gt;d">',
    f'<input value="{M}<a&quot;b&#39;c>d">',                    # '<' lolos tapi tidak bisa keluar dari atribut
    f"<script>var q = '{M}\\u003ca\\\"b\\'c\\u003ed';</script>",   # di-escape untuk JavaScript
    f'<a href="/cari?q={M}%3Ca%22b%27c%3Ed">lagi</a>',
    f"<p>{M}abcd</p>",                                          # karakter uji dibuang, huruf penanda tersisa
    f"<p>{M}</p>",                                              # seluruh akhiran dibuang
    f'<input value="{M}">',                                     # kutip penutup milik halaman, bukan pantulan
    f"<script>var q = '{M}';</script>",
    "<p>tidak terpantul</p>",
])
def test_pantulan_yang_sudah_aman_tidak_dilaporkan(body):
    assert analyze_reflection(body, M) is None


def test_pantulan_aman_dulu_lalu_mentah_tetap_ketemu():
    body = f"<title>{html.escape(RAW)}</title><div>{RAW}</div>"
    assert analyze_reflection(body, M)["context"] == "html"


# ── XSS: probe ───────────────────────────────────────────────────

def _reflect(escape: bool, ctype="text/html; charset=utf-8"):
    def route(h):
        q = parse_qs(urlparse(h.path).query).get("q", [""])[0]
        body = f"<html><body>hasil: {html.escape(q, quote=True) if escape else q}</body></html>"
        return 200, {"Content-Type": ctype}, body.encode()
    return route


@pytest.mark.real_curl
def test_probe_xss_menemukan_pantulan_mentah_saja(server, tmp_path):
    server.routes["/cari"] = _reflect(False)
    server.routes["/aman"] = _reflect(True)
    server.routes["/api"] = _reflect(False, "application/json")
    d = _run_dir(tmp_path, {"urls/params_urls.txt": [
        f"{server.base}/cari?q=1&halaman=2", f"{server.base}/cari?q=9&halaman=7",   # bentuk sama, sekali saja
        f"{server.base}/aman?q=1", f"{server.base}/api?q=1",
        f"{server.other}/cari?q=1",                                               # host luar scope
    ]})
    with guard.session(TARGET, d) as g:
        hits = validate._probe_xss(Ctx(g, TARGET, d))
    assert [(urlparse(h["url"]).path, h["param"], h["context"]) for h in hits] == [("/cari", "q", "html")]
    assert all(h[0].startswith("127.0.0.1") for h in server.hits)
    assert len([h for h in server.hits if h[1].startswith("/cari")]) == 2          # q dan halaman, satu URL


def test_probe_xss_dilewati_di_bawah_policy_intrusive(tools, tmp_path):
    d = _run_dir(tmp_path, {"urls/params_urls.txt": ["http://127.0.0.1/cari?q=1"]})
    with guard.session(TARGET, d, level="active") as g:
        assert validate._probe_xss(Ctx(g, TARGET, d)) == []
    assert tools.calls == []


# ── ujung ke ujung ───────────────────────────────────────────────

@pytest.mark.real_curl
def test_run_validate_menaikkan_yang_terbukti_dan_menahan_yang_palsu(server, tmp_path, monkeypatch):
    server.routes["/actuator/env"] = (200, {}, b'{"propertySources":[]}')
    server.routes["/app/env"] = (200, {}, b"<html>bukan actuator</html>")
    server.routes["/cari"] = _reflect(False)
    out = str(tmp_path / "out")
    d = _run_dir(tmp_path, {
        "verify/exposed_tool.txt": [
            f"[200] ACCESSIBLE: {server.base}/actuator/env",
            f"[200] ACCESSIBLE: {server.base}/api/swagger",
            f"[200] ACCESSIBLE: {server.other}/actuator/env",       # host luar scope
        ],
        "urls/params_urls.txt": [f"{server.base}/cari?q=1"],
        "security/missing_headers.txt": ["X-Frame-Options"],
    })
    found = validate.run_validate(TARGET, d, out)

    env = [f for f in found if f.kind == "exposed-tool" and f.host == "127.0.0.1"
           and f.locations[0].endswith("/actuator/env")][0]
    assert env.verdict == "siap" and env.evidence == "terverifikasi"
    swagger = [f for f in found if f.locations[0].endswith("/api/swagger")][0]
    assert swagger.verdict == "ditahan" and "membantah" in swagger.reasons[0]
    xss = [f for f in found if f.kind == "xss"][0]
    assert xss.verdict == "butuh-bukti" and "buktikan eksekusi di browser" in xss.reasons[0]

    # host luar scope tidak pernah dihubungi, walau ada di file kandidat: guard
    # menolak, validator tidak bisa memutuskan, dan temuannya tidak naik
    assert not [h for h in server.hits if h[0].startswith("localhost")]
    luar = [f for f in found if f.host == "localhost"][0]
    assert luar.evidence == "tidak-pasti" and luar.verdict == "duplikat" and luar.dup_of == env.fp

    ev = json.load(open(os.path.join(d, findings.EVIDENCE_FILE), encoding="utf-8"))
    assert ev[env.fp]["status"] == "terverifikasi" and ev[env.fp]["checked"]
    audit = [json.loads(l) for l in open(os.path.join(d, guard.AUDIT_FILE), encoding="utf-8")]
    assert any(r.get("note") == "validate exposed (kontrol)" for r in audit)
    assert any(r["decision"] == "deny" and r.get("hosts") == ["localhost"] for r in audit)
    md = open(os.path.join(d, "report", "findings.md"), encoding="utf-8").read()
    assert "## Siap ditulis (bukti validator cukup) (1)" in md


@pytest.mark.real_curl
def test_temuan_nyata_tidak_tersembunyi_di_balik_wakil_yang_palsu(server, tmp_path):
    """Path yang sama di dua host: di 127.0.0.1 ternyata soft 404, di localhost
    nyata. Yang nyata harus jadi wakil kelompok, bukan ikut tenggelam."""
    from core.scope import Scope
    halaman = b"<html><h1>beranda</h1>" + b"<p>isi</p>" * 60 + b"</html>"

    def route(h):
        if h.headers.get("Host", "").startswith("localhost"):
            if h.path == "/actuator/env":
                return 200, {}, b'{"propertySources":[{"name":"systemEnvironment"}]}'
            return 404, {}, b"tidak ada"
        return 200, {"Content-Type": "text/html"}, halaman          # 127.0.0.1: semua path sama

    server.fallback = route
    out = str(tmp_path / "out")
    d = _run_dir(tmp_path, {"verify/exposed_tool.txt": [
        f"[200] ACCESSIBLE: {server.base}/actuator/env",
        f"[200] ACCESSIBLE: {server.other}/actuator/env"]})
    scope = Scope.from_lines(["127.0.0.1", "localhost"])

    sebelum = {f.host: f for f in findings.triage(findings.collect(TARGET, d))}
    assert sebelum["localhost"].verdict == "duplikat"                # awalnya varian dari 127.0.0.1

    found = {f.host: f for f in validate.run_validate(TARGET, d, out, scope, xss=False)}
    assert found["localhost"].verdict == "siap" and found["localhost"].related == 1
    assert found["127.0.0.1"].verdict == "ditahan" and "soft 404" in found["127.0.0.1"].reasons[0]


def test_run_validate_tanpa_kandidat_tidak_menyentuh_jaringan(tools, tmp_path):
    out = str(tmp_path / "out")
    d = _run_dir(tmp_path, {"security/missing_headers.txt": ["X-Frame-Options"]})
    found = validate.run_validate(TARGET, d, out)
    assert [f.verdict for f in found] == ["ditahan"] and tools.calls == []


def test_validator_yang_rusak_tidak_menghentikan_yang_lain(tools, tmp_path, monkeypatch):
    out = str(tmp_path / "out")
    token = _jwt({"exp": 1_000_000_000})
    d = _run_dir(tmp_path, {
        "js/js_secrets.txt": [f"[http://127.0.0.1/a.js] token={token}"],
        "security/takeover.txt": ["[x-takeover] [http] [high] http://127.0.0.1"],
    })

    def meledak(f, ctx):
        raise RuntimeError("rusak")

    monkeypatch.setitem(validate.VALIDATORS, "takeover", meledak)
    found = {f.kind: f for f in validate.run_validate(TARGET, d, out, xss=False)}
    assert found["secret"].verdict == "ditahan" and "kedaluwarsa" in found["secret"].reasons[0]
    assert found["takeover"].verdict == "butuh-bukti"


def test_cli_findings_validate_tanpa_kandidat(tmp_path):
    import subprocess
    import sys
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    out = tmp_path / "out"
    d = out / "example.com" / "recon_01_01_2026" / "security"
    d.mkdir(parents=True)
    (d / "missing_headers.txt").write_text("X-Frame-Options\n", encoding="utf-8")
    r = subprocess.run([sys.executable, os.path.join(root, "recon.py"), "-d", "example.com",
                        "-o", str(out), "--findings", "--validate"],
                       capture_output=True, text=True, encoding="utf-8", errors="replace",
                       cwd=root, timeout=60)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "validasi bukti" in r.stdout and "Ditahan" in r.stdout
    assert (d.parent / "validate" / "evidence.json").exists()
    assert (d.parent / "audit.jsonl").exists()
