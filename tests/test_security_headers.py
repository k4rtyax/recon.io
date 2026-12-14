"""Logika header & cookie di modules/security.py, dengan curl palsu lewat guard."""

import pytest

from core import guard
from test_phases_scope import _dirs, curl  # noqa: F401  (fixture)

URL = "https://example.com"


def _drive(tmp_path, curl_state, heads: dict):
    from modules import security
    curl_state["heads"].update(heads)
    d = _dirs(tmp_path)
    with guard.session("example.com", d, None, deny_tools={"nuclei", "subzy"}):
        security.run("example.com", d)

    def lines(name):
        p = tmp_path / "security" / name
        return [l.strip() for l in p.read_text(encoding="utf-8").splitlines() if l.strip()] if p.exists() else []

    return {"missing": lines("missing_headers.txt"), "analysis": lines("security_analysis.txt"),
            "cookies": lines("insecure_cookies.txt")}


def test_csp_report_only_tidak_menutupi_x_frame_options(tmp_path, curl):
    res = _drive(tmp_path, curl, {URL: (
        "HTTP/1.1 200 OK\r\n"
        "Content-Security-Policy-Report-Only: frame-ancestors 'none'; default-src 'self'\r\n"
        "Strict-Transport-Security: max-age=63072000\r\n"
        "X-Content-Type-Options: nosniff\r\n"
        "Referrer-Policy: no-referrer\r\n"
        "Permissions-Policy: geolocation=()\r\n\r\n")})
    assert "X-Frame-Options" in res["missing"]


def test_csp_frame_ancestors_menutupi_x_frame_options(tmp_path, curl):
    res = _drive(tmp_path, curl, {URL: (
        "HTTP/1.1 200 OK\r\n"
        "Content-Security-Policy: default-src 'self'; frame-ancestors 'none'\r\n\r\n")})
    assert "X-Frame-Options" not in res["missing"]
    assert "covered    X-Frame-Options" in res["analysis"]


def test_nama_cookie_secure_bukan_flag_secure(tmp_path, curl):
    res = _drive(tmp_path, curl, {URL: (
        "HTTP/1.1 200 OK\r\n"
        "Set-Cookie: secure_session=abc123xyz; Path=/; HttpOnly; SameSite=Lax\r\n\r\n")})
    assert len(res["cookies"]) == 1 and "[missing: Secure]" in res["cookies"][0]


def test_header_di_hop_redirect_tidak_dihitung_untuk_halaman_akhir(tmp_path, curl):
    res = _drive(tmp_path, curl, {
        URL: ("HTTP/1.1 301 Moved Permanently\r\n"
              "Location: https://www.example.com/\r\n"
              "X-Content-Type-Options: nosniff\r\n"
              "X-Frame-Options: DENY\r\n\r\n"),
        "https://www.example.com/": (
              "HTTP/2 200\r\n"
              "Strict-Transport-Security: max-age=31536000\r\n"),
    })
    assert "X-Content-Type-Options" in res["missing"] and "X-Frame-Options" in res["missing"]
    assert "Strict-Transport-Security" not in res["missing"]
    raw = (tmp_path / "security" / "all_headers.txt").read_text(encoding="utf-8")
    assert "301 Moved" in raw and "HTTP/2 200" in raw           # kedua hop tetap tersimpan


def test_cookie_di_hop_redirect_tetap_diperiksa(tmp_path, curl):
    res = _drive(tmp_path, curl, {
        URL: ("HTTP/1.1 302 Found\r\nLocation: /home\r\nSet-Cookie: sid=1; Path=/\r\n\r\n"),
        "https://example.com/home": "HTTP/1.1 200 OK\r\n\r\n",
    })
    assert len(res["cookies"]) == 1 and "HttpOnly" in res["cookies"][0]


def test_nama_header_huruf_kecil_tetap_dikenali(tmp_path, curl):
    res = _drive(tmp_path, curl, {URL: (
        "HTTP/2 200\r\n"
        "strict-transport-security: max-age=31536000\r\n"
        "content-security-policy: default-src 'self'; frame-ancestors 'none'\r\n"
        "x-frame-options: DENY\r\n"
        "x-content-type-options: nosniff\r\n"
        "referrer-policy: no-referrer\r\n"
        "permissions-policy: geolocation=()\r\n\r\n")})
    assert res["missing"] == []


def test_redirect_berputar_tidak_menggantung(tmp_path, curl):
    res = _drive(tmp_path, curl, {
        URL: "HTTP/1.1 302 Found\r\nLocation: /a\r\n\r\n",
        "https://example.com/a": "HTTP/1.1 302 Found\r\nLocation: https://example.com\r\n\r\n",
    })
    assert res["analysis"]          # selesai, tidak berputar selamanya
