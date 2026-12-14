"""host_regex (untuk katana) harus memutuskan sama dengan _match (matcher scope)."""

import re

import pytest

from core.scope import _match, host_regex, registrable, url_regex

PATTERNS = [
    "example.com", "*.example.com", "example.*", "*.example.*",
    "api.*.example.com", "*.dev.example.com", "shop.example.co.uk", "*",
]

HOSTS = [
    "example.com", "www.example.com", "a.b.example.com", "evilexample.com",
    "example.com.evil.net", "example.co.uk", "example.com.mx", "example.de",
    "example.s3.amazonaws.com", "example.evil.io", "api.us.example.com",
    "api.example.com", "api.a.b.example.com", "x.dev.example.com", "dev.example.com",
    "shop.example.co.uk", "a.example.co.id", "localhost", "notexample.com",
]


@pytest.mark.parametrize("pattern", PATTERNS)
def test_setara_dengan_matcher(pattern):
    rx = re.compile("^(?:" + host_regex(pattern) + ")$")
    beda = [h for h in HOSTS if bool(rx.match(h)) != _match(pattern, h)]
    assert beda == [], f"pola {pattern!r} berbeda keputusan untuk {beda}"


def test_url_regex_menjangkar_host_bukan_path():
    rx = re.compile(url_regex(["*.example.com"]))
    assert rx.search("https://a.example.com")
    assert rx.search("HTTP://A.EXAMPLE.COM:8443/x")
    assert rx.search("https://user:pw@a.example.com/x")
    assert not rx.search("https://evil.net/a.example.com")
    assert not rx.search("https://a.example.com.evil.net/")
    assert not rx.search("https://evil.net/?next=https://a.example.com/")
    assert url_regex([]) is None


def test_regex_tanpa_lookaround_supaya_cocok_re2():
    for p in PATTERNS:
        assert "(?=" not in host_regex(p) and "(?!" not in host_regex(p) and "(?<" not in host_regex(p)


@pytest.mark.parametrize("host,expected", [
    ("example.com", "example.com"),
    ("a.b.example.com", "example.com"),
    ("api.shop.example.co.uk", "example.co.uk"),
    ("x.example.com.mx", "example.com.mx"),
    ("https://a.example.com:8443/p", "example.com"),
])
def test_registrable(host, expected):
    assert registrable(host) == expected
