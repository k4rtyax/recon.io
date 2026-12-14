"""Pilihan tool user (--tools, atau "subfinder sama httpx aja" di chat): hanya
tool terpilih yang jalan, tool lain dilewati tanpa peringatan palsu."""

import pytest

from config import FASE_LIST
from core import guard, utils

TARGET = "example.com"


# ── normalisasi & turunan fase ──────────────────────────────────────

def test_parse_tools_alias_dan_tak_dikenal():
    known, unknown = guard.parse_tools("httpx, Subfinder, crt.sh, wayback, foo")
    assert known == ["subfinder", "osint", "httpx", "waybackurls"]
    assert unknown == ["foo"]


@pytest.mark.parametrize("tools,fases", [
    (["subfinder", "httpx"], ["subdomain"]),
    (["httpx"], ["subdomain"]),
    (["httpx", "wafw00f"], ["fingerprint"]),
    (["whois", "dnsx"], ["dns"]),
    (["nmap", "katana"], ["ports", "urls"]),
])
def test_fase_diturunkan_dari_tool(tools, fases):
    assert guard.fases_for_tools(tools) == fases


def test_plan():
    assert guard.plan(None, None) == (list(FASE_LIST), None, [])
    assert guard.plan(None, ["subfinder", "httpx"]) == (["subdomain"], ["subfinder", "httpx"], [])
    # fase eksplisit dari user dihormati
    assert guard.plan(["fingerprint"], ["httpx"]) == (["fingerprint"], ["httpx"], [])
    # semua tool tak dikenal: run dibatalkan, bukan menjalankan semua tool
    assert guard.plan(None, ["foo"]) == ([], [], ["foo"])


# ── guard ───────────────────────────────────────────────────────────

def test_guard_hanya_mengizinkan_tool_terpilih(tmp_path):
    g = guard.Guard(TARGET, str(tmp_path), only_tools={"subfinder", "dig"})
    assert g.check_tool("subfinder")[0]
    assert g.check_tool("amass") == (False, "tidak dipilih")
    # alias ikut tool induknya, alat pendukung selalu aktif
    assert g.check_tool("dig-axfr")[0]
    assert g.check_tool("curl")[0] and g.check_tool("http")[0]


def test_tool_tak_dipilih_tidak_memicu_peringatan(tmp_path, monkeypatch):
    warned = []
    monkeypatch.setattr(utils, "warn", lambda m: warned.append(m))
    g = guard.Guard(TARGET, str(tmp_path), only_tools={"subfinder"})
    rc, _, err = g.run_tool("amass", ["amass", "enum", "-d", TARGET], hosts=[TARGET])
    assert rc == -1 and "tidak dipilih" in err
    assert warned == []
    assert any('"reason": "tidak dipilih"' in l
               for l in (tmp_path / guard.AUDIT_FILE).read_text(encoding="utf-8").splitlines())


def test_tanpa_pilihan_semua_tool_aktif(tmp_path):
    g = guard.Guard(TARGET, str(tmp_path))
    assert g.selected("amass") and g.check_tool("amass")[0]


# ── modul fase ──────────────────────────────────────────────────────

def _dirs(tmp_path):
    (tmp_path / "subdomain").mkdir()
    return str(tmp_path)


def test_subdomain_hanya_subfinder_dan_httpx(tools, tmp_path, monkeypatch):
    from modules import subdomain
    from core import apikeys
    monkeypatch.setattr(apikeys, "passive_subdomains", lambda t: ["osint.example.com"])
    warned = []
    monkeypatch.setattr(subdomain, "warn", lambda m: warned.append(m))

    def subfinder(cmd, _):
        with open(cmd[cmd.index("-o") + 1], "w", encoding="utf-8") as f:
            f.write("a.example.com\n")
    tools.handlers["subfinder"] = subfinder

    d = _dirs(tmp_path)
    with guard.session(TARGET, d, only_tools={"subfinder", "httpx"}):
        subdomain.run(TARGET, d)

    assert {c["tool"] for c in tools.calls} == {"subfinder", "httpx"}
    # tidak ada "amass tidak ditemukan" dsb. untuk tool yang sekadar tidak dipilih
    assert not [w for w in warned if "tidak ditemukan" in w]
    # crt.sh / API (osint) juga tidak dipilih
    semua = (tmp_path / "subdomain" / "all_subdomains.txt").read_text(encoding="utf-8").split()
    assert semua == ["a.example.com"]


def test_subdomain_tanpa_subfinder_tetap_lanjut(tools, tmp_path, monkeypatch):
    """Sebelum ada pilihan tool, ketiadaan subfinder menghentikan fase. Bila user
    memang tidak memilih subfinder, fase harus tetap memakai tool pilihannya."""
    from modules import subdomain
    d = _dirs(tmp_path)
    with guard.session(TARGET, d, only_tools={"amass", "httpx"}):
        subdomain.run(TARGET, d)
    jalan = {c["tool"] for c in tools.calls}
    assert "subfinder" not in jalan and "amass" in jalan


def test_tool_dipilih_tapi_tidak_terinstall_tetap_diperingatkan(tools, tmp_path, monkeypatch):
    from modules import params
    monkeypatch.setattr(utils, "tool_available", lambda n: False)
    warned = []
    monkeypatch.setattr(params, "warn", lambda m: warned.append(m))
    (tmp_path / "params").mkdir()
    with guard.session(TARGET, str(tmp_path), only_tools={"arjun"}):
        params.run(TARGET, str(tmp_path))
    assert any("arjun tidak ditemukan" in w for w in warned)


def test_tool_tidak_dipilih_tidak_diperingatkan_walau_tidak_terinstall(tools, tmp_path, monkeypatch):
    from modules import params
    monkeypatch.setattr(utils, "tool_available", lambda n: False)
    warned = []
    monkeypatch.setattr(params, "warn", lambda m: warned.append(m))
    (tmp_path / "params").mkdir()
    with guard.session(TARGET, str(tmp_path), only_tools={"subfinder"}):
        params.run(TARGET, str(tmp_path))
    assert warned == []


# ── parser chat TUI ─────────────────────────────────────────────────

def test_parser_lokal_mengenali_tool():
    from core.tui import _parse_local
    got = _parse_local("recon example.com pakai subfinder sama httpx aja")
    assert got["target"] == "example.com"
    assert got["tools"] == ["subfinder", "httpx"]
    assert got["simple"] is True


def test_parser_lokal_domain_github_bukan_tool():
    from core.tui import _parse_local
    got = _parse_local("recon github.com")
    assert got["target"] == "github.com" and got["tools"] is None and got["simple"]


def test_kalimat_bebas_diteruskan_ke_ai():
    from core.tui import _parse_local
    assert _parse_local("example.com")["simple"]
    assert _parse_local("example.com fokus urls,js")["simple"]
    assert not _parse_local("example.com subdomain tapi yang pasif saja")["simple"]
