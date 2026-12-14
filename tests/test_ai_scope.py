"""Saran AI tidak dipercaya begitu saja: host luar scope ditandai, dan target
yang diusulkan AI tetap melewati gerbang scope yang sama dengan CLI."""

import pytest

from core import ai, guard
from core.scope import Scope


def test_host_luar_scope_di_jawaban_ai_ditandai():
    scope = Scope.from_lines(["*.example.com", "!blog.example.com"])
    teks = ("Mulai dari api.example.com/graphql, lalu cek blog.example.com/wp-admin. "
            "Unduh app.js dan bandingkan dengan dokumentasi di docs.python.org.")
    assert ai.out_of_scope_hosts(teks, scope, "example.com") == ["blog.example.com"]
    assert "blog.example.com" in ai.scope_note(teks, scope, "example.com")


def test_scope_daftar_host_menandai_saudara_target():
    scope = Scope.from_lines(["app.example.com"])
    teks = "app.example.com menarik, tapi admin.example.com kelihatannya lebih lemah."
    assert ai.out_of_scope_hosts(teks, scope, "app.example.com") == ["admin.example.com"]


def test_tanpa_scope_pagar_target():
    teks = "coba juga www.example.com dan api.example.com"
    assert ai.out_of_scope_hosts(teks, None, "api.example.com") == ["www.example.com"]
    assert ai.scope_note("semua di api.example.com", None, "api.example.com") == ""
    assert ai.scope_note("apa pun", None, "") == ""


def test_tafsir_nuclei_diberi_catatan_scope(monkeypatch):
    scope = Scope.from_lines(["*.example.com", "!blog.example.com"])
    monkeypatch.setattr(ai, "available", lambda: True)
    monkeypatch.setattr(ai, "_call_llm", lambda *a, **k: "lanjutkan ke blog.example.com")
    hasil = ai.interpret_nuclei("example.com", "[cve] https://blog.example.com", scope)
    assert "di luar scope" in hasil


def test_target_usulan_ai_ditolak_di_runner(tmp_path, monkeypatch):
    """Jalur chat: intent 'run' dari LLM untuk host luar scope tidak pernah jalan,
    walau pengecekan di lapisan percakapan dilewati."""
    from core import menu, runner
    scope = Scope.from_lines(["*.example.com"])
    monkeypatch.setattr(menu, "confirm", lambda *a, **k: True)
    assert ai._execute_run("evil.net", ["dns"], scope, str(tmp_path)) is None
    with pytest.raises(guard.GuardDenied):
        runner.run_target("evil.net", str(tmp_path), fases=["dns"], scope=scope)


def test_execute_run_meneruskan_scope_ke_runner(tmp_path, monkeypatch):
    from core import menu, runner
    scope = Scope.from_lines(["*.example.com", "!blog.example.com"])
    got = {}
    monkeypatch.setattr(menu, "confirm", lambda *a, **k: True)
    monkeypatch.setattr(runner, "run_target",
                        lambda **kw: got.update(kw) or str(tmp_path))
    ai._execute_run("example.com", ["dns"], scope, str(tmp_path))
    assert got["scope"] is scope
