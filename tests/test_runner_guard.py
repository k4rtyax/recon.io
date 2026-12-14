"""run_target membuka sesi guard, menolak target luar scope, dan menulis audit."""

import json
import os
import subprocess
import sys

import pytest

from core import guard, runner
from core.scope import Scope

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class _FakeFase:
    def __init__(self, seen):
        self.seen = seen

    def run(self, target, target_dir):
        g = guard.current()
        self.seen.append((g.target, g.scope, g.level, g.check("httpx", "a." + target)[0]))
        g.run_tool("httpx", ["httpx", "-u", "evil.net"], hosts=["evil.net"])


def test_target_luar_scope_ditolak_sebelum_folder_dibuat(tmp_path):
    scope = Scope.from_lines(["*.example.com"])
    with pytest.raises(guard.GuardDenied):
        runner.run_target("evil.net", str(tmp_path), fases=["dns"], scope=scope)
    assert os.listdir(tmp_path) == []


def test_run_target_membuka_dan_menutup_sesi(tools, tmp_path, monkeypatch):
    seen = []
    monkeypatch.setitem(runner.FASE_MAP, "dns", _FakeFase(seen))
    scope = Scope.from_lines(["*.example.com"])
    guard.set_defaults("active", None)

    target_dir = runner.run_target("example.com", str(tmp_path), fases=["dns"], scope=scope)

    assert seen == [("example.com", scope, "active", True)]
    assert guard.current().check("subfinder", "example.com")[0] is False     # sesi sudah ditutup
    assert tools.calls == []                                                 # evil.net tidak dijalankan
    recs = [json.loads(l) for l in open(os.path.join(target_dir, guard.AUDIT_FILE), encoding="utf-8")]
    assert recs[0]["action"] == "start" and recs[0]["policy"] == "active"
    assert recs[0]["scope"] == scope.summary()
    assert recs[-1]["action"] == "end" and "1 ditolak" in recs[-1]["reason"]
    assert any(r["decision"] == "deny" and r.get("hosts") == ["evil.net"] for r in recs)


def test_sesi_ditutup_walau_fase_melempar_error(tools, tmp_path, monkeypatch):
    class Boom:
        def run(self, target, target_dir):
            raise RuntimeError("rusak")

    monkeypatch.setitem(runner.FASE_MAP, "dns", Boom())
    runner.run_target("example.com", str(tmp_path), fases=["dns"])
    assert guard.current().check("subfinder", "example.com")[0] is False


def test_semua_fase_ujung_ke_ujung_tanpa_bocor(tools, tmp_path, monkeypatch):
    """Seluruh pipeline dengan tool palsu. Data masukan sengaja dicampur host
    luar scope; tidak satu pun boleh sampai ke tool atau request HTTP."""
    import urllib.error
    import urllib.request
    from conftest import out_arg
    from core import apikeys
    from modules import dirbrute

    deny = "blog.example.com"
    scope = Scope.from_lines(["*.example.com", "!" + deny])
    opened = []

    def fake_open(self, req, data=None, timeout=None):
        opened.append(req.full_url if hasattr(req, "full_url") else str(req))
        raise urllib.error.URLError("offline")

    monkeypatch.setattr(urllib.request.OpenerDirector, "open", fake_open)
    monkeypatch.setattr(apikeys, "passive_subdomains", lambda t: ["d.example.com", deny, "x.net"])
    monkeypatch.setenv("RECON_BUCKET_MAX", "2")
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    wl = tmp_path / "wl.txt"
    wl.write_text("admin\n", encoding="utf-8")
    monkeypatch.setattr(dirbrute, "_find_wordlist", lambda: str(wl))

    def w(path, lines):
        with open(path, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")

    def copy_list(cmd, _):
        if "-l" in cmd and "-o" in cmd:
            with open(out_arg(cmd, "-l"), encoding="utf-8") as f:
                lines = [l.strip() for l in f if l.strip()]
            if "-json" in cmd:
                with open(out_arg(cmd, "-o"), "w", encoding="utf-8") as out:
                    for h in lines:
                        out.write(json.dumps({"url": f"https://{h}", "status_code": 200, "title": h}) + "\n")
            else:
                w(out_arg(cmd, "-o"), lines)

    def curl(cmd, _):
        if "%{http_code} %{redirect_url}" in cmd:
            open(out_arg(cmd, "-o"), "w").close()
            return 0, "200 ", ""
        return 0, "HTTP/1.1 200 OK\r\nServer: palsu\r\n\r\n", ""

    tools.handlers.update(
        subfinder=lambda c, _: w(out_arg(c, "-o"), ["a.example.com", deny, "evil.net"]),
        amass=lambda c, _: (0, "v4.0.0", "") if "-version" in c else w(out_arg(c, "-o"), [deny]),
        alterx=lambda c, _: w(out_arg(c, "-o"), ["p.example.com", deny, "p.evil.net"]),
        dnsx=copy_list, httpx=copy_list, curl=curl,
        katana=lambda c, _: w(out_arg(c, "-o"), [
            "https://a.example.com/app.js", f"https://{deny}/x.js?file=1",
            "https://cdn.other.net/lib.js", "https://a.example.com/graphql",
            f"https://{deny}/graphql", "https://a.example.com/go?url=1"]),
    )

    target_dir = runner.run_target("example.com", str(tmp_path / "out"), scope=scope)

    semua = set()
    for c in tools.calls:
        for lines in c["lists"].values():
            semua |= {guard.host_of(l) for l in lines}
        semua |= {guard.host_of(a) for a in c["cmd"][1:] if a.startswith(("http://", "https://"))}
    semua |= {guard.host_of(u) for u in opened
              if not any(p in u for p in ("amazonaws.com", "googleapis.com", "windows.net",
                                          "digitaloceanspaces.com"))}
    assert deny not in semua
    assert [h for h in semua if h and h != "example.com" and not h.endswith(".example.com")] == []
    assert {c["tool"] for c in tools.calls} >= {"subfinder", "httpx", "katana", "nuclei", "ffuf", "arjun", "naabu"}

    recs = [json.loads(l) for l in open(os.path.join(target_dir, guard.AUDIT_FILE), encoding="utf-8")]
    assert sum(r["decision"] == "deny" for r in recs) >= 3
    assert os.path.exists(os.path.join(target_dir, "report", "report_example.com.md"))


# ── CLI ──────────────────────────────────────────────────────────

def _cli(*args):
    return subprocess.run([sys.executable, os.path.join(ROOT, "recon.py"), *args],
                          capture_output=True, text=True, encoding="utf-8", errors="replace",
                          cwd=ROOT, timeout=60)


def test_cli_menolak_nama_tool_tak_dikenal():
    r = _cli("-d", "example.com", "--deny-tools", "nmap,sqlmap")
    assert r.returncode == 2 and "sqlmap" in r.stderr


def test_cli_menolak_policy_tak_dikenal():
    r = _cli("-d", "example.com", "--policy", "brutal")
    assert r.returncode == 2


def test_cli_target_luar_scope_tidak_dijalankan(tmp_path):
    scope = tmp_path / "scope.txt"
    scope.write_text("*.example.com\n", encoding="utf-8")
    out = tmp_path / "out"
    r = _cli("-d", "evil.net", "--scope", str(scope), "-o", str(out), "--fase", "dns")
    assert r.returncode == 1 and "di luar scope" in r.stdout
    assert not out.exists() or os.listdir(out) == []


def test_cli_recon_subs_dengan_root_luar_scope_keluar_rapi(tmp_path):
    scope = tmp_path / "scope.txt"
    scope.write_text("app.example.com\n", encoding="utf-8")
    r = _cli("-d", "example.com", "--recon-subs", "--scope", str(scope), "-o", str(tmp_path / "out"))
    assert r.returncode == 1 and "di luar scope" in r.stdout and "Traceback" not in r.stderr
