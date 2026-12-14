"""Sidik jari, dedup, ledger antar-run, dan gerbang sebelum kirim."""

import json
import os
import subprocess
import sys

import pytest

from config import SECRET_LABELS, SECRET_PATTERNS
from core import findings
from core.findings import Ledger, collect, process, triage

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TARGET = "example.com"
AWS = "AKIAIOSFODNN7ABCDEFG"
GH = "ghp_" + "a1B2c3D4e5F6g7H8i9J0" * 2


def _files(tmp_path, files, _name="recon_01_01_2026") -> str:
    """Folder run palsu. `files`: {"security/cors_results.txt": [baris] | teks}."""
    d = tmp_path / "out" / TARGET / _name
    for rel, lines in files.items():
        p = d / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(lines if isinstance(lines, str) else "\n".join(lines) + "\n", encoding="utf-8")
    d.mkdir(parents=True, exist_ok=True)
    return str(d)


def _by_kind(found, kind):
    return [f for f in found if f.kind == kind]


def test_label_secret_sejajar_dengan_pola():
    assert len(SECRET_LABELS) == len(SECRET_PATTERNS)


@pytest.mark.parametrize("snippet,label", [
    (f'aws: "{AWS}"', "aws_access_key_id"),
    (f"token={GH}", "github_token"),
    ('api_key: "A1b2C3d4E5f6G7h8I9j0"', "api_key"),
    ('{"password": "hunter2-rahasia"}', "password"),
    ("-----BEGIN RSA PRIVATE KEY-----\\nMIIEow", "private_key"),
    ("xoxb-123456789012-abcdefghij", "slack_token"),
])
def test_classify_secret(snippet, label):
    assert findings.classify_secret(snippet)[0] == label


def test_classify_secret_mengambil_nilai_bukan_nama_kunci():
    assert findings.classify_secret('api_key: "A1b2C3d4E5f6G7h8I9j0"') == ("api_key", "A1b2C3d4E5f6G7h8I9j0")
    assert findings.classify_secret("tidak ada apa-apa di sini") is None


# ── dedup dalam satu run ─────────────────────────────────────────

def test_secret_yang_sama_di_banyak_file_jadi_satu_temuan(tmp_path):
    d = _files(tmp_path, files={"js/js_secrets.txt": [
        f'[https://a.example.com/app.1a2b.js] key: "{AWS}" , region',
        f'[https://a.example.com/app.9f8e.js] var k="{AWS}";',
        f'[https://b.example.com/vendor.js] {AWS}',
        f"[https://a.example.com/app.1a2b.js] token={GH}",
    ]})
    found = _by_kind(collect(TARGET, d), "secret")
    assert len(found) == 2
    aws = next(f for f in found if f.extra["label"] == "aws_access_key_id")
    assert len(aws.locations) == 3
    # nilai rahasia tidak ikut tersimpan, hanya versi tersamar
    assert AWS not in json.dumps(aws.to_dict()) and aws.detail.startswith("AKIA...")


def test_tiga_origin_uji_cors_jadi_dua_temuan(tmp_path):
    d = _files(tmp_path, files={"security/cors_results.txt": [
        "[CRITICAL] Origin reflection: https://evil.com → ACAO: https://evil.com | ACAC: true",
        "[CRITICAL] Origin reflection: https://attacker.com → ACAO: https://attacker.com | ACAC: true",
        "[MEDIUM] Origin reflection: null → ACAO: null | ACAC: not set",
    ]})
    found = triage(collect(TARGET, d))
    assert len(found) == 2
    kred = next(f for f in found if f.extra["credentials"])
    assert len(kred.locations) == 2 and kred.verdict == "butuh-bukti"
    tanpa = next(f for f in found if not f.extra["credentials"])
    assert tanpa.verdict == "ditahan" and "Allow-Credentials" in tanpa.reasons[0]


def test_file_cors_tanpa_temuan(tmp_path):
    d = _files(tmp_path, files={"security/cors_results.txt": ["no cors issues found"]})
    assert collect(TARGET, d) == []


# ── takeover ─────────────────────────────────────────────────────

def test_takeover_json_subzy_hanya_yang_rentan(tmp_path):
    data = [
        {"subdomain": "old.example.com", "status": "vulnerable", "engine": "GitHub Pages"},
        {"subdomain": "www.example.com", "status": "not vulnerable", "engine": ""},
        {"subdomain": "x.example.com", "status": "http error", "engine": ""},
    ]
    d = _files(tmp_path, files={"security/takeover.txt": json.dumps(data, indent=2)})
    found = collect(TARGET, d)
    assert [(f.host, f.extra["service"]) for f in found] == [("old.example.com", "github pages")]
    assert triage(found)[0].verdict == "butuh-bukti"


def test_takeover_format_baris(tmp_path):
    d = _files(tmp_path, files={"security/takeover.txt": [
        "[github-takeover] [http] [high] https://old.example.com",
        "[ NOT VULNERABLE ] - www.example.com",
        "[ VULNERABLE ] - shop.example.com [ heroku ]",
    ]})
    assert sorted(f.host for f in collect(TARGET, d)) == ["old.example.com", "shop.example.com"]


# ── nuclei ───────────────────────────────────────────────────────

NUCLEI = [
    "[springboot-env:exposure] [http] [high] https://a.example.com/actuator/env",
    "\x1b[92m[springboot-env]\x1b[0m [http] [high] https://b.example.com/actuator/env",
    "[springboot-env] [http] [high] https://c.example.com/actuator/env",
    "[tech-detect:nginx] [http] [info] https://a.example.com",
    "baris yang bukan temuan",
]


def test_nuclei_pola_sama_di_banyak_host_jadi_satu_laporan(tmp_path):
    d = _files(tmp_path, files={
        "security/nuclei_results.txt": NUCLEI,
        "verify/nuclei_cve.txt": ["[CVE-2024-0001] [http] [critical] https://a.example.com/x"],
        "verify/nuclei_cve.120000.prev.txt": ["[CVE-2020-9999] [http] [critical] https://a.example.com/lama"],
    })
    found = triage(collect(TARGET, d))
    env = [f for f in found if f.title == "nuclei: springboot-env"]
    assert len(env) == 3
    primary = [f for f in env if f.verdict == "butuh-bukti"]
    assert len(primary) == 1 and primary[0].host == "a.example.com" and primary[0].related == 2
    assert all(f.verdict == "duplikat" and f.dup_of == primary[0].fp for f in env if f is not primary[0])
    tech = next(f for f in found if "tech-detect" in f.title)
    assert tech.verdict == "ditahan"
    assert any("CVE-2024-0001" in f.title for f in found)
    assert not any("CVE-2020-9999" in f.title for f in found)       # bukti run lama diabaikan


# ── gerbang per kelas ────────────────────────────────────────────

def test_kelas_yang_selalu_ditahan(tmp_path):
    d = _files(tmp_path, files={
        "security/missing_headers.txt": ["Content-Security-Policy", "X-Frame-Options"],
        "security/insecure_cookies.txt": [
            "[missing: Secure, SameSite] Set-Cookie: sid=NILAI-SESI-RAHASIA; Path=/; HttpOnly"],
        "api/graphql_endpoints.txt": [
            "https://example.com/graphql [introspeksi: aktif] [tipe: 40]",
            "https://example.com/api/graphql [introspeksi: nonaktif]"],
        "verify/open_redirect.txt": [
            "[VULN] open-redirect: https://example.com/go?next=x&utm=1 -> Location: https://recon-canary.example/",
            "[info] redirect (bukan canary): https://example.com/go?url=x -> /login"],
    })
    found = triage(collect(TARGET, d))
    assert {f.kind for f in found} == {"header", "cookie", "graphql-introspeksi", "open-redirect"}
    assert len(found) == 5 and all(f.verdict == "ditahan" for f in found)
    assert "NILAI-SESI-RAHASIA" not in json.dumps([f.to_dict() for f in found])
    redir = _by_kind(found, "open-redirect")[0]
    assert redir.evidence == "terverifikasi" and redir.verdict == "ditahan"   # terbukti, tetap ditahan


def test_kunci_publik_ditahan(tmp_path):
    d = _files(tmp_path, files={"js/js_secrets.txt": [
        '[https://example.com/a.js] apiKey: "AIzaSyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q"',
        '[https://example.com/a.js] api_key="pk_live_51H8abcdefghijklmnop"',
        '[https://example.com/a.js] secret_key="sk9fj3kd0s9fj3kd0s9f"',
    ]})
    found = triage(collect(TARGET, d))
    putusan = {f.detail[:4]: f.verdict for f in found}
    assert putusan == {"AIza": "ditahan", "pk_l": "ditahan", "sk9f": "butuh-bukti"}


def test_bucket_dan_exposed_tool_butuh_bukti(tmp_path):
    d = _files(tmp_path, files={
        "buckets/open_buckets.txt": ["s3 https://example-backup.s3.amazonaws.com/ [terbuka]"],
        "verify/exposed_tool.txt": ["[200] ACCESSIBLE: https://example.com/actuator/env",
                                    "[403] exists: https://example.com/actuator/heapdump"],
    })
    found = triage(collect(TARGET, d))
    assert [(f.kind, f.verdict) for f in found] == [("bucket", "butuh-bukti"), ("exposed-tool", "butuh-bukti")]
    assert "milik target" in _by_kind(found, "bucket")[0].reasons[0]


def test_tidak_ada_yang_siap_tanpa_bukti_validator(tmp_path):
    d = _files(tmp_path, files={
        "js/js_secrets.txt": [f"[https://example.com/a.js] token={GH}"],
        "security/takeover.txt": ["[x-takeover] [http] [high] https://old.example.com"],
        "security/nuclei_results.txt": ["[CVE-2024-1] [http] [critical] https://example.com/"],
        "buckets/open_buckets.txt": ["s3 https://example.s3.amazonaws.com/ [terbuka]"],
    })
    assert "siap" not in {f.verdict for f in triage(collect(TARGET, d))}


# ── bukti validator ──────────────────────────────────────────────

def test_bukti_validator_menaikkan_atau_menahan(tmp_path):
    d = _files(tmp_path, files={
        "security/takeover.txt": ["[x-takeover] [http] [high] https://old.example.com",
                                  "[y-takeover] [http] [high] https://new.example.com"],
        "security/missing_headers.txt": ["X-Frame-Options"],
    })
    found = collect(TARGET, d)
    old = next(f for f in found if f.host == "old.example.com")
    new = next(f for f in found if f.host == "new.example.com")
    hdr = next(f for f in found if f.kind == "header")
    os.makedirs(os.path.join(d, "validate"))
    with open(os.path.join(d, findings.EVIDENCE_FILE), "w", encoding="utf-8") as f:
        json.dump({
            old.fp: {"status": "terverifikasi", "proof": ["CNAME -> x.github.io (NXDOMAIN)"]},
            new.fp: {"status": "terbantah", "proof": ["CNAME masih resolve"]},
            hdr.fp: {"status": "terverifikasi", "proof": ["memang tidak ada"]},
        }, f)
    found = {f.fp: f for f in triage(collect(TARGET, d))}
    assert found[old.fp].verdict == "siap" and "github.io" in found[old.fp].reasons[0]
    assert found[new.fp].verdict == "ditahan" and "membantah" in found[new.fp].reasons[0]
    assert found[hdr.fp].verdict == "ditahan"            # kelas yang ditahan tidak bisa naik


# ── ledger antar-run ─────────────────────────────────────────────

TAKEOVER = {"security/takeover.txt": ["[x-takeover] [http] [high] https://old.example.com"]}


def test_run_kedua_tidak_menandai_temuan_lama_sebagai_baru(tmp_path):
    out = str(tmp_path / "out")
    d1 = _files(tmp_path, files=TAKEOVER, _name="recon_01_01_2026")
    assert [f.is_new for f in process(TARGET, d1, out)] == [True]
    assert [f.is_new for f in process(TARGET, d1, out, record=False)] == [True]    # --findings, run yang sama
    d2 = _files(tmp_path, _name="recon_02_01_2026", files={
        **TAKEOVER, "buckets/open_buckets.txt": ["s3 https://example.s3.amazonaws.com/ [terbuka]"]})
    found = process(TARGET, d2, out)
    assert {f.kind: f.is_new for f in found} == {"takeover": False, "bucket": True}
    assert "1 baru" in findings.summary_line(found)
    rec = Ledger(TARGET, out).items[next(f.fp for f in found if f.kind == "takeover")]
    assert rec["runs"] == 2 and rec["first_run"] == os.path.abspath(d1)


def test_proses_ulang_run_yang_sama_tidak_menambah_hitungan(tmp_path):
    out = str(tmp_path / "out")
    d = _files(tmp_path, files=TAKEOVER)
    process(TARGET, d, out)
    fp = process(TARGET, d, out)[0].fp
    assert Ledger(TARGET, out).items[fp]["runs"] == 1


def test_tandai_dilaporkan_jadi_duplikat_di_run_berikutnya(tmp_path):
    out = str(tmp_path / "out")
    d = _files(tmp_path, files=TAKEOVER)
    fp = process(TARGET, d, out)[0].fp
    ledger = Ledger(TARGET, out)
    assert ledger.mark(fp[:5], "dilaporkan", "H1-123456") == fp
    ledger.save()
    f = process(TARGET, d, out)[0]
    assert f.verdict == "duplikat" and "H1-123456" in f.reasons[0]
    ledger = Ledger(TARGET, out)
    ledger.mark(fp, "baru")
    ledger.save()
    assert process(TARGET, d, out)[0].verdict == "butuh-bukti"


def test_mark_menolak_id_ambigu_status_salah_dan_id_tak_ada(tmp_path):
    out = str(tmp_path / "out")
    d = _files(tmp_path, files={"security/missing_headers.txt": ["A", "B", "C", "D", "E", "F", "G",
                                                                   "H", "I", "J", "K", "L", "M", "N",
                                                                   "O", "P", "Q", "R", "S", "T"]})
    found = process(TARGET, d, out)
    ledger = Ledger(TARGET, out)
    awalan = [f.fp[0] for f in found]
    ganda = next(c for c in awalan if awalan.count(c) > 1)
    with pytest.raises(KeyError, match="ambigu"):
        ledger.mark(ganda, "diabaikan")
    with pytest.raises(ValueError):
        ledger.mark(found[0].fp, "beres")
    with pytest.raises(KeyError, match="tidak ada"):
        ledger.mark("zzzzzz", "diabaikan")


def test_ledger_dibagi_antar_subdomain_dan_akar_masalah_dilaporkan(tmp_path):
    """--recon-subs: tiap subdomain punya folder sendiri, riwayatnya satu."""
    out = str(tmp_path / "out")
    da = tmp_path / "out" / "a.example.com" / "recon_01_01_2026" / "security"
    db = tmp_path / "out" / "b.example.com" / "recon_01_01_2026" / "security"
    for d, host in ((da, "a"), (db, "b")):
        d.mkdir(parents=True)
        (d / "nuclei_results.txt").write_text(
            f"[springboot-env] [http] [high] https://{host}.example.com/actuator/env\n", encoding="utf-8")
    fa = process("a.example.com", str(da.parent), out)[0]
    assert Ledger("b.example.com", out).path == Ledger("a.example.com", out).path
    ledger = Ledger("a.example.com", out)
    ledger.mark(fa.fp, "dilaporkan")
    ledger.save()
    fb = process("b.example.com", str(db.parent), out)[0]
    assert fb.verdict == "duplikat" and "a.example.com" in fb.reasons[0]


def test_ledger_rusak_tidak_menggagalkan(tmp_path):
    out = tmp_path / "out"
    (out / ".findings").mkdir(parents=True)
    (out / ".findings" / "example.com.json").write_text("{bukan json", encoding="utf-8")
    d = _files(tmp_path, files=TAKEOVER)
    assert len(process(TARGET, d, str(out))) == 1


# ── keluaran ─────────────────────────────────────────────────────

def test_process_menulis_json_dan_md(tmp_path):
    out = str(tmp_path / "out")
    d = _files(tmp_path, files={**TAKEOVER, "security/missing_headers.txt": ["X-Frame-Options"]})
    found = process(TARGET, d, out)
    data = json.load(open(os.path.join(d, "report", "findings.json"), encoding="utf-8"))
    assert data["summary"]["butuh-bukti"] == 1 and data["summary"]["ditahan"] == 1
    assert {x["id"] for x in data["findings"]} == {f.fp for f in found}
    md = open(os.path.join(d, "report", "findings.md"), encoding="utf-8").read()
    assert "## Butuh bukti dulu (1)" in md and "## Ditahan" in md and found[0].fp in md


def test_run_kosong(tmp_path):
    d = _files(tmp_path, files={})
    found = process(TARGET, d, str(tmp_path / "out"))
    assert found == [] and findings.summary_line(found) == "temuan: tidak ada"
    assert "Tidak ada temuan" in open(os.path.join(d, "report", "findings.md"), encoding="utf-8").read()


# ── integrasi runner & CLI ───────────────────────────────────────

def test_run_target_menulis_triase_dan_memasukkannya_ke_laporan(tools, tmp_path, monkeypatch):
    from core import runner

    class Fase:
        def run(self, target, target_dir):
            with open(os.path.join(target_dir, "security", "missing_headers.txt"), "w", encoding="utf-8") as f:
                f.write("X-Frame-Options\n")

    monkeypatch.setitem(runner.FASE_MAP, "security", Fase())
    d = runner.run_target(TARGET, str(tmp_path), fases=["security"])
    assert os.path.exists(os.path.join(d, "report", "findings.md"))
    laporan = open(os.path.join(d, "report", f"report_{TARGET}.txt"), encoding="utf-8").read()
    assert "Triase temuan" in laporan and "[ditahan]" in laporan
    assert os.path.exists(os.path.join(str(tmp_path), ".findings", "example.com.json"))


def _cli(*args):
    return subprocess.run([sys.executable, os.path.join(ROOT, "recon.py"), *args],
                          capture_output=True, text=True, encoding="utf-8", errors="replace",
                          cwd=ROOT, timeout=60)


def test_cli_findings_dan_mark(tmp_path):
    out = str(tmp_path / "out")
    r = _cli("-d", TARGET, "-o", out, "--findings")
    assert r.returncode == 1 and "belum ada run" in r.stdout

    d = _files(tmp_path, files=TAKEOVER)
    fp = process(TARGET, d, out)[0].fp
    r = _cli("-d", TARGET, "-o", out, "--findings")
    assert r.returncode == 0 and fp in r.stdout and "Butuh bukti dulu" in r.stdout

    r = _cli("-d", TARGET, "-o", out, "--mark", f"{fp[:6]}=dilaporkan:H1-99", "--findings")
    assert r.returncode == 0 and "Duplikat" in r.stdout and "H1-99" in r.stdout
    assert _cli("-d", TARGET, "-o", out, "--mark", "zzz=dilaporkan").returncode == 1
    assert _cli("-d", TARGET, "-o", out, "--mark", f"{fp}=beres").returncode == 1
    assert _cli("--findings").returncode == 2
    # --findings tidak membuat folder run baru
    assert os.listdir(os.path.join(out, TARGET)) == ["recon_01_01_2026"]
