"""
Validator bukti: periksa ulang kandidat temuan dengan cek deterministik (tanpa
LLM), lalu catat buktinya supaya gerbang di core/findings.py bisa memutuskan.

Tiap validator menjawab satu pertanyaan sempit dengan request yang tidak
merusak (GET, HEAD, query DNS), dan selalu memakai kontrol pembanding:

  cors          origin acak (bukan evil.com) dipantulkan bersama kredensial?
  takeover      CNAME menunjuk layanan pihak ketiga yang belum diklaim?
  bucket        listing benar-benar berisi objek, dan bucket dirujuk aset target?
  exposed-tool  respons memuat tanda khas, dan path acak TIDAK memberi respons serupa?
  secret        JWT masih berlaku? nilainya punya entropi wajar?
  xss           parameter terpantul tanpa encoding di konteks yang bisa dieksekusi?

Hasilnya salah satu dari: terverifikasi, sebagian, terbantah, tidak-pasti
(lihat core/findings.py). "terverifikasi" hanya diberikan bila kondisi teknis
dan dampaknya sama-sama terbukti; kalau dampak masih harus ditunjukkan manusia
(mis. data sensitif di balik CORS), hasilnya "sebagian".

Yang sengaja tidak dilakukan: memakai kredensial yang ditemukan, mengklaim
resource takeover, mengunduh heap dump, atau menjalankan JavaScript. Bukti
eksekusi XSS (browser) dan SSRF blind (server OOB) belum ada di sini.

Semua request lewat core/guard.py: scope, kebijakan tool, dan audit berlaku.
"""

from __future__ import annotations

import base64
import difflib
import hashlib
import json
import math
import os
import random
import re
import string
from dataclasses import dataclass, field
from datetime import datetime, timezone
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from config import TOOLS
from core import findings, guard
from core.utils import err, info, read_lines, section, tool_available, warn

_CANARY_DOMAIN = "recon-canary.example"
_XSS_LIMIT = 15           # URL yang di-probe
_XSS_PARAMS_PER_URL = 3
_BODY_LIMIT = 1_000_000


@dataclass
class Result:
    status: str                       # salah satu findings.EVIDENCE_STATUSES
    proof: list[str] = field(default_factory=list)
    next: str = ""


@dataclass
class Ctx:
    g: guard.Guard
    target: str
    target_dir: str


def _rand(n: int = 8) -> str:
    return "".join(random.choices(string.ascii_lowercase + string.digits, k=n))


# ── CORS ─────────────────────────────────────────────────────────

def _v_cors(f, ctx: Ctx) -> Result | None:
    if not f.extra.get("credentials"):
        return None          # tanpa kredensial sudah ditahan, tidak perlu request
    from core.utils import get_working_url
    url = get_working_url(ctx.target)

    def probe(origin: str | None):
        headers = [f"Origin: {origin}"] if origin else []
        r = ctx.g.curl_fetch(url, headers=headers, follow=False, max_time=10, timeout=15,
                             max_bytes=_BODY_LIMIT, note="validate cors")
        return r, r.headers.get("access-control-allow-origin", ""), \
            r.headers.get("access-control-allow-credentials", "").lower() == "true"

    origins = [f"https://{_rand()}.{_CANARY_DOMAIN}" for _ in range(2)]
    hasil = [probe(o) for o in origins]
    if not all(r.ok for r, _, _ in hasil):
        return Result("tidak-pasti", ["request ulang gagal, target tidak menjawab"])

    ctrl, ctrl_acao, _ = probe(None)
    reflected = [o for o, (_, acao, acac) in zip(origins, hasil) if acao == o and acac]
    if len(reflected) == len(origins):
        r0 = hasil[0][0]
        return Result(
            "sebagian",
            [f"GET {url} dengan Origin: {origins[0]} -> ACAO: {origins[0]}, ACAC: true (HTTP {r0.status})",
             f"origin acak kedua juga dipantulkan: {origins[1]}",
             f"kontrol tanpa Origin -> ACAO: {ctrl_acao or 'tidak ada'}"],
            "tunjukkan endpoint ber-auth yang responsnya memuat data pengguna, lalu baca dari origin lain",
        )
    seen = hasil[0][1] or "tidak ada"
    return Result("terbantah", [f"origin acak tidak dipantulkan bersama kredensial (ACAO: {seen})",
                                "kemungkinan allowlist origin, bukan refleksi bebas"])


# ── subdomain takeover ───────────────────────────────────────────

# (nama, akhiran CNAME, fingerprint halaman 'belum diklaim' | None bila tandanya NXDOMAIN)
# Daftar ringkas dari layanan yang tandanya stabil; bukan pengganti can-i-take-over-xyz.
_TAKEOVER_SERVICES = [
    ("GitHub Pages", (".github.io",), "There isn't a GitHub Pages site here"),
    ("Heroku", (".herokuapp.com", ".herokudns.com"), "No such app"),
    ("AWS S3", (".s3.amazonaws.com", ".s3-website", ".amazonaws.com"), "NoSuchBucket"),
    ("Fastly", (".fastly.net",), "Fastly error: unknown domain"),
    ("Shopify", (".myshopify.com",), "Sorry, this shop is currently unavailable"),
    ("Surge", (".surge.sh",), "project not found"),
    ("Bitbucket", (".bitbucket.io",), "Repository not found"),
    ("Zendesk", (".zendesk.com",), "Help Center Closed"),
    ("Pantheon", (".pantheonsite.io",), "404 error unknown site"),
    ("Readme", (".readme.io",), "Project doesnt exist"),
    ("Azure", (".azurewebsites.net", ".cloudapp.net", ".cloudapp.azure.com",
               ".trafficmanager.net", ".azureedge.net"), None),
]


def _dns(ctx: Ctx, subject: str, name: str, rtype: str) -> tuple[str, list[str]]:
    """Query DNS lewat dig, atau dnsx bila dig tidak ada. Return (rcode, jawaban).

    rcode "NXDOMAIN" hanya dikembalikan bila tool menyatakannya secara eksplisit;
    jawaban kosong karena tool gagal dilaporkan sebagai "UNKNOWN", supaya
    kegagalan query tidak pernah terbaca sebagai nama yang menggantung.
    `subject` adalah host in-scope yang sedang diperiksa (nama yang ditanyakan
    bisa milik pihak ketiga, mis. target CNAME).
    """
    rtype = rtype.upper()
    if tool_available(TOOLS["dig"]):
        rc, out, _ = ctx.g.run_tool(
            "dig", [TOOLS["dig"], "+noall", "+comments", "+answer", name, rtype],
            hosts=[subject], timeout=20, note=f"validate {rtype} {name}")
        if rc != 0:
            return "UNKNOWN", []
        m = re.search(r"status:\s*([A-Z]+)", out)
        answers = []
        for line in out.splitlines():
            parts = line.split()
            if len(parts) >= 5 and not line.startswith(";") and parts[3].upper() == rtype:
                answers.append(parts[4].rstrip(".").lower())
        return (m.group(1) if m else "UNKNOWN"), answers

    if tool_available(TOOLS["dnsx"]):
        flag = "-cname" if rtype == "CNAME" else "-a"
        rc, out, _ = ctx.g.run_tool(
            "dnsx", [TOOLS["dnsx"], "-silent", "-resp-only", flag],
            hosts=[subject], timeout=30, input_data=name + "\n", note=f"validate {rtype} {name}")
        answers = [l.strip().rstrip(".").lower() for l in out.splitlines() if l.strip()] if rc == 0 else []
        if answers:
            return "NOERROR", answers
        rc, out, _ = ctx.g.run_tool(
            "dnsx", [TOOLS["dnsx"], "-silent", "-rcode", "nxdomain"],
            hosts=[subject], timeout=30, input_data=name + "\n", note=f"validate rcode {name}")
        if rc == 0 and name.lower() in out.lower() and "nxdomain" in out.lower():
            return "NXDOMAIN", []
        return "UNKNOWN", []

    return "UNKNOWN", []


def _v_takeover(f, ctx: Ctx) -> Result | None:
    host = f.host
    rcode, cnames = _dns(ctx, host, host, "CNAME")
    if not cnames:
        if rcode == "UNKNOWN":
            return Result("tidak-pasti", ["query CNAME gagal (butuh dig atau dnsx)"])
        return Result("tidak-pasti", [f"{host} tidak punya CNAME; cek manual record A/NS yang menggantung"])

    cname = cnames[-1]
    service = next(((name, fp) for name, suffixes, fp in _TAKEOVER_SERVICES
                    if any(cname.endswith(s) or s in cname for s in suffixes)), None)
    if service is None:
        return Result("tidak-pasti", [f"CNAME -> {cname}", "layanan ini tidak ada di daftar fingerprint"])
    name, fingerprint = service

    if fingerprint is None:
        rcode, ips = _dns(ctx, host, cname, "A")
        if rcode == "NXDOMAIN":
            return Result("terverifikasi", [f"{host} CNAME -> {cname} ({name})",
                                            f"{cname} menjawab NXDOMAIN: nama bisa didaftarkan pihak lain"])
        if ips:
            return Result("terbantah", [f"CNAME -> {cname} ({name}) masih resolve ke {ips[0]}"])
        return Result("tidak-pasti", [f"CNAME -> {cname} ({name})", "status DNS target CNAME tidak bisa dipastikan"])

    for scheme in ("https", "http"):
        r = ctx.g.curl_fetch(f"{scheme}://{host}/", follow=False, max_time=10, timeout=15,
                             max_bytes=_BODY_LIMIT, note="validate takeover")
        if not r.ok:
            continue
        if fingerprint.lower() in r.body.lower():
            return Result("terverifikasi", [f"{host} CNAME -> {cname} ({name})",
                                            f"{scheme}://{host}/ (HTTP {r.status}) memuat \"{fingerprint}\""])
        return Result("terbantah", [f"CNAME -> {cname} ({name})",
                                    f"halaman tidak memuat tanda belum-diklaim (HTTP {r.status}), layanan masih dipakai"])
    return Result("tidak-pasti", [f"CNAME -> {cname} ({name})", "host tidak menjawab HTTP"])


# ── bucket ───────────────────────────────────────────────────────

def _bucket_refs(ctx: Ctx, url: str) -> str:
    """Baris pertama di data run yang merujuk bucket ini, atau string kosong."""
    p = urlparse(url)
    host = p.netloc.lower()
    name = p.path.strip("/").split("/")[0] if p.path.strip("/") else ""
    needles = {host}
    if name:                                  # path-style: s3.amazonaws.com/<nama>
        needles = {f"{host}/{name}"}
    for rel in ("urls/all_urls.txt", "js/js_files.txt", "js/js_endpoints.txt"):
        for line in read_lines(os.path.join(ctx.target_dir, rel)):
            low = line.lower()
            if any(n in low for n in needles):
                return f"{rel}: {line[:200]}"
    return ""


def _v_bucket(f, ctx: Ctx) -> Result | None:
    url = f.extra.get("url") or (f.locations[0] if f.locations else "")
    if not url:
        return None
    r = ctx.g.curl_fetch(url, tool="bucket-probe", subject=ctx.target, max_time=10, timeout=15,
                         max_bytes=_BODY_LIMIT, note="validate bucket")
    if not r.ok or r.status != 200:
        return Result("tidak-pasti", [f"listing tidak bisa diambil ulang (HTTP {r.status or 'gagal'})"])
    keys = re.findall(r"<Key>([^<]+)</Key>", r.body) or re.findall(r"<Name>([^<]+)</Name>", r.body)
    if not keys:
        return Result("terbantah", ["listing terbuka tapi kosong, tidak ada objek yang terekspos"])
    more = "+" if re.search(r"<IsTruncated>\s*true", r.body, re.IGNORECASE) else ""
    proof = [f"{len(keys)}{more} objek terdaftar, contoh: " + ", ".join(k[:60] for k in keys[:3])]
    ref = _bucket_refs(ctx, url)
    if ref:
        return Result("terverifikasi", proof + [f"bucket dirujuk aset target ({ref})"])
    return Result("sebagian", proof,
                  "buktikan bucket milik target (rujukan dari aset mereka, isi yang jelas milik mereka)")


# ── exposed tool ─────────────────────────────────────────────────

_DOC_SEGMENTS = {"swagger", "api-docs", "redoc", "graphql", "graphiql", "swagger-ui.html"}
_BENIGN_SEGMENTS = {"health", "metrics"}
_HEAD_ONLY = {"heapdump", "threaddump"}
# segmen terakhir path -> (regex tanda khas, hasil bila cocok, keterangan)
_SIGNATURES = {
    "env": (r'"propertySources"|"activeProfiles"', "terverifikasi", "konfigurasi environment aplikasi terbuka"),
    "actuator": (r'"_links"\s*:', "sebagian", "indeks actuator terbuka"),
    "beans": (r'"beans"\s*:', "sebagian", "daftar bean Spring terbuka"),
    "mappings": (r'"mappings"\s*:|"dispatcherServlets"', "sebagian", "peta route internal terbuka"),
    "jolokia": (r'"agent"\s*:|"request"\s*:\s*\{', "sebagian", "agen Jolokia menjawab"),
    "jmx-console": (r"JMX (Agent|MBean) View", "sebagian", "JMX console terbuka"),
    "web-console": (r"Administration Console|JBoss", "sebagian", "web console terbuka"),
    "_debug": (r"Traceback|DEBUG\s*=\s*True|debug toolbar", "sebagian", "halaman debug terbuka"),
}


def _similar(a: str, b: str) -> bool:
    if a == b:
        return True
    if not a or not b:
        return False
    if abs(len(a) - len(b)) > 0.05 * max(len(a), len(b)):
        return False
    return difflib.SequenceMatcher(None, a[:3000], b[:3000]).quick_ratio() > 0.9


def _v_exposed(f, ctx: Ctx) -> Result | None:
    url = f.locations[0] if f.locations else ""
    p = urlparse(url)
    seg = p.path.rstrip("/").rsplit("/", 1)[-1].lower()
    if seg in _DOC_SEGMENTS:
        return Result("terbantah", [f"/{seg} adalah dokumentasi atau endpoint API publik, lazim ditutup informative"])
    if seg in _BENIGN_SEGMENTS:
        return Result("terbantah", [f"/{seg} publik lazim ditutup informative kecuali memuat data sensitif"])

    if seg in _HEAD_ONLY:
        rc, raw = ctx.g.curl_head(url, max_time=10, timeout=15, follow=False, note="validate exposed")
        if rc != 0 or not raw.strip():
            return Result("tidak-pasti", ["HEAD gagal"])
        status = raw.split()[1] if len(raw.split()) > 1 else "?"
        ctype = next((l.split(":", 1)[1].strip() for l in raw.splitlines()
                      if l.lower().startswith("content-type:")), "?")
        size = next((l.split(":", 1)[1].strip() for l in raw.splitlines()
                     if l.lower().startswith("content-length:")), "?")
        if status != "200":
            return Result("terbantah", [f"HEAD {url} -> HTTP {status}"])
        return Result("sebagian", [f"HEAD {url} -> 200, Content-Type: {ctype}, Content-Length: {size}"],
                      "jangan unduh isinya tanpa izin program; laporkan dengan bukti header ini")

    r = ctx.g.curl_fetch(url, follow=False, max_time=10, timeout=15, max_bytes=_BODY_LIMIT,
                         note="validate exposed")
    if not r.ok:
        return Result("tidak-pasti", ["request ulang gagal"])
    if r.status != 200:
        return Result("terbantah", [f"GET {url} -> HTTP {r.status}, tidak lagi terbuka"])

    # kontrol: path acak di direktori yang sama. Respons serupa = soft 404.
    ctrl_path = p.path.rstrip("/").rsplit("/", 1)[0] + f"/rcn{_rand()}"
    ctrl_url = urlunparse(p._replace(path=ctrl_path, query="", fragment=""))
    ctrl = ctx.g.curl_fetch(ctrl_url, follow=False, max_time=10, timeout=15, max_bytes=_BODY_LIMIT,
                            note="validate exposed (kontrol)")
    if ctrl.ok and ctrl.status == 200 and _similar(r.body, ctrl.body):
        return Result("terbantah", [f"soft 404: path acak {ctrl_path} memberi respons serupa "
                                    f"(HTTP 200, {len(ctrl.body)} byte)"])

    ctrl_note = f"kontrol {ctrl_path} -> HTTP {ctrl.status or 'gagal'}"
    sig = _SIGNATURES.get(seg)
    if sig and re.search(sig[0], r.body, re.IGNORECASE):
        nxt = "" if sig[1] == "terverifikasi" else "tunjukkan data sensitif konkret yang bisa dibaca dari endpoint ini"
        return Result(sig[1], [f"GET {url} -> 200, {sig[2]} (tanda khas cocok)", ctrl_note], nxt)
    return Result("tidak-pasti", [f"GET {url} -> 200 tapi tanda khas /{seg} tidak ditemukan", ctrl_note])


# ── secret (statis, tanpa jaringan) ──────────────────────────────

def _entropy(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in (s.count(ch) for ch in set(s)))


def _secret_value(f, ctx: Ctx) -> str:
    """Nilai asli secret dibaca ulang dari js_secrets.txt (temuan hanya menyimpan hash)."""
    want = f.key[2]
    for line in read_lines(os.path.join(ctx.target_dir, "js", "js_secrets.txt")):
        if "] " not in line:
            continue
        hit = findings.classify_secret(line.split("] ", 1)[1])
        if hit and hashlib.sha256(hit[1].encode("utf-8")).hexdigest() == want:
            return hit[1]
    return ""


def _jwt_payload(token: str) -> dict | None:
    parts = token.split(".")
    if len(parts) != 3:
        return None
    try:
        raw = parts[1] + "=" * (-len(parts[1]) % 4)
        data = json.loads(base64.urlsafe_b64decode(raw))
    except (ValueError, TypeError):
        return None
    return data if isinstance(data, dict) else None


def _v_secret(f, ctx: Ctx, now: float | None = None) -> Result | None:
    label = f.extra.get("label", "")
    if f.extra.get("public"):
        return None
    value = _secret_value(f, ctx)
    if not value:
        return None

    if label == "jwt":
        payload = _jwt_payload(value)
        if payload is None:
            return Result("terbantah", ["bukan JWT yang bisa di-decode"])
        now = now if now is not None else datetime.now(timezone.utc).timestamp()
        exp = payload.get("exp")
        klaim = ", ".join(sorted(payload)[:8])
        if isinstance(exp, (int, float)):
            tgl = datetime.fromtimestamp(exp, timezone.utc).strftime("%Y-%m-%d")
            if exp < now:
                return Result("terbantah", [f"JWT kedaluwarsa sejak {tgl}"])
            return Result("sebagian", [f"JWT masih berlaku sampai {tgl}", f"klaim: {klaim}"],
                          "cek apakah token diterima API dan milik siapa (jangan dipakai di luar aturan program)")
        return Result("sebagian", ["JWT tanpa klaim exp (tidak kedaluwarsa)", f"klaim: {klaim}"],
                      "cek apakah token diterima API dan milik siapa")

    if label in ("api_key", "secret_key"):
        ent = _entropy(value)
        if ent < 3.0:
            return Result("terbantah", [f"entropi {ent:.1f} bit/karakter, terlalu rendah untuk kunci asli "
                                        "(kemungkinan nilai contoh)"])
    return None


VALIDATORS = {
    "cors": _v_cors,
    "takeover": _v_takeover,
    "bucket": _v_bucket,
    "exposed-tool": _v_exposed,
    "secret": _v_secret,
}


# ── XSS: pantulan parameter ──────────────────────────────────────

def _reflection_context(body: str, idx: int) -> str:
    """Konteks HTML di posisi idx: script, attr-dq, attr-sq, attr-unq, tag, html."""
    low = body[:idx].lower()
    if low.rfind("<script") > low.rfind("</script"):
        return "script"
    lt, gt = low.rfind("<"), low.rfind(">")
    if lt > gt:                                  # masih di dalam tag
        inside = body[lt:idx]
        m = re.search(r"""=\s*(["']?)[^"'=]*$""", inside)
        if m:
            return {'"': "attr-dq", "'": "attr-sq"}.get(m.group(1), "attr-unq")
        return "tag"
    return "html"


# Tiap karakter uji diikuti huruf penanda (a, b, c, d). Tanpa itu, kutip atau
# kurung sudut milik halaman sendiri yang kebetulan berada tepat setelah marker
# (mis. penutup atribut value="...") terbaca sebagai pantulan mentah.
_XSS_SUFFIX = "<a\"b'c>d"

# Tiap karakter uji bisa kembali mentah (grup tertangkap), ter-encode, atau hilang;
# keempat huruf penanda wajib ada supaya yang dinilai pasti payload sendiri.
_TAIL_RE = re.compile(
    r"""^(?:(<)|&lt;|&\#0*60;|&\#x0*3c;|%3c|\\u003c|\\x3c)?
        a
        (?:\\"|\\u0022|\\x22|&quot;|&\#0*34;|&\#x0*22;|%22|("))?
        b
        (?:\\'|\\u0027|\\x27|&apos;|&\#0*39;|&\#x0*27;|%27|('))?
        c
        (?:(>)|&gt;|&\#0*62;|&\#x0*3e;|%3e|\\u003e|\\x3e)?
        d
    """,
    re.IGNORECASE | re.VERBOSE,
)


def _raw_chars(tail: str) -> str:
    """Karakter dari `<"'>` yang kembali tanpa encoding tepat setelah marker."""
    m = _TAIL_RE.match(tail)
    return "".join(g for g in m.groups() if g) if m else ""


def analyze_reflection(body: str, marker: str) -> dict | None:
    """Cari pantulan marker yang diikuti `<a"b'c>d` dan nilai apakah karakter yang
    relevan untuk konteksnya lolos tanpa encoding. None bila tidak terpantul,
    sudah di-encode, atau terpantul di konteks yang tidak bisa dieksekusi."""
    start = 0
    while True:
        idx = body.find(marker, start)
        if idx == -1:
            return None
        start = idx + len(marker)
        raw = _raw_chars(body[start:start + 60])
        ctx = _reflection_context(body, idx)
        dangerous = (
            (ctx == "html" and "<" in raw)
            or (ctx == "attr-dq" and '"' in raw)
            or (ctx == "attr-sq" and "'" in raw)
            or (ctx in ("attr-unq", "tag") and raw != "")
            or (ctx == "script" and raw != "")
        )
        if dangerous:
            snippet = " ".join(body[max(0, idx - 40):start + 30].split())
            return {"context": ctx, "raw": raw, "snippet": snippet}


def _probe_xss(ctx: Ctx) -> list[dict]:
    """Suntik canary tak berbahaya ke tiap parameter, catat pantulan mentah."""
    ok, why = ctx.g.check_tool("xss-probe")
    if not ok:
        info(f"probe pantulan parameter dilewati: {why}")
        return []
    urls = ctx.g.filter(read_lines(os.path.join(ctx.target_dir, "urls", "params_urls.txt")),
                        action="filter:xss")
    seen, picked = set(), []
    for u in urls:
        p = urlparse(u)
        names = tuple(sorted({k for k, _ in parse_qsl(p.query, keep_blank_values=True)}))
        if not names or not u.lower().startswith(("http://", "https://")):
            continue
        key = ((p.hostname or "").lower(), p.path, names)
        if key not in seen:
            seen.add(key)
            picked.append(u)
        if len(picked) >= _XSS_LIMIT:
            break

    hits = []
    for u in picked:
        p = urlparse(u)
        pairs = parse_qsl(p.query, keep_blank_values=True)
        tried = set()
        for name, _ in pairs:
            if name in tried or len(tried) >= _XSS_PARAMS_PER_URL:
                continue
            tried.add(name)
            marker = "rcn" + _rand(7)
            injected = [(k, marker + _XSS_SUFFIX if k == name else v) for k, v in pairs]
            test = urlunparse(p._replace(query=urlencode(injected)))
            r = ctx.g.curl_fetch(test, tool="xss-probe", follow=False, max_time=10, timeout=15,
                                 max_bytes=_BODY_LIMIT, note=f"xss param={name}")
            if not r.ok or "html" not in r.headers.get("content-type", "").lower():
                continue
            found = analyze_reflection(r.body, marker)
            if found:
                hits.append({"url": u, "param": name, **found, "status": r.status})
    return hits


# ── entry point ──────────────────────────────────────────────────

def _load_evidence(target_dir: str) -> dict:
    try:
        with open(os.path.join(target_dir, findings.EVIDENCE_FILE), encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def run_validate(target: str, target_dir: str, output_dir: str, scope=None, xss: bool = True):
    """Validasi kandidat temuan satu run, lalu triase ulang. Return daftar Finding."""
    section(f"validasi bukti, {target}")
    if not os.path.isdir(target_dir):
        err(f"folder run tidak ada: {target_dir}")
        return []
    os.makedirs(os.path.join(target_dir, "validate"), exist_ok=True)
    evidence = _load_evidence(target_dir)

    with guard.session(target, target_dir, scope) as g:
        ctx = Ctx(g, target, target_dir)
        g.event("validate-start", "validasi bukti")

        if xss:
            hits = _probe_xss(ctx)
            with open(os.path.join(target_dir, findings.XSS_FILE), "w", encoding="utf-8") as f:
                for h in hits:
                    f.write(json.dumps(h, ensure_ascii=False) + "\n")
            info(f"pantulan parameter tanpa encoding: {len(hits)}")

        ledger = findings.Ledger(target, output_dir)
        # varian satu akar masalah (duplikat dalam run) ikut divalidasi sendiri:
        # wakil kelompoknya bisa saja terbantah sementara host lain nyata
        kandidat = [f for f in findings.triage(findings.collect(target, target_dir), ledger)
                    if f.kind in VALIDATORS
                    and (f.verdict == "butuh-bukti" or (f.verdict == "duplikat" and f.dup_of))]
        info(f"kandidat yang divalidasi: {len(kandidat)}")

        for f in kandidat:
            try:
                res = VALIDATORS[f.kind](f, ctx)
            except Exception as exc:              # satu validator rusak tidak boleh menghentikan sisanya
                warn(f"validator {f.kind} gagal untuk {f.fp}: {exc}")
                continue
            if res is None:
                continue
            evidence[f.fp] = {
                "status": res.status, "proof": res.proof, "next": res.next, "kind": f.kind,
                "checked": datetime.now().isoformat(timespec="seconds"),
            }
            info(f"[{res.status}] {f.fp} {f.title} @ {f.host}: {res.proof[0] if res.proof else ''}")

        g.event("validate-end", g.summary())

    with open(os.path.join(target_dir, findings.EVIDENCE_FILE), "w", encoding="utf-8") as f:
        json.dump(evidence, f, indent=1, ensure_ascii=False)

    found = findings.process(target, target_dir, output_dir)
    info(findings.summary_line(found))
    info(f"rinci: {os.path.join(target_dir, 'report', 'findings.md')}")
    return found
