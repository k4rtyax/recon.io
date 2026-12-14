"""
Temuan terstruktur: kumpulkan dari output fase, beri sidik jari, buang duplikat,
lalu tahan yang kemungkinan besar ditutup informative sebelum laporan ditulis.

Alur (semuanya deterministik, tanpa LLM dan tanpa jaringan):

  collect()  : baca file hasil satu run -> daftar Finding. Temuan yang sama di
               banyak lokasi (secret yang sama di lima file JS, tiga origin uji
               CORS) digabung jadi satu lewat sidik jari.
  Ledger     : catatan temuan antar-run per domain terdaftar, disimpan di
               <output>/.findings/<domain>.json. Dari sini diketahui mana yang
               baru, mana yang sudah pernah dilaporkan atau diabaikan.
  triage()   : beri tiap temuan satu putusan:
                 siap        bukti dari validator cukup, layak ditulis
                 butuh-bukti kandidat, belum ada bukti dampak
                 ditahan     kelas yang lazim ditolak / dibantah validator
                 duplikat    sudah dilaporkan, diabaikan, atau varian temuan lain

Putusan "siap" hanya bisa muncul dari bukti validator (core/validate.py), tidak
pernah dari output scanner saja. Aturan "ditahan" adalah heuristik dari daftar
pengecualian yang umum di program bug bounty; kebijakan tiap program berbeda,
jadi alasannya selalu dicantumkan supaya bisa dinilai ulang.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from dataclasses import dataclass, field
from datetime import datetime
from urllib.parse import parse_qsl, urlparse

from config import SECRET_LABELS, SECRET_PATTERNS
from core.scope import _norm, registrable
from core.utils import read_lines, target_folder_name

VERDICTS = ("siap", "butuh-bukti", "ditahan", "duplikat")
# Hasil validator:
#   terverifikasi  kondisi teknis DAN dampaknya terbukti
#   sebagian       kondisi teknis terbukti, dampak masih harus ditunjukkan manusia
#   terbantah      validator menunjukkan ini bukan temuan
#   tidak-pasti    validator tidak bisa memutuskan (putusan tidak berubah)
EVIDENCE_STATUSES = ("terverifikasi", "sebagian", "terbantah", "tidak-pasti")
XSS_FILE = os.path.join("validate", "xss_reflection.jsonl")
STATUSES = ("baru", "dilaporkan", "diabaikan")
EVIDENCE_FILE = os.path.join("validate", "evidence.json")

_SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}

# Kelas yang bisa naik jadi "siap" bila validator membuktikannya.
_UPGRADABLE = {"takeover", "cors", "bucket", "exposed-tool", "secret", "nuclei", "xss"}

# Kelas yang ditahan apa pun buktinya, dengan alasannya.
_HELD = {
    "header": "header keamanan yang hilang tanpa dampak terbukti hampir selalu ditutup informative",
    "cookie": "flag cookie yang hilang tanpa skenario pencurian sesi lazim dikecualikan program",
    "graphql-introspeksi": ("introspeksi aktif saja bukan kerentanan; cari operasi sensitif "
                            "tanpa otorisasi di skemanya"),
    "open-redirect": ("terbukti lewat canary, tapi banyak program mengecualikan open redirect "
                      "tanpa dampak lanjutan (pencurian token OAuth, SSRF)"),
}

_NEEDS_PROOF = {
    "bucket": "listing terbuka belum membuktikan bucket milik target atau isinya sensitif",
    "takeover": "kandidat dari fingerprint; buktikan CNAME menggantung dan layanannya bisa diklaim",
    "exposed-tool": "endpoint merespons 200; tunjukkan data sensitif yang benar-benar terbuka",
    "xss": "parameter terpantul; buktikan pantulannya tidak di-encode di konteks yang bisa dieksekusi",
}

_SECRET_RULES = {
    "aws_access_key_id": ("butuh-bukti", "low",
                          "access key ID saja bukan rahasia; cari secret access key pasangannya"),
    "jwt": ("butuh-bukti", "low",
            "cek masa berlaku dan klaimnya; JWT kedaluwarsa atau anonim ditutup informative"),
    "private_key": ("butuh-bukti", "high", "pastikan bukan kunci contoh atau kunci test"),
    "password": ("butuh-bukti", "medium", "pastikan nilainya kredensial nyata, bukan default atau contoh"),
    "api_key": ("butuh-bukti", "medium",
                "banyak API key memang publik (Maps, Firebase, Algolia search-only); buktikan aksesnya"),
    "secret_key": ("butuh-bukti", "medium", "buktikan kunci masih aktif dan apa yang bisa diaksesnya"),
}
_SECRET_DEFAULT = ("butuh-bukti", "high", "buktikan token masih aktif; validasi manual sesuai aturan program")

# Awalan kunci yang dirancang untuk tampil di klien.
_PUBLIC_PREFIXES = {
    "aiza": "Google API key (umumnya publik, dibatasi lewat referrer)",
    "pk_live_": "Stripe publishable key (memang untuk klien)",
    "pk_test_": "Stripe publishable key mode test",
}

_SECRET_RES = [(label, re.compile(p, re.IGNORECASE)) for label, p in zip(SECRET_LABELS, SECRET_PATTERNS)]
_QUOTED_RE = re.compile(r"""['"]([^'"]{8,})['"]\s*$""")
_NUCLEI_RE = re.compile(r"^\[([^\]]+)\]\s+\[([^\]]+)\]\s+\[([^\]]+)\]\s+(\S+)(.*)$")
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")


def _hash(parts) -> str:
    raw = "\x1f".join(str(p) for p in parts)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12]


def _host(item: str) -> str:
    s = (item or "").strip()
    if "://" in s:
        try:
            return (urlparse(s).hostname or "").lower()
        except ValueError:
            return ""
    return _norm(s)


def _mask(value: str) -> str:
    v = value.strip()
    if len(v) <= 8:
        return "*" * len(v)
    return f"{v[:4]}...{v[-2:]} ({len(v)} karakter)"


@dataclass
class Finding:
    kind: str
    title: str
    severity: str
    host: str
    key: tuple                      # identitas temuan (termasuk host bila relevan)
    cluster_key: tuple              # akar masalah, tanpa host
    source: str
    detail: str = ""
    locations: list[str] = field(default_factory=list)
    evidence: str = "indikasi"      # indikasi | terverifikasi | terbantah
    proof: list[str] = field(default_factory=list)
    extra: dict = field(default_factory=dict)
    verdict: str = ""
    reasons: list[str] = field(default_factory=list)
    is_new: bool = True
    first_seen: str = ""
    status: str = "baru"
    related: int = 0                # host lain dengan akar masalah yang sama
    dup_of: str = ""

    @property
    def fp(self) -> str:
        return _hash(self.key)

    @property
    def cluster(self) -> str:
        return _hash(self.cluster_key)

    def to_dict(self) -> dict:
        return {
            "id": self.fp, "cluster": self.cluster, "kind": self.kind, "title": self.title,
            "severity": self.severity, "host": self.host, "detail": self.detail,
            "locations": self.locations, "source": self.source, "evidence": self.evidence,
            "proof": self.proof, "verdict": self.verdict, "reasons": self.reasons,
            "is_new": self.is_new, "first_seen": self.first_seen, "status": self.status,
            "related": self.related, "dup_of": self.dup_of, "extra": self.extra,
        }


# ── parser per sumber ────────────────────────────────────────────

def classify_secret(snippet: str) -> tuple[str, str] | None:
    """(label, nilai) dari potongan teks, atau None bila tidak ada pola cocok."""
    for label, rx in _SECRET_RES:
        m = rx.search(snippet)
        if not m:
            continue
        value = m.group(0)
        if label in ("api_key", "secret_key", "password"):
            q = _QUOTED_RE.search(value)
            if q:
                value = q.group(1)
        return label, value.strip()
    return None


def _secrets(d: str) -> list[Finding]:
    out = []
    for line in read_lines(os.path.join(d, "js", "js_secrets.txt")):
        if not line.startswith("[") or "] " not in line:
            continue
        url, snippet = line[1:].split("] ", 1)
        hit = classify_secret(snippet)
        if not hit:
            continue
        label, value = hit
        _, sev, _ = _SECRET_RULES.get(label, _SECRET_DEFAULT)
        public = next((why for pre, why in _PUBLIC_PREFIXES.items() if value.lower().startswith(pre)), "")
        key = ("secret", label, hashlib.sha256(value.encode("utf-8")).hexdigest())
        out.append(Finding(
            kind="secret", title=f"{label} di JavaScript", severity=sev, host=_host(url),
            key=key, cluster_key=key, source="js/js_secrets.txt",
            detail=_mask(value), locations=[url], extra={"label": label, "public": public},
        ))
    return out


def _takeover(d: str) -> list[Finding]:
    path = os.path.join(d, "security", "takeover.txt")
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8", errors="replace") as f:
        raw = f.read()
    out = []

    def add(host: str, service: str, line: str):
        host = _host(host)
        if host:
            service = (service or "tidak diketahui").strip().lower()
            out.append(Finding(
                kind="takeover", title=f"kandidat subdomain takeover ({service})", severity="high",
                host=host, key=("takeover", host, service), cluster_key=("takeover", service),
                source="security/takeover.txt", locations=[line.strip()[:300]],
                extra={"service": service},
            ))

    # subzy --output menulis JSON; hanya entri berstatus rentan yang dihitung
    try:
        data = json.loads(raw)
    except ValueError:
        data = None
    if isinstance(data, list):
        for e in data:
            if not isinstance(e, dict):
                continue
            status = str(e.get("status", "")).strip().lower()
            if status == "vulnerable" or e.get("vulnerable") is True:
                add(str(e.get("subdomain") or e.get("host") or ""),
                    str(e.get("engine") or e.get("service") or ""), json.dumps(e))
        return out

    for line in raw.splitlines():
        line = _ANSI_RE.sub("", line).strip()
        # sisa JSON yang rusak (kurung, baris "kunci": nilai) bukan temuan
        if not line or line[0] in '{}"' or re.fullmatch(r"[\[\]{},\s]*", line):
            continue
        m = _NUCLEI_RE.match(line)
        if m:
            add(m.group(4), m.group(1).split(":")[0], line)
            continue
        low = line.lower()
        if "not vulnerable" in low or "http error" in low:
            continue
        host = re.search(r"(?:https?://)?((?:[a-z0-9-]+\.)+[a-z]{2,})", low)
        if host and "vulnerable" in low:
            add(host.group(1), "", line)
    return out


def _cors(d: str, target: str) -> list[Finding]:
    out = []
    host = _host(target)
    for line in read_lines(os.path.join(d, "security", "cors_results.txt")):
        if "origin reflection" not in line.lower():
            continue
        creds = "acac: true" in line.lower()
        variant = "kredensial" if creds else "tanpa-kredensial"
        out.append(Finding(
            kind="cors", severity="high" if creds else "low", host=host,
            title="CORS: origin dipantulkan" + (" dengan kredensial" if creds else " tanpa kredensial"),
            key=("cors", host, variant), cluster_key=("cors", variant),
            source="security/cors_results.txt", locations=[line], extra={"credentials": creds},
        ))
    return out


def _buckets(d: str, target: str) -> list[Finding]:
    out = []
    for line in read_lines(os.path.join(d, "buckets", "open_buckets.txt")):
        parts = line.split()
        if len(parts) < 2:
            continue
        provider, url = parts[0], parts[1]
        key = ("bucket", provider, url.rstrip("/"))
        out.append(Finding(
            kind="bucket", title=f"bucket {provider} bisa di-listing", severity="high",
            host=_host(target), key=key, cluster_key=key, source="buckets/open_buckets.txt",
            locations=[url], extra={"provider": provider, "url": url},
        ))
    return out


def _graphql(d: str) -> list[Finding]:
    out = []
    for line in read_lines(os.path.join(d, "api", "graphql_endpoints.txt")):
        if "[introspeksi: aktif]" not in line:
            continue
        url = line.split()[0]
        p = urlparse(url)
        host = (p.hostname or "").lower()
        out.append(Finding(
            kind="graphql-introspeksi", title="introspeksi GraphQL aktif", severity="info",
            host=host, key=("graphql", host, p.path.rstrip("/")), cluster_key=("graphql",),
            source="api/graphql_endpoints.txt", locations=[url],
        ))
    return out


def _nuclei(d: str) -> list[Finding]:
    files = [os.path.join("security", "nuclei_results.txt")]
    vdir = os.path.join(d, "verify")
    if os.path.isdir(vdir):
        files += [os.path.join("verify", f) for f in sorted(os.listdir(vdir))
                  if f.startswith("nuclei_") and f.endswith(".txt") and ".prev." not in f]
    out = []
    for rel in files:
        for line in read_lines(os.path.join(d, rel)):
            m = _NUCLEI_RE.match(_ANSI_RE.sub("", line))
            if not m:
                continue
            template, _, sev, url, _ = m.groups()
            sev = sev.lower() if sev.lower() in _SEV_RANK else "info"
            host = _host(url)
            tid = template.split(":")[0]
            out.append(Finding(
                kind="nuclei", title=f"nuclei: {tid}", severity=sev, host=host,
                key=("nuclei", tid, host), cluster_key=("nuclei", tid),
                source=rel.replace(os.sep, "/"), locations=[url], extra={"template": template},
            ))
    return out


def _headers(d: str, target: str) -> list[Finding]:
    host = _host(target)
    return [Finding(
        kind="header", title=f"header {h} tidak ada", severity="info", host=host,
        key=("header", host, h.lower()), cluster_key=("header", h.lower()),
        source="security/missing_headers.txt", locations=[host],
    ) for h in read_lines(os.path.join(d, "security", "missing_headers.txt"))]


def _cookies(d: str, target: str) -> list[Finding]:
    host = _host(target)
    out = []
    for line in read_lines(os.path.join(d, "security", "insecure_cookies.txt")):
        m = re.match(r"^\[missing: ([^\]]+)\]\s*set-cookie:\s*([^=;\s]+)", line, re.IGNORECASE)
        if not m:
            continue
        flags = ", ".join(sorted(f.strip() for f in m.group(1).split(",")))
        name = m.group(2)
        out.append(Finding(
            kind="cookie", title=f"cookie {name} tanpa {flags}", severity="info", host=host,
            key=("cookie", host, name, flags), cluster_key=("cookie", name, flags),
            source="security/insecure_cookies.txt", locations=[host],
            detail=f"nama cookie: {name}",      # nilainya sengaja tidak disalin
        ))
    return out


def _verify(d: str) -> list[Finding]:
    out = []
    for line in read_lines(os.path.join(d, "verify", "open_redirect.txt")):
        m = re.match(r"^\[VULN\] open-redirect: (\S+) -> Location: (.*)$", line)
        if not m:
            continue
        p = urlparse(m.group(1))
        host = (p.hostname or "").lower()
        params = ",".join(sorted({k.lower() for k, _ in parse_qsl(p.query, keep_blank_values=True)}))
        out.append(Finding(
            kind="open-redirect", title="open redirect", severity="low", host=host,
            key=("open-redirect", host, p.path, params), cluster_key=("open-redirect", p.path, params),
            source="verify/open_redirect.txt", locations=[m.group(1)],
            evidence="terverifikasi", proof=[f"Location: {m.group(2).strip()}"],
        ))
    for line in read_lines(os.path.join(d, "verify", "exposed_tool.txt")):
        m = re.match(r"^\[200\] ACCESSIBLE: (\S+)$", line)
        if not m:
            continue
        p = urlparse(m.group(1))
        host = (p.hostname or "").lower()
        out.append(Finding(
            kind="exposed-tool", title=f"endpoint internal terbuka: {p.path}", severity="medium",
            host=host, key=("exposed-tool", host, p.path.rstrip("/")),
            cluster_key=("exposed-tool", p.path.rstrip("/")),
            source="verify/exposed_tool.txt", locations=[m.group(1)],
        ))
    return out


def _xss(d: str) -> list[Finding]:
    """Pantulan parameter tanpa encoding, hasil probe core/validate.py."""
    out = []
    for line in read_lines(os.path.join(d, XSS_FILE)):
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        if not isinstance(rec, dict) or not rec.get("url") or not rec.get("param"):
            continue
        p = urlparse(rec["url"])
        host = (p.hostname or "").lower()
        param = str(rec["param"]).lower()
        out.append(Finding(
            kind="xss", title=f"parameter {param} terpantul tanpa encoding ({rec.get('context', '?')})",
            severity="medium", host=host, key=("xss", host, p.path, param),
            cluster_key=("xss", p.path, param), source=XSS_FILE.replace(os.sep, "/"),
            locations=[rec["url"]], evidence="sebagian",
            proof=[f"konteks {rec.get('context', '?')}, karakter lolos: {rec.get('raw', '?')}",
                   f"potongan respons: {str(rec.get('snippet', ''))[:160]}"],
            extra={"next": "buktikan eksekusi di browser dengan payload sesuai konteks, cek CSP",
                   "context": rec.get("context", "")},
        ))
    return out


def takeover_candidates(target_dir: str) -> list[Finding]:
    """Kandidat takeover yang benar-benar berstatus rentan di output tool
    (bukan jumlah baris file, yang ikut menghitung entri 'not vulnerable')."""
    return _takeover(target_dir)


def collect(target: str, target_dir: str) -> list[Finding]:
    """Semua temuan satu run, sudah digabung per sidik jari."""
    raw = (_secrets(target_dir) + _takeover(target_dir) + _cors(target_dir, target)
           + _buckets(target_dir, target) + _graphql(target_dir) + _nuclei(target_dir)
           + _headers(target_dir, target) + _cookies(target_dir, target) + _verify(target_dir)
           + _xss(target_dir))
    merged: dict[str, Finding] = {}
    for f in raw:
        cur = merged.get(f.fp)
        if cur is None:
            merged[f.fp] = f
            continue
        for loc in f.locations:
            if loc not in cur.locations:
                cur.locations.append(loc)
        if _SEV_RANK.get(f.severity, 0) > _SEV_RANK.get(cur.severity, 0):
            cur.severity = f.severity
    found = list(merged.values())
    _apply_evidence(found, target_dir)
    return found


def _apply_evidence(found: list[Finding], target_dir: str):
    """Tempelkan hasil validator (validate/evidence.json) ke temuan yang cocok."""
    path = os.path.join(target_dir, EVIDENCE_FILE)
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return
    if not isinstance(data, dict):
        return
    for f in found:
        ev = data.get(f.fp)
        if isinstance(ev, dict) and ev.get("status") in EVIDENCE_STATUSES:
            f.evidence = ev["status"]
            f.proof = [str(p) for p in ev.get("proof", [])][:10]
            f.extra["next"] = str(ev.get("next", ""))


# ── ledger antar-run ─────────────────────────────────────────────

class Ledger:
    """Catatan temuan per domain terdaftar, supaya subdomain yang di-recon
    terpisah (--recon-subs) tetap berbagi satu riwayat."""

    def __init__(self, target: str, output_dir: str):
        root = registrable(target) or _norm(target)
        self.path = os.path.join(output_dir, ".findings", target_folder_name(root) + ".json")
        self.items: dict[str, dict] = {}
        try:
            with open(self.path, encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict) and isinstance(data.get("items"), dict):
                self.items = data["items"]
        except (OSError, ValueError):
            pass

    def save(self):
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump({"version": 1, "items": self.items}, f, indent=1, ensure_ascii=False)
        os.replace(tmp, self.path)

    def annotate(self, found: list[Finding], run_id: str = ""):
        """Isi is_new / first_seen / status dari riwayat. Tidak mengubah ledger.

        Temuan dianggap baru bila belum pernah tercatat, atau pertama kali
        tercatat di run ini juga (supaya --findings atas run yang sama tetap
        menandainya baru).
        """
        for f in found:
            rec = self.items.get(f.fp)
            f.is_new = rec is None or (bool(run_id) and rec.get("first_run") == run_id)
            if rec:
                f.first_seen = rec.get("first_seen", "")
                f.status = rec.get("status", "baru")
                f.extra["note"] = rec.get("note", "")

    def reported_cluster(self, f: Finding) -> dict | None:
        """Entri lain dengan akar masalah sama yang sudah dilaporkan."""
        for fp, rec in self.items.items():
            if fp != f.fp and rec.get("cluster") == f.cluster and rec.get("status") == "dilaporkan":
                return rec
        return None

    def record(self, found: list[Finding], run_id: str = "", now: str | None = None):
        now = now or datetime.now().isoformat(timespec="seconds")
        for f in found:
            rec = self.items.setdefault(f.fp, {
                "first_seen": now, "first_run": run_id, "status": "baru", "note": "", "runs": 0,
            })
            if rec.get("last_run") != run_id or not run_id:
                rec["runs"] = rec.get("runs", 0) + 1
            rec.update({"kind": f.kind, "title": f.title, "host": f.host, "cluster": f.cluster,
                        "last_seen": now, "last_run": run_id, "verdict": f.verdict})

    def mark(self, prefix: str, status: str, note: str = "") -> str:
        """Ubah status temuan lewat awalan ID. Return ID lengkapnya."""
        if status not in STATUSES:
            raise ValueError(f"status tidak dikenal: {status} (pilih: {', '.join(STATUSES)})")
        hits = [fp for fp in self.items if fp.startswith(prefix.strip().lower())]
        if not hits:
            raise KeyError(f"tidak ada temuan dengan ID berawalan '{prefix}'")
        if len(hits) > 1:
            raise KeyError(f"ID '{prefix}' ambigu: {', '.join(sorted(hits))}")
        self.items[hits[0]].update({
            "status": status, "note": note,
            "marked": datetime.now().isoformat(timespec="seconds"),
        })
        return hits[0]


# ── gerbang ──────────────────────────────────────────────────────

def _judge(f: Finding) -> tuple[str, str]:
    """Putusan dari kelas temuan dan buktinya (belum melihat riwayat)."""
    if f.kind in _HELD:
        return "ditahan", _HELD[f.kind]

    if f.evidence == "terbantah":
        return "ditahan", "validator membantah: " + ("; ".join(f.proof) or "tidak terbukti")
    if f.evidence == "terverifikasi" and f.kind in _UPGRADABLE:
        return "siap", "validator membuktikan: " + ("; ".join(f.proof) or "lihat bukti")
    if f.evidence == "sebagian":
        why = "kondisi teknis terbukti (" + ("; ".join(f.proof[:2]) or "lihat bukti") + ")"
        if f.extra.get("next"):
            why += ", berikutnya: " + f.extra["next"]
        return "butuh-bukti", why

    if f.kind == "secret":
        if f.extra.get("public"):
            return "ditahan", f.extra["public"]
        verdict, _, why = _SECRET_RULES.get(f.extra.get("label", ""), _SECRET_DEFAULT)
        return verdict, why
    if f.kind == "cors":
        if f.extra.get("credentials"):
            return "butuh-bukti", "origin dipantulkan dengan kredensial; buktikan respons ber-auth memuat data sensitif"
        return "ditahan", ("tanpa Access-Control-Allow-Credentials browser tidak mengirim cookie, "
                           "data ber-auth tidak terbaca")
    if f.kind == "nuclei":
        if _SEV_RANK.get(f.severity, 0) <= 1:
            return "ditahan", f"severity {f.severity} dari nuclei jarang diterima berdiri sendiri"
        return "butuh-bukti", "kecocokan template belum membuktikan eksploitasi; reproduksi manual"
    if f.kind in _NEEDS_PROOF:
        return "butuh-bukti", _NEEDS_PROOF[f.kind]
    return "butuh-bukti", "belum ada bukti dampak"


def triage(found: list[Finding], ledger: Ledger | None = None, run_id: str = "") -> list[Finding]:
    """Beri putusan tiap temuan. Urutan prioritas: riwayat (sudah dilaporkan /
    diabaikan), aturan kelas dan bukti, lalu varian akar masalah yang sama."""
    if ledger is not None:
        ledger.annotate(found, run_id)

    for f in found:
        f.verdict, why = _judge(f)
        f.reasons = [why]
        f.dup_of = ""
        f.related = 0

        if f.status == "dilaporkan":
            f.verdict, f.reasons = "duplikat", ["sudah kamu tandai dilaporkan"
                                                + (f": {f.extra['note']}" if f.extra.get("note") else "")]
        elif f.status == "diabaikan":
            f.verdict, f.reasons = "duplikat", ["kamu tandai diabaikan"
                                                + (f": {f.extra['note']}" if f.extra.get("note") else "")]
        elif ledger is not None and f.verdict != "ditahan":
            prior = ledger.reported_cluster(f)
            if prior:
                f.verdict = "duplikat"
                f.reasons = [f"akar masalah yang sama sudah dilaporkan di {prior.get('host', '?')}; "
                             "tambahkan host ini ke laporan itu"]

    order = {v: i for i, v in enumerate(VERDICTS)}

    # varian dalam run yang sama: satu akar masalah di banyak host = satu laporan
    groups: dict[str, list[Finding]] = {}
    for f in found:
        groups.setdefault(f.cluster, []).append(f)
    for members in groups.values():
        if len(members) < 2:
            continue
        # Wakil kelompok dipilih dari yang masih hidup (siap / butuh-bukti), yang
        # buktinya paling kuat lebih dulu. Anggota yang ditahan (mis. dibantah
        # validator) tidak pernah jadi wakil, supaya temuan nyata di host lain
        # tidak tersembunyi di balik temuan yang ternyata palsu.
        live = [m for m in members if m.verdict in ("siap", "butuh-bukti")]
        primary = sorted(live or members, key=lambda m: (
            order.get(m.verdict, 9), -_SEV_RANK.get(m.severity, 0), m.host, m.fp))[0]
        primary.related = len(members) - 1
        for m in live:
            if m is primary:
                continue
            m.verdict, m.dup_of = "duplikat", primary.fp
            m.reasons = [f"akar masalah sama dengan {primary.fp} di {primary.host}; "
                         "gabungkan dalam satu laporan"]

    found.sort(key=lambda f: (order.get(f.verdict, 9), -_SEV_RANK.get(f.severity, 0), f.host, f.fp))
    return found


# ── keluaran ─────────────────────────────────────────────────────

def counts(found: list[Finding]) -> dict[str, int]:
    c = {v: 0 for v in VERDICTS}
    for f in found:
        c[f.verdict] = c.get(f.verdict, 0) + 1
    c["baru"] = sum(1 for f in found if f.is_new)
    return c


def summary_line(found: list[Finding]) -> str:
    if not found:
        return "temuan: tidak ada"
    c = counts(found)
    return (f"temuan: {c['siap']} siap, {c['butuh-bukti']} butuh bukti, {c['ditahan']} ditahan, "
            f"{c['duplikat']} duplikat ({c['baru']} baru sejak run sebelumnya)")


_SECTION_TITLES = {
    "siap": "Siap ditulis (bukti validator cukup)",
    "butuh-bukti": "Butuh bukti dulu",
    "ditahan": "Ditahan (kemungkinan besar informative)",
    "duplikat": "Duplikat (sudah dilaporkan, diabaikan, atau varian)",
}


def render_md(found: list[Finding], target: str) -> str:
    lines = [f"# Temuan, {target}", "",
             f"*{datetime.now():%Y-%m-%d %H:%M}. Putusan dibuat aturan deterministik, bukan AI. "
             "Kebijakan tiap program berbeda: baca alasannya sebelum memutuskan.*", "",
             summary_line(found), ""]
    for verdict in VERDICTS:
        group = [f for f in found if f.verdict == verdict]
        if not group:
            continue
        lines += [f"## {_SECTION_TITLES[verdict]} ({len(group)})", ""]
        for f in group:
            tag = " (baru)" if f.is_new else ""
            lines.append(f"### `{f.fp}` {f.title}{tag}")
            lines.append("")
            lines.append(f"- host: `{f.host}`  |  severity: {f.severity}  |  bukti: {f.evidence}")
            if f.detail:
                lines.append(f"- detail: {f.detail}")
            for why in f.reasons:
                lines.append(f"- alasan: {why}")
            for p in f.proof:
                lines.append(f"- bukti: `{p}`")
            if f.related:
                lines.append(f"- pola yang sama muncul di {f.related} host/lokasi lain, laporkan sebagai satu")
            shown = f.locations[:5]
            for loc in shown:
                lines.append(f"- lokasi: `{loc}`")
            if len(f.locations) > len(shown):
                lines.append(f"- ... {len(f.locations) - len(shown)} lokasi lagi")
            lines.append(f"- sumber: `{f.source}`")
            lines.append("")
    if not found:
        lines.append("Tidak ada temuan di run ini.")
    return "\n".join(lines) + "\n"


def render_brief(found: list[Finding], limit: int = 30) -> str:
    """Ringkasan padat untuk laporan utama (ikut jadi konteks AI)."""
    lines = [summary_line(found)]
    for f in found[:limit]:
        lines.append(f"[{f.verdict}] {f.fp} {f.title} @ {f.host} ({f.severity}), {f.reasons[0]}")
    if len(found) > limit:
        lines.append(f"... {len(found) - limit} temuan lagi di report/findings.md")
    return "\n".join(lines)


def process(target: str, target_dir: str, output_dir: str, record: bool = True) -> list[Finding]:
    """Kumpulkan + triase satu run, tulis report/findings.{json,md}.

    `record=False` untuk melihat ulang tanpa mengubah riwayat (--findings).
    """
    run_id = os.path.abspath(target_dir)
    ledger = Ledger(target, output_dir)
    found = triage(collect(target, target_dir), ledger, run_id)
    if record:
        ledger.record(found, run_id)
        ledger.save()

    report_dir = os.path.join(target_dir, "report")
    os.makedirs(report_dir, exist_ok=True)
    with open(os.path.join(report_dir, "findings.json"), "w", encoding="utf-8") as f:
        json.dump({"target": target, "summary": counts(found),
                   "findings": [x.to_dict() for x in found]}, f, indent=1, ensure_ascii=False)
    with open(os.path.join(report_dir, "findings.md"), "w", encoding="utf-8") as f:
        f.write(render_md(found, target))
    return found
