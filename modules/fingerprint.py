"""
Fase 4: Fingerprinting
httpx dengan -tech-detect untuk tech stack, wafw00f untuk WAF detection,
plus favicon hash (mmh3) untuk korelasi infrastruktur lewat Shodan/FOFA/ZoomEye.
"""

import os
import re
import ssl
import json
import base64
import urllib.request
from urllib.parse import urljoin
from core import guard
from core.utils import info, warn, get_working_url
from config import DEFAULT_USER_AGENT, TIMEOUTS, TOOLS


def run(target: str, target_dir: str):
    g = guard.current()
    out = os.path.join(target_dir, "fingerprint")
    url = get_working_url(target)
    t = TIMEOUTS["fingerprint"]

    # ── httpx (technology detect) ─────────────────────────────────
    if guard.usable("httpx"):
        httpx_json = os.path.join(out, "httpx_tech.json")
        g.run_tool(
            "httpx",
            [
                TOOLS["httpx"], "-u", target,
                "-silent", "-tech-detect", "-json",
                "-o", httpx_json
            ],
            hosts=[target], timeout=t,
        )
        tech_file = os.path.join(out, "tech_stack.txt")
        _parse_httpx_tech(httpx_json, tech_file)
        info("httpx tech-detect selesai")
    elif guard.missing("httpx"):
        warn("httpx tidak ditemukan, tech-detect dilewati")

    # ── wafw00f ──────────────────────────────────────────────────
    if guard.usable("wafw00f"):
        waf_out = os.path.join(out, "waf.txt")
        code, stdout, _ = g.run_tool("wafw00f", [TOOLS["wafw00f"], url], hosts=[url], timeout=t)
        with open(waf_out, "w", encoding="utf-8") as f:
            f.write(stdout)
        info("wafw00f selesai")
    elif guard.missing("wafw00f"):
        warn("wafw00f tidak ditemukan, dilewati")

    # ── headers via curl ─────────────────────────────────────────
    hdr_out = os.path.join(out, "headers.txt")
    # redirect diikuti per hop dan dicek scope (pengganti curl -L)
    code, stdout = g.curl_head(url, max_time=15, timeout=t, note="headers")
    with open(hdr_out, "w", encoding="utf-8") as f:
        f.write(stdout)
    info("headers grab selesai")

    # ── favicon hash ─────────────────────────────────────────────
    _favicon_hash(url, out)


def _ssl_ctx():
    try:
        import certifi
        return ssl.create_default_context(cafile=certifi.where())
    except Exception:
        return ssl.create_default_context()


def _fetch(url: str, timeout: int = 15) -> bytes | None:
    req = urllib.request.Request(url, headers={"User-Agent": DEFAULT_USER_AGENT})
    try:
        # favicon di host luar scope (CDN) ditolak guard dan dilewati
        with guard.current().urlopen("http", req, timeout=timeout, context=_ssl_ctx()) as resp:
            return resp.read()
    except Exception:
        return None


def _favicon_url(base_url: str) -> str | None:
    """Coba /favicon.ico, kalau gagal ambil dari <link rel=icon> di homepage."""
    direct = urljoin(base_url + "/", "favicon.ico")
    if _fetch(direct):
        return direct

    html = _fetch(base_url)
    if not html:
        return None
    try:
        text = html.decode("utf-8", errors="ignore")
    except Exception:
        return None

    for tag in re.findall(r"<link\b[^>]*>", text, re.I):
        if not re.search(r"rel\s*=\s*[\"'][^\"']*icon", tag, re.I):
            continue
        href = re.search(r"href\s*=\s*[\"']([^\"']+)[\"']", tag, re.I)
        if href:
            return urljoin(base_url + "/", href.group(1))
    return None


def _favicon_hash(base_url: str, out: str):
    try:
        import mmh3
    except ImportError:
        warn("mmh3 tidak terpasang, favicon hash dilewati (pip install mmh3)")
        return

    ico_url = _favicon_url(base_url)
    if not ico_url:
        warn("favicon tidak ditemukan, hash dilewati")
        return

    data = _fetch(ico_url)
    if not data:
        warn("favicon gagal diunduh, hash dilewati")
        return

    fhash = mmh3.hash(base64.encodebytes(data))
    with open(os.path.join(out, "favicon_hash.txt"), "w", encoding="utf-8") as f:
        f.write(f"favicon : {ico_url}\n")
        f.write(f"mmh3    : {fhash}\n\n")
        f.write("query untuk cari host lain dengan favicon sama:\n")
        f.write(f"  shodan : http.favicon.hash:{fhash}\n")
        f.write(f"  fofa   : icon_hash=\"{fhash}\"\n")
        f.write(f"  zoomeye: iconhash:\"{fhash}\"\n")
    info(f"favicon hash: {fhash}")


def _parse_httpx_tech(json_file: str, tech_file: str):
    if not os.path.exists(json_file):
        return
    techs = set()
    with open(json_file, encoding="utf-8", errors="replace") as f:
        for line in f:
            if not line.strip():
                continue
            # try/except per baris (lihat subdomain.py:237-244): satu baris JSON
            # rusak tidak boleh menggugurkan baris valid sesudahnya
            try:
                data = json.loads(line)
            except Exception as e:
                warn(f"gagal parse baris teknologi httpx: {e}")
                continue
            # httpx returns a list of tech in 'tech' key
            for t in (data.get("technologies") or data.get("tech") or []):
                techs.add(t)

    with open(tech_file, "w", encoding="utf-8") as f:
        for t in sorted(techs):
            f.write(t + "\n")
