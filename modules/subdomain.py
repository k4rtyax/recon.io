"""
Fase 1: Subdomain Enumeration
Subfinder (pasif) → AlterX (permutasi) → dnsx (resolusi) → httpx (alive probe).
Wildcard DNS dan HTTP catch-all dideteksi dan dipisah secara otomatis.
"""

import os
import re
import json
import socket
import random
import string
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from core import guard
from core.utils import info, warn, read_lines, write_lines
from config import TIMEOUTS, TOOLS


def _amass_major_version(target: str) -> int | None:
    """Deteksi major version amass dari `amass -version`. None bila gagal dibaca."""
    _, out, errout = guard.current().run_tool(
        "amass", [TOOLS["amass"], "-version"], hosts=[target], timeout=10, note="cek versi")
    m = re.search(r"v?(\d+)\.\d+", f"{out}\n{errout}")
    return int(m.group(1)) if m else None


def _parse_tlsx(json_file: str, target: str) -> list[str]:
    """Ambil SAN/CN dari output tlsx, sisakan yang masih di bawah target."""
    if not os.path.exists(json_file):
        return []
    suffix = "." + target
    hosts: set[str] = set()
    with open(json_file, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                data = json.loads(line)
            except Exception:
                continue
            if not isinstance(data, dict):
                # baris JSON valid tapi bukan objek (angka/str/array) → lewati
                continue
            names = list(data.get("subject_an") or [])
            cn = data.get("subject_cn")
            if cn:
                names.append(cn)
            for n in names:
                n = n.strip().lower().rstrip(".")
                if n.startswith("*."):
                    n = n[2:]
                if n == target or n.endswith(suffix):
                    hosts.add(n)
    return sorted(hosts)


def _wildcard_ips(target: str) -> set[str]:
    """Probe subdomain acak untuk mendeteksi wildcard DNS. Return set IP, kosong jika tidak ada."""
    probe = "wc-" + "".join(random.choices(string.ascii_lowercase + string.digits, k=10)) + "." + target
    try:
        return guard.current().resolve(probe)
    except guard.GuardDenied:
        return set()  # probe di luar scope: tidak diresolusi, tercatat di audit
    except socket.gaierror:
        return set()  # NXDOMAIN, tidak ada wildcard, normal
    except OSError as e:
        warn(f"wildcard DNS check gagal ({e}), filter wildcard dilewati, hasil mungkin mengandung false positive")
        return set()


def _filter_dns_wildcards(hosts: list[str], wc_ips: set[str]) -> tuple[list[str], int]:
    """Hapus host yang hanya resolve ke wildcard IP. Pakai thread pool untuk kecepatan."""
    if not wc_ips:
        return hosts, 0

    def _is_wildcard(host: str) -> bool:
        try:
            ips = guard.current().resolve(host)
            return bool(ips) and ips.issubset(wc_ips)
        except OSError:
            # NXDOMAIN atau timeout → bukan wildcard yang confirm, tetap simpan
            return False

    kept, dropped = [], 0
    with ThreadPoolExecutor(max_workers=20) as pool:
        futures = {pool.submit(_is_wildcard, h): h for h in hosts}
        for fut in as_completed(futures):
            host = futures[fut]
            try:
                if fut.result():
                    dropped += 1
                else:
                    kept.append(host)
            except Exception:
                kept.append(host)
    return kept, dropped


def run(target: str, target_dir: str):
    # host disaring guard (scope) SEBELUM ada kontak jaringan aktif
    # (tlsx, dnsx, resolusi wildcard, probe httpx).
    g = guard.current()
    out = os.path.join(target_dir, "subdomain")
    all_file   = os.path.join(out, "all_subdomains.txt")
    alive_file = os.path.join(out, "alive_subdomains.txt")
    t = TIMEOUTS["subdomain"]

    # ── 1a. subfinder (Pencarian Pasif) ──────────────────────────
    sf_out = os.path.join(out, "subfinder.txt")
    if guard.usable("subfinder"):
        g.run_tool("subfinder", [TOOLS["subfinder"], "-d", target, "-silent", "-o", sf_out],
                   hosts=[target], timeout=t)
        info("subfinder selesai")
    elif guard.missing("subfinder"):
        warn("subfinder tidak ditemukan, subdomain enumeration dilewati")
        return

    # ── 1b. amass (Pasif) ────────────────────────────────────────
    amass_out = os.path.join(out, "amass.txt")
    if guard.usable("amass"):
        major = _amass_major_version(target)
        if major is not None and major >= 5:
            warn(f"amass v{major} memakai arsitektur engine (bukan one-shot), dilewati, passive enum dicover subfinder")
        else:
            g.run_tool(
                "amass", [TOOLS["amass"], "enum", "-passive", "-d", target, "-o", amass_out],
                hosts=[target], timeout=min(t, 180),
            )
            info("amass selesai")
    elif guard.missing("amass"):
        warn("amass tidak ditemukan, passive enum tambahan dilewati")

    # ── 1c. OSINT pasif (crt.sh + API provider) ──────────────────
    osint_out = os.path.join(out, "osint_passive.txt")
    try:
        from core import apikeys
        if g.allow("osint", target, action="http", note="crt.sh + API provider"):
            hosts = apikeys.passive_subdomains(target)
            if hosts:
                write_lines(osint_out, hosts)
    except Exception as exc:
        warn(f"OSINT pasif dilewati: {exc}")

    # ── 1d. github-subdomains (source-code mining) ───────────────
    gh_out   = os.path.join(out, "github_subdomains.txt")
    gh_token = os.environ.get("GITHUB_TOKEN", "")
    if guard.missing("github-subdomains"):
        warn("github-subdomains tidak ditemukan, source-code mining dilewati")
    elif not g.selected("github-subdomains"):
        pass
    elif not gh_token:
        warn("GITHUB_TOKEN belum diset, github-subdomains dilewati")
    else:
        g.run_tool(
            "github-subdomains",
            [TOOLS["github-subdomains"], "-d", target, "-t", gh_token, "-o", gh_out],
            hosts=[target], timeout=min(t, 180), secrets=(gh_token,),
        )
        info("github-subdomains selesai")

    # ── 1e. tlsx (SAN dari sertifikat TLS) ───────────────────────
    passive_file = os.path.join(out, "passive_all.txt")
    passive = []
    for src in [sf_out, amass_out, osint_out, gh_out]:
        if os.path.exists(src):
            passive += read_lines(src)
    passive = sorted(set(passive))
    # tlsx melakukan TLS handshake ke tiap host, jadi host di luar scope
    # dibuang di sini, sebelum tlsx jalan.
    passive = g.filter(passive, action="filter:passive")
    write_lines(passive_file, passive)

    tlsx_out = os.path.join(out, "tlsx_san.txt")
    if guard.missing("tlsx"):
        warn("tlsx tidak ditemukan, SAN scraping dilewati")
    elif passive and g.selected("tlsx"):
        tlsx_json = os.path.join(out, "tlsx.json")
        g.run_tool(
            "tlsx",
            [TOOLS["tlsx"], "-l", passive_file, "-san", "-cn",
             "-silent", "-json", "-o", tlsx_json],
            list_file=passive_file, timeout=min(t, 180),
        )
        san_hosts = _parse_tlsx(tlsx_json, target)
        if san_hosts:
            write_lines(tlsx_out, san_hosts)
        info(f"tlsx selesai, SAN in-scope: {len(san_hosts)}")

    # ── 2. alterx & dnsx (Permutasi & Resolusi DNS) ──────────────
    alterx_available = guard.usable("alterx")
    dnsx_available   = guard.usable("dnsx")
    resolved_file = os.path.join(out, "resolved_permutations.txt")

    if alterx_available and dnsx_available:
        info("menjalankan AlterX untuk tebakan permutasi subdomain...")
        alt_out = os.path.join(out, "alterx_permutations.txt")
        # seed & hasil permutasi disaring scope sebelum dnsx me-resolve
        alt_in = g.scoped_file(sf_out)
        g.run_tool("alterx", [TOOLS["alterx"], "-l", alt_in, "-silent", "-o", alt_out], timeout=t)
        info("AlterX selesai")

        if os.path.exists(alt_out):
            info("menjalankan dnsx untuk resolusi DNS aktif...")
            dnsx_in = g.scoped_file(alt_out)
            g.run_tool(
                "dnsx",
                [TOOLS["dnsx"], "-l", dnsx_in, "-wd", target, "-wt", "5", "-silent", "-o", resolved_file],
                list_file=dnsx_in, timeout=t,
            )
            info("dnsx selesai")
    else:
        if guard.missing("alterx"):
            warn("alterx tidak ditemukan, melewati tahap permutasi")
        if guard.missing("dnsx"):
            warn("dnsx tidak ditemukan, melewati tahap resolusi DNS aktif")

    # ── 3. Penggabungan & Deduplikasi ──────────────────────────────
    subdomains = []
    for src in [sf_out, amass_out, osint_out, gh_out, tlsx_out, resolved_file]:
        if os.path.exists(src):
            subdomains += read_lines(src)
    # normalisasi lewat core.scope._norm (buang skema/port/path) supaya
    # host seperti 'api.example.com:8443' tetap bisa diresolusi dnsx/httpx.
    from core.scope import _norm
    subdomains = sorted({h for h in (_norm(s) for s in subdomains) if h})

    # ── 3a. Buang host di luar scope SEBELUM ada kontak jaringan ──
    before = len(subdomains)
    subdomains = g.filter(subdomains, action="filter:subdomain")
    dropped = before - len(subdomains)
    if dropped:
        info(f"scope filter: {dropped} subdomain di luar scope dibuang, {len(subdomains)} tersisa")

    # ── 3b. Filter wildcard DNS ────────────────────────────────────
    wc_ips = _wildcard_ips(target)
    if wc_ips:
        warn(f"wildcard DNS terdeteksi: {target} → {', '.join(sorted(wc_ips))}")
        write_lines(
            os.path.join(out, "wildcard_dns.txt"),
            [f"# Wildcard IPs untuk {target}"] + sorted(wc_ips),
        )
        subdomains, dropped = _filter_dns_wildcards(subdomains, wc_ips)
        subdomains = sorted(subdomains)
        if dropped:
            info(f"dibuang {dropped} subdomain yang hanya resolve ke wildcard IP")

    write_lines(all_file, subdomains)
    info(f"total subdomain (pasif + permutasi): {len(subdomains)}")

    # ── 4. httpx (Cek Keaktifan Web) ───────────────────────────────
    if guard.usable("httpx") and os.path.exists(all_file):
        httpx_json = os.path.join(out, "httpx_alive.json")
        alive_info = os.path.join(out, "alive_subdomains_info.txt")
        g.run_tool(
            "httpx",
            [
                TOOLS["httpx"], "-l", all_file,
                "-silent", "-title", "-status-code", "-tech-detect",
                "-json", "-o", httpx_json,
            ],
            list_file=all_file, timeout=t,
        )

        entries = []
        if os.path.exists(httpx_json):
            with open(httpx_json, encoding="utf-8", errors="replace") as f:
                for line in f:
                    if not line.strip():
                        continue
                    try:
                        obj = json.loads(line)
                    except Exception as e:
                        warn(f"gagal parse baris httpx JSON: {e}")
                        continue
                    # hanya terima objek; baris non-objek (angka/str/array)
                    # membuat .get(...) di bawah crash.
                    if isinstance(obj, dict):
                        entries.append(obj)

        # ── 4a. Deteksi HTTP catch-all vhost ──────────────────────
        if entries:
            fp_counter = Counter(
                (e.get("status_code", 0), e.get("content_length", -1), e.get("title", ""))
                for e in entries
            )
            total = len(entries)
            # fingerprint yang mendominasi >40% hasil dengan lebih dari 3 entri = catch-all
            catchall_fps = {
                fp for fp, cnt in fp_counter.items()
                if cnt > 3 and cnt / total > 0.4
            }

            if catchall_fps:
                dominated = sum(fp_counter[fp] for fp in catchall_fps)
                warn(f"HTTP catch-all terdeteksi: {dominated}/{total} host punya respons identik")
                real_entries, catchall_urls, seen_fps = [], [], set()
                for e in entries:
                    fp = (e.get("status_code", 0), e.get("content_length", -1), e.get("title", ""))
                    if fp in catchall_fps:
                        catchall_urls.append(e.get("url", ""))
                        if fp not in seen_fps:
                            seen_fps.add(fp)
                            real_entries.append(e)  # satu representatif per fingerprint
                    else:
                        real_entries.append(e)
                write_lines(
                    os.path.join(out, "catchall_subdomains.txt"),
                    [u for u in catchall_urls if u],
                )
                info(f"disimpan {len(catchall_urls)} catch-all ke catchall_subdomains.txt")
                entries = real_entries

        # Ekstrak domain bersih dan info
        clean_domains, info_lines = [], []
        for data in entries:
            url = data.get("url", "")
            if url:
                clean_domains.append(url)
                status = data.get("status_code", 0)
                title = data.get("title", "")
                tech_list = data.get("technologies") or data.get("tech") or []
                if not isinstance(tech_list, list):
                    tech_list = [tech_list]
                # paksa tiap item ke str agar ",".join tidak TypeError
                tech = ",".join(str(x) for x in tech_list)
                info_lines.append(f"{url} [{status}] [{title}] [{tech}]")

        write_lines(alive_file, clean_domains)
        write_lines(alive_info, info_lines)
        info(f"httpx probe selesai, alive: {len(clean_domains)}")
    elif guard.missing("httpx"):
        warn("httpx tidak ditemukan, alive check dilewati")
