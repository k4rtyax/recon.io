"""
Fase 7: Security Headers, Takeover, CORS & Vulnerability Scanning
"""

import os
from core.utils import info, warn, finding, sink_active, run as exec_cmd, write_lines, read_lines, tool_available, get_working_url
from config import REQUIRED_SECURITY_HEADERS, DEFAULT_USER_AGENT, TIMEOUTS, TOOLS


def _final_block(raw: str) -> list[str]:
    """Pisahkan output 'curl -sI -L' per-hop pada baris kosong, kembalikan baris
    header blok TERAKHIR. Header yang hanya muncul di hop redirect (mis. 301)
    tidak boleh dihitung ada untuk halaman final."""
    blocks: list[list[str]] = []
    current: list[str] = []
    for line in raw.splitlines():
        if line.strip() == "":
            if current:
                blocks.append(current)
                current = []
        else:
            current.append(line)
    if current:
        blocks.append(current)
    return blocks[-1] if blocks else []


def _has_cookie_flag(attrs: set[str], flag: str) -> bool:
    """True jika flag ada sebagai TOKEN atribut cookie (persis atau 'flag=...').
    Mencegah false-negative: nama/nilai cookie yang kebetulan memuat substring
    'secure'/'httponly'/'samesite' tidak lagi dianggap membawa flag tersebut."""
    return any(a == flag or a.startswith(flag + "=") for a in attrs)


def run(target: str, target_dir: str):
    out = os.path.join(target_dir, "security")
    url = get_working_url(target)
    t   = TIMEOUTS["security"]

    # ── ambil headers via curl ────────────────────────────────────
    code, stdout, _ = exec_cmd(
        [TOOLS["curl"], "-sI", "-L", "-A", DEFAULT_USER_AGENT, "--max-time", "15", url],
        timeout=t,
    )

    with open(os.path.join(out, "all_headers.txt"), "w", encoding="utf-8") as f:
        f.write(stdout)

    if code != 0 or not stdout.strip():
        warn(f"curl gagal mengambil headers (code={code}), security check dilewati")
        write_lines(os.path.join(out, "missing_headers.txt"), [])
        return

    # curl -L mencetak header SETIAP hop redirect; hanya respons final yang
    # berlaku untuk halaman target, jadi analisis dibatasi ke blok terakhir.
    final_lines = _final_block(stdout)

    header_names = {
        line.split(":")[0].strip().lower()
        for line in final_lines if ":" in line
    }

    # ambil value CSP untuk cek apakah frame-ancestors sudah menggantikan X-Frame-Options.
    # HANYA header yang menegakkan (enforcing); Content-Security-Policy-Report-Only
    # tidak menegakkan apa pun, jadi tidak boleh dianggap meng-cover X-Frame-Options.
    csp_value = ""
    for line in final_lines:
        if ":" not in line:
            continue
        if line.split(":", 1)[0].strip().lower() == "content-security-policy":
            csp_value = line.split(":", 1)[-1].strip().lower()

    def _is_missing(hdr: str) -> bool:
        if hdr.lower() in header_names:
            return False
        # X-Frame-Options dianggap terpenuhi jika CSP punya frame-ancestors (XFO sudah deprecated)
        if hdr.lower() == "x-frame-options" and "frame-ancestors" in csp_value:
            return False
        return True

    # ── missing security headers ──────────────────────────────────
    missing = [h for h in REQUIRED_SECURITY_HEADERS if _is_missing(h)]
    write_lines(os.path.join(out, "missing_headers.txt"), missing)
    info(f"missing security headers: {len(missing)}")

    analysis = []
    for hdr in REQUIRED_SECURITY_HEADERS:
        if hdr.lower() in header_names:
            status = "present"
        elif not _is_missing(hdr):
            status = "covered"   # tidak ada, tapi di-cover header lain (mis. CSP frame-ancestors)
        else:
            status = "MISSING"
        analysis.append(f"{status:<10} {hdr}")
    with open(os.path.join(out, "security_analysis.txt"), "w", encoding="utf-8") as f:
        f.write("\n".join(analysis))

    # ── insecure cookies ─────────────────────────────────────────
    # cookie dicek di SEMUA hop: cookie yang di-set pada redirect pun dihormati
    # browser, jadi jangan sampai terlewat.
    insecure = []
    for line in stdout.splitlines():
        if line.lower().startswith("set-cookie") and ":" in line:
            # pecah cookie jadi atribut (pisah ';') lalu uji TOKEN flag, bukan
            # substring seluruh baris, agar nama cookie seperti "secure_session"
            # tidak dikira membawa flag Secure. Segmen pertama (name=value)
            # dibuang: cookie bernama "secure=abc" bukan flag Secure.
            attrs = {a.strip().lower() for a in line.split(":", 1)[1].split(";")[1:]}
            flags_missing = []
            if not _has_cookie_flag(attrs, "httponly"):
                flags_missing.append("HttpOnly")
            if not _has_cookie_flag(attrs, "secure"):
                flags_missing.append("Secure")
            if not _has_cookie_flag(attrs, "samesite"):
                flags_missing.append("SameSite")
            if flags_missing:
                insecure.append(f"[missing: {', '.join(flags_missing)}] {line.strip()}")
    write_lines(os.path.join(out, "insecure_cookies.txt"), insecure)
    info(f"insecure cookies: {len(insecure)}")

    # ── nuclei (vuln scan) ────────────────────────────────────────
    alive_file = os.path.join(target_dir, "subdomain", "alive_subdomains.txt")
    if tool_available(TOOLS["nuclei"]):
        nuclei_out = os.path.join(out, "nuclei_results.txt")
        if os.path.exists(alive_file) and os.path.getsize(alive_file) > 0:
            info("menjalankan nuclei scan massal pada subdomain aktif...")
            nuclei_cmd = [
                TOOLS["nuclei"], "-list", alive_file,
                "-severity", "critical,high,medium",
                "-o", nuclei_out, "-silent",
            ]
        else:
            info("menjalankan nuclei scan pada target utama...")
            nuclei_cmd = [
                TOOLS["nuclei"], "-u", url,
                "-severity", "critical,high,medium",
                "-o", nuclei_out, "-silent",
            ]
        exec_cmd(nuclei_cmd, timeout=t)
        info("nuclei selesai")
    else:
        warn("nuclei tidak ditemukan, dilewati")

    # ── subdomain takeover ────────────────────────────────────────
    takeover_out = os.path.join(out, "takeover.txt")
    if tool_available(TOOLS["subzy"]) and os.path.exists(alive_file):
        info("menjalankan subzy takeover check...")
        exec_cmd(
            [TOOLS["subzy"], "run", "--targets", alive_file, "--output", takeover_out],
            timeout=t,
        )
        info("subzy selesai")
    elif tool_available(TOOLS["nuclei"]) and os.path.exists(alive_file):
        info("menjalankan nuclei takeover templates...")
        exec_cmd(
            [
                TOOLS["nuclei"], "-list", alive_file,
                "-t", "http/takeovers/",
                "-o", takeover_out, "-silent",
            ],
            timeout=t,
        )
        info("nuclei takeover selesai")
    else:
        warn("takeover check dilewati, subzy tidak ada atau alive_subdomains.txt belum ada")

    takeovers = read_lines(takeover_out)
    for line in takeovers[:20]:
        finding("takeover", "HIGH", line, quiet_cli=True)
    if len(takeovers) > 20 and sink_active():
        info(f"+{len(takeovers) - 20} kandidat takeover lainnya di {takeover_out}")

    # ── CORS misconfiguration ─────────────────────────────────────
    cors_out = os.path.join(out, "cors_results.txt")
    _check_cors(url, cors_out, t)


def _check_cors(url: str, out_file: str, timeout: int):
    """Test CORS dengan beberapa origin berbahaya dan refleksi null."""
    test_origins = [
        "https://evil.com",
        "https://attacker.com",
        "null",
    ]
    findings = []   # (severity, baris)

    for origin in test_origins:
        code, stdout, _ = exec_cmd(
            [
                TOOLS["curl"], "-sI", "-A", "Mozilla/5.0",
                "-H", f"Origin: {origin}",
                "--max-time", "10", url,
            ],
            timeout=timeout,
        )
        if code != 0:
            continue

        acao = ""
        acac = ""
        for line in stdout.splitlines():
            ll = line.lower()
            if ll.startswith("access-control-allow-origin"):
                acao = line.split(":", 1)[-1].strip()
            if ll.startswith("access-control-allow-credentials"):
                acac = line.split(":", 1)[-1].strip()

        if not acao:
            continue

        # Hanya origin reflection yang benar-benar misconfiguration.
        # ACAO: * (tanpa kondisi) by-design untuk API/CDN publik, bukan bug.
        # ACAO: * + credentials ditolak browser, jadi tidak exploitable.
        # Karena origin uji termasuk "null", refleksi null juga tertangkap di sini.
        if acao == origin:
            severity = "CRITICAL" if acac.lower() == "true" else "MEDIUM"
            findings.append((
                severity,
                f"[{severity}] Origin reflection: {origin} → ACAO: {acao} | ACAC: {acac or 'not set'}",
            ))

    if findings:
        write_lines(out_file, [line for _, line in findings])
        info(f"CORS issues ditemukan: {len(findings)}")
        for severity, line in findings:
            finding("cors", severity, line.split("] ", 1)[1], cli=line)
    else:
        write_lines(out_file, ["no cors issues found"])
        info("CORS: tidak ada misconfiguration terdeteksi")
