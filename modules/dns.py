"""
Fase 2: DNS Records
Menggunakan whois dan dig.
"""

import os
from core import guard
from core.utils import info, warn, tool_available, read_lines, write_lines
from core.scope import _norm
from config import TIMEOUTS, TOOLS

# ── deteksi keberhasilan AXFR ────────────────────────────────────
# Tipe record DNS penanda output zona (AXFR sukses selalu memuat SOA).
_AXFR_RECORD_TYPES = {
    "SOA", "NS", "A", "AAAA", "MX", "TXT", "CNAME", "PTR", "SRV", "CAA",
    "DNSKEY", "DS", "NAPTR", "SPF",
}


def _axfr_has_records(stdout: str) -> bool:
    """True hanya bila output dig benar-benar berisi record zona.

    Error dig apa pun (Transfer failed, communications error, connection timed
    out, REFUSED) dianggap gagal. Yang dihitung hanya baris record (token class
    `IN` + tipe record); komentar `;` diabaikan.
    """
    if not stdout:
        return False
    for line in stdout.splitlines():
        s = line.strip()
        if not s or s.startswith(";"):
            continue
        toks = s.split()
        for i in range(len(toks) - 1):
            if toks[i] == "IN" and toks[i + 1].upper() in _AXFR_RECORD_TYPES:
                return True
    return False


def run(target: str, target_dir: str):
    g = guard.current()
    out = os.path.join(target_dir, "dns")
    t = TIMEOUTS["dns"]

    if not tool_available(TOOLS["dig"]):
        warn("dig tidak ditemukan, fase DNS dilewati")
        return

    # ── whois ────────────────────────────────────────────────────
    if tool_available(TOOLS["whois"]):
        code, stdout, _ = g.run_tool("whois", [TOOLS["whois"], target], hosts=[target], timeout=t)
        if stdout:
            with open(os.path.join(out, "whois.txt"), "w", encoding="utf-8") as f:
                f.write(stdout)
        info("whois selesai")
    else:
        warn("whois tidak ditemukan, dilewati")

    # ── dig records / dnsx ────────────────────────────────────────
    records_file = os.path.join(out, "dns_records.txt")
    alive_subdomains_file = os.path.join(target_dir, "subdomain", "alive_subdomains.txt")
    
    clean_hosts = []
    if os.path.exists(alive_subdomains_file):
        for line in read_lines(alive_subdomains_file):
            # _norm buang skema + path + port (mis. host:8443) agar dnsx bisa resolve
            host = _norm(line)
            if host:
                clean_hosts.append(host)
    # file alive bisa berasal dari run lama tanpa scope: saring ulang
    clean_hosts = g.filter(clean_hosts, action="filter:dns")

    if clean_hosts and tool_available(TOOLS["dnsx"]):
        info("menjalankan dnsx untuk resolusi DNS massal subdomain...")
        temp_dns_file = os.path.join(out, "temp_dns_targets.txt")
        write_lines(temp_dns_file, clean_hosts)
        
        g.run_tool(
            "dnsx",
            [
                TOOLS["dnsx"], "-l", temp_dns_file,
                "-recon", "-resp", "-nc", "-silent",
                "-o", records_file
            ],
            list_file=temp_dns_file, timeout=t,
        )
        
        if os.path.exists(temp_dns_file):
            os.remove(temp_dns_file)
        info("dnsx records selesai")
    else:
        record_types = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA"]
        all_records = []

        for rtype in record_types:
            code, stdout, _ = g.run_tool("dig", [TOOLS["dig"], "+short", target, rtype],
                                         hosts=[target], timeout=t)
            if stdout.strip():
                all_records.append(f"--- {rtype} ---")
                all_records.append(stdout.strip())

        with open(records_file, "w", encoding="utf-8") as f:
            f.write("\n".join(all_records))

        info("dig records selesai")

    # ── zone transfer attempt ─────────────────────────────────────
    # ambil nameserver dulu
    _, ns_out, _ = g.run_tool("dig", [TOOLS["dig"], "+short", target, "NS"], hosts=[target], timeout=t)
    ns_list = [ns.strip().rstrip(".") for ns in ns_out.splitlines() if ns.strip()]

    axfr_file = os.path.join(out, "zone_transfer.txt")
    axfr_results = []
    for ns in ns_list:
        # subjeknya zona target; nameserver-nya lazim milik pihak ketiga
        code, stdout, _ = g.run_tool("dig-axfr", [TOOLS["dig"], f"@{ns}", target, "AXFR"],
                                     hosts=[target], timeout=t, note=f"ns={ns}")
        if _axfr_has_records(stdout):
            axfr_results.append(f"=== AXFR via {ns} ===\n{stdout}")
    if axfr_results:
        with open(axfr_file, "w", encoding="utf-8") as f:
            f.write("\n".join(axfr_results) + "\n")

    info("zone transfer check selesai")
