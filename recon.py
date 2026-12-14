#!/usr/bin/env python3
"""
recon.io, universal web recon framework
-----------------------------------------
Penggunaan:
  python recon.py -d example.com
  python recon.py -s api.example.com
  python recon.py -f targets.txt
  python recon.py -d example.com --fase subdomain,dns,ports
  python recon.py -d example.com -o ~/hasil
"""

import sys
import shutil

if sys.version_info < (3, 10):
    sys.stderr.write("Error: Python 3.10+ is required to run recon.io due to union type hinting.\n")
    sys.exit(1)

import os
import argparse

# ── memastikan root project ada di path ────────────────────────────
sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))

from config import FASE_LIST, DEFAULT_OUTPUT_DIR
from core.utils import banner, section, info, warn, err, console
from core.runner import run_target, _resolve_target_dir


def parse_args():
    parser = argparse.ArgumentParser(
        prog="recon.py",
        description="recon.io, universal web recon framework",
        formatter_class=argparse.RawTextHelpFormatter,
        epilog=_help_epilog(),
    )

    # ── target ───────────────────────────────────────────────────
    group = parser.add_mutually_exclusive_group(required=False)
    group.add_argument(
        "-d", "--domain",
        metavar="DOMAIN",
        help="target root domain (contoh: example.com), menjalankan semua fase",
    )
    group.add_argument(
        "-s", "--subdomain",
        metavar="SUBDOMAIN",
        help="target spesifik subdomain (contoh: api.example.com), otomatis melewati fase pencarian subdomain",
    )
    group.add_argument(
        "-f", "--file",
        metavar="FILE",
        help="file teks berisi daftar target, satu per baris",
    )

    # ── opsional ─────────────────────────────────────────────────
    parser.add_argument(
        "-o", "--output",
        metavar="DIR",
        default=DEFAULT_OUTPUT_DIR,
        help="folder output (default: ./results)",
    )
    fase_group = parser.add_mutually_exclusive_group()
    fase_group.add_argument(
        "--fase",
        metavar="FASE",
        default="",
        help=(
            "pilih fase yang dijalankan, pisahkan dengan koma\n"
            f"tersedia: {', '.join(FASE_LIST)}\n"
            "contoh: --fase subdomain,dns,ports"
        ),
    )
    fase_group.add_argument(
        "-A",
        action="store_true",
        help="jalankan fase pemetaan jaringan dasar saja (subdomain, dns, ports)",
    )
    parser.add_argument(
        "--list-fase",
        action="store_true",
        help="tampilkan daftar fase yang tersedia lalu keluar",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="cek status semua tools yang dibutuhkan lalu keluar",
    )
    parser.add_argument(
        "--recon-subs",
        action="store_true",
        dest="recon_subs",
        help=(
            "enumerasi subdomain dulu di root domain, lalu jalankan recon\n"
            "pada tiap subdomain aktif yang ditemukan\n"
            "gunakan --fase untuk pilih fase yang dijalankan per subdomain\n"
            "contoh: -d example.com --recon-subs --fase urls,js,security"
        ),
    )
    parser.add_argument(
        "--scope",
        metavar="FILE",
        help=(
            "file scope (.txt / .csv HackerOne) untuk membatasi target.\n"
            "target out-of-scope dilewati; pada --recon-subs, subdomain hasil\n"
            "enumerasi difilter ke yang in-scope saja"
        ),
    )
    parser.add_argument(
        "--policy",
        choices=["passive", "active", "intrusive"],
        default=None,
        help=(
            "batas kelas tool yang boleh jalan (default: intrusive, atau RECON_POLICY).\n"
            "passive   : hanya sumber pihak ketiga, tidak ada paket ke target\n"
            "active    : + request wajar ke target (httpx, curl, katana, tlsx)\n"
            "intrusive : + scan & brute force (nmap, naabu, ffuf, arjun, nuclei)"
        ),
    )
    parser.add_argument(
        "--deny-tools",
        metavar="TOOL",
        dest="deny_tools",
        default=None,
        help=(
            "tool yang dilarang jalan, pisahkan dengan koma (atau RECON_DENY_TOOLS).\n"
            "contoh: --deny-tools nmap,naabu,ffuf  (program melarang port scan / brute force)"
        ),
    )
    parser.add_argument(
        "--tools",
        metavar="TOOL",
        dest="tools",
        default=None,
        help=(
            "hanya jalankan tool ini, pisahkan dengan koma; tool lain dilewati.\n"
            "tanpa --fase, fase diturunkan dari tool-nya.\n"
            "contoh: --tools subfinder,httpx  (subdomain + cek host hidup saja)"
        ),
    )
    parser.add_argument(
        "--validate",
        action="store_true",
        help=(
            "setelah recon, validasi kandidat temuan dengan cek deterministik\n"
            "(CORS origin acak, CNAME takeover, isi bucket, soft-404, masa berlaku JWT,\n"
            "pantulan parameter). hanya GET/HEAD/DNS ke host in-scope, tanpa AI.\n"
            "dengan --findings: validasi run terakhir tanpa recon ulang"
        ),
    )
    parser.add_argument(
        "--findings",
        action="store_true",
        help=(
            "tampilkan triase temuan run terakhir target (-d/-s) tanpa recon ulang:\n"
            "mana yang siap, butuh bukti, ditahan (kemungkinan informative), duplikat"
        ),
    )
    parser.add_argument(
        "--mark",
        metavar="ID=STATUS",
        action="append",
        help=(
            "tandai temuan lewat ID-nya (lihat --findings), bisa diulang.\n"
            "status: dilaporkan, diabaikan, baru. catatan opsional setelah ':'\n"
            "contoh: -d example.com --mark 3fa9c1=dilaporkan:H1-123456"
        ),
    )
    parser.add_argument(
        "--resume",
        action="store_true",
        help=(
            "lanjutkan run terakhir target: fase yang sudah selesai dilewati.\n"
            "hasil ditulis ke folder run yang sama, bukan folder baru"
        ),
    )
    parser.add_argument(
        "--diff",
        action="store_true",
        help=(
            "bandingkan hasil dengan run sebelumnya dan tampilkan yang baru muncul.\n"
            "baseline diperbarui otomatis setelah dibandingkan"
        ),
    )
    parser.add_argument(
        "--notify",
        action="store_true",
        help=(
            "kirim ringkasan hasil ke Discord/Slack/Telegram.\n"
            "atur lewat RECON_NOTIFY_* di .env"
        ),
    )
    parser.add_argument(
        "--menu",
        action="store_true",
        help=(
            "mode menu keyboard: pilih target in-scope dan fase lewat menu.\n"
            "dijalankan tanpa target, butuh --scope dan terminal interaktif"
        ),
    )
    parser.add_argument(
        "--tui",
        action="store_true",
        help=(
            "mode layar penuh: percakapan dan log recon dalam satu panel.\n"
            "otomatis aktif kalau recon.py dijalankan tanpa argumen.\n"
            "dengan -d/-s: langsung recon target itu dalam tampilan dashboard\n"
            "(bisa digabung --fase, -A, --resume, --scope)"
        ),
    )
    parser.add_argument(
        "--chat",
        action="store_true",
        help=(
            "mode asisten AI interaktif.\n"
            "dijalankan tanpa target, butuh terminal interaktif dan provider AI aktif"
        ),
    )
    parser.add_argument(
        "--setup-ai",
        action="store_true",
        dest="setup_ai",
        help="wizard setup / ganti provider AI (Gemini, Groq, OpenRouter, Ollama)",
    )
    parser.add_argument(
        "--verify",
        action="store_true",
        help=(
            "setelah recon, verifikasi PoC bertarget dengan nuclei.\n"
            "AI mengusulkan template; tiap eksekusi dikonfirmasi manual\n"
            "dan di-recheck ke scope. non-destruktif, butuh terminal interaktif.\n"
            "pada --recon-subs, ditanyakan per subdomain in-scope"
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version="recon.io 2.0",
    )

    args = parser.parse_args()
    if args.recon_subs and not args.domain:
        parser.error("--recon-subs hanya bisa digunakan dengan -d/--domain")
    if sum([args.menu, args.chat, args.tui]) > 1:
        parser.error("--menu, --chat, dan --tui tidak bisa digabung")
    if (args.menu or args.chat) and (args.domain or args.subdomain or args.file):
        parser.error("--menu dan --chat dijalankan tanpa target (-d/-s/-f)")
    if args.tui:
        if args.file:
            parser.error("--tui hanya menerima satu target (-d/-s), bukan -f")
        unsupported = [flag for flag, on in (
            ("--recon-subs", args.recon_subs), ("--verify", args.verify),
            ("--validate", args.validate),
            ("--diff", args.diff), ("--notify", args.notify),
        ) if on]
        if unsupported:
            parser.error(f"{', '.join(unsupported)} belum didukung di --tui")
    if args.menu and not args.scope:
        parser.error("--menu butuh --scope")
    if (args.findings or args.mark) and not (args.domain or args.subdomain):
        parser.error("--findings dan --mark butuh satu target (-d/-s)")
    if (args.findings or args.mark) and args.tui:
        parser.error("--findings dan --mark tidak bisa digabung dengan --tui")

    from core import guard
    deny = None
    if args.deny_tools is not None:
        deny = [t.strip().lower() for t in args.deny_tools.split(",") if t.strip()]
        unknown = guard.unknown_tools(deny)
        if unknown:
            parser.error(f"--deny-tools: tool tidak dikenal: {', '.join(unknown)}\n"
                         f"tersedia: {', '.join(sorted(guard.TOOL_POLICY))}")
    args.only_tools = None
    if args.tools is not None:
        known, unknown = guard.parse_tools(args.tools)
        if unknown or not known:
            from config import TOOL_FASES
            parser.error(f"--tools: tool tidak dikenal: {', '.join(unknown) or '-'}\n"
                         f"tersedia: {', '.join(TOOL_FASES)}")
        args.only_tools = known
    # di TUI pilihan tool hanya berlaku untuk run autorun, bukan run chat sesudahnya
    guard.set_defaults(args.policy, deny, None if args.tui else args.only_tools)
    return args, parser


def _help_epilog() -> str:
    return f"""
contoh penggunaan:
  python recon.py                      (tanpa argumen: mode TUI)
  python recon.py -d opera.com
  python recon.py -s api.opera.com
  python recon.py -f targets.txt -o ~/hasil
  python recon.py -d example.com -A
  python recon.py -d example.com --fase subdomain,dns,ports
  python recon.py -d example.com --recon-subs
  python recon.py -d example.com --recon-subs --fase urls,js,security
  python recon.py -d example.com --fase api,buckets
  python recon.py -d example.com --resume
  python recon.py -d example.com --diff --notify
  python recon.py -d example.com --scope scope.txt --policy active
  python recon.py -d example.com --deny-tools nmap,naabu,ffuf
  python recon.py -d example.com --tools subfinder,httpx
  python recon.py -d example.com --validate
  python recon.py -d example.com --findings
  python recon.py -d example.com --findings --validate
  python recon.py -d example.com --mark 3fa9c1=dilaporkan:H1-123456
  python recon.py --menu --scope scope.csv
  python recon.py --chat
  python recon.py --tui
  python recon.py -d example.com --tui --fase subdomain,dns
  python recon.py --setup-ai

fase yang tersedia:
  {(chr(10)+'  ').join(f'{i+1:2}. {f}' for i, f in enumerate(FASE_LIST))}
"""


def _check_tools():
    from rich.table import Table
    from config import TOOLS

    _install_hint = {
        "subfinder":   "go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest",
        "alterx":      "go install github.com/projectdiscovery/alterx/cmd/alterx@latest",
        "dnsx":        "go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest",
        "tlsx":        "go install github.com/projectdiscovery/tlsx/cmd/tlsx@latest",
        "github-subdomains": "go install github.com/gwen001/github-subdomains@latest",
        "httpx":       "go install github.com/projectdiscovery/httpx/cmd/httpx@latest",
        "naabu":       "go install github.com/projectdiscovery/naabu/v2/cmd/naabu@latest",
        "katana":      "go install github.com/projectdiscovery/katana/cmd/katana@latest",
        "nuclei":      "go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest",
        "ffuf":        "go install github.com/ffuf/ffuf/v2@latest",
        "amass":       "go install github.com/owasp-amass/amass/v4/...@master",
        "gau":         "go install github.com/lc/gau/v2/cmd/gau@latest",
        "waybackurls": "go install github.com/tomnomnom/waybackurls@latest",
        "subzy":       "go install github.com/PentestPad/subzy@latest",
        "wafw00f":     "pip install wafw00f",
        "arjun":       "pip install arjun",
        "nmap":        "brew install nmap  /  apt install nmap",
    }

    table = Table(title="recon.io, status tools", header_style="bold cyan")
    table.add_column("tool",    style="bold white", min_width=14)
    table.add_column("status",  min_width=10)
    table.add_column("install jika belum ada")

    all_tools = {**{k: v for k, v in TOOLS.items() if v}, "curl": "curl", "dig": "dig", "whois": "whois"}

    found = missing = 0
    for name, binary in sorted(all_tools.items()):
        if shutil.which(binary):
            table.add_row(name, "[bold green]✓ ada[/bold green]", "")
            found += 1
        else:
            hint = _install_hint.get(name, "")
            table.add_row(name, "[bold red]✗ tidak ada[/bold red]", f"[dim]{hint}[/dim]")
            missing += 1

    console.print(table)
    console.print(f"\n  [bold green]{found} tools siap[/bold green]  |  [bold red]{missing} belum terinstall[/bold red]\n")

    _check_providers()


def _check_providers():
    """Status API OSINT dan kanal notifikasi."""
    from rich.table import Table
    from core import apikeys, notify

    table = Table(title="API OSINT (opsional)", header_style="bold cyan")
    table.add_column("provider", style="bold white", min_width=14)
    table.add_column("status", min_width=10)
    table.add_column("keterangan")

    for name, ready, note in apikeys.status():
        mark = "[bold green]✓ siap[/bold green]" if ready else "[dim]- kosong[/dim]"
        table.add_row(name, mark, f"[dim]{note}[/dim]")

    console.print(table)

    kanal = notify.channels()
    if kanal:
        console.print(f"\n  notifikasi   : [bold green]{', '.join(kanal)}[/bold green]\n")
    else:
        console.print("\n  notifikasi   : [dim]belum diatur (RECON_NOTIFY_* di .env)[/dim]\n")


def _find_alive_subs(output_dir: str, target: str, target_dir: str | None = None) -> list[str]:
    """Baca alive_subdomains.txt dari folder run subdomain yang baru saja jalan.

    `target_dir` adalah folder yang DIKEMBALIKAN run_target; pakai itu dan jangan
    hitung ulang dari datetime.now(): recon panjang bisa melewati tengah
    malam dan --resume bisa memakai folder bertanggal lampau. Bila tidak diberi,
    cari folder run terakhir yang benar-benar ada, bukan tanggal hari ini.
    """
    if target_dir is None:
        target_dir = _resolve_target_dir(target, output_dir, resume=True)
    alive_file = os.path.join(target_dir, "subdomain", "alive_subdomains.txt")

    if not os.path.exists(alive_file):
        return []

    subs = []
    with open(alive_file, encoding="utf-8", errors="replace") as f:
        for line in f:
            cleaned = _clean_target(line.strip())
            cleaned = cleaned.split("/")[0]  # buang path jika ada
            if cleaned:
                subs.append(cleaned)

    return list(dict.fromkeys(subs))  # dedupe, jaga urutan


def _load_targets_from_file(path: str) -> list[str]:
    if not os.path.exists(path):
        err(f"file tidak ditemukan: {path}")
        sys.exit(1)
    targets = []
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#"):
                targets.append(line)
    if not targets:
        err(f"tidak ada target valid di: {path}")
        sys.exit(1)
    return targets


def _setup_ai_wizard():
    """Wizard interaktif untuk setup / ganti provider AI di .env."""
    import re

    recon_dir = os.path.dirname(os.path.realpath(__file__))
    env_path  = os.path.join(recon_dir, ".env")
    env_ex    = os.path.join(recon_dir, ".env.example")

    if not os.path.exists(env_path):
        if os.path.exists(env_ex):
            shutil.copy(env_ex, env_path)
            info("dibuat .env dari template")
        else:
            with open(env_path, "w", encoding="utf-8") as f:
                f.write("# recon.io, konfigurasi\n")

    def _read_val(key: str) -> str:
        try:
            with open(env_path, encoding="utf-8", errors="replace") as f:
                for line in f:
                    line = line.strip()
                    if line.startswith("#") or "=" not in line:
                        continue
                    k, _, v = line.partition("=")
                    if k.strip() == key:
                        return v.strip().strip("'\"")
        except Exception:
            pass
        return ""

    def _set_val(key: str, val: str):
        """Set key di .env: replace kemunculan pertama, sisanya tetap komentar."""
        try:
            with open(env_path, encoding="utf-8", errors="replace") as f:
                lines = f.readlines()
        except Exception:
            lines = []
        pat   = re.compile(r"^#*\s*" + re.escape(key) + r"\s*=.*")
        first = True
        out   = []
        for line in lines:
            if pat.match(line.rstrip()):
                if first:
                    out.append(f"{key}={val}\n")
                    first = False
                else:
                    # kemunculan ke-2+: pastikan tetap komentar
                    stripped = line.lstrip()
                    if not stripped.startswith("#"):
                        out.append(f"# {line.rstrip()}\n")
                    else:
                        out.append(line)
            else:
                out.append(line)
        if first:
            out.append(f"{key}={val}\n")
        with open(env_path, "w", encoding="utf-8") as f:
            f.writelines(out)

    def _comment_val(key: str):
        """Nonaktifkan key (komentar-kan baris aktif saja)."""
        try:
            with open(env_path, encoding="utf-8", errors="replace") as f:
                lines = f.readlines()
        except Exception:
            return
        pat = re.compile(r"^" + re.escape(key) + r"\s*=.*")
        out = []
        for line in lines:
            if pat.match(line.rstrip()):
                out.append(f"# {line.rstrip()}\n")
            else:
                out.append(line)
        with open(env_path, "w", encoding="utf-8") as f:
            f.writelines(out)

    def _validate_key(provider: str, key: str, base_url: str = "") -> tuple[bool, str]:
        """Test API key dengan request minimal. Return (ok, pesan_error)."""
        import urllib.request
        import urllib.error
        import ssl

        def _ssl():
            try:
                import certifi
                return ssl.create_default_context(cafile=certifi.where())
            except Exception:
                return ssl.create_default_context()

        try:
            if provider == "gemini":
                url = f"https://generativelanguage.googleapis.com/v1beta/models?key={key}"
                with urllib.request.urlopen(
                    urllib.request.Request(url), timeout=10, context=_ssl()
                ):
                    pass
                return True, ""

            elif provider == "ollama":
                url = (base_url.rstrip("/").replace("/v1", "") or "http://localhost:11434") + "/api/tags"
                with urllib.request.urlopen(
                    urllib.request.Request(url), timeout=5, context=_ssl()
                ):
                    pass
                return True, ""

            else:  # openai-compatible
                url = base_url.rstrip("/") + "/models"
                req = urllib.request.Request(
                    url,
                    headers={"Authorization": f"Bearer {key}", "User-Agent": "recon.io/2.0"},
                )
                with urllib.request.urlopen(req, timeout=10, context=_ssl()):
                    pass
                return True, ""

        except urllib.error.HTTPError as e:
            if e.code in (400, 401, 403):
                return False, f"key tidak valid (HTTP {e.code})"
            if e.code >= 500:
                return False, f"server error ({e.code}), coba lagi nanti"
            # 404 dll: endpoint ok, key kemungkinan diterima
            return True, ""
        except urllib.error.URLError as e:
            return False, f"tidak bisa terhubung: {e.reason}"
        except Exception as e:
            return False, f"error: {e}"

    def _ask_save_anyway() -> bool:
        try:
            ans = console.input("  Simpan key tetap? [y/N]: ").strip().lower()
            return ans == "y"
        except (EOFError, KeyboardInterrupt):
            console.print()
            return False

    # Deteksi provider aktif dari .env
    provider  = _read_val("RECON_AI_PROVIDER") or "gemini"
    base_url  = _read_val("RECON_AI_BASE_URL")
    gem_key   = _read_val("GEMINI_API_KEY")
    groq_key  = _read_val("GROQ_API_KEY")
    or_key    = _read_val("OPENROUTER_API_KEY")

    if provider == "claude":
        current = f"Claude Code ({_read_val('RECON_AI_MODEL') or 'claude-sonnet-5'})"
    elif provider == "gemini" and gem_key:
        current = "Gemini"
    elif "groq.com" in base_url and groq_key:
        current = "Groq"
    elif "openrouter.ai" in base_url and or_key:
        current = "OpenRouter"
    elif "localhost" in base_url or "127.0.0.1" in base_url:
        current = "Ollama (lokal)"
    else:
        current = "belum dikonfigurasi"

    section("recon.io, setup AI")
    console.print(f"  provider saat ini: [bold cyan]{current}[/bold cyan]\n")
    console.print("  Pilih provider AI:\n")
    console.print("    [bold]1)[/bold] Gemini      (gratis, ai.google.dev)")
    console.print("    [bold]2)[/bold] Groq        (gratis, cepat, console.groq.com)")
    console.print("    [bold]3)[/bold] OpenRouter  (openrouter.ai)")
    console.print("    [bold]4)[/bold] Ollama      (lokal, tanpa key)")
    console.print("    [bold]5)[/bold] Provider lain  (OpenAI, Mistral, Together.ai, ...)")
    console.print("    [bold]6)[/bold] Nonaktifkan AI")
    console.print("    [bold]7)[/bold] Batal")
    console.print("    [bold]8)[/bold] Claude Code (claude.exe, login akun claude.ai, tanpa API key)\n")

    try:
        choice = console.input("  Pilih [1-8] (default: 7): ").strip() or "7"
    except (EOFError, KeyboardInterrupt):
        console.print()
        return

    if choice == "7":
        info("setup dibatalkan")
        return

    if choice == "1":
        try:
            key = console.input("  GEMINI_API_KEY: ").strip()
        except (EOFError, KeyboardInterrupt):
            console.print()
            return
        if not key:
            warn("key kosong, setup dibatalkan")
            return
        ok, msg = _validate_key("gemini", key)
        if not ok:
            err(f"gagal: {msg}")
            if not _ask_save_anyway():
                return
        for k in ("RECON_AI_PROVIDER", "RECON_AI_BASE_URL", "GROQ_API_KEY", "OPENROUTER_API_KEY"):
            _comment_val(k)
        _set_val("GEMINI_API_KEY", key)
        _set_val("RECON_AI_MODEL", "gemini-2.5-flash")
        info("Gemini dikonfigurasi")

    elif choice == "2":
        try:
            key = console.input("  GROQ_API_KEY: ").strip()
        except (EOFError, KeyboardInterrupt):
            console.print()
            return
        if not key:
            warn("key kosong, setup dibatalkan")
            return
        ok, msg = _validate_key("openai", key, "https://api.groq.com/openai/v1")
        if not ok:
            err(f"gagal: {msg}")
            if not _ask_save_anyway():
                return
        for k in ("GEMINI_API_KEY", "GOOGLE_API_KEY", "OPENROUTER_API_KEY"):
            _comment_val(k)
        _set_val("RECON_AI_PROVIDER", "openai")
        _set_val("RECON_AI_BASE_URL", "https://api.groq.com/openai/v1")
        _set_val("RECON_AI_MODEL", "llama-3.3-70b-versatile")
        _set_val("GROQ_API_KEY", key)
        info("Groq dikonfigurasi")

    elif choice == "3":
        try:
            key = console.input("  OPENROUTER_API_KEY: ").strip()
        except (EOFError, KeyboardInterrupt):
            console.print()
            return
        if not key:
            warn("key kosong, setup dibatalkan")
            return
        ok, msg = _validate_key("openai", key, "https://openrouter.ai/api/v1")
        if not ok:
            err(f"gagal: {msg}")
            if not _ask_save_anyway():
                return
        for k in ("GEMINI_API_KEY", "GOOGLE_API_KEY", "GROQ_API_KEY"):
            _comment_val(k)
        _set_val("RECON_AI_PROVIDER", "openai")
        _set_val("RECON_AI_BASE_URL", "https://openrouter.ai/api/v1")
        _set_val("RECON_AI_MODEL", "meta-llama/llama-3.3-70b-instruct:free")
        _set_val("OPENROUTER_API_KEY", key)
        info("OpenRouter dikonfigurasi")

    elif choice == "4":
        ok, msg = _validate_key("ollama", "", "http://localhost:11434/v1")
        if not ok:
            err(f"gagal: {msg}")
            if not _ask_save_anyway():
                return
        for k in ("GEMINI_API_KEY", "GOOGLE_API_KEY", "GROQ_API_KEY", "OPENROUTER_API_KEY"):
            _comment_val(k)
        _set_val("RECON_AI_PROVIDER", "openai")
        _set_val("RECON_AI_BASE_URL", "http://localhost:11434/v1")
        _set_val("RECON_AI_MODEL", "llama3.1")
        info("Ollama dikonfigurasi")

    elif choice == "5":
        from core import menu as kbmenu
        _PROV = [
            ("OpenAI",       "https://api.openai.com/v1",           "gpt-4o-mini",                           True),
            ("Mistral",      "https://api.mistral.ai/v1",           "mistral-small-latest",                  True),
            ("Together.ai",  "https://api.together.xyz/v1",         "meta-llama/Llama-3-70b-chat-hf",        True),
            ("Perplexity",   "https://api.perplexity.ai",           "llama-3.1-sonar-large-128k-online",     True),
            ("LM Studio",    "http://localhost:1234/v1",            "llama3.2",                              False),
            ("Isi manual",   "",                                    "",                                      True),
        ]
        labels = [
            "OpenAI         (api.openai.com)",
            "Mistral        (api.mistral.ai)",
            "Together.ai    (api.together.xyz)",
            "Perplexity     (api.perplexity.ai)",
            "LM Studio      (localhost:1234, tanpa key)",
            "Isi manual",
        ]
        picked = kbmenu.pick("  Pilih provider:", labels)
        if picked is None:
            return
        pidx = labels.index(picked)
        pname, purl, pmodel, pneeds_key = _PROV[pidx]

        if pname == "LM Studio":
            try:
                custom_model = console.input(f"  MODEL (default: {pmodel}): ").strip()
            except (EOFError, KeyboardInterrupt):
                console.print(); return
            if custom_model:
                pmodel = custom_model
            ok, msg = _validate_key("ollama", "", purl)
            if not ok:
                err(f"gagal: {msg}")
                if not _ask_save_anyway():
                    return
            pkey = ""
        elif pname == "Isi manual":
            try:
                purl   = console.input("  BASE_URL (mis. https://api.openai.com/v1): ").strip()
                pmodel = console.input("  MODEL: ").strip()
            except (EOFError, KeyboardInterrupt):
                console.print(); return
            if not purl:
                warn("base_url kosong, setup dibatalkan"); return
            try:
                pkey = console.input("  API_KEY (kosong jika tidak perlu): ").strip()
            except (EOFError, KeyboardInterrupt):
                console.print(); return
            if pkey:
                ok, msg = _validate_key("openai", pkey, purl)
                if not ok:
                    err(f"gagal: {msg}")
                    if not _ask_save_anyway():
                        return
            else:
                ok, msg = _validate_key("ollama", "", purl)
                if not ok:
                    err(f"gagal: {msg}")
                    if not _ask_save_anyway():
                        return
        else:
            try:
                pkey = console.input(f"  API_KEY untuk {pname}: ").strip()
            except (EOFError, KeyboardInterrupt):
                console.print(); return
            if not pkey:
                warn("key kosong, setup dibatalkan"); return
            ok, msg = _validate_key("openai", pkey, purl)
            if not ok:
                err(f"gagal: {msg}")
                if not _ask_save_anyway():
                    return

        for k in ("GEMINI_API_KEY", "GOOGLE_API_KEY", "GROQ_API_KEY", "OPENROUTER_API_KEY"):
            _comment_val(k)
        _set_val("RECON_AI_PROVIDER", "openai")
        _set_val("RECON_AI_BASE_URL", purl)
        _set_val("RECON_AI_MODEL", pmodel)
        if pkey:
            _set_val("RECON_AI_KEY", pkey)
        else:
            _comment_val("RECON_AI_KEY")
        info(f"{pname} dikonfigurasi")

    elif choice == "8":
        import core.ai as ai
        exe = ai.claude_path()
        if exe:
            info(f"claude.exe ditemukan: {exe}")
        else:
            warn("claude.exe tidak ditemukan di PATH maupun ~/.local/bin")
        try:
            custom = console.input(f"  path claude.exe (default: {exe or '-'}): ").strip().strip("'\"")
            model  = console.input("  MODEL (default: claude-sonnet-5): ").strip() or "claude-sonnet-5"
        except (EOFError, KeyboardInterrupt):
            console.print()
            return
        exe = custom or exe
        if not exe or not os.path.isfile(exe):
            err(f"claude.exe tidak ada: {exe or '-'}")
            return
        os.environ["RECON_CLAUDE_PATH"] = exe
        ok, msg = ai._claude_auth()
        if not ok:
            err(f"gagal: {msg}")
            if not _ask_save_anyway():
                return
        for k in ("GEMINI_API_KEY", "GOOGLE_API_KEY", "GROQ_API_KEY", "OPENROUTER_API_KEY",
                  "RECON_AI_BASE_URL", "RECON_AI_KEY"):
            _comment_val(k)
        _set_val("RECON_AI_PROVIDER", "claude")
        _set_val("RECON_AI_MODEL", model)
        _set_val("RECON_CLAUDE_PATH", exe)
        info(f"Claude Code dikonfigurasi ({model})")

    elif choice == "6":
        for k in ("GEMINI_API_KEY", "GOOGLE_API_KEY", "GROQ_API_KEY", "OPENROUTER_API_KEY",
                  "RECON_AI_PROVIDER", "RECON_AI_BASE_URL", "RECON_AI_MODEL", "RECON_AI_KEY",
                  "RECON_CLAUDE_PATH"):
            _comment_val(k)
        info("AI dinonaktifkan")

    else:
        warn(f"pilihan tidak valid: {choice}")
        return

    console.print(f"\n  [dim]disimpan di: {env_path}[/dim]")
    info("jalankan ulang recon untuk menerapkan perubahan")


def _pick_fases(args) -> list[str]:
    """Daftar fase dari --fase / -A / default. Keluar bila ada fase tidak dikenal.

    Bila --fase hanya berisi pemisah (mis. ',') sehingga kosong setelah
    diparse, itu dianggap error: keluar dengan kode non-zero, bukan diam-diam
    menjalankan nol fase lalu exit 0.
    """
    if args.fase:
        fases = [f.strip() for f in args.fase.split(",") if f.strip()]
        if not fases:
            err(f"--fase {args.fase!r} kosong setelah diparse, tidak ada fase valid")
            err(f"gunakan --list-fase untuk melihat daftar fase")
            sys.exit(1)
        invalid = [f for f in fases if f not in FASE_LIST]
        if invalid:
            err(f"fase tidak dikenal: {', '.join(invalid)}")
            err(f"gunakan --list-fase untuk melihat daftar fase")
            sys.exit(1)
        return fases
    if args.A:
        return ["subdomain", "dns", "ports"]
    if getattr(args, "only_tools", None):
        from core import guard
        return guard.fases_for_tools(args.only_tools)
    return list(FASE_LIST)


def _pick_target_fases(args) -> tuple[str, list[str]]:
    """Target tunggal dari -d/-s beserta fasenya; -s melewati fase subdomain."""
    fases = _pick_fases(args)
    if args.domain:
        return _clean_target(args.domain), fases
    if "subdomain" in fases:
        fases.remove("subdomain")
        info("Target adalah subdomain spesifik, fase 'subdomain' dilewati.")
    return _clean_target(args.subdomain), fases


def _clean_target(raw_target: str) -> str:
    # Hapus whitespace, http(s)://, dan wildcard prefix (*.)
    t = raw_target.strip()
    t = t.replace("http://", "").replace("https://", "")
    if t.startswith("*."):
        t = t[2:]
    return t.rstrip("/")


def _load_scope(path: str):
    """Baca file scope, keluar dengan pesan jelas bila gagal."""
    from core.scope import Scope
    if not os.path.exists(path):
        err(f"file scope tidak ditemukan: {path}")
        sys.exit(1)
    try:
        return Scope.from_file(path)
    except Exception as exc:
        err(f"gagal membaca scope: {exc}")
        sys.exit(1)


def _run_verify(target: str, target_dir: str | None, scope) -> None:
    """Jalankan fase verifikasi opsional untuk satu target yang sudah di-recon."""
    if not target_dir:
        warn(f"verifikasi dilewati untuk {target}: folder recon tidak diketahui")
        return
    from modules import verify
    try:
        verify.run_verify(target, target_dir, scope)
    except KeyboardInterrupt:
        console.print()
        warn("verifikasi dihentikan (Ctrl+C)")
    except Exception as exc:
        err(f"verifikasi gagal untuk {target}: {exc}")


def _findings_cmd(args) -> int:
    """--mark dan --findings: kelola dan tampilkan triase tanpa menjalankan recon."""
    from core import findings
    target = _clean_target(args.domain or args.subdomain)

    for item in args.mark or []:
        ident, sep, rest = item.partition("=")
        status, _, note = rest.partition(":")
        if not sep or not ident.strip() or not status.strip():
            err(f"--mark {item!r}: format harus ID=STATUS[:catatan]")
            return 1
        ledger = findings.Ledger(target, args.output)
        try:
            full = ledger.mark(ident, status.strip().lower(), note.strip())
        except (KeyError, ValueError) as exc:
            err(str(exc.args[0]) if exc.args else str(exc))
            return 1
        ledger.save()
        info(f"temuan {full} ditandai {status.strip().lower()}")

    if not args.findings:
        return 0

    # resume=True: ambil folder run terakhir yang ada, tanpa membuat folder baru
    target_dir = _resolve_target_dir(target, args.output, resume=True)
    if not os.path.isdir(target_dir):
        err(f"belum ada run untuk {target} di {args.output}, jalankan recon dulu")
        return 1
    if args.validate:
        scope = _load_scope(args.scope) if args.scope else None
        _run_validate(target, target_dir, args.output, scope)
    found = findings.process(target, target_dir, args.output, record=False)
    section(f"triase temuan, {target}")
    console.print(findings.render_md(found, target), markup=False, highlight=False)
    info(f"sumber: {target_dir}")
    return 0


def _run_validate(target: str, target_dir: str | None, output_dir: str, scope) -> None:
    """Validasi bukti untuk satu target yang sudah di-recon."""
    if not target_dir:
        warn(f"validasi dilewati untuk {target}: folder recon tidak diketahui")
        return
    from core import validate
    try:
        validate.run_validate(target, target_dir, output_dir, scope)
    except KeyboardInterrupt:
        console.print()
        warn("validasi dihentikan (Ctrl+C)")
    except Exception as exc:
        err(f"validasi gagal untuk {target}: {exc}")


def _summary_text(target: str, target_dir: str) -> str:
    from core.report import Report
    s = Report(target, target_dir).get_stats()
    triase = ""
    try:
        import json
        with open(os.path.join(target_dir, "report", "findings.json"), encoding="utf-8") as f:
            c = json.load(f)["summary"]
        triase = (f"triase          : {c['siap']} siap, {c['butuh-bukti']} butuh bukti, "
                  f"{c['ditahan']} ditahan, {c['duplikat']} duplikat ({c['baru']} baru)")
    except (OSError, ValueError, KeyError):
        pass
    return "\n".join(([triase] if triase else []) + [
        f"subdomain aktif : {s['alive_sub']}",
        f"open ports      : {s['open_ports']}",
        f"potential secret: {s['secrets']}",
        f"takeover        : {s['takeover']}",
        f"bucket terbuka  : {s['open_buckets']}",
        f"endpoint GraphQL: {s['graphql']}",
    ])


def _post_run(target: str, target_dir: str | None, output_dir: str,
              do_diff: bool, do_notify: bool) -> None:
    """Diff terhadap run sebelumnya dan notifikasi, dijalankan per target."""
    if not target_dir:
        return

    body = ""
    if do_diff:
        from core import diff
        first   = diff.is_first_run(target, output_dir)
        changes = diff.compare(target, target_dir, output_dir)
        saved   = diff.update_baseline(target, target_dir, output_dir)
        if first:
            info(f"baseline dibuat ({saved} file), diff aktif mulai run berikutnya")
        else:
            body = diff.render(changes, target)
            section(f"perubahan sejak run sebelumnya, {target}")
            console.print(body)

    if do_notify:
        from core import notify
        if not notify.enabled():
            warn("--notify aktif tapi belum ada kanal (atur RECON_NOTIFY_* di .env)")
            return
        notify.send(f"recon.io, {target}", body or _summary_text(target, target_dir))


def main():
    args, parser = parse_args()
    interactive = sys.stdin.isatty() and sys.stdout.isatty()

    # ── tanpa argumen di terminal interaktif: langsung TUI ───────
    if len(sys.argv) == 1 and interactive:
        args.tui = True

    # ── mode layar penuh (sebelum banner, layar diambil alih TUI) ─
    if args.tui:
        if not interactive:
            err("mode --tui butuh terminal interaktif")
            sys.exit(1)
        try:
            from core.tui import run_tui
        except ImportError as e:
            err(f"mode TUI tidak bisa dimuat: {e}")
            info("pasang dependensi: pip install -r requirements.txt")
            sys.exit(1)
        scope = _load_scope(args.scope) if args.scope else None
        autorun = None
        if args.domain or args.subdomain:
            target, fases = _pick_target_fases(args)
            if scope is not None:
                in_scope, reason = scope.check(target)
                if not in_scope:
                    err(f"{target} di luar scope ({reason})")
                    sys.exit(1)
            autorun = {"target": target, "fases": fases, "resume": args.resume,
                       "tools": args.only_tools}
        run_tui(args.output, scope, autorun=autorun)
        sys.exit(0)

    banner()

    # ── check tools ──────────────────────────────────────────────
    if args.check:
        _check_tools()
        sys.exit(0)

    # ── list fase ────────────────────────────────────────────────
    if args.list_fase:
        console.print("  [bold cyan]fase yang tersedia:[/bold cyan]\n")
        for i, f in enumerate(FASE_LIST, 1):
            console.print(f"    [bold green]{i:2}.[/bold green] [bold white]{f}[/bold white]")
        console.print()
        sys.exit(0)

    # ── setup AI wizard ─────────────────────────────────────────
    if args.setup_ai:
        _setup_ai_wizard()
        sys.exit(0)

    # ── mode interaktif: --menu / --chat ─────────────────────────
    if args.menu or args.chat:
        if not (sys.stdin.isatty() and sys.stdout.isatty()):
            err("mode --menu/--chat butuh terminal interaktif")
            sys.exit(1)
        import core.ai as ai
        if args.menu:
            sc = _load_scope(args.scope)
            if not ai.specific_hosts(sc):
                err("scope tidak berisi host spesifik, tidak ada yang bisa dipilih lewat menu")
                info("untuk scope wildcard: recon.py -d <root> --recon-subs --scope <file>")
                sys.exit(1)
            ai.menu_session(args.output, sc)
            sys.exit(0)
        if not ai.available():
            err(f"provider AI '{ai.provider_name()}' belum dikonfigurasi")
            info("jalankan: python recon.py --setup-ai")
            sys.exit(1)
        ok, msg = ai.ping()
        if not ok:
            err(f"provider AI tidak bisa dipakai: {msg}")
            sys.exit(1)
        ai.chat_session(args.output)
        sys.exit(0)

    # ── triase temuan tanpa recon ulang ──────────────────────────
    if args.findings or args.mark:
        sys.exit(_findings_cmd(args))

    # ── tanpa target: tampilkan help ─────────────────────────────
    if not (args.domain or args.subdomain or args.file):
        console.print()
        parser.print_help()
        sys.exit(1)

    # ── tentukan target(s) dan daftar fase ───────────────────────
    if args.domain or args.subdomain:
        target, fases = _pick_target_fases(args)
        targets = [target]
    else:
        fases = _pick_fases(args)
        raw_targets = _load_targets_from_file(args.file)
        targets = [_clean_target(t) for t in raw_targets]

    # ── buat output dir ──────────────────────────────────────────
    os.makedirs(args.output, exist_ok=True)

    # ── load scope (opsional) ────────────────────────────────────
    scope = None
    if args.scope:
        scope = _load_scope(args.scope)
        info(f"scope         : {scope.summary()}")

    # ── jalankan recon ───────────────────────────────────────────
    if args.recon_subs:
        root = targets[0]

        # fase per subdomain = fase terpilih minus 'subdomain'.
        # 'fases' sudah menghormati --fase, -A, maupun default, jadi cukup pakai itu.
        sub_fases = [f for f in fases if f != "subdomain"]
        if not sub_fases:
            warn("tidak ada fase tersisa untuk dijalankan per subdomain")
            sys.exit(0)

        info(f"mode          : recon-subs")
        info(f"root domain   : {root}")
        info(f"fase subs     : {', '.join(sub_fases)}")
        info(f"output        : {args.output}")

        # step 1: enumerasi subdomain di root
        section(f"[1] enumerasi subdomain, {root}")
        try:
            root_dir = run_target(target=root, output_dir=args.output, fases=["subdomain"],
                                  resume=args.resume, scope=scope)
        except KeyboardInterrupt:
            console.print()
            warn("dihentikan oleh pengguna (Ctrl+C)")
            sys.exit(0)
        except PermissionError as exc:
            # GuardDenied: root domain sendiri di luar scope (scope berisi daftar
            # host spesifik, tanpa wildcard), jadi enumerasinya tidak sah
            err(str(exc))
            info("scope tanpa wildcard: recon tiap host langsung dengan -s atau --menu")
            sys.exit(1)

        # step 2: load subdomain aktif dari folder yang DIKEMBALIKAN run_target,
        # tanggalnya tidak dihitung ulang
        alive_subs = _find_alive_subs(args.output, root, root_dir)
        if not alive_subs:
            warn("tidak ada subdomain aktif ditemukan, recon-subs berhenti")
            sys.exit(0)

        info(f"subdomain aktif ditemukan: {len(alive_subs)}")

        # filter ke scope (buang subdomain out-of-scope sebelum di-recon)
        if scope:
            before = len(alive_subs)
            alive_subs = scope.filter(alive_subs)
            dropped = before - len(alive_subs)
            if dropped:
                info(f"scope filter  : {dropped} out-of-scope dibuang, {len(alive_subs)} in-scope")
            if not alive_subs:
                warn("tidak ada subdomain in-scope, recon-subs berhenti")
                sys.exit(0)

        # step 3: recon tiap subdomain
        total_subs = len(alive_subs)
        if args.verify:
            info("verify        : akan ditanyakan per subdomain setelah recon-nya selesai")

        for i, sub in enumerate(alive_subs, 1):
            section(f"[{i}/{total_subs}] {sub}")
            try:
                sub_dir = run_target(target=sub, output_dir=args.output, fases=sub_fases,
                                     resume=args.resume, scope=scope)
            except KeyboardInterrupt:
                console.print()
                warn("dihentikan oleh pengguna (Ctrl+C)")
                sys.exit(0)
            except Exception as exc:
                err(f"error pada {sub}: {exc}")
                continue

            if args.verify:
                _run_verify(sub, sub_dir, scope)
            if args.validate:
                _run_validate(sub, sub_dir, args.output, scope)

            _post_run(sub, sub_dir, args.output, args.diff, args.notify)

        section("semua subdomain selesai")
        info(f"hasil disimpan di: {args.output}")
        return 0

    total = len(targets)
    info(f"total target  : {total}")
    info(f"fase          : {', '.join(fases)}")
    info(f"output        : {args.output}")

    ran_ok = False   # G-s1: lacak apakah ada target yang benar-benar jalan
    for i, target in enumerate(targets, 1):
        if scope:
            in_scope, reason = scope.check(target)
            if not in_scope:
                warn(f"[{i}/{total}] {target} di luar scope ({reason}), dilewati")
                continue
        section(f"[{i}/{total}] {target}")
        try:
            target_dir = run_target(
                target=target,
                output_dir=args.output,
                fases=fases,
                resume=args.resume,
                scope=scope,
            )
        except KeyboardInterrupt:
            console.print()
            warn("dihentikan oleh pengguna (Ctrl+C)")
            sys.exit(0)
        except Exception as exc:
            err(f"error pada target {target}: {exc}")
            continue

        ran_ok = True
        if args.verify:
            _run_verify(target, target_dir, scope)
        if args.validate:
            _run_validate(target, target_dir, args.output, scope)

        _post_run(target, target_dir, args.output, args.diff, args.notify)

    section("semua target selesai")
    info(f"hasil disimpan di: {args.output}")
    # G-s1: kode non-zero bila tak ada satu pun target yang sukses dijalankan
    # (semua di luar scope / semua error), supaya CI bisa mendeteksi kegagalan.
    return 0 if ran_ok else 1


if __name__ == "__main__":
    # G-s1: teruskan kode keluaran main() ke proses supaya exit code bermakna.
    sys.exit(main())
