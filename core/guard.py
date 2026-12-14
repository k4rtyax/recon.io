"""
Guard, satu pintu untuk semua kontak jaringan selama recon.

Tiga hal ditegakkan di sini, bukan di masing-masing modul:

  1. scope     : host yang dihubungi (atau domain yang ditanyakan ke pihak
                 ketiga) harus in-scope. Tanpa pola allow, pagar jatuh ke
                 "target + subdomainnya"; pola deny selalu dihormati.
  2. kebijakan : tiap tool punya kelas (passive < active < intrusive). Tool di
                 atas batas --policy, atau yang dilarang lewat --deny-tools,
                 tidak dijalankan. Tool yang tidak terdaftar ditolak.
  3. audit     : setiap keputusan (allow maupun deny) ditulis ke
                 <folder run>/audit.jsonl, satu objek JSON per baris.

Modul fase tidak boleh memanggil core.utils.run, urllib.request.urlopen, atau
socket.getaddrinfo secara langsung; semuanya lewat fungsi di modul ini
(dijaga tests/test_guard_wiring.py). Tanpa sesi aktif, semua permintaan ditolak
(fail-closed), jadi jalur kode yang lupa membuka sesi tidak bisa menyentuh
jaringan.

Batas yang perlu diketahui: guard mengontrol host yang DIBERIKAN ke tool dan
tiap hop redirect untuk request yang dibuat recon.io sendiri (urllib, curl).
Perilaku internal tool pihak ketiga (mis. template nuclei yang mengikuti
redirect) di luar jangkauannya. Ini pagar scope, bukan sandbox.
"""

from __future__ import annotations

import json
import os
import re
import socket
import tempfile
import threading
import urllib.error
import urllib.request
from contextlib import contextmanager
from datetime import datetime
from urllib.parse import urljoin, urlparse

from config import DEFAULT_USER_AGENT, TOOLS, TOOL_FASES, TOOL_ALIASES, FASE_LIST
from core import utils
from core.scope import _norm, url_regex

AUDIT_FILE = "audit.jsonl"

LEVELS = ("passive", "active", "intrusive")

# tool -> (kelas, tujuan)
#   tujuan "target"      : menghubungi host target langsung, tiap host dicek scope
#   tujuan "third_party" : bertanya ke layanan lain TENTANG sebuah domain,
#                          domain subjeknya yang dicek scope
#   tujuan "local"       : tidak menyentuh jaringan
#   tujuan "infra"       : unduhan pendukung (wordlist), tidak terkait target
TOOL_POLICY: dict[str, tuple[str, str]] = {
    # ── pasif: tidak ada paket ke target ─────────────────────────
    "subfinder":         ("passive", "third_party"),
    "amass":             ("passive", "third_party"),
    "github-subdomains": ("passive", "third_party"),
    "osint":             ("passive", "third_party"),
    "gau":               ("passive", "third_party"),
    "waybackurls":       ("passive", "third_party"),
    "whois":             ("passive", "third_party"),
    "dig":               ("passive", "third_party"),
    "dnsx":              ("passive", "third_party"),
    "resolve":           ("passive", "third_party"),
    "alterx":            ("passive", "local"),
    "wordlist":          ("passive", "infra"),
    # ── aktif: request wajar ke target ───────────────────────────
    "tlsx":              ("active", "target"),
    "httpx":             ("active", "target"),
    "curl":              ("active", "target"),
    "http":              ("active", "target"),
    "katana":            ("active", "target"),
    "wafw00f":           ("active", "target"),
    "subzy":             ("active", "target"),
    "bucket-probe":      ("active", "third_party"),
    "dig-axfr":          ("active", "third_party"),
    # ── intrusif: scan, brute force, payload ─────────────────────
    "naabu":             ("intrusive", "target"),
    "nmap":              ("intrusive", "target"),
    "ffuf":              ("intrusive", "target"),
    "arjun":             ("intrusive", "target"),
    "nuclei":            ("intrusive", "target"),
    "xss-probe":         ("intrusive", "target"),
}

# Tag nuclei yang tidak boleh dijalankan fase verifikasi, siapa pun yang
# mengusulkannya (AI maupun daftar bawaan). Verifikasi harus non-destruktif.
NUCLEI_DENY_TAGS = frozenset({
    "dos", "fuzz", "fuzzing", "intrusive", "brute-force", "bruteforce",
    "creds-stuffing", "file-upload", "upload",
})
_TAG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,39}$")

_MAX_HOPS = 5
_MAX_REGEX = 6000      # batas aman panjang argumen di Windows
_SAMPLE = 20


class GuardDenied(PermissionError):
    """Permintaan ditolak guard. Turunan OSError supaya penanganan error
    jaringan yang sudah ada di modul ikut menangkapnya."""


# ── aturan scope ─────────────────────────────────────────────────

def host_of(item: str) -> str:
    """Host dari URL atau string host: tanpa skema, userinfo, port, path."""
    s = (item or "").strip()
    if not s:
        return ""
    if "://" in s:
        try:
            return (urlparse(s).hostname or "").lower().rstrip(".")
        except ValueError:
            return ""
    return _norm(s.split("@")[-1])


def host_in_scope(scope, host: str, target: str) -> tuple[bool, str]:
    """Gerbang scope per-host. Return (boleh, alasan).

    Tanpa pola allow (tanpa --scope, atau file scope yang tidak menghasilkan
    satu pun pola in-scope) Scope.check() mengembalikan allow-all. Untuk kontak
    jaringan itu tidak aman, URL hasil wayback/gau bisa menunjuk CDN atau domain
    pihak ketiga, jadi di sini pagarnya jatuh ke target + subdomainnya.
    Pola deny tetap dihormati.
    """
    h = host_of(host)
    if not h:
        return False, "host kosong"
    t = host_of(target or "")
    if t.startswith("*."):
        t = t[2:]

    if scope is not None and scope.allow:
        return scope.check(h)

    if scope is not None:
        allowed, why = scope.check(h)     # di sini hanya pola deny yang bisa menolak
        if not allowed:
            return False, why

    if t and (h == t or h.endswith("." + t)):
        return True, "cocok target (tanpa pola in-scope)"
    return False, "di luar target (tanpa pola in-scope)"


def vet_nuclei_tags(tags) -> tuple[list[str], list[str]]:
    """Pisahkan tag nuclei jadi (diterima, ditolak).

    Ditolak bila bentuknya bukan tag polos (mencegah argumen tambahan terselip
    ke baris perintah nuclei) atau termasuk NUCLEI_DENY_TAGS.
    """
    good, bad = [], []
    for raw in tags or []:
        tag = str(raw).strip().lower()
        if not tag:
            continue
        if _TAG_RE.match(tag) and tag not in NUCLEI_DENY_TAGS:
            if tag not in good:
                good.append(tag)
        else:
            bad.append(tag)
    return good, bad


# ── default dari CLI / env ───────────────────────────────────────

def _env_level() -> str:
    lvl = os.environ.get("RECON_POLICY", "intrusive").strip().lower()
    return lvl if lvl in LEVELS else "intrusive"


def _env_deny() -> set[str]:
    raw = os.environ.get("RECON_DENY_TOOLS", "")
    return {t.strip().lower() for t in raw.split(",") if t.strip()}


_defaults = {"level": None, "deny_tools": None, "only_tools": None}

_NOT_PICKED = "tidak dipilih"


def set_defaults(level: str | None = None, deny_tools=None, only_tools=None):
    """Dipanggil sekali dari CLI. None berarti ikut env (RECON_POLICY,
    RECON_DENY_TOOLS) / semua tool."""
    if level is not None and level not in LEVELS:
        raise ValueError(f"policy tidak dikenal: {level}")
    _defaults["level"] = level
    _defaults["deny_tools"] = None if deny_tools is None else {t.strip().lower() for t in deny_tools if t.strip()}
    _defaults["only_tools"] = None if only_tools is None else set(only_tools)


def parse_tools(names) -> tuple[list[str], list[str]]:
    """Normalkan nama tool pilihan user. Return (dikenal, tidak_dikenal);
    yang dikenal sudah di-alias dan urut sesuai TOOL_FASES."""
    if isinstance(names, str):
        names = re.split(r"[,\s]+", names)
    known, unknown = set(), []
    for n in names or []:
        n = str(n).strip().lower()
        if not n:
            continue
        n = TOOL_ALIASES.get(n, n)
        if n in TOOL_FASES:
            known.add(n)
        elif n not in unknown:
            unknown.append(n)
    return [t for t in TOOL_FASES if t in known], unknown


def fases_for_tools(tools) -> list[str]:
    """Fase minimal untuk menjalankan tool terpilih. Tool yang hidup di beberapa
    fase (httpx, dnsx) menumpang fase yang sudah terpilih tool lain; bila tidak
    ada, dipakai fase utamanya."""
    picked: set[str] = set()
    multi = []
    for t in tools:
        fs = TOOL_FASES.get(t, [])
        if len(fs) == 1:
            picked.add(fs[0])
        elif fs:
            multi.append(fs)
    for fs in multi:
        if not picked.intersection(fs):
            picked.add(fs[0])
    return [f for f in FASE_LIST if f in picked]


def plan(fases, tools) -> tuple[list[str], list[str] | None, list[str]]:
    """Rencana run dari fase & tool pilihan user (CLI, TUI, atau intent AI).

    Return (fases, tools, tool_tak_dikenal). tools None = semua tool. Bila user
    memilih tool tanpa fase, fase diturunkan dari tool-nya. Bila semua tool yang
    disebut tidak dikenal, tools berisi [] supaya pemanggil membatalkan run
    alih-alih diam-diam menjalankan semua tool.
    """
    known, unknown = parse_tools(tools) if tools else ([], [])
    fases = [f for f in (fases or []) if f in FASE_LIST]
    if known:
        return fases or fases_for_tools(known), known, unknown
    if unknown:
        return fases, [], unknown
    return fases or list(FASE_LIST), None, []


def usable(tool: str) -> bool:
    """Tool dipilih untuk run ini DAN terinstall."""
    return current().selected(tool) and utils.tool_available(TOOLS[tool])


def missing(tool: str) -> bool:
    """Tool dipilih tapi tidak terinstall, pemicu peringatan 'tidak ditemukan'."""
    return current().selected(tool) and not utils.tool_available(TOOLS[tool])


def unknown_tools(names) -> list[str]:
    return sorted({n for n in names if n not in TOOL_POLICY})


# ── guard ────────────────────────────────────────────────────────

class Guard:
    def __init__(self, target: str, target_dir: str | None = None, scope=None,
                 level: str | None = None, deny_tools=None, only_tools=None):
        self.target     = target
        self.target_dir = target_dir
        self.scope      = scope
        self.level      = level or _defaults["level"] or _env_level()
        deny            = deny_tools if deny_tools is not None else _defaults["deny_tools"]
        self.deny_tools = set(deny) if deny is not None else _env_deny()
        only            = only_tools if only_tools is not None else _defaults["only_tools"]
        self.only_tools = set(only) if only is not None else None
        self.allowed    = 0
        self.denied     = 0
        self._lock      = threading.Lock()
        self._warned: set[tuple[str, str]] = set()
        self._path      = os.path.join(target_dir, AUDIT_FILE) if target_dir else None

    # ── keputusan ────────────────────────────────────────────────
    def selected(self, tool: str) -> bool:
        """False bila user memilih tool tertentu dan tool ini tidak termasuk.
        Alat pendukung (di luar TOOL_FASES) selalu dianggap terpilih."""
        if self.only_tools is None:
            return True
        base = TOOL_ALIASES.get(tool, tool)
        return base not in TOOL_FASES or base in self.only_tools

    def check_tool(self, tool: str) -> tuple[bool, str]:
        pol = TOOL_POLICY.get(tool)
        if pol is None:
            return False, f"tool '{tool}' tidak terdaftar di kebijakan"
        if not self.selected(tool):
            return False, _NOT_PICKED
        if tool in self.deny_tools:
            return False, f"tool '{tool}' dilarang (--deny-tools)"
        if LEVELS.index(pol[0]) > LEVELS.index(self.level):
            return False, f"tool '{tool}' kelas {pol[0]}, di atas batas policy {self.level}"
        return True, "ok"

    def check(self, tool: str, host: str | None = None) -> tuple[bool, str]:
        """Keputusan tanpa efek samping (tidak menulis audit)."""
        ok, why = self.check_tool(tool)
        if not ok:
            return False, why
        dest = TOOL_POLICY[tool][1]
        if dest in ("local", "infra"):
            return True, f"tujuan {dest}"
        if not host:
            return False, "host tidak dideklarasikan"
        return host_in_scope(self.scope, host, self.target)

    # ── audit ────────────────────────────────────────────────────
    def log(self, decision: str, tool: str, action: str, reason: str, **extra):
        rec = {
            "ts":       datetime.now().isoformat(timespec="seconds"),
            "target":   self.target,
            "tool":     tool,
            "class":    TOOL_POLICY.get(tool, ("?", "?"))[0],
            "action":   action,
            "decision": decision,
            "reason":   reason,
        }
        rec.update({k: v for k, v in extra.items() if v not in (None, "", [], ())})
        with self._lock:
            if decision == "allow":
                self.allowed += 1
            elif decision == "deny":
                self.denied += 1
            if not self._path:
                return
            try:
                with open(self._path, "a", encoding="utf-8") as f:
                    f.write(json.dumps(rec, ensure_ascii=False) + "\n")
            except OSError:
                pass

    def event(self, action: str, reason: str, **extra):
        """Catatan non-keputusan (awal/akhir run), tidak ikut dihitung."""
        self.log("info", "guard", action, reason, **extra)

    def _warn_once(self, tool: str, reason: str):
        if reason == _NOT_PICKED:   # pilihan user sendiri, cukup tercatat di audit
            return
        key = (tool, reason)
        with self._lock:
            if key in self._warned:
                return
            self._warned.add(key)
        utils.warn(f"guard: {tool} tidak dijalankan, {reason}")

    def allow(self, tool: str, host: str | None = None, action: str = "exec",
              quiet: bool = False, **extra) -> bool:
        """Cek + catat. True bila boleh."""
        ok, why = self.check(tool, host)
        self.log("allow" if ok else "deny", tool, action, why, host=host_of(host or ""), **extra)
        if not ok and not quiet:
            self._warn_once(tool, why)
        return ok

    # ── daftar host / URL ────────────────────────────────────────
    def filter(self, items, tool: str | None = None, action: str = "filter") -> list[str]:
        """Sisakan item (host atau URL) yang in-scope.

        Bila `tool` diberikan, kebijakan tool itu ikut dicek: tool yang dilarang
        menghasilkan daftar kosong. Dicatat sebagai SATU entri audit berisi
        jumlah dan contoh yang dibuang, bukan satu baris per item (hasil
        permutasi bisa puluhan ribu baris).
        """
        items = [i for i in (s.strip() for s in items) if i]
        label = tool or "scope"
        if tool is not None:
            ok, why = self.check_tool(tool)
            if not ok:
                self.log("deny", tool, action, why, total=len(items))
                self._warn_once(tool, why)
                return []
        kept, dropped = [], []
        cache: dict[str, bool] = {}
        for item in items:
            h = host_of(item)
            if h not in cache:
                cache[h] = host_in_scope(self.scope, h, self.target)[0]
            (kept if cache[h] else dropped).append(item)
        if dropped:
            self.log("deny", label, action, "di luar scope",
                     total=len(dropped), sample=dropped[:_SAMPLE])
        return kept

    def scoped_file(self, path: str) -> str:
        """Pastikan file daftar host/URL hanya berisi yang in-scope.

        Bila semua barisnya in-scope, path asli dikembalikan. Bila ada yang
        dibuang, versi tersaring ditulis ke <nama>.scoped<ext> dan path itu yang
        dikembalikan; file asli tidak diubah.
        """
        lines = utils.read_lines(path)
        kept = self.filter(lines, action=f"filter:{os.path.basename(path)}")
        if len(kept) == len(lines):
            return path
        root, ext = os.path.splitext(path)
        out = f"{root}.scoped{ext or '.txt'}"
        utils.write_lines(out, kept)
        utils.info(f"guard: {len(lines) - len(kept)} baris di luar scope dibuang dari "
                   f"{os.path.basename(path)}")
        return out

    # ── eksekusi tool eksternal ──────────────────────────────────
    def run_tool(self, tool: str, cmd: list, hosts=(), list_file: str | None = None,
                 timeout: int = 60, input_data: str | None = None,
                 secrets=(), note: str = "") -> tuple[int, str, str]:
        """Jalankan tool eksternal setelah lolos kebijakan dan scope.

        `hosts`     : host/URL yang dihubungi atau ditanyakan perintah ini.
        `list_file` : file daftar host/URL yang dibaca tool (-l / -list). Semua
                      barisnya harus in-scope, kalau tidak perintah ditolak;
                      saring dulu lewat scoped_file().
        `secrets`   : nilai yang harus disamarkan di audit log (token API).
        Return (rc, stdout, stderr) seperti core.utils.run; bila ditolak,
        rc -1 dan stderr berawalan "diblokir guard".
        """
        shown = [("***" if a in secrets and a else str(a)) for a in cmd]
        subjects = [h for h in hosts if h]
        n_list = None

        ok, why = self.check_tool(tool)
        if ok and TOOL_POLICY[tool][1] not in ("local", "infra"):
            if list_file is not None:
                lines = utils.read_lines(list_file)
                n_list = len(lines)
                bad = [l for l in lines if not host_in_scope(self.scope, l, self.target)[0]]
                if bad:
                    ok, why = False, f"daftar {os.path.basename(list_file)} memuat {len(bad)} host di luar scope"
                    subjects = bad[:_SAMPLE]
            elif not subjects:
                ok, why = False, "host tidak dideklarasikan"
            if ok:
                for h in subjects:
                    ok, why = host_in_scope(self.scope, h, self.target)
                    if not ok:
                        why = f"{host_of(h)}: {why}"
                        break

        self.log("allow" if ok else "deny", tool, "exec", why if not ok else "in-scope",
                 hosts=[host_of(h) for h in subjects][:_SAMPLE],
                 list_file=list_file, list_total=n_list, cmd=shown, note=note)
        if not ok:
            self._warn_once(tool, why)
            return -1, "", f"diblokir guard: {why}"
        return utils.run(cmd, timeout=timeout, input_data=input_data)

    # ── HTTP via urllib ──────────────────────────────────────────
    def urlopen(self, tool: str, req, *, subject: str | None = None,
                timeout: float = 15, context=None):
        """urllib.request.urlopen yang dijaga.

        Tanpa `subject`, host URL dicek scope dan tiap hop redirect dicek ulang.
        Dengan `subject` (tool bertujuan third_party, mis. cek bucket di
        penyedia cloud), yang dicek adalah domain subjeknya.
        Raise GuardDenied bila ditolak.
        """
        url = req.full_url if isinstance(req, urllib.request.Request) else str(req)
        host = subject if subject is not None else host_of(url)
        if not self.allow(tool, host, action="http", url=_short(url)):
            raise GuardDenied(f"diblokir guard: {url}")
        handlers: list = [_ScopedRedirect(self, tool, subject is not None)]
        if context is not None:
            handlers.append(urllib.request.HTTPSHandler(context=context))
        return urllib.request.build_opener(*handlers).open(req, timeout=timeout)

    # ── DNS ──────────────────────────────────────────────────────
    def resolve(self, host: str) -> set[str]:
        """Set IP hasil getaddrinfo. Raise GuardDenied bila host di luar scope,
        socket.gaierror bila tidak resolve."""
        if not self.allow("resolve", host, action="dns", quiet=True):
            raise GuardDenied(f"diblokir guard: resolve {host}")
        return {r[4][0] for r in socket.getaddrinfo(host, None)}

    # ── curl dengan redirect yang dicek per hop ──────────────────
    def curl_head(self, url: str, max_time: int = 15, timeout: int = 30,
                  follow: bool = True, extra: list | None = None,
                  user_agent: str = DEFAULT_USER_AGENT, note: str = "") -> tuple[int, str]:
        """Pengganti `curl -sI [-L]`: tiap hop redirect dicek scope dulu.

        Return (rc, header mentah semua hop). Bentuk outputnya sama dengan
        `curl -sI -L` (satu blok header per hop, dipisah baris kosong). Redirect
        ke host di luar scope tidak diikuti; blok terakhir adalah respons
        terakhir yang masih in-scope.
        """
        raw, rc, seen = "", -1, set()
        for _ in range(_MAX_HOPS + 1):
            if url in seen:
                break
            seen.add(url)
            code, out, _ = self.run_tool(
                "curl",
                [TOOLS["curl"], "-sI", "-A", user_agent, *(extra or []),
                 "--max-time", str(max_time), url],
                hosts=[url], timeout=timeout, note=note,
            )
            if not raw:
                rc = code
            if code != 0 or not out.strip():
                break
            raw += out if out.endswith("\n\n") or out.endswith("\r\n\r\n") else out.rstrip("\r\n") + "\n\n"
            nxt = _redirect_target(url, out) if follow else None
            if not nxt:
                break
            ok, why = self.check("curl", nxt)
            if not ok:
                self.log("deny", "curl", "redirect", why, host=host_of(nxt), url=_short(nxt), note=note)
                utils.warn(f"redirect ke {host_of(nxt)} tidak diikuti ({why})")
                break
            url = nxt
        return rc, raw

    def curl_fetch(self, url: str, *, tool: str = "curl", subject: str | None = None,
                   headers=(), max_time: int = 15, timeout: int = 30,
                   max_bytes: int | None = None, follow: bool = True,
                   user_agent: str = DEFAULT_USER_AGENT, note: str = "") -> "HttpResult":
        """GET lewat curl dengan header respons, body, dan redirect yang dicek
        scope per hop. Tidak pernah melempar: kegagalan terlihat di `rc`.

        `tool`      : nama kebijakan yang dipakai (mis. "xss-probe" untuk probe
                      yang kelasnya intrusive walau binernya curl).
        `subject`   : untuk tujuan third_party (bucket di penyedia cloud), domain
                      yang dicek scope. Redirect tidak diikuti pada mode ini.
        `max_bytes` : batas ukuran unduhan; melebihi batas dianggap gagal.
        """
        seen = set()
        result = HttpResult(rc=-1, url=url)
        for _ in range(_MAX_HOPS + 1):
            if url in seen:
                break
            seen.add(url)
            fd, body_tmp = tempfile.mkstemp(prefix="recon_", suffix=".body")
            os.close(fd)
            fd, head_tmp = tempfile.mkstemp(prefix="recon_", suffix=".head")
            os.close(fd)
            try:
                cmd = [TOOLS["curl"], "-s", "-A", user_agent, "--max-time", str(max_time)]
                if max_bytes:
                    cmd += ["--max-filesize", str(max_bytes)]
                for h in headers:
                    cmd += ["-H", h]
                cmd += ["-D", head_tmp, "-o", body_tmp, "-w", "%{http_code} %{redirect_url}", url]
                code, meta, _ = self.run_tool(tool, cmd, hosts=[subject if subject is not None else url],
                                              timeout=timeout, note=note)
                result = HttpResult(rc=code, url=url)
                if code != 0:
                    return result
                status, _, nxt = meta.strip().partition(" ")
                result.status = int(status) if status.isdigit() else 0
                result.headers = _parse_headers(head_tmp)
                with open(body_tmp, encoding="utf-8", errors="replace") as f:
                    result.body = f.read()
                nxt = nxt.strip()
                if not (follow and subject is None and 300 <= result.status < 400 and nxt):
                    return result
                ok, why = self.check(tool, nxt)
                if not ok:
                    self.log("deny", tool, "redirect", why, host=host_of(nxt), url=_short(nxt), note=note)
                    result.blocked_redirect = nxt
                    return result
                url = nxt
            finally:
                for tmp in (body_tmp, head_tmp):
                    try:
                        os.remove(tmp)
                    except OSError:
                        pass
        return result

    def curl_get(self, url: str, max_time: int = 15, timeout: int = 30,
                 user_agent: str = DEFAULT_USER_AGENT, note: str = "") -> tuple[int, str]:
        """Pengganti `curl -sfL URL`: ambil body, redirect dicek scope per hop.
        Return (rc, body). rc bukan 0 bila gagal, HTTP >= 400, atau redirect
        keluar scope."""
        r = self.curl_fetch(url, max_time=max_time, timeout=timeout,
                            user_agent=user_agent, note=note)
        if r.rc != 0:
            return r.rc, ""
        if r.blocked_redirect or not (200 <= r.status < 300):
            return 22, ""
        return 0, r.body

    def working_url(self, target: str, timeout: int = 5) -> str:
        """https://target bila HTTPS menjawab, selain itu http://target."""
        code, out = self.curl_head(f"https://{target}", max_time=timeout,
                                   timeout=timeout + 2, follow=False, note="cek skema")
        return f"https://{target}" if code == 0 and out.strip() else f"http://{target}"

    def crawl_scope_args(self) -> list[str]:
        """Argumen katana supaya crawler tidak keluar scope.

        Field-scope bawaan katana adalah root domain (rdn), jadi tanpa ini
        crawler ikut merayapi subdomain yang dikecualikan (!blog.example.com)
        atau saudara target (-s api.example.com ikut merayapi www).
        """
        allow = list(self.scope.allow) if (self.scope is not None and self.scope.allow)             else ["*." + host_of(self.target)]
        deny = list(self.scope.deny) if self.scope is not None else []
        args: list[str] = []
        cs = url_regex(allow)
        if cs and len(cs) <= _MAX_REGEX:
            args += ["-cs", cs]
        else:
            # scope terlalu besar untuk satu regex: persempit ke host target saja
            args += ["-fs", "fqdn"]
        cos = url_regex(deny)
        if cos and len(cos) <= _MAX_REGEX:
            args += ["-cos", cos]
        elif cos:
            args = ["-fs", "fqdn"]
        return args

    def summary(self) -> str:
        return f"guard: {self.allowed} aksi diizinkan, {self.denied} ditolak"


class HttpResult:
    """Hasil curl_fetch. `status` 0 bila tidak ada respons HTTP."""

    def __init__(self, rc: int, url: str):
        self.rc = rc
        self.url = url                  # URL hop terakhir yang diminta
        self.status = 0
        self.headers: dict[str, str] = {}
        self.body = ""
        self.blocked_redirect = ""      # tujuan redirect yang ditolak scope

    @property
    def ok(self) -> bool:
        return self.rc == 0 and self.status > 0


def _parse_headers(path: str) -> dict[str, str]:
    """Header blok respons terakhir dari file -D curl, nama di-lowercase."""
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            raw = f.read()
    except OSError:
        return {}
    blocks = [b for b in raw.replace("\r\n", "\n").split("\n\n") if b.strip()]
    out: dict[str, str] = {}
    for line in (blocks[-1].splitlines() if blocks else []):
        if ":" in line and not line.lower().startswith("http/"):
            k, v = line.split(":", 1)
            out[k.strip().lower()] = v.strip()
    return out


class _ClosedGuard(Guard):
    """Dipakai saat tidak ada sesi aktif: semua kontak jaringan ditolak."""

    def __init__(self):
        super().__init__(target="", target_dir=None, scope=None, level="passive", deny_tools=())

    def check_tool(self, tool: str) -> tuple[bool, str]:
        return False, "tidak ada sesi guard aktif"


class _ScopedRedirect(urllib.request.HTTPRedirectHandler):
    def __init__(self, guard: Guard, tool: str, by_subject: bool):
        self._guard, self._tool, self._by_subject = guard, tool, by_subject

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not self._by_subject:
            ok, why = self._guard.check(self._tool, newurl)
            if not ok:
                self._guard.log("deny", self._tool, "redirect", why,
                                host=host_of(newurl), url=_short(newurl))
                return None     # urllib melempar HTTPError 3xx, hop tidak diikuti
            self._guard.log("allow", self._tool, "redirect", why,
                            host=host_of(newurl), url=_short(newurl))
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _short(url: str, limit: int = 300) -> str:
    return url if len(url) <= limit else url[:limit] + "..."


def _redirect_target(url: str, head: str) -> str | None:
    """URL tujuan redirect dari satu blok header `curl -sI`, atau None."""
    status, loc = "", ""
    for line in head.splitlines():
        low = line.lower()
        if low.startswith("http/"):
            parts = line.split()
            status = parts[1] if len(parts) > 1 else ""
        elif low.startswith("location:"):
            loc = line.split(":", 1)[1].strip()
    if not (status.startswith("3") and loc):
        return None
    nxt = urljoin(url, loc)
    return nxt if nxt.lower().startswith(("http://", "https://")) else None


# ── sesi ─────────────────────────────────────────────────────────

_CLOSED = _ClosedGuard()
_active: Guard | None = None
_active_lock = threading.Lock()


def current() -> Guard:
    return _active or _CLOSED


@contextmanager
def session(target: str, target_dir: str | None = None, scope=None,
            level: str | None = None, deny_tools=None, only_tools=None):
    """Buka sesi guard untuk satu target. Thread worker yang dibuat di dalam
    blok ini memakai sesi yang sama. Sesi bersarang memulihkan sesi luar.
    `only_tools`: bila diisi, hanya tool itu (dari TOOL_FASES) yang dijalankan."""
    global _active
    g = Guard(target, target_dir, scope, level, deny_tools, only_tools)
    with _active_lock:
        prev, _active = _active, g
    try:
        yield g
    finally:
        with _active_lock:
            _active = prev
