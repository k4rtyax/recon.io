"""
Mode TUI, antarmuka layar penuh untuk recon interaktif.
Log tiap fase dialirkan ke panel lewat sink di core.utils, jadi tidak ada
yang menulis langsung ke stdout selama TUI hidup.
"""

import os
import re
import threading
from collections import deque
from datetime import datetime

from rich.text import Text
from textual import work
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.theme import Theme
from textual.widgets import DataTable, Footer, Input, ProgressBar, RichLog, Static

from config import FASE_LIST, DEFAULT_OUTPUT_DIR, TOOL_FASES, TOOL_ALIASES
from core import utils


_HOST_RE = re.compile(r"\b((?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,})\b", re.I)
_FASE_RE = re.compile(r"(?:--fase|fase|fokus|fokusin)\s+([a-z0-9,\s]+)", re.I)
# nama tool sebagai kata utuh; "github" di dalam "github.com" tidak dihitung
_TOOL_NAMES = sorted(list(TOOL_FASES) + list(TOOL_ALIASES), key=len, reverse=True)
_TOOL_RE = re.compile(
    r"(?<![\w.-])(" + "|".join(re.escape(t) for t in _TOOL_NAMES) + r")(?![\w-]|\.\w)", re.I)
# kata sambung yang boleh ada di perintah sederhana tanpa perlu AI
_FILLER = {
    "recon", "scan", "jalankan", "jalanin", "run", "cek", "target", "domain",
    "pakai", "pake", "dengan", "pakek", "sama", "dan", "and", "saja", "aja", "doang",
    "cuma", "hanya", "only", "tool", "tools", "fase", "fokus", "fokusin", "di", "ke",
    "untuk", "buat", "yang", "the", "with", "using", "use",
}

_QUIT  = {"exit", "quit", "keluar", "q"}
_YES   = {"y", "ya", "yes", "ok", "oke", "lanjut", "gas"}
_NO    = {"n", "no", "nggak", "gak", "batal", "tidak"}

def _fancy_glyphs() -> bool:
    """Font bawaan conhost (Consolas, Lucida Console) tidak punya ✔ ▶ ↷ ◆ dan conhost
    tidak punya font fallback. RECON_GLYPHS=safe|fancy untuk memaksa."""
    forced = os.environ.get("RECON_GLYPHS", "").lower()
    if forced in {"safe", "fancy"}:
        return forced == "fancy"
    if os.name != "nt":
        return True
    # Windows Terminal / terminal VS Code punya font fallback
    return bool(os.environ.get("WT_SESSION") or os.environ.get("TERM_PROGRAM"))


# set "safe" hanya memakai glyph yang ada di Consolas dan Lucida Console
_G = {
    "ok": "✓", "err": "✗", "find": "◆",
    "done": "✔", "fail": "✗", "skip": "↷", "stop": "■",
    "spin": "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏",
} if _fancy_glyphs() else {
    "ok": "√", "err": "×", "find": "♦",
    "done": "√", "fail": "×", "skip": "»", "stop": "■",
    "spin": "|/-\\",
}

_MARK = {
    "info":    ("*", "dim"),
    "ok":      (_G["ok"], "bold green"),
    "warn":    ("!", "bold yellow"),
    "err":     (_G["err"], "bold red"),
    "section": ("─", "bold cyan"),
}

# status fase dari runner.on_fase, plus "idle" (tidak dipilih) dan "queued" (antre);
# mark "start" diganti frame spinner saat dirender
_FASE_MARK = {
    "idle":   ("·", "dim"),
    "queued": ("·", ""),
    "start":  (_G["spin"][0], "bold cyan"),
    "done":   (_G["done"], "bold green"),
    "fail":   (_G["fail"], "bold red"),
    "skip":   (_G["skip"], "dim"),
    "stop":   (_G["stop"], "bold yellow"),
}
_FASE_END = {"done", "fail", "skip", "stop"}

# teks status di kanan baris fase; "start"/"done" menampilkan durasi
_FASE_LABEL = {
    "queued": ("antre", "dim"),
    "fail":   ("gagal", "bold red"),
    "skip":   ("lewat", "dim"),
    "stop":   ("stop",  "bold yellow"),
}
_FASE_W = 26   # lebar isi panel fase (#side width - border - padding)

# palet kalem: struktur abu netral, satu aksen, warna jenuh hanya untuk status/severity.
# ganti lewat RECON_THEME atau ctrl+p → theme
_THEMES = [
    Theme(  # grafit + teal (default)
        name="recon", dark=True,
        primary="#7fb4b5", secondary="#9a8fbf", accent="#7fb4b5",
        foreground="#c5c8ce", background="#121417", surface="#16191d", panel="#1d2126",
        success="#8db87a", warning="#d6a85c", error="#d0716a",
    ),
    Theme(  # arang + amber
        name="recon-amber", dark=True,
        primary="#d9a35b", secondary="#a58a6a", accent="#d9a35b",
        foreground="#d0cdc6", background="#141414", surface="#181818", panel="#202020",
        success="#9fb87a", warning="#e5c07b", error="#d26b5e",
    ),
    Theme(  # slate + biru lembut
        name="recon-slate", dark=True,
        primary="#8aa4c8", secondary="#a99bc9", accent="#8aa4c8",
        foreground="#c8ccd4", background="#14171c", surface="#181c22", panel="#1f242b",
        success="#93b886", warning="#d1a660", error="#cc6f6f",
    ),
]

# nama warna ANSI di style Rich dipetakan ke warna theme aktif; tanpa ini Rich memakai
# palet terminal (Campbell di Windows Terminal sangat jenuh)
_ANSI_TO_THEME = {"cyan": "accent", "green": "success", "yellow": "warning",
                  "red": "error", "white": "background"}
_ANSI_RE = re.compile(r"\b(cyan|green|yellow|red|white)\b")

_SEV_STYLE = {
    "CRITICAL": "bold white on red",
    "HIGH":     "bold red",
    "MEDIUM":   "bold yellow",
    "LOW":      "bold",   # netral: aksen theme amber terlalu mirip warna MEDIUM
}

_STOP_WINDOW = 3.0   # detik antara dua tekanan ctrl+x


def _clock(secs: float) -> str:
    # clamp negatif (jam dinding mundur: NTP step / ganti DST) → 00:00
    secs = max(int(secs), 0)
    return f"{secs // 60:02d}:{secs % 60:02d}"


def _short_path(path: str, width: int) -> str:
    """Relatif ke cwd kalau bisa, lalu potong dari kiri supaya muat satu baris."""
    try:
        rel = os.path.relpath(path)
        if not rel.startswith(".."):
            path = rel
    except ValueError:   # beda drive di Windows
        pass
    return path if len(path) <= width else "…" + path[-(width - 1):]


def _clean_target(raw: str) -> str:
    t = raw.strip().replace("http://", "").replace("https://", "")
    if t.startswith("*."):
        t = t[2:]
    return t.rstrip("/")


def _parse_local(text: str) -> dict | None:
    """Intent tanpa AI: '<domain>', 'recon <domain> fase urls,js', atau
    '<domain> pakai subfinder, httpx'. Key 'simple' False bila teks memuat
    kata lain yang tidak dipahami parser ini (sebaiknya diteruskan ke AI)."""
    host = _HOST_RE.search(text)
    if not host:
        return None

    fases = None
    m = _FASE_RE.search(text)
    if m:
        picked = [f.strip() for f in re.split(r"[,\s]+", m.group(1)) if f.strip()]
        fases  = [f for f in picked if f in FASE_LIST] or None

    tools = []
    for t in _TOOL_RE.findall(text):
        t = TOOL_ALIASES.get(t.lower(), t.lower())
        if t not in tools:
            tools.append(t)

    rest = _TOOL_RE.sub(" ", text.replace(host.group(1), " "))
    words = [w for w in re.split(r"[^a-z0-9-]+", rest.lower()) if w]
    simple = all(w in _FILLER or w in FASE_LIST for w in words)

    return {"action": "run", "target": host.group(1), "fases": fases,
            "tools": tools or None, "simple": simple}


class ReconTUI(App):
    # bingkai round (╭╮╰╯) dipakai karena glyph-nya tersedia di Consolas (vkey/hkey ▕ ▔ tidak).
    # #status dan #prompt tidak di-dock: dock bottom yang sama saling timpa dengan Footer
    CSS = """
    Screen { background: $background; }

    #topbar {
        dock: top;
        height: 1;
        background: $panel;
        padding: 0 1;
    }

    #tb-left  { width: 1fr; }
    #tb-right { width: auto; color: $text-muted; }

    #main { width: 100%; height: 1fr; }

    .box {
        border: round $foreground 14%;
        border-title-color: $foreground 70%;
        border-title-style: bold;
        border-subtitle-color: $text-muted;
        background: $background;
    }

    .box:focus-within { border: round $accent 60%; border-title-color: $accent; }

    #left { width: 30; margin-left: 1; }
    #side { height: auto; padding: 0 1; }
    #info { height: 1fr; padding: 0 1; }

    #log, #findings {
        scrollbar-background: $surface;
        scrollbar-background-hover: $surface;
        scrollbar-background-active: $surface;
        scrollbar-color: $foreground 18%;
        scrollbar-color-hover: $foreground 35%;
        scrollbar-color-active: $accent;
    }
    #total { margin-bottom: 1; }
    #total Bar { width: 1fr; }
    #total Bar > .bar--bar { color: $accent; background: $panel; }
    #total Bar > .bar--complete { color: $success; background: $panel; }

    .fase { height: 1; }
    .fase.-running { background: $accent 12%; }

    #right { width: 1fr; margin: 0 1; }

    #log {
        background: $surface;
        padding: 0 1;
        scrollbar-size-vertical: 1;
    }

    #findings {
        display: none;
        height: auto;
        max-height: 12;
        background: $surface;
        border-title-color: $warning 85%;
    }

    #right.has-findings #findings { display: block; }
    #findings > .datatable--header { background: transparent; color: $text-muted; text-style: bold; }
    #findings > .datatable--cursor { background: $accent 20%; }

    #status {
        height: 1;
        color: $text-muted;
        padding: 0 2;
    }

    #prompt {
        height: 1;
        margin: 0 1;
        border: none;
        border-left: outer $foreground 25%;
        background: $panel;
        padding: 0 1;
    }

    #prompt:focus { border-left: outer $accent; }

    Footer { background: $background; padding: 0 1; }
    Footer FooterKey { background: transparent; }
    Footer FooterKey .footer-key--key { color: $foreground; background: transparent; text-style: bold; }
    Footer FooterKey .footer-key--description { color: $foreground 50%; }
    Footer.-compact FooterKey { margin-right: 3; }
    """

    # urutan = urutan di footer; key_display supaya tampil "ctrl+x", bukan "^x"
    BINDINGS = [
        Binding("ctrl+x", "stop",   "stop scan", key_display="ctrl+x", priority=True),
        Binding("ctrl+t", "temuan", "temuan",    key_display="ctrl+t", priority=True),
        Binding("ctrl+l", "bersih", "bersihkan", key_display="ctrl+l"),
        Binding("escape", "batal",  "batal",     key_display="esc"),
        Binding("ctrl+c", "keluar", "keluar",    key_display="ctrl+c", priority=True),
    ]

    def __init__(self, output_dir: str = DEFAULT_OUTPUT_DIR, scope=None, autorun: dict | None = None):
        super().__init__()
        # autorun {"target", "fases", "resume", "tools"}: langsung recon tanpa konfirmasi (-d target --tui)
        self.autorun    = autorun
        self.output_dir = output_dir
        self.scope      = scope
        self.target: str | None     = None
        self.target_dir: str | None = None
        self.pending: dict | None   = None
        self.running    = False
        self.stopping   = False
        self.quit_after = False
        self.stop_armed: datetime | None = None
        self._disarm_timer = None   # Timer disarm ctrl+x yang masih menunggu
        self.fase_done  = 0
        self.fase_total = 0
        # fase -> [status, waktu mulai, waktu selesai]
        self.fase_state: dict[str, list] = {f: ["idle", None, None] for f in FASE_LIST}
        self.started: datetime | None = None
        self.history: list[str] = []
        self.findings: list[dict] = []
        self.use_ai = False
        self.ai_name = ""
        # baris dari thread worker, di-flush berkala oleh thread UI
        self._queue: deque = deque()
        self._tick = 0   # frame spinner fase yang berjalan
        # nama ANSI -> hex theme aktif, diisi _load_palette
        self._pal: dict[str, str] = {k: k for k in _ANSI_TO_THEME}

    # ── layout ───────────────────────────────────────────────────

    def compose(self) -> ComposeResult:
        with Horizontal(id="topbar"):
            yield Static(id="tb-left")
            yield Static(id="tb-right")
        with Horizontal(id="main"):
            with Vertical(id="left"):
                with Vertical(id="side", classes="box"):
                    yield ProgressBar(total=len(FASE_LIST), show_eta=False, id="total")
                    for f in FASE_LIST:
                        yield Static(id=f"fase-{f}", classes="fase")
                yield Static(id="info", classes="box")
            with Vertical(id="right"):
                # min_width bawaan 78: di panel lebih sempit baris tidak dibungkus dan muncul scroll horizontal
                yield RichLog(id="log", classes="box", wrap=True, auto_scroll=True, max_lines=5000, min_width=20)
                yield DataTable(id="findings", classes="box", cursor_type="row", zebra_stripes=True)
        yield Static("", id="status")
        yield Input(placeholder="sebut target, mis. example.com fokus urls,js", id="prompt")
        yield Footer(compact=True, show_command_palette=False)

    def on_mount(self):
        for theme in _THEMES:
            self.register_theme(theme)
        # TEXTUAL_THEME tetap dihormati kalau user memilih theme sendiri
        if not os.environ.get("TEXTUAL_THEME"):
            wanted = os.environ.get("RECON_THEME", "recon")
            self.theme = wanted if wanted in self.available_themes else "recon"
        self._load_palette()
        self.theme_changed_signal.subscribe(self, self._on_theme_changed)
        self.query_one("#side").border_title = "fase"
        self.query_one("#info").border_title = "ringkasan"
        self.query_one("#log").border_title = "log"

        utils.set_sink(self._sink)
        self.set_interval(0.1, self._flush)
        self.set_interval(1.0, self._refresh_topbar)
        self.set_interval(0.2, self._refresh_running)
        self._refresh_topbar()
        for f in FASE_LIST:
            self._render_fase(f)
        self.query_one("#findings", DataTable).add_columns("severity", "jenis", "detail")

        from core import ai
        self.use_ai = ai.available()
        self.ai_name = ai.provider_name() if self.use_ai else ""
        self._render_info()
        self._set_status("")

        self._say("recon.io, mode TUI", "bold cyan")
        if self.use_ai:
            self._say(f"AI aktif ({self.ai_name}), bicara biasa saja.", "dim")
        else:
            self._say("AI belum dikonfigurasi, pakai perintah langsung.", "dim")
            self._say("contoh: example.com fokus urls,js   |   recon api.example.com", "dim")
        self._say("ketik 'fase' untuk daftar fase, 'keluar' untuk berhenti.", "dim")
        self._blank()
        self.query_one("#prompt", Input).focus()

        if self.autorun:
            run = self.autorun
            self._say(f"recon: {run['target']}  ·  {', '.join(run['fases'])}", "bold")
            if run.get("tools"):
                self._say(f"tool : {', '.join(run['tools'])} (tool lain dilewati)", "bold")
            self._start(run["target"], run["fases"], run.get("resume", False), run.get("tools"))

    def on_unmount(self):
        utils.set_sink(None)

    # ── warna ────────────────────────────────────────────────────

    def _load_palette(self):
        css = self.get_css_variables()
        self._pal = {name: css[var] for name, var in _ANSI_TO_THEME.items()}

    def _on_theme_changed(self, _theme):
        # baris log lama tetap warna lama; panel yang dirender ulang ikut theme baru
        self._load_palette()
        for f in FASE_LIST:
            self._render_fase(f)
        self._render_info()
        self._refresh_topbar()

    def _st(self, style: str) -> str:
        """Style Rich dengan nama warna ANSI diganti warna theme aktif."""
        return _ANSI_RE.sub(lambda m: self._pal[m.group(1)], style) if style else style

    # ── tulis ke panel ───────────────────────────────────────────

    def _ui(self, fn, *args):
        """Jalankan fn di thread UI, aman dipanggil dari thread worker."""
        if threading.current_thread() is threading.main_thread():
            fn(*args)
        else:
            self.call_from_thread(fn, *args)

    def _sink(self, level: str, msg: str, data: dict | None = None):
        """Dipanggil modul fase, sering dari thread worker. Cukup antre: call_from_thread
        per baris membuat worker menunggu UI setiap kali tool mengeluarkan output."""
        self._queue.append((level, msg, data))

    def _flush(self):
        # temuan ikut antrean yang sama supaya urutannya di log tetap benar
        while self._queue:
            level, msg, data = self._queue.popleft()
            if level == "finding" and data:
                self._add_finding(data)
            else:
                self._write(level, msg)

    def _on_fase(self, fase: str, status: str):
        """Callback runner.on_fase, dipanggil dari thread worker."""
        self._ui(self._set_fase, fase, status)

    def _write(self, level: str, msg: str):
        log = self.query_one("#log", RichLog)

        if level == "section":
            log.write(Text(f"\n── {msg} ──", style=self._st("bold cyan")))
            return

        mark, style = _MARK.get(level, ("*", "cyan"))
        line = Text()
        line.append(f"{datetime.now():%H:%M:%S} ", style="dim")
        line.append(f"{mark} ", style=self._st(style))
        line.append(msg, style=self._st("bold yellow" if level == "warn" else
                                        ("bold red" if level == "err" else "")))
        log.write(line)

    def _say(self, msg: str, style: str = ""):
        self.query_one("#log", RichLog).write(Text(msg, style=self._st(style)))

    def _blank(self):
        self.query_one("#log", RichLog).write("")

    def _echo_user(self, msg: str):
        line = Text()
        line.append("› ", style=self._st("bold cyan"))
        line.append(msg, style="bold")
        self._blank()
        self.query_one("#log", RichLog).write(line)

    def _set_status(self, msg: str, style: str = "dim"):
        if not msg and not self.running:
            msg, style = "siap · ketik target lalu enter, 'bantuan' untuk contoh", "dim"
        self.query_one("#status", Static).update(Text(msg, style=self._st(style)))

    # ── panel ringkasan ──────────────────────────────────────────

    def _render_info(self):
        label_w = 9
        out = Text(no_wrap=True, overflow="ellipsis")

        def row(label: str, value: str, style: str = ""):
            out.append(f"{label:<{label_w}}", style="dim")
            out.append(f"{value}\n", style=self._st(style))

        row("target", self.target or "-", "bold" if self.target else "dim")
        row("output", _short_path(self.target_dir or self.output_dir, _FASE_W - label_w))
        row("scope", "aktif" if self.scope is not None else "-", "green" if self.scope is not None else "dim")
        row("AI", self.ai_name or "off", "green" if self.ai_name else "dim")
        out.append("\n")

        # severity dua kolom supaya panel tetap muat di jendela pendek
        counts = {sev: 0 for sev in _SEV_STYLE}
        for f in self.findings:
            if f["severity"] in counts:
                counts[f["severity"]] += 1
        short = {"CRITICAL": "crit", "HIGH": "high", "MEDIUM": "med", "LOW": "low"}
        for pair in (("CRITICAL", "HIGH"), ("MEDIUM", "LOW")):
            for i, sev in enumerate(pair):
                n = counts[sev]
                out.append(f"{short[sev]:<{label_w if i == 0 else 6}}", style="dim")
                out.append(str(n), style=self._st(_SEV_STYLE[sev]) if n else "dim")
                if i == 0:
                    out.append(" " * (4 - len(str(n))))
            out.append("\n")
        out.rstrip()
        self.query_one("#info", Static).update(out)

    # ── panel temuan ─────────────────────────────────────────────

    def _add_finding(self, f: dict):
        sev, kind, detail = f["severity"], f["kind"], f["detail"]
        style = self._st(_SEV_STYLE.get(sev, ""))
        table = self.query_one("#findings", DataTable)
        table.add_row(Text(sev, style=style), Text(kind, style="bold"), Text(detail))
        table.move_cursor(row=table.row_count - 1)
        self.findings.append(f)
        self.query_one("#right").add_class("has-findings")
        self._refresh_findings_title()
        self._refresh_topbar()
        self._render_info()

        # tetap satu baris di log supaya urutan kejadian terbaca
        line = Text()
        line.append(f"{datetime.now():%H:%M:%S} ", style="dim")
        line.append(f"{_G['find']} ", style=style or self._st("bold yellow"))
        line.append(f"[{sev}] {kind}: ", style=style or self._st("bold yellow"))
        line.append(detail)
        self.query_one("#log", RichLog).write(line)

    def _refresh_findings_title(self):
        counts: dict[str, int] = {}
        for f in self.findings:
            counts[f["kind"]] = counts.get(f["kind"], 0) + 1
        title = f"temuan {len(self.findings)}"
        if counts:
            title += "  ·  " + " · ".join(f"{k} {n}" for k, n in counts.items())
        self.query_one("#findings", DataTable).border_title = title

    def _reset_findings(self):
        self.findings = []
        self.query_one("#findings", DataTable).clear()
        self.query_one("#right").remove_class("has-findings")
        self._render_info()

    # ── panel fase ───────────────────────────────────────────────

    def _reset_fases(self, picked: list[str]):
        for f in FASE_LIST:
            self.fase_state[f] = ["queued" if f in picked else "idle", None, None]
            self._render_fase(f)
        self.fase_done  = 0
        self.fase_total = len(picked)
        self.query_one("#total", ProgressBar).update(total=len(picked), progress=0)

    def _set_fase(self, fase: str, status: str):
        state = self.fase_state.get(fase)
        if state is None:
            return
        now = datetime.now()
        if status == "start":
            state[:] = ["start", now, None]
        else:
            state[0] = status
            state[2] = now
            if status in _FASE_END:
                self.fase_done += 1
                self.query_one("#total", ProgressBar).update(progress=self.fase_done)
        self._render_fase(fase)
        self._refresh_topbar()

    def _render_fase(self, fase: str):
        status, t0, t1 = self.fase_state[fase]
        mark, style = _FASE_MARK[status]
        if status == "start":
            spin = _G["spin"]
            mark = spin[self._tick % len(spin)]

        # kanan: durasi untuk fase berjalan/selesai, label status untuk sisanya
        if status in {"start", "done"} and t0:
            right = _clock(((t1 or datetime.now()) - t0).total_seconds())
            right_style = "bold cyan" if status == "start" else "green"
        else:
            right, right_style = _FASE_LABEL.get(status, ("", ""))

        line = Text()
        line.append(f"{mark} ", style=self._st(style))
        name_style = "dim" if status in {"idle", "skip"} else ("bold" if status == "start" else "")
        line.append(fase.ljust(_FASE_W - 2 - len(right)), style=name_style)
        line.append(right, style=self._st(right_style))

        row = self.query_one(f"#fase-{fase}", Static)
        row.set_class(status == "start", "-running")
        row.update(line)

    def _refresh_running(self):
        self._tick += 1
        for f, (status, _, _) in self.fase_state.items():
            if status == "start":
                self._render_fase(f)

    def _refresh_topbar(self):
        left = Text("recon.io", style=self._st("bold cyan"))
        if self.target:
            left.append("  ›  ", style="dim")
            left.append(self.target, style="bold")
        self.query_one("#tb-left", Static).update(left)

        bits = [] if self.running else ["siap"]
        if self.started and self.running:
            bits.append(_clock((datetime.now() - self.started).total_seconds()))
        if self.fase_total:
            bits.append(f"{self.fase_done}/{self.fase_total} fase")
        if self.findings:
            bits.append(f"{len(self.findings)} temuan")
        self.query_one("#tb-right", Static).update("  ·  ".join(bits))

    # ── input ────────────────────────────────────────────────────

    def on_input_submitted(self, event: Input.Submitted):
        text = event.value.strip()
        event.input.value = ""
        if not text:
            return

        self._echo_user(text)
        cmd = text.strip("'\"`. ").lower()

        if cmd in _QUIT:
            self.action_keluar()
            return
        if cmd in {"fase", "fases", "list-fase"}:
            self._say("fase tersedia: " + ", ".join(FASE_LIST), "cyan")
            return
        if cmd in {"tool", "tools", "list-tool"}:
            for t, fs in TOOL_FASES.items():
                self._say(f"{t:<18} {', '.join(fs)}", "cyan")
            return
        if cmd in {"bantuan", "help", "?"}:
            self._help()
            return

        if self.pending:
            self._answer_confirm(cmd)
            return

        if self.running:
            self._say("masih ada recon berjalan, tunggu selesai atau ctrl+x dua kali untuk stop.", "bold yellow")
            return

        self._handle(text)

    def _help(self):
        self._say("example.com                 jalankan semua fase", "cyan")
        self._say("example.com fokus urls,js   pilih fase tertentu", "cyan")
        self._say("example.com pakai subfinder,httpx   hanya tool itu", "cyan")
        self._say("fase / tools                daftar fase / tool", "cyan")
        self._say("keluar                      tutup TUI", "cyan")

    def _handle(self, text: str):
        got = _parse_local(text)

        # parser lokal hanya dipakai untuk perintah yang ia pahami seluruhnya;
        # kalimat bebas ("subdomain aja tapi yang pasif") diteruskan ke AI
        if self.use_ai and (not got or not got.get("simple")):
            self._set_status("menghubungi AI...")
            got = self._ask_ai(text) or got
            self._set_status("")

        if not got:
            self._say("target tidak terbaca, sebut domainnya, mis. example.com", "bold yellow")
            return

        if got.get("action") != "run":
            msg = (got.get("message") or "").strip()
            if msg:
                self._say(msg, "green")
                from core import ai
                note = ai.scope_note(msg, self.scope, self.target or "")
                if note:
                    self._say(note, "bold yellow")
            return

        target = _clean_target(got.get("target") or "")
        if not target:
            self._say("target mana yang mau di-recon?", "bold yellow")
            return

        if self.scope is not None:
            in_scope, reason = self.scope.check(target)
            if not in_scope:
                self._say(f"{target} di luar scope ({reason}), tidak dijalankan.", "bold red")
                return

        from core import guard
        fases, tools, unknown = guard.plan(got.get("fases"), got.get("tools"))
        if unknown:
            self._say(f"tool tidak dikenal, diabaikan: {', '.join(unknown)}", "bold yellow")
        if tools == []:
            self._say("tidak ada tool yang dikenal, ketik 'tools' untuk daftarnya.", "bold yellow")
            return
        self.pending = {"target": target, "fases": fases, "tools": tools}
        self._blank()
        self._say(f"rencana: {target}  ·  {', '.join(fases)}", "bold")
        if tools:
            self._say(f"tool   : {', '.join(tools)} (tool lain dilewati)", "bold")
        self._say(f"output : {self.output_dir}", "dim")
        self._set_status("jalankan? [y/n]", "bold yellow")

    def _ask_ai(self, text: str) -> dict | None:
        from core import ai
        try:
            got = ai.intent(text, self.history)
        except Exception as exc:
            self._say(f"AI gagal: {exc}", "bold red")
            return None
        if got:
            self.history += [f"USER: {text}", f"AI: {got.get('action')}"]
        return got

    def _answer_confirm(self, cmd: str):
        plan = self.pending
        self.pending = None
        self._set_status("")

        if cmd not in _YES:
            if cmd in _NO:
                self._say("oke, dibatalkan.", "dim")
            else:
                self._say("dibatalkan, jawab y atau n.", "dim")
            return

        self._start(plan["target"], plan["fases"], tools=plan.get("tools"))

    # ── eksekusi recon ───────────────────────────────────────────

    def _start(self, target: str, fases: list[str], resume: bool = False, tools=None):
        self.target     = target
        self.target_dir = None
        self._reset_fases(fases)
        self._reset_findings()
        self.started    = datetime.now()
        self.running    = True
        self.stopping   = False
        self.refresh_bindings()
        self._set_status("recon berjalan...", "bold green")
        self._run_recon(target, fases, resume, tools)

    @work(thread=True, exclusive=True)
    def _run_recon(self, target: str, fases: list[str], resume: bool = False, tools=None):
        from core.runner import run_target
        try:
            target_dir = run_target(
                target=target, output_dir=self.output_dir, fases=fases,
                resume=resume, on_fase=self._on_fase, scope=self.scope,
                only_tools=tools,
            )
        except Exception as exc:
            self.call_from_thread(self._finish, None, str(exc))
            return
        self.call_from_thread(self._finish, target_dir, "")

    def _finish(self, target_dir: str | None, error: str):
        # sisa log dari worker harus tampil sebelum pesan selesai
        self._flush()
        stopped = self.stopping
        self.running    = False
        self.stopping   = False
        self.stop_armed = None
        self.refresh_bindings()
        if self.quit_after:
            self.exit()
            return
        self._set_status("")
        self._refresh_topbar()
        if error:
            self._say(f"recon gagal: {error}", "bold red")
            return
        self.target_dir = target_dir
        self._render_info()
        self._blank()
        if stopped:
            self._say(f"recon dihentikan, hasil sebagian di {target_dir}", "bold yellow")
        else:
            self._say(f"selesai, hasil di {target_dir}", "bold green")
        self.query_one("#prompt", Input).focus()

    # ── aksi keybinding ──────────────────────────────────────────

    def check_action(self, action: str, parameters) -> bool | None:
        # ctrl+x hanya tampil di footer selama recon berjalan
        if action == "stop":
            return self.running
        return True

    def action_stop(self):
        if not self.running or self.stopping:
            return
        now = datetime.now()
        if self.stop_armed and (now - self.stop_armed).total_seconds() <= _STOP_WINDOW:
            self._stop_scan()
            return
        self.stop_armed = now
        self._set_status("tekan ctrl+x lagi untuk menghentikan recon", "bold yellow")
        # batalkan timer disarm lama supaya tidak mematikan arm yang baru ini
        prev = getattr(self, "_disarm_timer", None)
        if prev is not None:
            prev.stop()
        self._disarm_timer = self.set_timer(_STOP_WINDOW, lambda: self._disarm_stop(now))

    def _disarm_stop(self, armed=None):
        self._disarm_timer = None
        # timer basi: arm sudah berganti / dipanggil tanpa penanda arm → jangan disarm
        if armed is None or armed != self.stop_armed:
            return
        if not self.stopping and self.running:
            self.stop_armed = None
            self._set_status("recon berjalan...", "bold green")

    def _stop_scan(self):
        self.stopping   = True
        self.stop_armed = None
        self._set_status("menghentikan recon...", "bold yellow")
        self._say("menghentikan recon, menunggu proses tool berhenti...", "bold yellow")
        utils.cancel_all()

    def action_keluar(self):
        """Keluar; kalau recon masih jalan, hentikan dulu supaya tidak ada proses yatim."""
        if not self.running or self.quit_after:
            # ctrl+c kedua saat menunggu proses berhenti: paksa keluar
            self.exit()
            return
        self.quit_after = True
        if not self.stopping:
            self._stop_scan()

    def action_temuan(self):
        """Pindah fokus antara tabel temuan dan prompt."""
        table = self.query_one("#findings", DataTable)
        if table.has_focus or not self.findings:
            self.query_one("#prompt", Input).focus()
        else:
            table.focus()

    def action_batal(self):
        if not self.query_one("#prompt", Input).has_focus:
            self.query_one("#prompt", Input).focus()
        if self.pending:
            self.pending = None
            self._set_status("")
            self._say("dibatalkan.", "dim")

    def action_bersih(self):
        self.query_one("#log", RichLog).clear()


def run_tui(output_dir: str = DEFAULT_OUTPUT_DIR, scope=None, autorun: dict | None = None):
    ReconTUI(output_dir=output_dir, scope=scope, autorun=autorun).run()
