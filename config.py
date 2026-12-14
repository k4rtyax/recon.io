import os

# ─── DEFAULT SETTINGS ───────────────────────────────────────────
# Semua bisa di-override via environment variable.

_RECON_DIR = os.path.dirname(os.path.realpath(__file__))


def _load_env(path=None):
    if path is None:
        path = os.path.join(_RECON_DIR, ".env")
    if not os.path.exists(path):
        return
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if "=" in line:
                key, _, val = line.partition("=")
                os.environ.setdefault(key.strip(), val.strip().strip("'\""))

_load_env()

def _setup_path():
    # Tambahkan path Go bin dan local python bin ke PATH environment process
    # agar tools terdeteksi meskipun tidak ada di PATH shell non-interactive.
    go_bin = os.path.expanduser("~/go/bin")
    local_bin = os.path.expanduser("~/.local/bin")
    paths_to_add = [go_bin, local_bin]
    
    current_path = os.environ.get("PATH", "")
    paths = current_path.split(os.pathsep)
    
    for path in paths_to_add:
        if os.path.exists(path) and path not in paths:
            paths.insert(0, path)
            
    os.environ["PATH"] = os.pathsep.join(paths)

_setup_path()


def _env_int(name, default):
    # Env var non-numerik tidak boleh membuat package gagal di-import.
    try:
        return int(os.environ.get(name, default))
    except (TypeError, ValueError):
        return int(default)

DEFAULT_OUTPUT_DIR = os.environ.get(
    "RECON_OUTPUT_DIR",
    os.path.join(os.getcwd(), "results"),
)

DEFAULT_TIMEOUT = _env_int("RECON_TIMEOUT", "300")

DEFAULT_USER_AGENT = os.environ.get(
    "RECON_USER_AGENT",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
)

# ─── TIMEOUT PER FASE ──────────────────────────────────────────
# Bisa di-override via env: RECON_TIMEOUT_SUBDOMAIN=600 dll.
TIMEOUTS = {
    "subdomain":   _env_int("RECON_TIMEOUT_SUBDOMAIN", "300"),
    "dns":         _env_int("RECON_TIMEOUT_DNS", "60"),
    "ports":       _env_int("RECON_TIMEOUT_PORTS", "300"),
    "fingerprint": _env_int("RECON_TIMEOUT_FINGERPRINT", "120"),
    "urls":        _env_int("RECON_TIMEOUT_URLS", "180"),
    "js":          _env_int("RECON_TIMEOUT_JS", "300"),
    "params":      _env_int("RECON_TIMEOUT_PARAMS", "300"),
    "security":    _env_int("RECON_TIMEOUT_SECURITY", "360"),
    "dirbrute":    _env_int("RECON_TIMEOUT_DIRBRUTE", "600"),
    "api":         _env_int("RECON_TIMEOUT_API", "180"),
    "buckets":     _env_int("RECON_TIMEOUT_BUCKETS", "240"),
}

# ─── TOOL PATHS ─────────────────────────────────────────────────
# Override via env: RECON_TOOL_NMAP=/usr/local/bin/nmap dll.
TOOLS = {
    "subfinder":    os.environ.get("RECON_TOOL_SUBFINDER",   "subfinder"),
    "alterx":       os.environ.get("RECON_TOOL_ALTERX",      "alterx"),
    "dnsx":         os.environ.get("RECON_TOOL_DNSX",        "dnsx"),
    "tlsx":         os.environ.get("RECON_TOOL_TLSX",        "tlsx"),
    "httpx":        os.environ.get("RECON_TOOL_HTTPX",       "httpx"),
    "nmap":         os.environ.get("RECON_TOOL_NMAP",        "nmap"),
    "wafw00f":      os.environ.get("RECON_TOOL_WAFW00F",     "wafw00f"),
    "katana":       os.environ.get("RECON_TOOL_KATANA",      "katana"),
    "nuclei":       os.environ.get("RECON_TOOL_NUCLEI",      "nuclei"),
    "ffuf":         os.environ.get("RECON_TOOL_FFUF",        "ffuf"),
    "naabu":        os.environ.get("RECON_TOOL_NAABU",       "naabu"),
    # Tier 1 & 2
    "amass":        os.environ.get("RECON_TOOL_AMASS",       "amass"),
    "github-subdomains": os.environ.get("RECON_TOOL_GITHUB_SUBDOMAINS", "github-subdomains"),
    "gau":          os.environ.get("RECON_TOOL_GAU",         "gau"),
    "waybackurls":  os.environ.get("RECON_TOOL_WAYBACKURLS", "waybackurls"),
    "arjun":        os.environ.get("RECON_TOOL_ARJUN",       "arjun"),
    "subzy":        os.environ.get("RECON_TOOL_SUBZY",       "subzy"),
    # System tools
    "curl":         os.environ.get("RECON_TOOL_CURL",        "curl"),
    "dig":          os.environ.get("RECON_TOOL_DIG",         "dig"),
    "whois":        os.environ.get("RECON_TOOL_WHOIS",       "whois"),
}

# ─── FASE MAPPING ───────────────────────────────────────────────
FASE_LIST = [
    "subdomain",
    "dns",
    "ports",
    "fingerprint",
    "urls",
    "js",
    "params",
    "security",
    "dirbrute",
    "api",
    "buckets",
]

# Tool yang bisa dipilih user (--tools, atau "subfinder sama httpx saja" di chat),
# beserta fase tempat tool itu dipakai; fase pertama = fase utamanya. Tool di
# luar daftar ini (curl, http, resolve, wordlist, bucket-probe) adalah alat
# pendukung dan selalu aktif.
TOOL_FASES = {
    "subfinder":         ["subdomain"],
    "amass":             ["subdomain"],
    "github-subdomains": ["subdomain"],
    "osint":             ["subdomain"],
    "tlsx":              ["subdomain"],
    "alterx":            ["subdomain"],
    "dnsx":              ["subdomain", "dns"],
    "httpx":             ["subdomain", "fingerprint"],
    "dig":               ["dns"],
    "whois":             ["dns"],
    "naabu":             ["ports"],
    "nmap":              ["ports"],
    "wafw00f":           ["fingerprint"],
    "katana":            ["urls"],
    "gau":               ["urls"],
    "waybackurls":       ["urls"],
    "arjun":             ["params"],
    "nuclei":            ["security"],
    "subzy":             ["security"],
    "ffuf":              ["dirbrute"],
}

# Sebutan lain yang sering dipakai user untuk tool di atas.
TOOL_ALIASES = {
    "crtsh": "osint", "crt.sh": "osint", "wayback": "waybackurls",
    "github": "github-subdomains", "dig-axfr": "dig",
}

# ─── URL CATEGORIES ─────────────────────────────────────────────
# Digunakan oleh modules/urls.py untuk klasifikasi multi-kategori.
# Setiap kategori menghasilkan file tersendiri di output/urls/.

URL_CATEGORIES = {
    # Parameter yang sering jadi entry point SSRF / open redirect
    "ssrf_prone": {
        "params": [
            "url", "uri", "path", "redirect", "next", "return", "return_url",
            "callback", "dest", "destination", "target", "rurl", "redirect_url",
            "include", "load", "fetch", "open", "proxy", "src", "source", "ref",
        ],
    },
    # ID numerik / UUID di path → candidate IDOR
    "idor_hint": {
        "path_regex": [
            r"/\d{4,}(?:/|$)",
            r"/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?:/|$)",
        ],
        "params": ["id", "user_id", "account_id", "order_id", "invoice_id", "doc_id", "uid"],
    },
    # Endpoint versi lama, sering kurang di-maintain
    "old_version": {
        "path_segments": ["v1", "v2", "v0", "v3", "v4", "rest"],
        "path_regex": [r"/api/v\d+(?:/|$)", r"/rest/v\d+(?:/|$)"],
    },
    # Tool internal / debug yang tidak sengaja publik
    "exposed_tool": {
        "path_segments": [
            "actuator", "graphql", "swagger", "api-docs", "redoc", "_debug",
            "jolokia", "jmx-console", "web-console", "heapdump", "threaddump",
            "metrics", "health", "env", "beans", "mappings",
        ],
    },
    # Parameter yang rawan path traversal / LFI
    "path_traversal": {
        "params": [
            "file", "filename", "path", "template", "include", "page",
            "view", "document", "folder", "root", "dir", "layout", "module",
        ],
    },
}

# ─── SECRET PATTERNS (regex) ────────────────────────────────────
# Setiap pattern dirancang untuk mencocokkan format credential spesifik,
# bukan string generik. Meminimalkan false positive.
SECRET_PATTERNS = [
    # ── API keys dengan value nyata (min 16 char, wajib dalam quotes) ──
    r"api[_-]?key['\"]?\s*[=:]\s*['\"][a-zA-Z0-9_\-]{16,}['\"]",
    r"secret[_-]?key['\"]?\s*[=:]\s*['\"][a-zA-Z0-9_\-]{16,}['\"]",
    # ── Password/credential dengan value dalam quotes ──
    r"(?:password|passwd|pwd)['\"]?\s*[=:]\s*['\"][^'\"]{8,}['\"]",
    # ── Cloud provider keys (format spesifik) ──
    r"AKIA[0-9A-Z]{16}",                                  # AWS Access Key ID
    r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36,}",        # GitHub tokens
    # OpenAI/Anthropic (sk-..., sk-proj-..., sk-ant-...): tidak boleh diawali
    # karakter kata (hindari "disk-"/"kiosk-") dan wajib ada segmen >=20 char
    # tanpa '-' yang memuat huruf+digit, agar kebab-case biasa tidak cocok.
    r"(?<![A-Za-z0-9_-])sk-(?:[A-Za-z0-9_]*-)*?(?=[A-Za-z_]*\d)(?=[0-9_]*[A-Za-z])[A-Za-z0-9_]{20,}[A-Za-z0-9_-]*",
    r"xox[baprs]-[a-zA-Z0-9\-]{10,}",                     # Slack tokens
    r"glpat-[A-Za-z0-9_\-]{20,}",                          # GitLab PAT
    # ── Private keys ──
    # isi base64 (boleh newline / "\n" literal) sampai END, atau sampai isi
    # habis bila input terpotong (mis. report _read_head), agar tetap ter-redact
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----[A-Za-z0-9+/=\s\\]*(?:-----END [A-Z ]*PRIVATE KEY-----)?",
    # ── JWT tokens ──
    r"eyJ[a-zA-Z0-9_-]{10,}\.eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}",
]

# Label tiap pola di atas, urutan harus sama (dijaga tests/test_findings.py).
# Dipakai core/findings.py untuk mengelompokkan temuan secret.
SECRET_LABELS = [
    "api_key", "secret_key", "password", "aws_access_key_id", "github_token",
    "sk_key", "slack_token", "gitlab_token", "private_key", "jwt",
]

# ─── PLACEHOLDER MARKERS ────────────────────────────────────────
# Jika hasil match secret mengandung salah satu substring ini, anggap
# placeholder/dummy (bukan credential asli) dan buang. Substring dipilih
# yang praktis tidak pernah muncul di credential high-entropy nyata.
SECRET_PLACEHOLDER_MARKERS = [
    "your_", "your-", "yourkey", "example", "placeholder", "changeme",
    "change_me", "xxxxx", "dummy", "sample", "redacted", "<your",
    "{{", "}}", "todo", "fixme", "api_key_here", "secret_here",
    "insert_", "replace_", "enter_your", "my_secret",
]

# ─── SECURITY HEADERS YANG HARUS ADA ────────────────────────────
REQUIRED_SECURITY_HEADERS = [
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy",
]

# ─── WORDLIST PATHS ─────────────────────────────────────────────
WORDLIST_PATHS = [
    os.environ.get("RECON_WORDLIST", ""),
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "wordlists", "common.txt"),
    # macOS, homebrew seclists
    "/opt/homebrew/share/seclists/Discovery/Web-Content/common.txt",
    "/usr/local/share/seclists/Discovery/Web-Content/common.txt",
    # Linux, sistem
    "/usr/share/wordlists/dirb/common.txt",
    "/usr/share/dirb/wordlists/common.txt",
    "/usr/share/seclists/Discovery/Web-Content/common.txt",
    "/usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt",
]
