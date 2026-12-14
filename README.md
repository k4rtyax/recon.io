# recon.io

Universal web recon framework untuk bug bounty hunting.

> **Kenapa tools ini dibuat?**  
> Tools ini dibuat karena awalnya merasa ribet dan bingung jika harus menggunakan tools recon satu per satu secara manual. Framework ini dirancang khusus dan sangat cocok untuk **pemula yang ingin terjun ke dunia perhuntingan** (Bug Bounty/Pentesting).
>
> Setelah semua laporan hasil recon keluar, pastikan untuk melakukan **review dan pentest manual** guna mencari _chain exploit_ selanjutnya. Script ini **hanya ditujukan untuk mengintai (recon)** dan mengumpulkan informasi awal mengenai target.

![recon.io banner](banner.png)

> Butuh **Python 3.10** ke atas.

---

## Sebelum mulai, baca dulu

Gunakan tools ini **hanya untuk target yang diizinkan**, milik sendiri, atau program bug bounty/pentest yang sudah memberi izin. Scan aktif (port scan, fuzzing, dll) ke target tanpa izin itu **ilegal**, dan tanggung jawab sepenuhnya ada di tangan pengguna.

Fitur AI itu **opsional** dan bisa dimatikan. Kalau dinyalakan, isi laporan (termasuk temuan) akan dikirim ke provider AI yang dipilih. Jangan aktifkan kalau program melarang data keluar ke pihak ketiga.

**Intinya: pakai izin dan akal sehat.**

---

## Instalasi

Satu script untuk semua OS, deteksi otomatis (Kali, Ubuntu, Arch, Fedora, macOS).

```bash
chmod +x install.sh && ./install.sh
```

Script akan otomatis install semua tools yang dibutuhkan. Di akhir ada pilihan untuk set provider AI (bisa dilewati, bisa diulang kapan saja).

> **Windows**: belum didukung. Gunakan [WSL2](https://docs.microsoft.com/windows/wsl/install) lalu jalankan perintah di atas.

Setelah selesai, muat ulang terminal:

```bash
source ~/.bashrc   # atau source ~/.zshrc
```

---

## Cara pakai

```bash
recon                                         # tanpa argumen: buka mode TUI
recon -d example.com --tui                    # recon satu domain dalam tampilan TUI
recon -d example.com                          # recon lengkap satu domain
recon -d example.com -A                       # pemetaan jaringan saja (subdomain, dns, port)
recon -d example.com --fase subdomain,urls    # pilih fase tertentu
recon -d example.com --recon-subs             # recon tiap subdomain yang aktif
recon -d example.com --resume                 # lanjutkan scan yang terputus
recon -d example.com --diff --notify          # tampilkan & kirim yang baru muncul
recon -f targets.txt                          # banyak target sekaligus
recon --check                                 # cek tools dan API mana yang sudah siap
```

---

## Daftar perintah

| Perintah | Keterangan |
| -------- | ---------- |
| `-d DOMAIN` | satu target domain |
| `-s SUBDOMAIN` | target subdomain spesifik (lewati fase subdomain) |
| `-f FILE` | file daftar target, satu per baris |
| `-o DIR` | folder simpan hasil (default: `./results`) |
| `-A` | pemetaan jaringan saja (subdomain, dns, port) |
| `--fase NAMA` | pilih fase, pisah koma, contoh: `subdomain,urls,js` |
| `--recon-subs` | enum subdomain dulu, lalu recon tiap subdomain aktif |
| `--scope FILE` | batasi ke target in-scope saja (file `.txt`/`.csv` HackerOne) |
| `--policy LEVEL` | batas kelas tool: `passive`, `active`, atau `intrusive` (default) |
| `--deny-tools A,B` | larang tool tertentu, contoh: `nmap,naabu,ffuf` |
| `--tools A,B` | hanya jalankan tool ini, contoh: `subfinder,httpx` (fase diturunkan otomatis) |
| `--validate` | validasi kandidat temuan dengan cek deterministik setelah recon |
| `--findings` | tampilkan triase temuan run terakhir tanpa recon ulang |
| `--mark ID=STATUS` | tandai temuan `dilaporkan` / `diabaikan` / `baru` |
| `--resume` | lanjutkan run terakhir, fase yang sudah selesai dilewati |
| `--diff` | tampilkan yang baru muncul dibanding run sebelumnya |
| `--notify` | kirim ringkasan ke Discord/Slack/Telegram |
| `--menu` | pilih target in-scope dan fase lewat menu keyboard (butuh `--scope`) |
| `--chat` | mode asisten AI interaktif |
| `--tui` | mode layar penuh; dengan `-d`/`-s` langsung recon target itu |
| `--list-fase` | tampilkan semua fase yang tersedia |
| `--check` | cek status semua tools |
| `--setup-ai` | set atau ganti provider AI |

---

## Mode TUI

Jalankan `recon` tanpa argumen untuk membuka mode layar penuh. Sebut targetnya di prompt,
misalnya `example.com fokus urls,js`, lalu konfirmasi dengan `y`. Untuk memakai tool tertentu
saja, sebut namanya: `example.com pakai subfinder,httpx` (ketik `tools` untuk daftarnya).
Kalau AI aktif, kamu bisa bicara biasa saja, mis. "subdomain example.com pakai subfinder aja".

```
recon                                              # buka TUI, pilih target di dalam
recon -d example.com --tui --fase subdomain,dns    # langsung recon, tanpa konfirmasi
recon -s api.example.com --tui --resume            # lanjutkan run terakhir di TUI
```

Isi layar:

- **panel fase** (kiri): status tiap fase (`▶` jalan, `✔` selesai, `✗` gagal, `■` dihentikan,
  `↷` dilewati) beserta lama jalannya, plus progress total
- **log** (kanan): output tiap fase secara langsung
- **panel temuan** (bawah log): muncul begitu ada temuan, berisi severity, jenis, dan detail
  (CORS, takeover, bucket terbuka, introspeksi GraphQL, potential secret)

| Tombol | Fungsi |
| ------ | ------ |
| `ctrl+x` dua kali | hentikan recon yang sedang jalan; fase yang terpotong diulang saat `--resume` |
| `ctrl+t` | pindah fokus ke tabel temuan dan kembali |
| `esc` | batalkan rencana yang belum dikonfirmasi, kembali ke prompt |
| `ctrl+l` | bersihkan log |
| `ctrl+c` | keluar (recon yang jalan dihentikan dulu) |

`--tui` belum bisa digabung dengan `-f`, `--recon-subs`, `--verify`, `--diff`, dan `--notify`.
Untuk itu pakai mode CLI biasa. Kalau output tidak ke terminal (misalnya di-pipe), `recon` tanpa
argumen menampilkan bantuan seperti biasa.

---

## Tahap recon

| # | Nama | Yang dilakukan |
| - | ---- | -------------- |
| 1 | subdomain | cari semua subdomain target |
| 2 | dns | ambil info DNS, whois, cek zone transfer |
| 3 | ports | scan port terbuka |
| 4 | fingerprint | deteksi teknologi, WAF, header HTTP |
| 5 | urls | kumpulkan semua URL dari crawling & arsip |
| 6 | js | analisis file JavaScript untuk endpoint & secret |
| 7 | params | temukan parameter tersembunyi |
| 8 | security | cek header keamanan, CORS, nuclei, subdomain takeover |
| 9 | dirbrute | brute-force direktori & file tersembunyi |
| 10 | api | cari endpoint GraphQL (cek introspeksi) & dokumen OpenAPI/Swagger |
| 11 | buckets | cari cloud storage bucket (S3, GCS, Azure, Spaces) yang terbuka |

---

## Scope, kebijakan tool & audit

Semua kontak jaringan lewat satu pintu (`core/guard.py`). Modul fase tidak bisa memanggil
tool atau membuka koneksi sendiri, jadi tiga hal ini berlaku di setiap fase, di fase
verifikasi, dan untuk target yang diusulkan AI:

**Scope.** Host yang dihubungi harus in-scope. Tanpa `--scope`, pagarnya target dan
subdomainnya. Pola `!` selalu menang.

```
recon -d example.com --scope scope.txt
```

```
# scope.txt
*.example.com
!blog.example.com        # dikecualikan program
!*.dev.example.com
```

Yang ikut dijaga: daftar host hasil enumerasi sebelum diserahkan ke tlsx/dnsx/httpx/nuclei,
URL historis (gau/wayback) sebelum ke arjun dan probe API, file JS di CDN pihak ketiga,
crawler katana (dibatasi lewat `-cs`/`-cos`, bukan root domain bawaannya), dan tiap hop
redirect. Redirect ke host luar scope (misalnya SSO pihak ketiga) tidak diikuti.

**Kebijakan tool.** Tiap tool punya kelas. `--policy` menentukan batas tertingginya:

| Level | Yang boleh jalan |
| ----- | ---------------- |
| `passive` | sumber pihak ketiga saja: subfinder, amass, crt.sh/API OSINT, gau, whois, dig, dnsx |
| `active` | + request wajar ke target: httpx, tlsx, curl, katana, wafw00f, subzy, cek bucket, AXFR |
| `intrusive` | + scan dan brute force: nmap, naabu, ffuf, arjun, nuclei, probe pantulan parameter |

```
recon -d example.com --policy active               # program melarang scan otomatis
recon -d example.com --deny-tools nmap,naabu,ffuf  # larang tool tertentu saja
recon -d example.com --tools subfinder,httpx       # hanya tool ini, sisanya dilewati
```

**Audit.** Setiap keputusan, diizinkan maupun ditolak, dicatat di `audit.jsonl` dalam folder
run: waktu, tool, kelas, host, alasan, dan baris perintahnya (token API disamarkan).
File ini bisa jadi lampiran kalau program menanyakan apa saja yang kamu kirim.

Guard mengontrol host yang diberikan ke tool dan request yang dibuat recon.io sendiri.
Perilaku internal tool pihak ketiga (misalnya template nuclei yang mengikuti redirect)
di luar jangkauannya, jadi ini pagar scope, bukan sandbox.

---

## Triase temuan

Setiap run menghasilkan `report/findings.md`: temuan dari semua fase dikumpulkan, yang sama
digabung, lalu tiap temuan diberi satu putusan. Aturannya deterministik, tidak memakai AI.

| Putusan | Artinya |
| ------- | ------- |
| `siap` | buktinya cukup, layak ditulis jadi laporan |
| `butuh-bukti` | kandidat, belum ada bukti dampak |
| `ditahan` | kelas yang lazim ditutup informative, atau dibantah validator |
| `duplikat` | sudah kamu laporkan/abaikan, atau varian dari temuan lain |

- **Dedup.** Secret yang sama di lima file JS jadi satu temuan dengan lima lokasi. Template
  nuclei yang sama di dua puluh host jadi satu temuan utama, sisanya ditandai varian.
- **Riwayat.** Temuan dicatat per domain di `<output>/.findings/`, jadi run berikutnya tahu
  mana yang baru. Subdomain yang di-recon terpisah (`--recon-subs`) berbagi satu riwayat.
- **Ditahan.** Header keamanan yang hilang, flag cookie, introspeksi GraphQL, open redirect
  tanpa dampak lanjutan, CORS tanpa kredensial, API key yang memang publik (Google Maps,
  Stripe publishable), dan hasil nuclei severity info/low.
- **Siap** tidak pernah diberikan dari output scanner saja. Putusan itu hanya muncul dari
  bukti validator (bagian berikutnya).

```
recon -d example.com --findings                          # lihat triase run terakhir
recon -d example.com --mark 3fa9c1=dilaporkan:H1-123456  # sudah dilaporkan, jangan muncul lagi
recon -d example.com --mark 77ab02=diabaikan:"milik CDN"
```

Aturan "ditahan" diambil dari daftar pengecualian yang umum di program bug bounty. Kebijakan
tiap program berbeda, jadi alasan tiap putusan selalu dicantumkan supaya bisa kamu nilai ulang.

---

## Validasi bukti

`--validate` memeriksa ulang kandidat temuan dengan cek yang hasilnya bisa direproduksi.
Hanya GET, HEAD, dan query DNS ke host in-scope, selalu dengan kontrol pembanding:

| Kelas | Yang dicek |
| ----- | ---------- |
| CORS | origin acak (bukan `evil.com`) ikut dipantulkan bersama kredensial? |
| takeover | CNAME menunjuk layanan pihak ketiga yang belum diklaim (fingerprint atau NXDOMAIN)? |
| bucket | listing benar-benar berisi objek, dan bucket dirujuk aset target? |
| exposed tool | respons memuat tanda khas, dan path acak tidak memberi respons serupa (soft 404)? |
| secret | JWT masih berlaku? nilai kunci punya entropi wajar? (tanpa jaringan) |
| pantulan parameter | canary terpantul tanpa encoding di konteks yang bisa dieksekusi? |

```
recon -d example.com --validate              # recon lalu validasi
recon -d example.com --findings --validate   # validasi run terakhir, tanpa recon ulang
```

Hasil tiap cek: `terverifikasi` (naik jadi `siap`), `sebagian` (kondisi teknis terbukti,
dampak masih harus kamu tunjukkan), `terbantah` (jadi `ditahan`), atau `tidak-pasti`.
Buktinya disimpan di `validate/evidence.json` dan ikut tampil di `report/findings.md`.

Yang sengaja tidak dilakukan: memakai kredensial yang ditemukan, mengklaim resource
takeover, mengunduh heap dump, dan menjalankan JavaScript. Bukti eksekusi XSS di browser
dan SSRF blind (butuh server OOB) belum ada; untuk dua itu validator hanya sampai `sebagian`.

---

## Asisten AI (opsional)

AI bisa bantu navigasi recon lewat obrolan biasa. Tanpa AI, semua fase tetap jalan normal.

```bash
recon --setup-ai   # set atau ganti provider AI kapan saja

recon --chat       # buka mode obrolan dengan AI
```

Contoh percakapan:

```
> recon admin.example.com fokus urls sama js
> ada endpoint menarik nggak dari hasil tadi?
```

Sebut targetnya langsung, AI tidak akan menanyakan scope. Kalau kamu memang punya
file scope, berikan saja dan AI otomatis memfilter target ke situ. Setiap scan tetap
butuh konfirmasi manual dari kamu.

### Privasi data

Isi laporan recon dikirim ke provider AI yang dipilih. Sebelum dikirim ke provider
cloud, secret, token, cookie, dan email otomatis disensor. Provider lokal
(Ollama / LM Studio) tidak pernah menyensor karena datanya tidak keluar mesin.

Kalau program melarang data keluar ke pihak ketiga, pakai Ollama atau LM Studio.

### Pilihan provider

| Provider | Keterangan |
| -------- | ---------- |
| **Gemini** (default) | Gratis, [ai.google.dev](https://ai.google.dev) |
| **Claude Code** | Pakai `claude.exe` + login akun claude.ai, tanpa API key. Default `claude-sonnet-5`, dijalankan tanpa tools |
| **Groq** | Gratis, cepat, [console.groq.com](https://console.groq.com) |
| **OpenRouter** | Akses banyak model, [openrouter.ai](https://openrouter.ai) |
| **OpenAI** | GPT-4o dll, [platform.openai.com](https://platform.openai.com) |
| **Mistral** | Ada tier gratis, [console.mistral.ai](https://console.mistral.ai) |
| **Together.ai** | Banyak model open-source, [api.together.xyz](https://api.together.xyz) |
| **Perplexity** | Model dengan akses web, [perplexity.ai](https://www.perplexity.ai) |
| **Ollama** | Lokal, offline, tanpa key, [ollama.ai](https://ollama.ai) |
| **LM Studio** | Lokal, pakai GUI, [lmstudio.ai](https://lmstudio.ai) |
| **Provider lain** | Apa saja yang kompatibel OpenAI, isi BASE_URL + MODEL + API_KEY |

> Provider cloud (semua kecuali Ollama & LM Studio) akan menerima isi laporan recon untuk dianalisis. Kalau data tidak boleh keluar, pakai Ollama atau LM Studio.

---

## Pengaturan lanjutan

Semua pengaturan bisa diubah lewat file `.env` tanpa perlu edit kode.

```bash
cp .env.example .env   # buat file pengaturan dari template
```

| Pengaturan | Default | Keterangan |
| ---------- | ------- | ---------- |
| `RECON_OUTPUT_DIR` | `./results` | folder simpan hasil |
| `RECON_TIMEOUT` | `300` | batas waktu per perintah (detik) |
| `RECON_TIMEOUT_<FASE>` | bervariasi | batas waktu per fase |
| `RECON_JS_LIMIT` | `50` | maks file JS yang dianalisis |
| `RECON_USER_AGENT` | Chrome UA | user agent untuk HTTP request |
| `RECON_TOOL_<NAMA>` | nama tool | path ke binary tool tertentu |
| `RECON_WORDLIST` | auto-detect | path ke wordlist untuk dirbrute |
| `RECON_BUCKET_MAX` | `400` | maks kandidat nama bucket yang dites |
| `RECON_POLICY` | `intrusive` | batas kelas tool, sama dengan `--policy` |
| `RECON_DENY_TOOLS` | kosong | tool yang dilarang, pisah koma, sama dengan `--deny-tools` |
| `RECON_NOTIFY_*` | kosong | webhook Discord/Slack/Telegram untuk `--notify` |
| `RECON_AI_REDACT` | `1` | sensor data sensitif sebelum dikirim ke AI cloud |

---

## API OSINT (opsional, gratis)

Fase subdomain otomatis memakai crt.sh tanpa perlu key. Kalau mau hasil lebih banyak,
isi key gratis di `.env`, yang kosong dilewati begitu saja.

| Layanan | Free tier |
| ------- | --------- |
| [crt.sh](https://crt.sh) | tanpa key |
| [Shodan InternetDB](https://internetdb.shodan.io) | tanpa key |
| [Chaos](https://chaos.projectdiscovery.io) | gratis untuk personal use |
| [Netlas](https://netlas.io) | 50 request/hari |
| [VirusTotal](https://virustotal.com) | 500 request/hari |
| [LeakIX](https://leakix.net) | gratis |
| [Censys](https://censys.io) | kredit bulanan |
| [SecurityTrails](https://securitytrails.com) | terbatas |
| [Shodan](https://shodan.io) | key gratis terbatas |

Cek mana yang sudah siap:

```bash
recon --check
```

---

## Notifikasi & pemantauan berkala

```bash
recon -d example.com --diff            # cuma tampilkan yang baru sejak run sebelumnya
recon -d example.com --diff --notify   # plus kirim ke Discord/Slack/Telegram
```

Run pertama membuat baseline. Run berikutnya membandingkan subdomain, port, URL,
endpoint, dan bucket, lalu melaporkan selisihnya saja. Untuk jalan otomatis,
panggil dari cron:

```bash
0 6 * * * cd /path/recon.io && ./recon.py -d example.com --diff --notify
```

---

## Struktur hasil

```
./results/
└── example.com/
    └── recon_03_06_2026/
        ├── subdomain/
        │   ├── all_subdomains.txt
        │   ├── alive_subdomains.txt
        │   ├── alive_subdomains_info.txt
        │   ├── osint_passive.txt            (crt.sh + API OSINT)
        │   ├── tlsx_san.txt                 (SAN dari sertifikat TLS)
        │   └── catchall_subdomains.txt      (kalau ada HTTP catch-all)
        ├── dns/
        │   ├── whois.txt
        │   ├── dns_records.txt
        │   └── zone_transfer.txt
        ├── ports/
        │   ├── nmap_top1000.txt
        │   └── open_ports.txt
        ├── fingerprint/
        │   ├── tech_stack.txt
        │   ├── waf.txt
        │   ├── headers.txt
        │   └── favicon_hash.txt             (query siap pakai utk Shodan/FOFA)
        ├── urls/
        │   ├── all_urls.txt
        │   ├── ssrf_prone.txt
        │   ├── idor_hint.txt
        │   └── exposed_tool.txt
        ├── js/
        │   ├── js_endpoints.txt
        │   └── js_secrets.txt
        ├── params/
        │   └── discovered_params.txt
        ├── security/
        │   ├── missing_headers.txt
        │   ├── nuclei_results.txt
        │   ├── takeover.txt
        │   └── cors_results.txt
        ├── dirbrute/
        │   └── found_paths.txt
        ├── api/
        │   ├── graphql_endpoints.txt
        │   ├── graphql_fingerprint.txt
        │   ├── api_docs.txt
        │   └── api_endpoints.txt
        ├── buckets/
        │   ├── found_buckets.txt
        │   └── open_buckets.txt
        ├── validate/                        (kalau pakai --validate)
        │   ├── evidence.json
        │   └── xss_reflection.jsonl
        ├── audit.jsonl                      (tiap request: diizinkan / ditolak + alasan)
        └── report/
            ├── report_example.com.md
            ├── report_example.com.txt
            ├── findings.md                  (triase: siap / butuh-bukti / ditahan / duplikat)
            └── findings.json
```

Riwayat temuan antar-run ada di `./results/.findings/<domain>.json`.

---

## Tes

```bash
pip install pytest
python -m pytest
```

Semua tes offline. Koneksi ke alamat selain loopback, query DNS, dan eksekusi tool
sungguhan digagalkan oleh fixture, jadi tes tidak pernah menyentuh target mana pun.

---

## Tools yang digunakan

recon.io menggabungkan tools open-source berikut:

[Subfinder](https://github.com/projectdiscovery/subfinder) •
[Amass](https://github.com/owasp-amass/amass) •
[AlterX](https://github.com/projectdiscovery/alterx) •
[Dnsx](https://github.com/projectdiscovery/dnsx) •
[Tlsx](https://github.com/projectdiscovery/tlsx) •
[github-subdomains](https://github.com/gwen001/github-subdomains) •
[Httpx](https://github.com/projectdiscovery/httpx) •
[Nmap](https://nmap.org) •
[Naabu](https://github.com/projectdiscovery/naabu) •
[Wafw00f](https://github.com/EnableSecurity/wafw00f) •
[Katana](https://github.com/projectdiscovery/katana) •
[Gau](https://github.com/lc/gau) •
[Waybackurls](https://github.com/tomnomnom/waybackurls) •
[Nuclei](https://github.com/projectdiscovery/nuclei) •
[Arjun](https://github.com/s0md3v/Arjun) •
[Subzy](https://github.com/PentestPad/subzy) •
[Ffuf](https://github.com/ffuf/ffuf) •
[SecLists](https://github.com/danielmiessler/SecLists)

Apresiasi besar untuk para kreator alat-alat di atas! 👏

---

Untuk teknik dan studi kasus recon lanjutan, lihat [WRITEUPS_REF.md](WRITEUPS_REF.md).
