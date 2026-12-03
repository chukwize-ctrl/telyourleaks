<div align="center">

![TelYourLeaks Banner](assets/banner.svg)

<br/>

[![Go Version](https://img.shields.io/badge/Go-1.21%2B-09090B?style=flat-square&logo=go&logoColor=white&labelColor=E31E24)](https://go.dev/)
[![CI](https://img.shields.io/github/actions/workflow/status/chukwize-ctrl/telyourleaks/ci.yml?style=flat-square&label=CI%20TESTS&labelColor=E31E24&color=09090B)](https://github.com/chukwize-ctrl/telyourleaks/actions)
[![License: MIT](https://img.shields.io/badge/License-MIT-09090B?style=flat-square&labelColor=E31E24)](LICENSE)
[![Security Audit](https://img.shields.io/badge/Mode-Read--Only%20Audit-09090B?style=flat-square&labelColor=E31E24)](#fitur-utama-5-modul-audit-pasif)
[![SARIF](https://img.shields.io/badge/Export-SARIF%20%7C%20JSON%20%7C%20MD-09090B?style=flat-square&labelColor=E31E24)](#-integrasi-cicd--github-security)

**CLI audit keamanan defensif, cepat, dan non-destruktif (*read-only*)** untuk mendeteksi kebocoran kredensial, *source maps*, serta miskonfigurasi aplikasi web modern (*Next.js, Vite, React, Supabase, Firebase, dan AI apps*) sebelum maupun sesudah *deployment*.

[Instalasi](#-instalasi) • [Fitur Audit](#-fitur-utama-5-modul-audit-pasif) • [Contoh Output](#-pratinjau-output-terminal) • [Integrasi CI/CD](#-integrasi-cicd--github-security) • [Kebijakan Etis](SECURITY.md)

</div>

---

> [!IMPORTANT]
> **Defensive & Authorized Use Only:** TelYourLeaks hanya mengirim permintaan HTTP `GET` pasif dengan *rate limiting* dan pembatasan konkurensi. Gunakan hanya pada aplikasi milik Anda sendiri atau sistem yang memiliki izin tertulis. Lihat [SECURITY.md](SECURITY.md).

---

## Pratinjau Output Terminal

Didesain dengan palet kontras tinggi bernuansa **Crimson Red (`#E31E24`)**, **Pure White (`#F8FAFC`)**, dan **Slate Gray (`#64748B`)** agar temuan *Critical* langsung menonjol saat audit lokal maupun di log CI/CD:

```text
  _______   _ __     __               _                _        
 |__   __| | |\ \   / /              | |              | |       
    | | ___| | \ \_/ /__  _   _ _ __ | |     ___  __ _| | _____ 
    | |/ _ \ |  \   / _ \| | | | '__|| |    / _ \/ _` | |/ / __|
    | |  __/ |   | | (_) | |_| | |   | |___|  __/ (_| |   <\__ \
    |_|\___|_|   |_|\___/ \__,_|_|   |______\___|\__,_|_|\_\___/
                                                          v1.0.0
  [>] Target : http://localhost:3000
  [>] Mode   : Non-Intrusive Hygiene & Exposure Audit

  [+] Memindai HTTP Security Headers & CORS............... [SELESAI]
  [+] Memeriksa Eksposur Berkas & Source Maps............. [SELESAI]
  [+] Menganalisis Bundle JavaScript & Pola Kunci......... [SELESAI]
  [+] Memeriksa Rute API AI & Kebijakan CORS.............. [SELESAI]

  ==================================================================
   RINGKASAN HASIL AUDIT   |   SKOR KEAMANAN: 62 / 100 (GRADE: D)
   Critical: 1  |  High: 1  |  Medium: 1  |  Low: 2  |  Pass: 1
  ==================================================================
  [CRITICAL] Exposed Source Map Ditemukan
    Lokasi : /_next/static/chunks/main-84a9f.js.map
    Bukti  : HTTP 200 (116 bytes)
    Dampak : Kode sumber frontend dapat direkonstruksi sepenuhnya dari berkas .js.map.
    Solusi : Setel `productionBrowserSourceMaps: false` di `next.config.js`.

  [HIGH]     Kebijakan CORS Terlalu Terbuka (Wildcard)
    Lokasi : http://localhost:3000
    Bukti  : Access-Control-Allow-Origin: *
    Solusi : Batasi `Access-Control-Allow-Origin` hanya ke domain produksi aplikasi Anda.

  [PASS]     Berkas .env dan .git Tidak Terekspos
  ==================================================================
```

---

## Fitur Utama (5 Modul Audit Pasif)

| Modul | Cakupan Pemeriksaan | Mekanisme Pengaman |
| :--- | :--- | :--- |
| **1. Client-Side Secret & BaaS Key** | Kunci OpenAI, Anthropic, Google/Gemini, `service_role` Supabase, `NEXT_PUBLIC_`/`VITE_` sensitif, PEM private key, hardcoded credentials | Pola YAML tersemat (`patterns.yaml`), dekoding payload JWT, **Shannon Entropy**, & *secret masking* |
| **2. BaaS Public Exposure Check** | Metadata REST publik Supabase (`/rest/v1/`, `/storage/v1/bucket`) dan Firebase RTDB (`/.json?shallow=true`) | Pengecekan pasif status `401/403` vs `200` tanpa dump isi tabel |
| **3. Source Map & Sensitive Artifacts** | `.js.map` (eksternal & inline `sourceMappingURL`), `/.env*`, `/.git/config`, `/swagger.json`, `/openapi.json`, `/robots.txt` | **Kalibrasi Baseline 404** untuk menyaring halaman *Custom 404 / SPA fallback* (`200 OK`) |
| **4. AI Endpoint & CORS Hygiene** | Penemuan rute AI di frontend (`/api/chat`, `/api/generate`, dll.), kebijakan CORS, dan header API | Permintaan `GET` pasif berbatas rate limit (tanpa *payload* prompt) |
| **5. Security Headers & Cookies** | `Strict-Transport-Security`, `Content-Security-Policy`, `X-Content-Type-Options`, `X-Frame-Options`, `HttpOnly`, `Secure`, `SameSite` | Evaluasi header defensif dan atribut keamanan cookie |

### Sistem Skor & Remediasi Instan
* **Skor Keamanan `0–100` & Grade (`A+` hingga `F`)** berdasarkan bobot dampak (`Critical -25`, `High -15`, `Medium -8`, `Low -3`).
* **Fix Snippet Konkret** langsung di output untuk **Next.js**, **Vite**, **Nginx**, **Supabase RLS SQL**, dan **Firebase Rules**.
* **Multi-Format Ekspor:** `terminal` (default), `json`, `markdown`, dan `sarif` (SARIF v2.1.0).

---

## Instalasi

### 1. Unduh Binary Siap Pakai (Disarankan)
Unduh arsip sesuai OS Anda (**Linux**, **macOS**, **Windows**) dari halaman [**GitHub Releases**](https://github.com/chukwize-ctrl/telyourleaks/releases).

### 2. Build dari Kode Sumber (Go 1.21+)
```bash
git clone https://github.com/chukwize-ctrl/telyourleaks.git
cd telyourleaks
go build -o telyourleaks .
```

---

## Penggunaan

```bash
# Audit interaktif ke terminal
./telyourleaks scan https://my-vibe-app.vercel.app

# Ekspor laporan JSON & gagalkan CI jika ada temuan >= HIGH
./telyourleaks scan http://localhost:3000 --format json --fail-on high

# Ekspor laporan SARIF untuk tab Security GitHub
./telyourleaks scan https://my-vibe-app.vercel.app --format sarif -o results.sarif

# Ekspor laporan Markdown tanpa warna ANSI
./telyourleaks scan http://localhost:3000 --format markdown --no-color -o audit-report.md
```

### Daftar Flag `scan`

| Flag | Default | Keterangan |
| :--- | :--- | :--- |
| `-f, --format` | `terminal` | Format laporan (`terminal`, `json`, `markdown`, `sarif`) |
| `-o, --output` | *(stdout)* | Simpan laporan hasil audit ke path berkas |
| `--fail-on` | *(kosong)* | Keluar dengan `exit code 1` jika ada temuan `>=` level (`critical`, `high`, `medium`, `low`) |
| `--rate-limit` | `150ms` | Jeda antar permintaan HTTP agar server target tidak terbebani |
| `--no-color` | `false` | Nonaktifkan pewarnaan ANSI pada terminal |

---

## Integrasi CI/CD & GitHub Security

Tambahkan **TelYourLeaks** ke workflow GitHub Actions sebagai *security gate* sebelum atau sesudah *deployment* staging:

```yaml
- name: Run TelYourLeaks Audit
  run: ./telyourleaks scan https://staging.example.com --format sarif -o results.sarif --fail-on high

- name: Upload SARIF to GitHub Security
  if: always()
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: results.sarif
```

---

## Uji Coba Lokal (Testbed)

Repositori menyertakan aplikasi simulasi rentan di [examples/testbed](examples/testbed/README.md) untuk menguji deteksi dan kalibrasi *Custom 404*:

```bash
node examples/testbed/server.mjs
# Di terminal lain:
./telyourleaks scan http://localhost:3000
```

---

## Lisensi & Etika

* Kebijakan penggunaan etis dan pelaporan kerentanan tersedia di [SECURITY.md](SECURITY.md).
* Dirilis di bawah lisensi [MIT](LICENSE).
