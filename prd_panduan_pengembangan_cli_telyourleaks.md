# Product Requirements Document (PRD): TelYourLeaks

| Informasi Dokumen | Detail |
| :--- | :--- |
| **Nama Produk** | **TelYourLeaks** (`telyourleaks`) |
| **Tagline** | *Vibe-Code & Modern Web Exposure Auditor for Developers* |
| **Versi Dokumen** | 1.0.0 |
| **Target Lisensi** | Open Source (MIT License) |
| **Tech Stack Utama** | Go (Golang) / Python (Typer + Rich) |

---

## 1. Ringkasan Eksekutif & Latar Belakang

### 1.1 Masalah (Problem Statement)
Tren pengembangan perangkat lunak modern berbasis AI (*vibe coding* menggunakan Cursor, Bolt, Lovable, v0, dan sejenisnya) memungkinkan pengembang meluncurkan aplikasi web dalam hitungan jam. Namun, kecepatan ini sering kali mengorbankan aspek keamanan dasar (*security hygiene*), seperti:
1. Kredensial dan *API Key* BaaS (Supabase, Firebase, OpenAI) yang tidak sengaja tertanam di *bundle* JavaScript sisi klien (*client-side*).
2. Kebijakan akses database publik (seperti *Row Level Security* / RLS Supabase) yang dibiarkan terbuka tanpa pembatasan.
3. *Source maps* (`.js.map`) dan berkas konfigurasi sensitif (`.env`, `.git/config`) yang ikut terunggah ke lingkungan produksi.
4. Kebijakan *CORS* dan *HTTP Security Headers* yang terlalu longgar demi menghindari *error* saat tahap pengembangan.

### 1.2 Solusi (Product Vision)
**TelYourLeaks** adalah alat audit keamanan berbasis *Command Line Interface* (CLI) yang bersifat **defensif, cepat, dan non-destruktif (*read-only*)**. Alat ini dirancang untuk membantu pengembang memindai aplikasi web mereka sendiri sebelum maupun sesudah *deployment* guna mendeteksi kebocoran informasi, miskonfigurasi bawaan *vibe coding*, serta memberikan panduan perbaikan instan (*actionable remediation*).

---

## 2. Target Pengguna & Persona

1. **Vibe Coders & Indie Hackers:** Pengembang yang membangun produk digital secara cepat menggunakan bantuan AI dan membutuhkan pengecekan keamanan otomatis sebelum peluncuran (*launch*).
2. **Web Developers & DevOps Engineers:** Tim pengembang yang membutuhkan alat ringan untuk diintegrasikan ke dalam *pipeline* CI/CD (GitHub Actions / GitLab CI) sebagai *security gate*.
3. **Security Researchers & Mahasiswa Keamanan Siber:** Komunitas keamanan yang melakukan audit *security hygiene* secara legal dan terstruktur.

---

## 3. Fitur Utama (Core Features)

### 3.1 Modular Security Audit Engine (Non-Intrusive)
Seluruh modul pemeriksaan berjalan secara pasif dan *read-only* tanpa mengirim *payload* eksploitasi atau memodifikasi data pada target:

* **Modul 1: Client-Side Secret & BaaS Key Scanner**
  * Mengunduh aset HTML dan *bundle* JavaScript publik yang dimuat oleh halaman.
  * Mendeteksi pola token/kunci sensitif menggunakan pencocokan pola (*regex*) dan analisis entropi (misalnya kunci `service_role` Supabase, kunci API LLM yang terekspos di variabel `NEXT_PUBLIC_`, atau konfigurasi Firebase).
* **Modul 2: BaaS Public Exposure & Misconfiguration Check**
  * Memvalidasi apakah konfigurasi *Backend-as-a-Service* publik (seperti *endpoint* REST publik Supabase atau *Storage Bucket*) memiliki pembatasan akses baca anonim yang semestinya (pengecekan status HTTP `401/403` vs `200` pada skema metadata publik secara aman).
* **Modul 3: Source Map & Sensitive Artifact Detector**
  * Memeriksa keberadaan berkas *production source maps* (`.js.map`) yang memungkinkan kode sumber asli direkonstruksi, serta mengecek eksposur berkas konfigurasi umum (`.env`, `.git/config`, `swagger.json`).
  * Dilengkapi mekanisme *Custom 404 Validation* (membandingkan panjang dan *hash* respons terhadap *path* acak) untuk mencegah *false positive*.
* **Modul 4: AI Endpoint & CORS Hygiene Analyzer**
  * Mendeteksi pola rute API AI umum (seperti `/api/chat`, `/api/generate`) dari referensi *frontend* dan memeriksa keberadaan perlindungan *header* keamanan dasar serta kebijakan *Cross-Origin Resource Sharing* (`Access-Control-Allow-Origin`).
* **Modul 5: Security Headers & Cookie Hardening Audit**
  * Mengevaluasi kelengkapan *header* pertahanan browser (`Content-Security-Policy`, `Strict-Transport-Security`, `X-Content-Type-Options`, `X-Frame-Options`) dan atribut keamanan *cookie* (`HttpOnly`, `Secure`, `SameSite`).

### 3.2 Actionable Remediation & Security Grading
* Menghitung skor keamanan keseluruhan (**0–100**) dengan peringkat huruf (**Grade A+ hingga F**).
* Setiap temuan dilengkapi dengan:
  * Tingkat keparahan (*Critical, High, Medium, Low, Info*).
  * Penjelasan risiko dalam bahasa yang mudah dipahami pengembang.
  * Potongan kode/konfigurasi perbaikan (*Fix Snippet*) untuk Next.js, Nginx, atau aturan RLS database.

### 3.3 Output & Ekosistem Integrasi
* **Terminal UI Interaktif:** Tabel terstruktur, *progress bar*, dan *banner* ASCII yang informatif.
* **Format Ekspor:** Dukungan ekspor ke `--format json`, `--format markdown`, dan `--format sarif` (untuk integrasi langsung dengan tab *Security* pada repositori GitHub).
* **CI/CD Exit Codes:** Mengembalikan `exit code 1` apabila ditemukan kerentanan di atas ambang batas tertentu (`--fail-on high`).

---

## 4. Desain Antarmuka CLI & Sistem Warna (Branding)

Untuk mencerminkan identitas yang tegas, modern, dan terinspirasi dari warna khas **Telkom University** (Merah Crimson, Putih, dan Abu-abu Arang), antarmuka terminal **TelYourLeaks** dirancang dengan palet warna berikut:

### 4.1 Palet Warna Terminal (ANSI / Hex)
* **Primary Brand Color (Telkom Red):** `#E31E24` (ANSI Bright Red) — Digunakan untuk *banner* logo, sorotan utama, dan indikator temuan *Critical*.
* **Secondary Accent (Pure White / Light Gray):** `#F8FAFC` — Digunakan untuk teks utama, judul tabel, dan nilai parameter.
* **Muted / Border Color (Slate Gray):** `#64748B` — Digunakan untuk garis pembatas tabel, *timestamp*, dan informasi sekunder.
* **Status Severity Colors:**
  * `CRITICAL`: Merah terang tebal (`#E31E24` / Bold Red)
  * `HIGH`: Oranye kemerahan (`#F97316` / Orange)
  * `MEDIUM`: Kuning emas (`#EAB308` / Yellow)
  * `LOW / INFO`: Biru langit (`#38BDF8` / Cyan)
  * `PASS / SAFE`: Hijau zamrud (`#22C55E` / Green)

### 4.2 Contoh Tampilan Output Terminal
```text
  _______   _ __     __               _                _        
 |__   __| | |\ \   / /              | |              | |       
    | | ___| | \ \_/ /__  _   _ _ __ | |     ___  __ _| | _____ 
    | |/ _ \ |  \   / _ \| | | | '__|| |    / _ \/ _` | |/ / __|
    | |  __/ |   | | (_) | |_| | |   | |___|  __/ (_| |   <\__ \
    |_|\___|_|   |_|\___/ \__,_|_|   |______\___|\__,_|_|\_\___/
                                                          v1.0.0
  [>] Target : https://my-vibe-app.vercel.app
  [>] Mode   : Non-Intrusive Hygiene & Exposure Audit

  [+] Memindai HTTP Security Headers & CORS............. [SELESAI]
  [+] Memeriksa Eksposur Berkas & Source Maps........... [SELESAI]
  [+] Menganalisis Bundle JavaScript & Pola Kunci....... [SELESAI]

  ==================================================================
   RINGKASAN HASIL AUDIT   |   SKOR KEAMANAN: 62 / 100 (GRADE: C)
  ==================================================================
  [CRITICAL] Exposed Source Map Ditemukan
    Lokasi : /_next/static/chunks/main-84a9f.js.map
    Dampak : Kode sumber frontend dapat direkonstruksi sepenuhnya.
    Solusi : Setel `productionBrowserSourceMaps: false` di next.config.js

  [HIGH]     Kebijakan CORS Terlalu Terbuka (Wildcard)
    Header : Access-Control-Allow-Origin: *
    Solusi : Batasi origin hanya ke domain produksi aplikasi Anda.

  [PASS]     Berkas .env dan .git Tidak Terekspos
  ==================================================================
```

---

## 5. Arsitektur Teknis & Struktur Direktori

Direkomendasikan menggunakan **Go (Golang)** agar dapat dikompilasi menjadi satu berkas *binary* mandiri (*single binary*) yang ringan dan berjalan mulus di Linux, macOS, maupun Windows.

### Struktur Direktori Repositori GitHub
```text
telyourleaks/
├── cmd/
│   ├── root.go           # Konfigurasi dasar CLI (Cobra) & banner ASCII
│   └── scan.go           # Sub-perintah `telyourleaks scan <url>`
├── internal/
│   ├── scanner/
│   │   ├── client.go     # HTTP Client aman (timeout, custom User-Agent, rate-limit)
│   │   ├── headers.go    # Modul audit Security Headers & CORS
│   │   ├── files.go      # Modul deteksi .env, .git, dan .js.map + validasi 404
│   │   └── js_analyzer.go# Modul ekstraksi pola kunci BaaS/AI dari file JS
│   ├── rules/
│   │   └── patterns.yaml # Definisi pola regex & aturan audit modular
│   ├── reporter/
│   │   ├── terminal.go   # Formatter tampilan berwarna (Lipgloss / Pterm)
│   │   ├── json.go       # Ekspor laporan JSON
│   │   └── sarif.go      # Ekspor laporan SARIF untuk GitHub Security
│   └── scorer/
│       └── grader.go     # Logika kalkulasi skor 0-100 & Grade A-F
├── .github/
│   └── workflows/
│       └── release.yml   # Otomatisasi build binary lintas OS (GoReleaser)
├── README.md             # Dokumentasi utama, GIF demo, dan panduan instalasi
├── SECURITY.md           # Kebijakan penggunaan etis & pelaporan kerentanan
├── LICENSE               # Lisensi MIT
└── go.mod
```

---

## 6. Step-by-Step Pembuatan CLI TelYourLeaks

Ikuti tahapan pengembangan berikut secara berurutan dari nol hingga siap dipublikasikan ke GitHub:

### Tahap 1: Inisialisasi Proyek & Library CLI
1. Pastikan **Go (versi 1.21+)** sudah terpasang di sistem Anda.
2. Buat direktori proyek dan inisialisasi modul Go:
   ```bash
   mkdir telyourleaks && cd telyourleaks
   go mod init github.com/username-anda/telyourleaks
   ```
3. Pasang *library* pendukung untuk antarmuka CLI dan pewarnaan terminal:
   * `github.com/spf13/cobra` (untuk manajemen perintah dan *flags* CLI).
   * `github.com/charmbracelet/lipgloss` atau `github.com/fatih/color` (untuk tata letak dan palet warna merah-putih khas TelYourLeaks).

### Tahap 2: Membangun HTTP Client yang Aman & Etis
1. Buat berkas `internal/scanner/client.go`.
2. Konfigurasikan `http.Client` dengan batasan ketat agar alat tetap sopan dan tidak membebani server target:
   * `Timeout`: Maksimal 10 detik per permintaan.
   * `User-Agent`: Identitas jelas, misalnya `TelYourLeaks-Security-Auditor/1.0 (+https://github.com/username/telyourleaks)`.
   * *Rate Limiter*: Beri jeda singkat (misalnya 100–200 ms antar permintaan) dan batasi jumlah *concurrent workers* (maksimal 5 *goroutine*).
3. Tambahkan fungsi **Kalibrasi 404 (*Baseline 404 Check*)**: sebelum mengecek berkas sensitif, kirim satu permintaan ke *path* acak (misalnya `/telyourleaks-not-found-check-99812`). Simpan ukuran respons dan *hash* tubuh halamannya agar alat tidak salah mengira halaman *Custom 404* (yang kadang mengembalikan status HTTP `200 OK`) sebagai berkas valid.

### Tahap 3: Implementasi Modul Audit Inti
1. **Modul Header & CORS (`headers.go`):**
   * Kirim permintaan `GET` ke URL utama.
   * Periksa keberadaan `Strict-Transport-Security`, `Content-Security-Policy`, `X-Frame-Options`, dan `X-Content-Type-Options`.
   * Periksa apakah `Access-Control-Allow-Origin` bernilai `*` pada *endpoint* yang mengembalikan data sensitif.
2. **Modul Eksposur Berkas & Source Map (`files.go`):**
   * Periksa daftar jalur umum yang aman dibaca (`/.env`, `/.git/config`, `/robots.txt`, `/sitemap.xml`).
   * Ekstrak seluruh tag `<script src="...">` dari halaman utama, lalu periksa apakah URL berkas `.js` tersebut memiliki pasangan `.js.map` yang dapat diakses publik.
3. **Modul Analisis Pola JavaScript (`js_analyzer.go`):**
   * Baca konten berkas `.js` yang ditemukan di halaman utama.
   * Cocokkan dengan kamus pola di `rules/patterns.yaml` (seperti format kunci API publik/privat, URL *instance* Supabase/Firebase, atau *hardcoded credentials* seperti `password = "..."`).

### Tahap 4: Sistem Penilaian & Rekomendasi (`grader.go` & `terminal.go`)
1. Tetapkan bobot pengurangan nilai untuk setiap temuan (misalnya: *Critical* `-25`, *High* `-15`, *Medium* `-8`, *Low* `-3`).
2. Hubungkan setiap ID aturan dengan kamus solusi (*Remediation Dictionary*) yang berisi instruksi perbaikan konkret.
3. Rancang tampilan keluaran menggunakan warna merah `#E31E24` untuk *header* utama dan indikator bahaya, sehingga mudah dibaca saat demonstrasi langsung.

### Tahap 5: Pengujian pada Lingkungan Simulasi (Testbed)
1. Buat satu aplikasi web tiruan sederhana (menggunakan Next.js atau Express) yang sengaja memiliki miskonfigurasi (misalnya mengaktifkan *source maps*, memasang *header* CORS `*`, dan menyertakan variabel kunci palsu di kode *frontend*).
2. Jalankan `telyourleaks scan http://localhost:3000` untuk memverifikasi bahwa seluruh temuan terdeteksi secara akurat tanpa *false positive*.
3. Dokumentasikan tangkapan layar dan metrik waktu eksekusi sebagai bahan laporan riset dan portofolio.

### Tahap 6: Publikasi ke GitHub & Distribusi
1. Tambahkan berkas `SECURITY.md` yang menegaskan bahwa **TelYourLeaks** ditujukan untuk audit keamanan mandiri oleh pemilik sistem atau pihak yang memiliki izin tertulis.
2. Rekam demo penggunaan terminal berdurasi 15 detik menggunakan alat seperti **VHS** (`charmbracelet/vhs`) dan sematkan di bagian atas `README.md`.
3. Konfigurasikan **GoReleaser** di GitHub Actions agar setiap kali Anda membuat *tag* rilis baru (`git tag v1.0.0`), GitHub otomatis menyediakan berkas instalasi siap pakai untuk Linux, Windows, dan macOS.