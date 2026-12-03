# TelYourLeaks (`telyourleaks`)

> *Vibe-Code & Modern Web Exposure Auditor for Developers*

**TelYourLeaks** adalah CLI audit keamanan berbasis Go yang **defensif, cepat, dan non-destruktif (*read-only*)** untuk membantu pengembang memindai aplikasi web modern (termasuk proyek *vibe coding* Next.js, Vite, React, Supabase, dan Firebase) sebelum maupun sesudah *deployment*.

---

## Demo Terminal

> Rekam ulang demo terminal berdurasi ~15 detik menggunakan [VHS (`charmbracelet/vhs`)](https://github.com/charmbracelet/vhs):
> ```bash
> vhs demo.tape
> ```

---

## Fitur Utama (5 Modul Audit Pasif)

1. **Client-Side Secret & BaaS Key Scanner**
   - Mengunduh bundel JavaScript publik dan memeriksa pola kunci API (OpenAI, Anthropic, Google/Gemini, `service_role` Supabase, `NEXT_PUBLIC_` sensitif, PEM private key) menggunakan `patterns.yaml`, dekoding JWT, serta analisis **Shannon Entropy**.
   - Seluruh temuan secret disamarkan (*redacted/masked*) pada output agar tidak membocorkan token mentah ke log CI/CD.
2. **BaaS Public Exposure & Misconfiguration Check**
   - Memeriksa secara pasif (*read-only*) apakah endpoint metadata publik Supabase (`/rest/v1/`, `/storage/v1/bucket`) atau Firebase Realtime Database (`/.json?shallow=true`) terbuka secara anonim (`200` vs `401/403`).
3. **Source Map & Sensitive Artifact Detector**
   - Mendeteksi *production source maps* (`.js.map` maupun inline `sourceMappingURL`) serta eksposur berkas sensitif (`/.env`, `/.git/config`, `/swagger.json`, `/openapi.json`) dengan kalibrasi **Baseline 404** untuk menghindari *false positive* pada *Custom 404 / SPA fallback*.
4. **AI Endpoint & CORS Hygiene Analyzer**
   - Menemukan referensi rute API AI di frontend (`/api/chat`, `/api/generate`, dll.) dan memeriksa kebijakan CORS serta header keamanan dasar secara pasif.
5. **Security Headers & Cookie Hardening Audit**
   - Mengevaluasi `Strict-Transport-Security`, `Content-Security-Policy`, `X-Content-Type-Options`, `X-Frame-Options`, `Access-Control-Allow-Origin`, serta atribut cookie (`HttpOnly`, `Secure`, `SameSite`).

### Skor, Remediasi & Ekosistem CI/CD
* **Skor Keamanan 0–100 & Grade (`A+` hingga `F`)** beserta **Fix Snippet** siap pakai (Next.js, Vite, Nginx, SQL RLS Supabase, Firebase Rules).
* **Multi-Format Output:** `terminal` (default), `json`, `markdown`, dan `sarif` (SARIF v2.1.0 untuk tab *GitHub Security*).
* **CI/CD Gate:** `--fail-on <critical|high|medium|low>` mengembalikan `exit code 1` apabila ditemukan kerentanan pada atau di atas ambang batas.

---

## Instalasi

### Dari Kode Sumber (Go 1.21+)
```bash
git clone https://github.com/telyourleaks/telyourleaks.git
cd telyourleaks
go build -o telyourleaks .
```

### Dari GitHub Releases
Unduh binary sesuai sistem operasi (Linux, macOS, Windows) melalui halaman **Releases** repositori ini.

---

## Penggunaan

```bash
# Audit interaktif ke terminal
telyourleaks scan https://my-vibe-app.vercel.app

# Ekspor laporan JSON dan gagalkan pipeline jika ada temuan HIGH atau CRITICAL
telyourleaks scan http://localhost:3000 --format json --fail-on high

# Ekspor laporan SARIF ke berkas untuk GitHub Code Scanning
telyourleaks scan https://my-vibe-app.vercel.app --format sarif -o telyourleaks.sarif

# Ekspor laporan Markdown tanpa warna ANSI
telyourleaks scan http://localhost:3000 --format markdown --no-color -o audit-report.md
```

### Integrasi GitHub Actions (SARIF + Security Gate)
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

Repositori menyertakan aplikasi simulasi rentan di [examples/testbed](examples/testbed/README.md):

```bash
node examples/testbed/server.mjs
# Di terminal lain:
./telyourleaks scan http://localhost:3000
```

---

## Penggunaan Etis & Lisensi

* Baca [SECURITY.md](SECURITY.md) sebelum menjalankan audit. Hanya pindai sistem milik Anda sendiri atau yang memiliki izin tertulis.
* Dirilis di bawah lisensi [MIT](LICENSE).
