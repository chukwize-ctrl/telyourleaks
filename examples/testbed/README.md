# TelYourLeaks Local Vulnerable Testbed

Aplikasi web simulasi ringan berbasis `node:http` (tanpa dependensi eksternal) yang sengaja memuat miskonfigurasi umum *vibe coding* serta respons *Custom 404* (`HTTP 200 OK`) untuk memvalidasi akurasi dan ketiadaan *false positive* pada **TelYourLeaks CLI**.

## Cara Menjalankan Testbed

```bash
node examples/testbed/server.mjs
```

Server akan berjalan pada `http://127.0.0.1:3000`. Di terminal terpisah, jalankan:

```bash
./telyourleaks.exe scan http://localhost:3000
```

## Miskonfigurasi yang Disimulasikan

1. **Exposed Production Source Map:** `/_next/static/chunks/main-84a9f.js.map` (`HTTP 200`).
2. **Client-Side Secret & JWT Exposure:** Dummy OpenAI key, dummy Supabase `service_role` JWT, dan token berentropi tinggi di dalam `/_next/static/chunks/main-84a9f.js`.
3. **CORS & Security Headers Lemah:** `Access-Control-Allow-Origin: *`, ketiadaan `Content-Security-Policy`, `X-Content-Type-Options`, dan `X-Frame-Options`.
4. **Insecure Cookie:** `Set-Cookie: vibe_session=demo123; Path=/` tanpa atribut `HttpOnly` dan `SameSite`.
5. **AI Route & Robots Disclosure:** Endpoint `/api/chat` dengan CORS `*` dan entri `Disallow: /admin-internal` pada `/robots.txt`.
6. **Custom 404 SPA Fallback (`HTTP 200 OK`):** Jalur sensitif yang tidak ada (`/.env`, `/.git/config`, `/swagger.json`) mengembalikan halaman HTML 404 berstatus `200 OK` untuk menguji mekanisme **Baseline 404 Calibration**.

## Hasil Pengujian & Metrik Eksekusi Teramati

* **Target:** `http://localhost:3000` (rate limit bawaan `150ms`)
* **Waktu Eksekusi Total:** `2006 ms` (~2,0 detik)
* **Skor & Grade:** `0 / 100 (GRADE: F)`
* **Rincian Temuan:** `Critical: 3 | High: 3 | Medium: 2 | Low: 4 | Info: 2 | Pass: 1`
* **Validasi Anti-False-Positive:** Seluruh path Custom 404 (`/.env`, `/.git/config`, `/swagger.json`) tersaring bersih dan menghasilkan `[PASS] Berkas .env dan .git Tidak Terekspos`.
* **CI/CD Exit Gate (`--format json --fail-on high`):** Menghasilkan JSON valid dan keluar dengan `exit code 1`.
