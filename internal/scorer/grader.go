package scorer

import (
	"slices"
	"strings"
	"time"

	"github.com/telyourleaks/telyourleaks/internal/scanner"
)

// SeverityCounts summarizes how many findings exist per severity level.
type SeverityCounts struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Info     int `json:"info"`
	Pass     int `json:"pass"`
}

// EnrichedFinding pairs a scanner finding with vulnerable component context, attack vector, OWASP mapping, and fix snippet.
type EnrichedFinding struct {
	scanner.Finding
	Component    string `json:"component,omitempty"`
	AttackVector string `json:"attack_vector,omitempty"`
	OWASP        string `json:"owasp,omitempty"`
	FixSnippet   string `json:"fix_snippet,omitempty"`
}

// Report represents the complete scored audit output used by all reporters.
type Report struct {
	Tool      string            `json:"tool"`
	Version   string            `json:"version"`
	Target    string            `json:"target"`
	Mode      string            `json:"mode"`
	ScannedAt string            `json:"scanned_at"`
	Score     int               `json:"score"`
	Grade     string            `json:"grade"`
	Counts    SeverityCounts    `json:"counts"`
	Findings  []EnrichedFinding `json:"findings"`
	Warnings  []string          `json:"warnings,omitempty"`
}

var severityWeights = map[scanner.Severity]int{
	scanner.SeverityCritical: 25,
	scanner.SeverityHigh:     15,
	scanner.SeverityMedium:   8,
	scanner.SeverityLow:      3,
	scanner.SeverityInfo:     0,
	scanner.SeverityPass:     0,
}

var severityOrder = map[scanner.Severity]int{
	scanner.SeverityCritical: 0,
	scanner.SeverityHigh:     1,
	scanner.SeverityMedium:   2,
	scanner.SeverityLow:      3,
	scanner.SeverityInfo:     4,
	scanner.SeverityPass:     5,
}

type remediationEntry struct {
	component    string
	attackVector string
	owasp        string
	remediation  string
	fixSnippet   string
}

var remediationDictionary = map[string]remediationEntry{
	"HDR-HSTS": {
		component:    "Transport Security Layer (HTTPS Response Headers)",
		attackVector: "Attacker pada jaringan publik (Wi-Fi/MITM) mencegat permintaan HTTP awal sebelum redirect HTTPS terjadi (SSL stripping / downgrade attack).",
		owasp:        "OWASP A02:2021 Cryptographic Failures",
		remediation:  "Tambahkan header `Strict-Transport-Security` pada seluruh respons HTTPS produksi.",
		fixSnippet:   "# nginx.conf\nadd_header Strict-Transport-Security \"max-age=31536000; includeSubDomains\" always;",
	},
	"HDR-HSTS-WEAK": {
		component:    "Transport Security Layer (HSTS max-age)",
		attackVector: "Durasi HSTS yang singkat membiarkan pengguna yang jarang berkunjung kembali rentan terhadap serangan SSL stripping setelah cache HSTS kedaluwarsa.",
		owasp:        "OWASP A02:2021 Cryptographic Failures",
		remediation:  "Tingkatkan `max-age` minimal menjadi `31536000` (1 tahun) beserta `includeSubDomains`.",
		fixSnippet:   "# nginx.conf\nadd_header Strict-Transport-Security \"max-age=31536000; includeSubDomains\" always;",
	},
	"HDR-CSP": {
		component:    "Browser Execution Policy (HTTP Response Header)",
		attackVector: "Jika terdapat celah injeksi HTML/XSS atau skrip pihak ketiga yang disusupi, attacker dapat mengeksekusi JavaScript arbitrer untuk mencuri token sesi, membaca DOM, atau melakukan aksi atas nama korban.",
		owasp:        "OWASP A05:2021 Security Misconfiguration",
		remediation:  "Terapkan header `Content-Security-Policy` untuk membatasi sumber skrip dan mencegah XSS.",
		fixSnippet:   "# nginx.conf\nadd_header Content-Security-Policy \"default-src 'self'; frame-ancestors 'none';\" always;",
	},
	"HDR-CSP-UNSAFE": {
		component:    "Browser Execution Policy (CSP Directives)",
		attackVector: "Direktif `'unsafe-inline'`, `'unsafe-eval'`, atau wildcard `*` memungkinkan payload XSS inline atau skrip dari domain luar tetap dieksekusi oleh browser.",
		owasp:        "OWASP A05:2021 Security Misconfiguration",
		remediation:  "Hapus `'unsafe-inline'`, `'unsafe-eval'`, dan wildcard `*`; gunakan nonce atau hash kriptografis untuk skrip resmi.",
		fixSnippet:   "// next.config.js / middleware.ts\nContent-Security-Policy: default-src 'self'; script-src 'self' 'nonce-<random>'; object-src 'none';",
	},
	"HDR-XCTO": {
		component:    "Browser MIME Handling (HTTP Response Header)",
		attackVector: "Attacker mengunggah atau mereferensikan berkas non-skrip (mis. gambar/teks berisi JS) lalu memicu browser melakukan MIME-sniffing dan mengeksekusinya sebagai skrip aktif.",
		owasp:        "OWASP A05:2021 Security Misconfiguration",
		remediation:  "Setel `X-Content-Type-Options: nosniff` pada seluruh respons HTTP.",
		fixSnippet:   "# nginx.conf\nadd_header X-Content-Type-Options \"nosniff\" always;",
	},
	"HDR-XFO": {
		component:    "Frame Embedding Policy (Clickjacking Defense)",
		attackVector: "Attacker menyematkan halaman aplikasi dalam `<iframe>` transparan di situs jebakan untuk memancing korban mengklik tombol sensitif tanpa sadar (UI Redressing / Clickjacking).",
		owasp:        "OWASP A05:2021 Security Misconfiguration",
		remediation:  "Tambahkan `X-Frame-Options: DENY` atau direktif CSP `frame-ancestors 'none'` untuk mencegah clickjacking.",
		fixSnippet:   "# nginx.conf\nadd_header X-Frame-Options \"DENY\" always;",
	},
	"HDR-REFERRER": {
		component:    "URL Privacy & Leakage Control (Referrer-Policy)",
		attackVector: "Saat pengguna mengklik tautan eksternal, browser mengirimkan URL lengkap (berpotensi memuat token reset, kode OAuth, atau parameter sensitif) ke server pihak ketiga melalui header `Referer`.",
		owasp:        "OWASP A01:2021 Broken Access Control",
		remediation:  "Tambahkan `Referrer-Policy: strict-origin-when-cross-origin` atau `no-referrer` pada seluruh respons.",
		fixSnippet:   "// next.config.js headers()\n{ key: 'Referrer-Policy', value: 'strict-origin-when-cross-origin' }",
	},
	"HDR-PERMISSIONS": {
		component:    "Browser Feature Isolation (Permissions-Policy)",
		attackVector: "Skrip pihak ketiga atau iframe yang disematkan dapat meminta akses ke API perangkat sensitif (kamera, mikrofon, geolokasi) jika tidak dibatasi secara eksplisit.",
		owasp:        "OWASP A05:2021 Security Misconfiguration",
		remediation:  "Batasi fitur perangkat browser yang tidak digunakan melalui header `Permissions-Policy`.",
		fixSnippet:   "# nginx.conf\nadd_header Permissions-Policy \"camera=(), microphone=(), geolocation=()\" always;",
	},
	"HDR-TECH-DISCLOSURE": {
		component:    "Server Technology Fingerprinting (Banner Headers)",
		attackVector: "Attacker membaca versi framework/web server dari header untuk mencocokkan eksploit CVE publik yang sesuai tanpa perlu menebak stack target.",
		owasp:        "OWASP A05:2021 Security Misconfiguration",
		remediation:  "Nonaktifkan header `X-Powered-By` dan sembunyikan detail versi server di reverse proxy.",
		fixSnippet:   "// next.config.js\nmodule.exports = { poweredByHeader: false };",
	},
	"CORS-WILDCARD": {
		component:    "Cross-Origin Policy (Access-Control-Allow-Origin)",
		attackVector: "Attacker membuat halaman web eksternal yang melakukan `fetch()` ke endpoint ini dari browser korban untuk membaca respons/data API lintas-domain tanpa diblokir Same-Origin Policy.",
		owasp:        "OWASP A01:2021 Broken Access Control",
		remediation:  "Batasi `Access-Control-Allow-Origin` hanya ke origin produksi aplikasi Anda.",
		fixSnippet:   "// next.config.js / Express\nres.setHeader('Access-Control-Allow-Origin', 'https://app.example.com');",
	},
	"CORS-WILDCARD-CREDS": {
		component:    "Cross-Origin Credentials Policy (CORS)",
		attackVector: "Kombinasi wildcard `*` dan `Allow-Credentials: true` berisiko membocorkan data terautentikasi ke origin eksternal pada proxy/klien yang longgar.",
		owasp:        "OWASP A01:2021 Broken Access Control",
		remediation:  "Ganti wildcard `*` dengan whitelist origin spesifik sebelum menyetel `Access-Control-Allow-Credentials: true`.",
		fixSnippet:   "const allowed = ['https://app.example.com'];\nif (allowed.includes(origin)) {\n  res.setHeader('Access-Control-Allow-Origin', origin);\n  res.setHeader('Access-Control-Allow-Credentials', 'true');\n}",
	},
	"CORS-REFLECT": {
		component:    "Dynamic CORS Origin Validation",
		attackVector: "Attacker mengirim permintaan lintas-origin dari situs jebakan mana pun; server memantulkan origin tersebut sehingga browser mengizinkan skrip attacker membaca respons endpoint.",
		owasp:        "OWASP A01:2021 Broken Access Control",
		remediation:  "Validasi `Origin` terhadap daftar whitelist domain resmi secara eksak, bukan memantulkannya langsung.",
		fixSnippet:   "const allowed = new Set(['https://app.example.com']);\nif (allowed.has(req.headers.origin)) {\n  res.setHeader('Access-Control-Allow-Origin', req.headers.origin);\n}",
	},
	"CORS-REFLECT-CREDS": {
		component:    "Dynamic CORS Origin Validation with Credentials",
		attackVector: "Attacker mengarahkan korban yang sedang login ke situs jahat lalu melakukan `fetch(..., { credentials: 'include' })`; server memantulkan origin attacker dan mengirim data privat korban lintas-domain.",
		owasp:        "OWASP A01:2021 Broken Access Control",
		remediation:  "Segera hentikan refleksi `Origin` dinamis tanpa validasi dan terapkan pengecekan whitelist domain produksi yang ketat.",
		fixSnippet:   "const allowed = new Set(['https://app.example.com']);\nif (allowed.has(req.headers.origin)) {\n  res.setHeader('Access-Control-Allow-Origin', req.headers.origin);\n  res.setHeader('Access-Control-Allow-Credentials', 'true');\n}",
	},
	"COOKIE-HTTPONLY": {
		component:    "Session Cookie Attributes (HttpOnly)",
		attackVector: "Jika terjadi XSS, skrip attacker dapat langsung membaca nilai cookie sesi melalui `document.cookie` untuk membajak akun korban (Session Hijacking).",
		owasp:        "OWASP A07:2021 Identification and Authentication Failures",
		remediation:  "Aktifkan atribut `HttpOnly` pada semua cookie sesi atau token autentikasi.",
		fixSnippet:   "Set-Cookie: session=...; Path=/; HttpOnly; Secure; SameSite=Lax",
	},
	"COOKIE-SECURE": {
		component:    "Session Cookie Transport (Secure Flag)",
		attackVector: "Jika pengguna mengakses tautan HTTP biasa atau mengalami downgrade MITM, browser tetap mengirim cookie sesi secara plaintext sehingga dapat disadap.",
		owasp:        "OWASP A02:2021 Cryptographic Failures",
		remediation:  "Tambahkan atribut `Secure` pada seluruh cookie produksi HTTPS.",
		fixSnippet:   "Set-Cookie: session=...; Path=/; HttpOnly; Secure; SameSite=Lax",
	},
	"COOKIE-SAMESITE": {
		component:    "Session Cookie CSRF Defense (SameSite)",
		attackVector: "Situs pihak ketiga dapat memicu permintaan lintas-situs (form submit/GET) yang otomatis menyertakan cookie sesi korban untuk melakukan aksi tanpa izin (CSRF).",
		owasp:        "OWASP A01:2021 Broken Access Control",
		remediation:  "Tetapkan `SameSite=Lax` atau `SameSite=Strict` pada cookie sesi.",
		fixSnippet:   "Set-Cookie: session=...; Path=/; HttpOnly; Secure; SameSite=Lax",
	},
	"COOKIE-SAMESITE-INSECURE": {
		component:    "Session Cookie Cross-Site Policy (SameSite=None)",
		attackVector: "`SameSite=None` tanpa `Secure` melemahkan proteksi CSRF dan mengizinkan pengiriman cookie di konteks tidak terenkripsi.",
		owasp:        "OWASP A05:2021 Security Misconfiguration",
		remediation:  "Sertakan atribut `Secure` atau ubah ke `SameSite=Lax`.",
		fixSnippet:   "Set-Cookie: session=...; Path=/; HttpOnly; Secure; SameSite=Lax",
	},
	"FILE-ENV": {
		component:    "Environment Configuration Artifact (/.env)",
		attackVector: "Attacker mengunduh langsung `/.env` via HTTP GET untuk mengambil database URI, JWT secret, dan API key produksi guna mengambil alih infrastruktur.",
		owasp:        "OWASP A05:2021 Security Misconfiguration",
		remediation:  "Blokir akses HTTP ke seluruh berkas dotfile (`/.env*`) pada web server dan pastikan `.env` tidak berada di folder `public/`.",
		fixSnippet:   "# nginx.conf\nlocation ~ /\\. {\n  deny all;\n  return 404;\n}",
	},
	"FILE-ENV-LOCAL": {
		component:    "Environment Configuration Artifact (/.env.local)",
		attackVector: "Attacker mengakses `/.env.local` secara publik untuk memanen kredensial dan secret lokal/staging.",
		owasp:        "OWASP A05:2021 Security Misconfiguration",
		remediation:  "Blokir akses HTTP ke seluruh berkas `.env*` dan keluarkan dari direktori publik.",
		fixSnippet:   "# nginx.conf\nlocation ~ /\\. {\n  deny all;\n  return 404;\n}",
	},
	"FILE-ENV-PROD": {
		component:    "Environment Configuration Artifact (/.env.production)",
		attackVector: "Attacker mengunduh `/.env.production` untuk memperoleh seluruh secret lingkungan produksi secara langsung.",
		owasp:        "OWASP A05:2021 Security Misconfiguration",
		remediation:  "Blokir akses HTTP ke seluruh berkas `.env*` dan simpan variabel rahasia di secret manager runtime.",
		fixSnippet:   "# nginx.conf\nlocation ~ /\\. {\n  deny all;\n  return 404;\n}",
	},
	"FILE-ENV-DEV": {
		component:    "Environment Configuration Artifact (/.env.development)",
		attackVector: "Attacker membaca `/.env.development` untuk mengekstrak kunci staging, endpoint internal, atau kredensial database uji.",
		owasp:        "OWASP A05:2021 Security Misconfiguration",
		remediation:  "Hapus `/.env.development` dari direktori publik dan blokir akses ke file dotfile.",
		fixSnippet:   "# nginx.conf\nlocation ~ /\\. {\n  deny all;\n  return 404;\n}",
	},
	"FILE-GIT-CONFIG": {
		component:    "Source Control Metadata (/.git)",
		attackVector: "Attacker mengekstrak struktur repositori, URL remote privat, serta mengunduh objek git untuk merekonstruksi seluruh source code backend dan riwayat secret.",
		owasp:        "OWASP A05:2021 Security Misconfiguration",
		remediation:  "Hapus direktori `.git` dari lingkungan produksi dan blokir seluruh path `/.git` pada reverse proxy.",
		fixSnippet:   "# nginx.conf\nlocation ~ /\\.git {\n  deny all;\n  return 404;\n}",
	},
	"FILE-API-SPEC": {
		component:    "Public API Schema Documentation (Swagger/OpenAPI)",
		attackVector: "Attacker menggunakan skema OpenAPI untuk memetakan seluruh endpoint admin, parameter tersembunyi, dan model payload guna mempercepat pencarian celah BOLA/IDOR.",
		owasp:        "OWASP A05:2021 Security Misconfiguration",
		remediation:  "Batasi akses Swagger/OpenAPI hanya untuk lingkungan internal atau di balik autentikasi.",
		fixSnippet:   "// Nonaktifkan route OpenAPI di NODE_ENV === 'production'",
	},
	"FILE-PACKAGE-JSON": {
		component:    "Dependency Manifest Exposure (/package.json)",
		attackVector: "Attacker membaca versi paket exact di `package.json` untuk langsung mencocokkan CVE yang diketahui pada dependensi aplikasi.",
		owasp:        "OWASP A06:2021 Vulnerable and Outdated Components",
		remediation:  "Jangan sajikan root proyek ke web server; ekspos hanya folder build publik (`dist/` / `.next/static`) dan blokir `/package.json`.",
		fixSnippet:   "# nginx.conf\nlocation = /package.json { deny all; return 404; }",
	},
	"FILE-ROBOTS-SENSITIVE": {
		component:    "Crawler Directive Disclosure (/robots.txt)",
		attackVector: "Attacker membaca daftar `Disallow` di `robots.txt` untuk menemukan rute tersembunyi seperti panel admin, endpoint debug, atau GraphQL.",
		owasp:        "OWASP A05:2021 Security Misconfiguration",
		remediation:  "Lindungi seluruh rute sensitif dengan autentikasi & otorisasi backend, bukan mengandalkan `robots.txt`.",
	},
	"SMAP-EXPOSED": {
		component:    "Frontend Build Artifacts (Production Source Maps)",
		attackVector: "Attacker mengunduh berkas `.js.map` untuk mendekompile dan memulihkan kode sumber TypeScript/JSX asli beserta struktur folder, komentar developer, dan logika rute API internal.",
		owasp:        "OWASP A05:2021 Security Misconfiguration",
		remediation:  "Nonaktifkan pembuatan source map publik pada konfigurasi build produksi dan hapus berkas `.js.map` dari artefak web.",
		fixSnippet:   "// next.config.js\nmodule.exports = {\n  productionBrowserSourceMaps: false,\n};",
	},
	"SMAP-INLINE": {
		component:    "Frontend JavaScript Bundle (Inline Source Map)",
		attackVector: "Attacker mengekstrak blok base64 `sourceMappingURL=data:` dari berkas JS untuk merekonstruksi kode sumber frontend asli sepenuhnya.",
		owasp:        "OWASP A05:2021 Security Misconfiguration",
		remediation:  "Nonaktifkan inline source map pada bundler produksi (Vite/Webpack/Next.js) agar kode sumber tidak ikut ter-bundle.",
		fixSnippet:   "// vite.config.ts\nexport default {\n  build: { sourcemap: false },\n};",
	},
	"SEC-OPENAI-KEY": {
		component:    "Client-Side JavaScript / HTML Asset (LLM API Key)",
		attackVector: "Attacker mengambil kunci OpenAI dari DevTools/bundle JS dan memakainya langsung untuk menguras kuota billing atau mengakses fine-tuned model/file privat organisasi.",
		owasp:        "OWASP A02:2021 Cryptographic Failures",
		remediation:  "Cabut (revoke) kunci OpenAI yang terpapar, buat kunci baru, dan pindahkan pemanggilan SDK ke server-side API route.",
		fixSnippet:   "// app/api/chat/route.ts (Next.js App Router - server only)\nconst apiKey = process.env.OPENAI_API_KEY; // tanpa NEXT_PUBLIC_",
	},
	"SEC-ANTHROPIC-KEY": {
		component:    "Client-Side JavaScript / HTML Asset (LLM API Key)",
		attackVector: "Attacker menyalin kunci Anthropic dari bundle frontend untuk melakukan pemanggilan API LLM berbayar menggunakan akun pemilik aplikasi.",
		owasp:        "OWASP A02:2021 Cryptographic Failures",
		remediation:  "Cabut kunci Anthropic yang terpapar dan pindahkan integrasi LLM ke server-side API route.",
		fixSnippet:   "// app/api/chat/route.ts (server only)\nconst apiKey = process.env.ANTHROPIC_API_KEY;",
	},
	"SEC-GOOGLE-AI-KEY": {
		component:    "Client-Side JavaScript / HTML Asset (Google API Key)",
		attackVector: "Jika tidak memiliki pembatasan HTTP referrer & API restriction ketat, attacker dapat mengekstrak kunci ini untuk mengonsumsi kuota Gemini/Maps/Cloud API.",
		owasp:        "OWASP A02:2021 Cryptographic Failures",
		remediation:  "Gunakan backend proxy untuk panggilan API AI atau terapkan pembatasan HTTP referrer dan API scope di Google Cloud Console.",
	},
	"SEC-SUPABASE-SERVICE-ROLE": {
		component:    "Client-Side JavaScript / BaaS Privilege Boundary",
		attackVector: "Attacker memakai `service_role` key langsung ke API Supabase (`/rest/v1/`) untuk mem-bypass seluruh Row Level Security (RLS), membaca, mengubah, dan menghapus seluruh isi database.",
		owasp:        "OWASP A01:2021 Broken Access Control",
		remediation:  "Rotasi `service_role` key di Supabase Dashboard, hapus dari kode frontend, dan aktifkan RLS pada seluruh tabel.",
		fixSnippet:   "-- Supabase SQL Editor\nALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;\nCREATE POLICY \"user_own_row\" ON public.profiles FOR SELECT USING (auth.uid() = id);",
	},
	"SEC-SUPABASE-SERVICE-JWT": {
		component:    "Client-Side JavaScript / BaaS Privilege Boundary",
		attackVector: "Attacker mengekstrak JWT ber-role `service_role` dari bundle frontend untuk mengeksekusi operasi admin penuh dan melewati seluruh aturan RLS Supabase.",
		owasp:        "OWASP A01:2021 Broken Access Control",
		remediation:  "Rotasi `service_role` key di Supabase Dashboard segera dan gunakan hanya `anon` key di sisi klien bersama RLS.",
		fixSnippet:   "-- Supabase SQL Editor\nALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;\nCREATE POLICY \"user_own_row\" ON public.profiles FOR SELECT USING (auth.uid() = id);",
	},
	"SEC-NEXT-PUBLIC-SECRET": {
		component:    "Frontend Build Environment Variables (NEXT_PUBLIC_/VITE_)",
		attackVector: "Variabel environment berprefix publik di-inline oleh bundler ke JS klien sehingga siapa pun dapat membacanya melalui View Source atau Network tab.",
		owasp:        "OWASP A05:2021 Security Misconfiguration",
		remediation:  "Hapus prefix `NEXT_PUBLIC_` / `VITE_` dari secret dan akses hanya di server-side route atau Server Actions.",
	},
	"SEC-PRIVATE-KEY": {
		component:    "Client-Side Assets (Cryptographic Private Key)",
		attackVector: "Attacker mengunduh private key PEM untuk memalsukan tanda tangan JWT, mendekripsi traffic, atau melakukan autentikasi SSH/TLS sebagai server sah.",
		owasp:        "OWASP A02:2021 Cryptographic Failures",
		remediation:  "Hapus private key dari aset publik segera dan lakukan rotasi seluruh kunci serta sertifikat terkait.",
	},
	"SEC-HARDCODED-CRED": {
		component:    "Client-Side JavaScript (Hardcoded Secrets)",
		attackVector: "Attacker membaca password atau secret signing key yang tertulis di bundle frontend untuk login administratif atau memalsukan token sesi.",
		owasp:        "OWASP A07:2021 Identification and Authentication Failures",
		remediation:  "Pindahkan kredensial ke secret manager server-side dan rotasi nilai yang sudah terekspos.",
	},
	"SEC-HIGH-ENTROPY": {
		component:    "Client-Side JavaScript (High-Entropy Credential Variable)",
		attackVector: "Attacker mengekstrak string berentropi tinggi pada variabel secret/token dari bundle JS untuk mengakses layanan eksternal atau API internal secara tidak sah.",
		owasp:        "OWASP A02:2021 Cryptographic Failures",
		remediation:  "Audit variabel tersebut; jika berupa secret privat, pindahkan ke backend environment variable dan rotasi nilainya.",
	},
	"SEC-DATABASE-URL": {
		component:    "Client-Side Assets (Database Connection URI)",
		attackVector: "Attacker membaca hostname, username, dan password database dari bundle JS untuk terhubung langsung ke server Postgres/MongoDB/Redis dari luar.",
		owasp:        "OWASP A02:2021 Cryptographic Failures",
		remediation:  "Hapus connection string dari frontend, rotasi kredensial database, dan batasi firewall database hanya untuk IP backend.",
	},
	"SEC-AWS-ACCESS-KEY": {
		component:    "Client-Side Assets (AWS IAM Credentials)",
		attackVector: "Attacker memakai AWS Access Key untuk mengenumerasi bucket S3, membaca secrets manager, atau menjalankan resource EC2 pada akun AWS korban.",
		owasp:        "OWASP A02:2021 Cryptographic Failures",
		remediation:  "Nonaktifkan Access Key di AWS IAM Console segera, periksa log CloudTrail, dan pindahkan akses AWS ke server IAM Role.",
	},
	"SEC-GITHUB-TOKEN": {
		component:    "Client-Side Assets (GitHub Access Token)",
		attackVector: "Attacker menggunakan token GitHub yang bocor untuk mengkloning repositori privat, membaca GitHub Secrets, atau menyisipkan kode berbahaya ke CI/CD.",
		owasp:        "OWASP A02:2021 Cryptographic Failures",
		remediation:  "Cabut token di GitHub Settings segera dan pindahkan automasi/integrasi GitHub ke sisi server.",
	},
	"SEC-PROVIDER-SECRET-KEY": {
		component:    "Client-Side Assets (Payment/Auth Live Secret Key)",
		attackVector: "Attacker memakai `sk_live_...` dari bundle JS untuk memanipulasi data pelanggan, membuat refund, atau mengambil alih sesi pengguna melalui Admin API penyedia.",
		owasp:        "OWASP A02:2021 Cryptographic Failures",
		remediation:  "Rotasi secret key produksi di dashboard Stripe/Clerk segera dan simpan hanya di environment server.",
	},
	"SEC-RESEND-KEY": {
		component:    "Client-Side Assets (Email Provider API Key)",
		attackVector: "Attacker memakai Resend API key dari frontend untuk mengirim email massal atau phishing yang lolos SPF/DKIM atas nama domain aplikasi Anda.",
		owasp:        "OWASP A02:2021 Cryptographic Failures",
		remediation:  "Rotasi Resend API key dan jalankan pengiriman email eksklusif dari backend API route.",
	},
	"JS-MISSING-SRI": {
		component:    "External Script Integrity (HTML <script> Tags)",
		attackVector: "Jika CDN pihak ketiga mengalami kompromi atau pembajakan DNS/supply-chain, skrip berbahaya yang dikirim CDN akan langsung dieksekusi di browser semua pengguna.",
		owasp:        "OWASP A08:2021 Software and Data Integrity Failures",
		remediation:  "Tambahkan atribut `integrity=\"sha384-...\"` dan `crossorigin=\"anonymous\"` pada skrip CDN eksternal, atau bundle secara lokal.",
		fixSnippet:   "<script src=\"https://cdn.example.com/lib.js\" integrity=\"sha384-...\" crossorigin=\"anonymous\"></script>",
	},
	"HTML-MIXED-CONTENT": {
		component:    "Transport Integrity (HTTPS Page Loading HTTP Resources)",
		attackVector: "Attacker pada jalur jaringan (MITM) dapat memodifikasi skrip HTTP yang dimuat atau menyadap data form yang dikirim tanpa enkripsi TLS.",
		owasp:        "OWASP A02:2021 Cryptographic Failures",
		remediation:  "Ganti seluruh URL skrip dan target `<form action>` ke `https://`.",
	},
	"AI-ROUTE-DISCOVERED": {
		component:    "AI Backend API Endpoint",
		attackVector: "Attacker memanggil rute AI secara langsung dari skrip otomatis (di luar UI) untuk melakukan prompt injection atau menghabiskan kuota token LLM jika endpoint belum dilindungi autentikasi dan rate limiting.",
		owasp:        "OWASP API4:2023 Unrestricted Resource Consumption",
		remediation:  "Wajibkan verifikasi sesi pengguna dan terapkan rate limiter per-user pada route handler AI.",
	},
	"AI-CORS-WILDCARD": {
		component:    "AI Endpoint Cross-Origin Policy (CORS)",
		attackVector: "Attacker membuat situs eksternal yang memanggil endpoint `/api/chat` melalui browser ribuan pengunjungnya untuk menguras kuota LLM aplikasi Anda secara terdistribusi.",
		owasp:        "OWASP A01:2021 Broken Access Control",
		remediation:  "Batasi CORS pada endpoint AI hanya ke domain aplikasi Anda dan wajibkan autentikasi sesi + rate limiting.",
		fixSnippet:   "// middleware / API route\nres.setHeader('Access-Control-Allow-Origin', process.env.ALLOWED_ORIGIN!);",
	},
	"AI-MISSING-XCTO": {
		component:    "AI Endpoint Response Headers",
		attackVector: "Tanpa `X-Content-Type-Options: nosniff`, respons API yang mengandung input pengguna berpotensi ditafsirkan sebagai HTML/JS pada klien lama.",
		owasp:        "OWASP A05:2021 Security Misconfiguration",
		remediation:  "Tambahkan `X-Content-Type-Options: nosniff` pada middleware API route.",
	},
	"BAAS-SUPABASE-REST-OPEN": {
		component:    "Supabase Public REST / RLS Policy",
		attackVector: "Attacker memetakan nama tabel dan kolom dari skema OpenAPI `/rest/v1/`, lalu melakukan query `GET`/`POST` langsung memakai `anon` key publik terhadap tabel yang belum mengaktifkan RLS.",
		owasp:        "OWASP A01:2021 Broken Access Control",
		remediation:  "Aktifkan Row Level Security (RLS) pada semua tabel publik dan batasi policy role `anon`.",
		fixSnippet:   "-- Supabase SQL Editor\nALTER TABLE public.your_table ENABLE ROW LEVEL SECURITY;\nREVOKE ALL ON TABLE public.your_table FROM anon;",
	},
	"BAAS-SUPABASE-STORAGE-LISTABLE": {
		component:    "Supabase Storage Bucket Access Policy",
		attackVector: "Attacker mengenumerasi daftar bucket dan objek penyimpanan publik untuk mengunduh berkas pengguna yang seharusnya privat.",
		owasp:        "OWASP A01:2021 Broken Access Control",
		remediation:  "Batasi policy `storage.buckets` dan `storage.objects` agar listing publik tidak terbuka untuk role `anon`.",
		fixSnippet:   "-- Supabase Storage Policy\nCREATE POLICY \"auth_only_buckets\" ON storage.buckets FOR SELECT TO authenticated USING (true);",
	},
	"BAAS-FIREBASE-RTDB-OPEN": {
		component:    "Firebase Realtime Database Security Rules",
		attackVector: "Attacker mengakses `<db>.firebaseio.com/.json` secara langsung tanpa token autentikasi untuk mengunduh seluruh isi database.",
		owasp:        "OWASP A01:2021 Broken Access Control",
		remediation:  "Ubah Firebase Realtime Database Rules agar mewajibkan autentikasi dan kepemilikan UID.",
		fixSnippet:   "{\n  \"rules\": {\n    \"users\": {\n      \"$uid\": {\n        \".read\": \"$uid === auth.uid\",\n        \".write\": \"$uid === auth.uid\"\n      }\n    }\n  }\n}",
	},
}

// BuildReport scores findings, enriches them with vulnerable component, attack vector, OWASP, and fix snippets, and sorts them by severity.
func BuildReport(version string, res *scanner.ScanResult) Report {
	var findings []scanner.Finding
	var warnings []string
	target := ""
	if res != nil {
		target = res.Target
		findings = res.Findings
		warnings = res.Warnings
	}

	score := 100
	var counts SeverityCounts
	enriched := make([]EnrichedFinding, 0, len(findings))

	for _, f := range findings {
		if penalty, ok := severityWeights[f.Severity]; ok {
			score -= penalty
		}
		switch f.Severity {
		case scanner.SeverityCritical:
			counts.Critical++
		case scanner.SeverityHigh:
			counts.High++
		case scanner.SeverityMedium:
			counts.Medium++
		case scanner.SeverityLow:
			counts.Low++
		case scanner.SeverityInfo:
			counts.Info++
		case scanner.SeverityPass:
			counts.Pass++
		}

		ef := EnrichedFinding{Finding: f}
		if entry, ok := remediationDictionary[f.RuleID]; ok {
			if ef.Remediation == "" {
				ef.Remediation = entry.remediation
			}
			ef.Component = entry.component
			ef.AttackVector = entry.attackVector
			ef.OWASP = entry.owasp
			ef.FixSnippet = entry.fixSnippet
		} else if f.Severity != scanner.SeverityPass {
			ef.Component, ef.AttackVector, ef.OWASP = fallbackMetadataForModule(f.Module)
		}
		enriched = append(enriched, ef)
	}

	if score < 0 {
		score = 0
	}

	slices.SortStableFunc(enriched, func(a, b EnrichedFinding) int {
		oa := severityOrder[a.Severity]
		ob := severityOrder[b.Severity]
		if oa != ob {
			return oa - ob
		}
		return strings.Compare(a.RuleID, b.RuleID)
	})

	return Report{
		Tool:      "TelYourLeaks",
		Version:   strings.TrimPrefix(version, "v"),
		Target:    target,
		Mode:      "Non-Intrusive Hygiene & Exposure Audit",
		ScannedAt: time.Now().UTC().Format(time.RFC3339),
		Score:     score,
		Grade:     ScoreToGrade(score),
		Counts:    counts,
		Findings:  enriched,
		Warnings:  warnings,
	}
}

func fallbackMetadataForModule(module string) (component, attackVector, owasp string) {
	switch strings.ToLower(strings.TrimSpace(module)) {
	case "headers":
		return "HTTP Response Headers / Cookies", "Miskonfigurasi header pertahanan dapat dimanfaatkan melalui XSS, Clickjacking, atau pembacaan data lintas-origin di browser.", "OWASP A05:2021 Security Misconfiguration"
	case "files":
		return "Public Static Files & Build Artifacts", "Attacker mengunduh langsung file atau artefak build yang terekspos melalui permintaan HTTP standar.", "OWASP A05:2021 Security Misconfiguration"
	case "js_analyzer":
		return "Client-Side HTML & JavaScript Bundles", "Attacker memeriksa bundel JS publik melalui DevTools untuk mengekstrak token, rute internal, atau kredensial.", "OWASP A02:2021 Cryptographic Failures"
	case "ai_endpoint":
		return "AI API Endpoint & Middleware", "Attacker memanggil endpoint AI secara langsung dari skrip luar atau lintas-origin untuk menyalahgunakan kuota LLM.", "OWASP API4:2023 Unrestricted Resource Consumption"
	case "baas":
		return "Backend-as-a-Service (BaaS) Access Rules", "Attacker mengirim permintaan API langsung dengan kunci publik klien ke endpoint BaaS yang kebijakan aksesnya masih terbuka.", "OWASP A01:2021 Broken Access Control"
	default:
		return "Web Application Exposure", "Eksposur konfigurasi publik dapat dimanfaatkan penyerang untuk enumerasi atau akses tidak sah.", "OWASP A05:2021 Security Misconfiguration"
	}
}

// ScoreToGrade converts a 0-100 numeric security score into a letter grade (A+ to F).
func ScoreToGrade(score int) string {
	switch {
	case score >= 95:
		return "A+"
	case score >= 90:
		return "A"
	case score >= 80:
		return "B"
	case score >= 70:
		return "C"
	case score >= 60:
		return "D"
	default:
		return "F"
	}
}

// ShouldFail returns true when any finding meets or exceeds the configured --fail-on threshold.
func ShouldFail(report Report, failOn string) bool {
	threshold := strings.ToLower(strings.TrimSpace(failOn))
	if threshold == "" {
		return false
	}

	var thresholdRank int
	switch threshold {
	case "critical":
		thresholdRank = severityOrder[scanner.SeverityCritical]
	case "high":
		thresholdRank = severityOrder[scanner.SeverityHigh]
	case "medium":
		thresholdRank = severityOrder[scanner.SeverityMedium]
	case "low":
		thresholdRank = severityOrder[scanner.SeverityLow]
	default:
		return false
	}

	for _, f := range report.Findings {
		if f.Severity == scanner.SeverityInfo || f.Severity == scanner.SeverityPass {
			continue
		}
		if rank, ok := severityOrder[f.Severity]; ok && rank <= thresholdRank {
			return true
		}
	}
	return false
}
