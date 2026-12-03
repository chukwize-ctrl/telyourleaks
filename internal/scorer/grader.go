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

// EnrichedFinding pairs a scanner finding with an optional concrete fix snippet.
type EnrichedFinding struct {
	scanner.Finding
	FixSnippet string `json:"fix_snippet,omitempty"`
}

// Report represents the complete scored audit output used by all reporters.
type Report struct {
	Tool       string            `json:"tool"`
	Version    string            `json:"version"`
	Target     string            `json:"target"`
	Mode       string            `json:"mode"`
	ScannedAt  string            `json:"scanned_at"`
	Score      int               `json:"score"`
	Grade      string            `json:"grade"`
	Counts     SeverityCounts    `json:"counts"`
	Findings   []EnrichedFinding `json:"findings"`
	Warnings   []string          `json:"warnings,omitempty"`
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
	remediation string
	fixSnippet  string
}

var remediationDictionary = map[string]remediationEntry{
	"SMAP-EXPOSED": {
		remediation: "Nonaktifkan pembuatan source map publik pada konfigurasi build produksi dan hapus berkas `.js.map` dari artefak web.",
		fixSnippet:  "// next.config.js\nmodule.exports = {\n  productionBrowserSourceMaps: false,\n};",
	},
	"SMAP-INLINE": {
		remediation: "Nonaktifkan inline source map pada bundler produksi (Vite/Webpack/Next.js) agar kode sumber tidak ikut ter-bundle.",
		fixSnippet:  "// vite.config.ts\nexport default {\n  build: { sourcemap: false },\n};",
	},
	"FILE-ENV": {
		remediation: "Blokir akses HTTP ke seluruh berkas dotfile (`/.env*`) pada web server dan pastikan `.env` tidak berada di folder `public/`.",
		fixSnippet:  "# nginx.conf\nlocation ~ /\\. {\n  deny all;\n  return 404;\n}",
	},
	"FILE-ENV-LOCAL": {
		remediation: "Blokir akses HTTP ke seluruh berkas `.env*` dan keluarkan dari direktori publik.",
		fixSnippet:  "# nginx.conf\nlocation ~ /\\. {\n  deny all;\n  return 404;\n}",
	},
	"FILE-ENV-PROD": {
		remediation: "Blokir akses HTTP ke seluruh berkas `.env*` dan simpan variabel rahasia di secret manager runtime.",
		fixSnippet:  "# nginx.conf\nlocation ~ /\\. {\n  deny all;\n  return 404;\n}",
	},
	"FILE-GIT-CONFIG": {
		remediation: "Hapus direktori `.git` dari lingkungan produksi dan blokir seluruh path `/.git` pada reverse proxy.",
		fixSnippet:  "# nginx.conf\nlocation ~ /\\.git {\n  deny all;\n  return 404;\n}",
	},
	"CORS-WILDCARD": {
		remediation: "Batasi `Access-Control-Allow-Origin` hanya ke origin produksi aplikasi Anda.",
		fixSnippet:  "// next.config.js / Express\nres.setHeader('Access-Control-Allow-Origin', 'https://app.example.com');",
	},
	"CORS-WILDCARD-CREDS": {
		remediation: "Ganti wildcard `*` dengan daftar origin tepercaya yang diperiksa secara dinamis sebelum menyetel `Access-Control-Allow-Credentials: true`.",
		fixSnippet:  "const allowed = ['https://app.example.com'];\nif (allowed.includes(origin)) {\n  res.setHeader('Access-Control-Allow-Origin', origin);\n  res.setHeader('Access-Control-Allow-Credentials', 'true');\n}",
	},
	"HDR-HSTS": {
		remediation: "Tambahkan header `Strict-Transport-Security` pada seluruh respons HTTPS produksi.",
		fixSnippet:  "# nginx.conf\nadd_header Strict-Transport-Security \"max-age=31536000; includeSubDomains\" always;",
	},
	"HDR-CSP": {
		remediation: "Terapkan header `Content-Security-Policy` untuk membatasi sumber skrip dan mencegah XSS.",
		fixSnippet:  "# nginx.conf\nadd_header Content-Security-Policy \"default-src 'self'; frame-ancestors 'none';\" always;",
	},
	"HDR-XCTO": {
		remediation: "Setel `X-Content-Type-Options: nosniff` pada seluruh respons HTTP.",
		fixSnippet:  "# nginx.conf\nadd_header X-Content-Type-Options \"nosniff\" always;",
	},
	"HDR-XFO": {
		remediation: "Tambahkan `X-Frame-Options: DENY` atau direktif CSP `frame-ancestors 'none'` untuk mencegah clickjacking.",
		fixSnippet:  "# nginx.conf\nadd_header X-Frame-Options \"DENY\" always;",
	},
	"SEC-SUPABASE-SERVICE-ROLE": {
		remediation: "Rotasi `service_role` key di Supabase Dashboard, hapus dari kode frontend, dan aktifkan RLS pada seluruh tabel.",
		fixSnippet:  "-- Supabase SQL Editor\nALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;\nCREATE POLICY \"user_own_row\" ON public.profiles FOR SELECT USING (auth.uid() = id);",
	},
	"SEC-SUPABASE-SERVICE-JWT": {
		remediation: "Rotasi `service_role` key di Supabase Dashboard segera dan gunakan hanya `anon` key di sisi klien bersama RLS.",
		fixSnippet:  "-- Supabase SQL Editor\nALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;\nCREATE POLICY \"user_own_row\" ON public.profiles FOR SELECT USING (auth.uid() = id);",
	},
	"BAAS-SUPABASE-REST-OPEN": {
		remediation: "Aktifkan Row Level Security (RLS) pada semua tabel publik dan batasi policy role `anon`.",
		fixSnippet:  "-- Supabase SQL Editor\nALTER TABLE public.your_table ENABLE ROW LEVEL SECURITY;\nREVOKE ALL ON TABLE public.your_table FROM anon;",
	},
	"BAAS-SUPABASE-STORAGE-LISTABLE": {
		remediation: "Batasi policy `storage.buckets` dan `storage.objects` agar listing publik tidak terbuka untuk role `anon`.",
		fixSnippet:  "-- Supabase Storage Policy\nCREATE POLICY \"auth_only_buckets\" ON storage.buckets FOR SELECT TO authenticated USING (true);",
	},
	"BAAS-FIREBASE-RTDB-OPEN": {
		remediation: "Ubah Firebase Realtime Database Rules agar mewajibkan autentikasi dan kepemilikan UID.",
		fixSnippet:  "{\n  \"rules\": {\n    \"users\": {\n      \"$uid\": {\n        \".read\": \"$uid === auth.uid\",\n        \".write\": \"$uid === auth.uid\"\n      }\n    }\n  }\n}",
	},
	"SEC-OPENAI-KEY": {
		remediation: "Cabut (revoke) kunci OpenAI yang terpapar, buat kunci baru, dan pindahkan pemanggilan SDK ke server-side API route.",
		fixSnippet:  "// app/api/chat/route.ts (Next.js App Router - server only)\nconst apiKey = process.env.OPENAI_API_KEY; // tanpa NEXT_PUBLIC_",
	},
	"SEC-ANTHROPIC-KEY": {
		remediation: "Cabut kunci Anthropic yang terpapar dan pindahkan integrasi LLM ke server-side API route.",
		fixSnippet:  "// app/api/chat/route.ts (server only)\nconst apiKey = process.env.ANTHROPIC_API_KEY;",
	},
	"AI-CORS-WILDCARD": {
		remediation: "Batasi CORS pada endpoint AI hanya ke domain aplikasi Anda dan wajibkan autentikasi sesi + rate limiting.",
		fixSnippet:  "// middleware / API route\nres.setHeader('Access-Control-Allow-Origin', process.env.ALLOWED_ORIGIN!);",
	},
}

// BuildReport scores findings, enriches them with remediation snippets, and sorts them by severity.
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
			ef.FixSnippet = entry.fixSnippet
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
