package scanner

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/telyourleaks/telyourleaks/internal/rules"
)

var (
	entropyAssignRegex    = regexp.MustCompile(`(?i)\b[a-z0-9_]*(?:api_?key|secret(?:_?key)?|auth_?token|access_?token|bearer_?token|private_?token)[a-z0-9_]*\b\s*[:=]\s*["']([A-Za-z0-9_/+=-]{20,128})["']`)
	mixedContentScriptReg = regexp.MustCompile(`(?is)<script[^>]+src\s*=\s*["'](http://[^"']+)["']`)
	mixedContentFormReg   = regexp.MustCompile(`(?is)<form[^>]+action\s*=\s*["'](http://[^"']+)["']`)
	externalScriptTagReg  = regexp.MustCompile(`(?is)<script\b([^>]*\bsrc\s*=\s*["'](https?://[^"']+)["'][^>]*)>`)
)

// BaaSIndicators holds BaaS endpoints and public client tokens discovered in frontend assets.
type BaaSIndicators struct {
	SupabaseURLs     []string
	SupabaseAnonKeys []string
	FirebaseDBURLs   []string
}

// JSAnalysisResult aggregates secret findings, AI route references, and BaaS indicators.
type JSAnalysisResult struct {
	Findings       []Finding
	AIRoutes       []string
	BaaSIndicators BaaSIndicators
}

type scanSource struct {
	location string
	content  string
}

// AnalyzeScripts scans HTML and fetched JavaScript bundles using YAML regex rules, JWT inspection, and Shannon entropy.
func AnalyzeScripts(rs *rules.RuleSet, htmlBody []byte, baseURL string, scripts []ScriptAsset) JSAnalysisResult {
	var res JSAnalysisResult
	if rs == nil {
		return res
	}

	sources := make([]scanSource, 0, 1+len(scripts))
	if len(htmlBody) > 0 {
		sources = append(sources, scanSource{location: baseURL + " (HTML)", content: string(htmlBody)})
	}
	for _, s := range scripts {
		loc := s.Path
		if loc == "" {
			loc = s.URL
		}
		sources = append(sources, scanSource{location: loc, content: s.Content})
	}

	seenFindings := make(map[string]struct{})
	seenSecrets := make(map[string]struct{})
	seenAIRoutes := make(map[string]struct{})
	seenSupaURLs := make(map[string]struct{})
	seenAnonKeys := make(map[string]struct{})
	seenFirebase := make(map[string]struct{})

	secretFindings := 0
	addFinding := func(f Finding) {
		key := f.RuleID + "|" + f.Location + "|" + f.Evidence
		if _, ok := seenFindings[key]; ok {
			return
		}
		seenFindings[key] = struct{}{}
		res.Findings = append(res.Findings, f)
		if f.Module == "js_analyzer" && f.RuleID != "JS-MISSING-SRI" && f.RuleID != "HTML-MIXED-CONTENT" {
			secretFindings++
		}
	}

	for _, src := range sources {
		// 1. YAML-configured secret patterns.
		for _, rule := range rs.SecretPatterns {
			if rule.Regex == nil {
				continue
			}
			matches := rule.Regex.FindAllStringSubmatch(src.content, -1)
			for _, m := range matches {
				rawSecret := m[0]
				if len(m) > 1 && m[1] != "" {
					rawSecret = m[1]
				}
				if isLikelyPlaceholder(rawSecret) {
					continue
				}
				seenSecrets[rawSecret] = struct{}{}
				addFinding(Finding{
					RuleID:      rule.ID,
					Module:      "js_analyzer",
					Title:       rule.Title,
					Severity:    Severity(strings.ToUpper(rule.Severity)),
					Location:    src.location,
					Evidence:    maskSecret(rawSecret),
					Description: rule.Description,
					Remediation: rule.Remediation,
				})
			}
		}

		// 2. Inspect JWT tokens for Supabase service_role vs anon roles.
		if rs.BaaS.JWTTokenRegex != nil {
			for _, token := range rs.BaaS.JWTTokenRegex.FindAllString(src.content, -1) {
				role := extractJWTRole(token)
				switch role {
				case "service_role":
					seenSecrets[token] = struct{}{}
					addFinding(Finding{
						RuleID:      "SEC-SUPABASE-SERVICE-JWT",
						Module:      "js_analyzer",
						Title:       "Token JWT Supabase service_role Terekspos di Frontend",
						Severity:    SeverityCritical,
						Location:    src.location,
						Evidence:    maskSecret(token),
						Description: "Payload JWT mengandung klaim `role: service_role` yang dapat melewati seluruh aturan Row Level Security (RLS).",
						Remediation: "Segera rotasi `service_role` key di Supabase Dashboard dan gunakan hanya `anon` key di sisi klien.",
					})
				case "anon":
					seenSecrets[token] = struct{}{}
					if _, ok := seenAnonKeys[token]; !ok {
						seenAnonKeys[token] = struct{}{}
						res.BaaSIndicators.SupabaseAnonKeys = append(res.BaaSIndicators.SupabaseAnonKeys, token)
					}
				}
			}
		}

		// 3. Shannon entropy scan for unknown high-entropy keys assigned to secret-like identifiers.
		for _, m := range entropyAssignRegex.FindAllStringSubmatch(src.content, -1) {
			if len(m) < 2 {
				continue
			}
			candidate := m[1]
			if _, alreadyCaught := seenSecrets[candidate]; alreadyCaught {
				continue
			}
			if isLikelyPlaceholder(candidate) || isIgnorableEntropyValue(candidate) {
				continue
			}
			if shannonEntropy(candidate) >= 4.2 {
				seenSecrets[candidate] = struct{}{}
				addFinding(Finding{
					RuleID:      "SEC-HIGH-ENTROPY",
					Module:      "js_analyzer",
					Title:       "Potensi Secret/Token Berentropi Tinggi di Kode Klien",
					Severity:    SeverityHigh,
					Location:    src.location,
					Evidence:    maskSecret(candidate),
					Description: "Terdeteksi string berentropi tinggi pada variabel bernuansa kredensial di aset sisi klien.",
					Remediation: "Verifikasi apakah nilai ini merupakan API key/secret privat; jika ya, pindahkan ke environment server-side dan lakukan rotasi.",
				})
			}
		}

		// 4. Discover AI endpoint references for Modul 4.
		for _, epRule := range rs.AIEndpointPattern {
			if epRule.Regex == nil {
				continue
			}
			for _, m := range epRule.Regex.FindAllStringSubmatch(src.content, -1) {
				if len(m) < 2 {
					continue
				}
				route := m[1]
				if _, ok := seenAIRoutes[route]; !ok {
					seenAIRoutes[route] = struct{}{}
					res.AIRoutes = append(res.AIRoutes, route)
				}
			}
		}

		// 5. Discover BaaS URLs for Modul 2.
		if rs.BaaS.SupabaseURLRegex != nil {
			for _, u := range rs.BaaS.SupabaseURLRegex.FindAllString(src.content, -1) {
				if _, ok := seenSupaURLs[u]; !ok {
					seenSupaURLs[u] = struct{}{}
					res.BaaSIndicators.SupabaseURLs = append(res.BaaSIndicators.SupabaseURLs, u)
				}
			}
		}
		if rs.BaaS.FirebaseDBURLRegex != nil {
			for _, u := range rs.BaaS.FirebaseDBURLRegex.FindAllString(src.content, -1) {
				if _, ok := seenFirebase[u]; !ok {
					seenFirebase[u] = struct{}{}
					res.BaaSIndicators.FirebaseDBURLs = append(res.BaaSIndicators.FirebaseDBURLs, u)
				}
			}
		}
	}

	if len(htmlBody) > 0 {
		for _, f := range auditHTMLHygiene(baseURL, htmlBody) {
			addFinding(f)
		}
	}

	if secretFindings == 0 {
		res.Findings = append(res.Findings, Finding{
			RuleID:      "JS-PASS",
			Module:      "js_analyzer",
			Title:       "Tidak Ditemukan Kebocoran Kunci/Secret pada Aset Klien",
			Severity:    SeverityPass,
			Location:    baseURL,
			Description: "Pemindaian pola regex, JWT, dan entropi pada HTML serta skrip JS tidak menemukan kredensial privat yang terekspos.",
		})
	}

	return res
}

func auditHTMLHygiene(baseURL string, htmlBody []byte) []Finding {
	var findings []Finding
	htmlStr := string(htmlBody)

	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(baseURL)), "https://") {
		var mixedURL string
		for _, re := range []*regexp.Regexp{mixedContentScriptReg, mixedContentFormReg} {
			for _, m := range re.FindAllStringSubmatch(htmlStr, -1) {
				if len(m) < 2 {
					continue
				}
				u := strings.TrimSpace(m[1])
				lowerU := strings.ToLower(u)
				if strings.HasPrefix(lowerU, "http://localhost") || strings.HasPrefix(lowerU, "http://127.0.0.1") {
					continue
				}
				mixedURL = u
				break
			}
			if mixedURL != "" {
				break
			}
		}
		if mixedURL != "" {
			findings = append(findings, Finding{
				RuleID:      "HTML-MIXED-CONTENT",
				Module:      "js_analyzer",
				Title:       "Mixed Content HTTP pada Halaman HTTPS",
				Severity:    SeverityMedium,
				Location:    baseURL + " (HTML)",
				Evidence:    mixedURL,
				Description: "Halaman HTTPS memuat skrip atau mengirim form melalui HTTP biasa tanpa enkripsi TLS.",
				Remediation: "Ubah seluruh URL skrip dan action form menjadi `https://` agar tidak rentan intersepsi MITM.",
			})
		}
	}

	baseParsed, err := url.Parse(baseURL)
	if err == nil && baseParsed.Host != "" {
		var missingSRI []string
		seenCDN := make(map[string]struct{})
		for _, m := range externalScriptTagReg.FindAllStringSubmatch(htmlStr, -1) {
			if len(m) < 3 {
				continue
			}
			attrs := strings.ToLower(m[1])
			srcURL := strings.TrimSpace(m[2])
			parsedSrc, parseErr := url.Parse(srcURL)
			if parseErr != nil || parsedSrc.Host == "" || strings.EqualFold(parsedSrc.Host, baseParsed.Host) {
				continue
			}
			if strings.Contains(attrs, "integrity=") || strings.Contains(attrs, "integrity ") {
				continue
			}
			if _, ok := seenCDN[srcURL]; ok {
				continue
			}
			seenCDN[srcURL] = struct{}{}
			missingSRI = append(missingSRI, srcURL)
			if len(missingSRI) >= 3 {
				break
			}
		}
		if len(missingSRI) > 0 {
			findings = append(findings, Finding{
				RuleID:      "JS-MISSING-SRI",
				Module:      "js_analyzer",
				Title:       "Skrip Eksternal (CDN) Dimuat Tanpa Subresource Integrity (SRI)",
				Severity:    SeverityLow,
				Location:    baseURL + " (HTML)",
				Evidence:    strings.Join(missingSRI, ", "),
				Description: "Skrip dari domain eksternal dimuat tanpa atribut `integrity`, sehingga perubahan skrip di CDN pihak ketiga akan langsung dieksekusi browser pengguna.",
				Remediation: "Tambahkan atribut `integrity=\"sha384-...\"` dan `crossorigin=\"anonymous\"` pada tag `<script>` eksternal atau self-host aset tersebut.",
			})
		}
	}

	return findings
}

// AuditAIRoutes performs passive read-only GET checks on discovered AI API routes to inspect CORS & header hygiene.
func AuditAIRoutes(ctx context.Context, client *Client, baseURL string, baseline *Baseline404, routes []string) ([]Finding, []string) {
	if client == nil || len(routes) == 0 {
		return nil, nil
	}

	// Cap inspected routes to keep scans fast and polite.
	if len(routes) > 10 {
		routes = routes[:10]
	}

	resps, errs := RunTasks(ctx, client, routes, func(ctx context.Context, route string) (*Response, error) {
		target, err := ResolvePath(baseURL, route)
		if err != nil {
			return nil, err
		}
		return client.Get(ctx, target)
	})

	var findings []Finding
	var warnings []string

	for i, route := range routes {
		if errs[i] != nil {
			warnings = append(warnings, fmt.Sprintf("gagal memeriksa rute AI %s: %v", route, errs[i]))
			continue
		}
		resp := resps[i]
		if resp == nil || baseline.IsCustom404(resp, route) {
			continue
		}

		findings = append(findings, Finding{
			RuleID:      "AI-ROUTE-DISCOVERED",
			Module:      "ai_endpoint",
			Title:       "Rute API AI Terdeteksi di Frontend",
			Severity:    SeverityInfo,
			Location:    route,
			Evidence:    fmt.Sprintf("GET -> HTTP %d", resp.StatusCode),
			Description: "Referensi endpoint AI ditemukan di kode klien. Pastikan endpoint ini memiliki autentikasi dan rate limiting agar kuota LLM tidak disalahgunakan.",
			Remediation: "Terapkan verifikasi sesi pengguna dan rate limiter (mis. Upstash/Redis) pada route handler API AI.",
		})

		acao := strings.TrimSpace(resp.Headers.Get("Access-Control-Allow-Origin"))
		if acao == "*" {
			findings = append(findings, Finding{
				RuleID:      "AI-CORS-WILDCARD",
				Module:      "ai_endpoint",
				Title:       "Endpoint AI Mengizinkan CORS Wildcard (*)",
				Severity:    SeverityHigh,
				Location:    route,
				Evidence:    "Access-Control-Allow-Origin: *",
				Description: "Endpoint AI yang mengizinkan origin `*` rentan dipanggil lintas-domain untuk menguras kuota API LLM Anda.",
				Remediation: "Batasi `Access-Control-Allow-Origin` hanya ke origin frontend resmi Anda.",
			})
		}

		if resp.StatusCode != http.StatusNotFound && !strings.EqualFold(strings.TrimSpace(resp.Headers.Get("X-Content-Type-Options")), "nosniff") {
			findings = append(findings, Finding{
				RuleID:      "AI-MISSING-XCTO",
				Module:      "ai_endpoint",
				Title:       "Endpoint AI Tidak Menyertakan X-Content-Type-Options: nosniff",
				Severity:    SeverityLow,
				Location:    route,
				Description: "Endpoint API sebaiknya menyertakan `X-Content-Type-Options: nosniff` untuk mencegah MIME confusion.",
				Remediation: "Tambahkan header `X-Content-Type-Options: nosniff` pada konfigurasi middleware API.",
			})
		}
	}

	return findings, warnings
}

func shannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	counts := make(map[rune]int)
	total := 0
	for _, r := range s {
		counts[r]++
		total++
	}
	entropy := 0.0
	for _, count := range counts {
		p := float64(count) / float64(total)
		entropy -= p * math.Log2(p)
	}
	return entropy
}

func maskSecret(s string) string {
	s = strings.TrimSpace(s)
	if len(s) <= 8 {
		return "****"
	}
	prefixLen := 6
	suffixLen := 4
	if len(s) <= 14 {
		prefixLen = 3
		suffixLen = 3
	}
	return s[:prefixLen] + "****" + s[len(s)-suffixLen:]
}

func isIgnorableEntropyValue(s string) bool {
	lower := strings.ToLower(strings.TrimSpace(s))
	if strings.HasPrefix(lower, "pk_test_") ||
		strings.HasPrefix(lower, "pk_live_") ||
		strings.HasPrefix(lower, "/") ||
		strings.HasPrefix(lower, "http") {
		return true
	}

	hasLetter := false
	hasDigit := false
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') {
			hasLetter = true
		} else if r >= '0' && r <= '9' {
			hasDigit = true
		}
		if hasLetter && hasDigit {
			return false
		}
	}
	return true
}

func isLikelyPlaceholder(s string) bool {
	lower := strings.ToLower(strings.TrimSpace(s))
	placeholders := []string{
		"your_api_key", "your-api-key", "replace_me", "changeme",
		"example", "dummy", "placeholder", "xxxxxxxx", "test_key",
	}
	for _, p := range placeholders {
		if strings.Contains(lower, p) {
			return true
		}
	}
	return false
}

func extractJWTRole(token string) string {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return ""
	}
	decoded, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return ""
	}
	var payload map[string]any
	if err := json.Unmarshal(decoded, &payload); err != nil {
		return ""
	}
	role, _ := payload["role"].(string)
	return strings.ToLower(strings.TrimSpace(role))
}
