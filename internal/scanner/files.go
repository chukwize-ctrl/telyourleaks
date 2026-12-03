package scanner

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"html"
	"net/url"
	"regexp"
	"strings"
)

// DefaultMaxScripts caps the number of same-origin scripts fetched per scan to keep audits fast.
const DefaultMaxScripts = 20

// DefaultMaxLazyChunks caps additional 1-level lazy-loaded JS chunks fetched per scan.
const DefaultMaxLazyChunks = 10

var lazyChunkPattern = regexp.MustCompile(`["']((?:https?://[^"'\s<>]+|/?_next/static/[^"'\s<>]+\.js|/?static/(?:chunks|js)/[^"'\s<>]+\.js|/?assets/[^"'\s<>]+\.js))["']`)

var (
	scriptSrcPattern       = regexp.MustCompile(`(?is)<script[^>]+src\s*=\s*["']([^"']+)["']`)
	sourceMappingURLRegex  = regexp.MustCompile(`(?m)//[#@]\s*sourceMappingURL=([^\s'"]+)`)
	envAssignmentLineRegex = regexp.MustCompile(`(?m)^[A-Z][A-Z0-9_]{2,}\s*=\s*\S+`)
)

type sensitivePathSpec struct {
	path        string
	ruleID      string
	title       string
	severity    Severity
	description string
	remediation string
	validator   func(body []byte) bool
}

var sensitivePaths = []sensitivePathSpec{
	{
		path:        "/.env",
		ruleID:      "FILE-ENV",
		title:       "Berkas Environment (.env) Terekspos ke Publik",
		severity:    SeverityCritical,
		description: "Berkas `.env` yang berisi konfigurasi dan kredensial sensitif dapat diunduh secara publik.",
		remediation: "Blokir akses ke berkas `.*` pada web server (Nginx/Apache) dan pastikan `.env` tidak disalin ke folder publik/static.",
		validator:   looksLikeEnvFile,
	},
	{
		path:        "/.env.local",
		ruleID:      "FILE-ENV-LOCAL",
		title:       "Berkas Environment (.env.local) Terekspos ke Publik",
		severity:    SeverityCritical,
		description: "Berkas `.env.local` dapat diakses publik dan berpotensi membocorkan secret pengembangan atau produksi.",
		remediation: "Hapus berkas `.env.local` dari direktori static/web root dan terapkan aturan blokir file tersembunyi.",
		validator:   looksLikeEnvFile,
	},
	{
		path:        "/.env.production",
		ruleID:      "FILE-ENV-PROD",
		title:       "Berkas Environment (.env.production) Terekspos ke Publik",
		severity:    SeverityCritical,
		description: "Berkas `.env.production` dapat diakses publik dan berisiko membocorkan secret produksi.",
		remediation: "Pastikan berkas environment tidak ditempatkan di folder publik dan blokir akses HTTP ke berkas `.env*`.",
		validator:   looksLikeEnvFile,
	},
	{
		path:        "/.env.development",
		ruleID:      "FILE-ENV-DEV",
		title:       "Berkas Environment (.env.development) Terekspos ke Publik",
		severity:    SeverityCritical,
		description: "Berkas `.env.development` dapat diakses publik dan berpotensi membocorkan kredensial staging atau API key internal.",
		remediation: "Hapus berkas `.env.development` dari direktori web publik dan blokir akses ke seluruh file `.env*`.",
		validator:   looksLikeEnvFile,
	},
	{
		path:        "/.git/config",
		ruleID:      "FILE-GIT-CONFIG",
		title:       "Direktori Repositori Git (.git/config) Terekspos ke Publik",
		severity:    SeverityCritical,
		description: "Eksposur folder `.git` memungkinkan pihak luar mengunduh metadata repositori hingga merekonstruksi kode sumber.",
		remediation: "Hapus direktori `.git` dari artefak deployment atau blokir seluruh path `/.git` di level web server.",
		validator:   looksLikeGitConfig,
	},
	{
		path:        "/package.json",
		ruleID:      "FILE-PACKAGE-JSON",
		title:       "Berkas Manifest Dependensi (package.json) Terekspos ke Publik",
		severity:    SeverityMedium,
		description: "Eksposur `package.json` mengungkap versi framework, library pihak ketiga, dan skrip internal yang mempermudah pencarian kerentanan spesifik.",
		remediation: "Pastikan hanya folder build publik (`dist/` atau `.next/static`) yang disajikan ke web server dan blokir akses ke `/package.json`.",
		validator:   looksLikePackageJSON,
	},
	{
		path:        "/swagger.json",
		ruleID:      "FILE-API-SPEC",
		title:       "Spesifikasi API (swagger.json) Terbuka untuk Publik",
		severity:    SeverityMedium,
		description: "Dokumen spesifikasi API publik mempermudah pemetaan seluruh endpoint internal termasuk rute sensitif.",
		remediation: "Batasi akses dokumentasi Swagger/OpenAPI hanya untuk lingkungan internal atau di balik autentikasi.",
		validator:   looksLikeOpenAPISpec,
	},
	{
		path:        "/openapi.json",
		ruleID:      "FILE-API-SPEC",
		title:       "Spesifikasi API (openapi.json) Terbuka untuk Publik",
		severity:    SeverityMedium,
		description: "Dokumen spesifikasi OpenAPI publik mempermudah pemetaan seluruh endpoint aplikasi.",
		remediation: "Nonaktifkan eksposur OpenAPI publik di produksi atau proteksi dengan autentikasi admin/VPN.",
		validator:   looksLikeOpenAPISpec,
	},
}

// ExtractScriptURLs parses same-origin <script src="..."> URLs from HTML body, prioritizing app bundles.
func ExtractScriptURLs(baseURL string, htmlBody []byte) []string {
	base, err := url.Parse(baseURL)
	if err != nil || base.Host == "" {
		return nil
	}

	matches := scriptSrcPattern.FindAllSubmatch(htmlBody, -1)
	seen := make(map[string]struct{})
	var appScripts []string
	var infraScripts []string

	for _, m := range matches {
		if len(m) < 2 {
			continue
		}
		rawSrc := html.UnescapeString(strings.TrimSpace(string(m[1])))
		if rawSrc == "" || strings.HasPrefix(rawSrc, "data:") {
			continue
		}
		ref, err := url.Parse(rawSrc)
		if err != nil {
			continue
		}
		resolved := base.ResolveReference(ref)
		if !strings.EqualFold(resolved.Host, base.Host) {
			continue
		}
		resolvedStr := resolved.String()
		if _, ok := seen[resolvedStr]; ok {
			continue
		}
		seen[resolvedStr] = struct{}{}

		if isInfraScriptPath(resolved.Path) {
			infraScripts = append(infraScripts, resolvedStr)
		} else {
			appScripts = append(appScripts, resolvedStr)
		}
	}

	urls := append(appScripts, infraScripts...)
	if len(urls) > DefaultMaxScripts {
		urls = urls[:DefaultMaxScripts]
	}
	return urls
}

func isInfraScriptPath(p string) bool {
	lower := strings.ToLower(p)
	for _, token := range []string{"polyfill", "webpack", "framework", "vendor"} {
		if strings.Contains(lower, token) {
			return true
		}
	}
	return false
}

// ExtractLazyChunkURLs inspects fetched JS bundles for 1-level lazy-loaded chunk references (Next.js/Vite/Webpack).
func ExtractLazyChunkURLs(baseURL string, scripts []ScriptAsset, alreadySeen []string) []string {
	base, err := url.Parse(baseURL)
	if err != nil || base.Host == "" || len(scripts) == 0 {
		return nil
	}

	seen := make(map[string]struct{}, len(alreadySeen))
	hasNextPrefix := false
	for _, u := range alreadySeen {
		seen[u] = struct{}{}
		if strings.Contains(u, "/_next/static/") {
			hasNextPrefix = true
		}
	}
	for _, s := range scripts {
		if strings.Contains(s.Path, "/_next/static/") {
			hasNextPrefix = true
			break
		}
	}

	var appChunks []string
	var infraChunks []string

	for _, script := range scripts {
		matches := lazyChunkPattern.FindAllStringSubmatch(script.Content, -1)
		for _, m := range matches {
			if len(m) < 2 {
				continue
			}
			raw := strings.TrimSpace(m[1])
			if raw == "" || strings.ContainsAny(raw, "*{}[]$") {
				continue
			}

			candidate := raw
			if strings.HasPrefix(candidate, "static/") && hasNextPrefix {
				candidate = "/_next/" + candidate
			} else if !strings.HasPrefix(candidate, "http://") && !strings.HasPrefix(candidate, "https://") && !strings.HasPrefix(candidate, "/") {
				candidate = "/" + candidate
			}

			ref, parseErr := url.Parse(candidate)
			if parseErr != nil {
				continue
			}
			resolved := base.ResolveReference(ref)
			if !strings.EqualFold(resolved.Host, base.Host) || !strings.HasSuffix(strings.ToLower(resolved.Path), ".js") {
				continue
			}

			resolvedStr := resolved.String()
			if _, exists := seen[resolvedStr]; exists {
				continue
			}
			seen[resolvedStr] = struct{}{}

			if isInfraScriptPath(resolved.Path) {
				infraChunks = append(infraChunks, resolvedStr)
			} else {
				appChunks = append(appChunks, resolvedStr)
			}
		}
	}

	chunks := append(appChunks, infraChunks...)
	if len(chunks) > DefaultMaxLazyChunks {
		chunks = chunks[:DefaultMaxLazyChunks]
	}
	return chunks
}

// FetchScripts retrieves discovered same-origin JavaScript bundles using the bounded worker pool.
func FetchScripts(ctx context.Context, client *Client, scriptURLs []string) ([]ScriptAsset, []string) {
	if client == nil || len(scriptURLs) == 0 {
		return nil, nil
	}

	resps, errs := RunTasks(ctx, client, scriptURLs, func(ctx context.Context, u string) (*Response, error) {
		return client.Get(ctx, u)
	})

	var assets []ScriptAsset
	var warnings []string
	for i, resp := range resps {
		if errs[i] != nil {
			warnings = append(warnings, fmt.Sprintf("gagal mengunduh skrip %s: %v", scriptURLs[i], errs[i]))
			continue
		}
		if resp == nil || resp.StatusCode >= 400 || looksLikeHTML(resp.Body) {
			continue
		}
		assets = append(assets, ScriptAsset{
			URL:     resp.URL,
			Path:    resp.Path,
			Content: string(resp.Body),
		})
	}

	return assets, warnings
}

// AuditFilesAndSourceMaps checks exposed sensitive artifacts, robots.txt hints, and public .js.map source maps.
func AuditFilesAndSourceMaps(ctx context.Context, client *Client, baseURL string, baseline *Baseline404, scripts []ScriptAsset) ([]Finding, []string) {
	if client == nil {
		return nil, nil
	}

	var findings []Finding
	var warnings []string

	// 1. Check sensitive artifacts (.env, .git/config, swagger/openapi).
	resps, errs := RunTasks(ctx, client, sensitivePaths, func(ctx context.Context, spec sensitivePathSpec) (*Response, error) {
		target, err := ResolvePath(baseURL, spec.path)
		if err != nil {
			return nil, err
		}
		return client.Get(ctx, target)
	})

	envOrGitExposed := false
	for i, spec := range sensitivePaths {
		if errs[i] != nil {
			warnings = append(warnings, fmt.Sprintf("gagal memeriksa %s: %v", spec.path, errs[i]))
			continue
		}
		resp := resps[i]
		if resp == nil || resp.StatusCode != 200 || baseline.IsCustom404(resp, spec.path) {
			continue
		}
		if spec.validator != nil && !spec.validator(resp.Body) {
			continue
		}
		if strings.HasPrefix(spec.path, "/.env") || spec.path == "/.git/config" {
			envOrGitExposed = true
		}
		findings = append(findings, Finding{
			RuleID:      spec.ruleID,
			Module:      "files",
			Title:       spec.title,
			Severity:    spec.severity,
			Location:    spec.path,
			Evidence:    fmt.Sprintf("HTTP %d (%d bytes)", resp.StatusCode, resp.Length),
			Description: spec.description,
			Remediation: spec.remediation,
		})
	}

	if !envOrGitExposed {
		findings = append(findings, Finding{
			RuleID:      "FILE-PASS",
			Module:      "files",
			Title:       "Berkas .env dan .git Tidak Terekspos",
			Severity:    SeverityPass,
			Location:    baseURL,
			Description: "Pemeriksaan pasif terhadap `/.env`, `/.env.local`, `/.env.production`, dan `/.git/config` tidak menemukan kebocoran (terkalibrasi Custom 404).",
		})
	}

	// 2. Check /robots.txt & /sitemap.xml safely for sensitive path disclosures.
	infoPaths := []string{"/robots.txt", "/sitemap.xml"}
	infoResps, infoErrs := RunTasks(ctx, client, infoPaths, func(ctx context.Context, p string) (*Response, error) {
		target, err := ResolvePath(baseURL, p)
		if err != nil {
			return nil, err
		}
		return client.Get(ctx, target)
	})
	for i, p := range infoPaths {
		if infoErrs[i] != nil {
			continue
		}
		resp := infoResps[i]
		if p == "/robots.txt" && resp != nil && resp.StatusCode == 200 && !baseline.IsCustom404(resp, p) && !looksLikeHTML(resp.Body) {
			if matched := findSensitiveRobotsEntries(resp.Body); len(matched) > 0 {
				findings = append(findings, Finding{
					RuleID:      "FILE-ROBOTS-SENSITIVE",
					Module:      "files",
					Title:       "robots.txt Mengungkap Path Sensitif",
					Severity:    SeverityInfo,
					Location:    "/robots.txt",
					Evidence:    strings.Join(matched, ", "),
					Description: "Entri `Disallow` di robots.txt mencantumkan rute sensitif yang dapat mempermudah pemetaan permukaan serangan.",
					Remediation: "Pastikan seluruh rute admin/internal tetap dilindungi autentikasi dan otorisasi di backend, bukan mengandalkan robots.txt.",
				})
			}
		}
	}

	// 3. Check production source maps (.js.map) for each discovered script.
	mapFindings, mapWarnings := auditSourceMaps(ctx, client, baseURL, baseline, scripts)
	findings = append(findings, mapFindings...)
	warnings = append(warnings, mapWarnings...)

	return findings, warnings
}

type sourceMapTarget struct {
	scriptURL string
	mapURL    string
	mapPath   string
}

func auditSourceMaps(ctx context.Context, client *Client, baseURL string, baseline *Baseline404, scripts []ScriptAsset) ([]Finding, []string) {
	var findings []Finding
	var warnings []string
	var remoteTargets []sourceMapTarget
	seenMaps := make(map[string]struct{})

	for _, script := range scripts {
		if m := sourceMappingURLRegex.FindStringSubmatch(script.Content); len(m) >= 2 {
			refRaw := strings.TrimSpace(m[1])
			if strings.HasPrefix(refRaw, "data:") {
				findings = append(findings, Finding{
					RuleID:      "SMAP-INLINE",
					Module:      "files",
					Title:       "Inline Source Map Ditemukan di Bundle JavaScript",
					Severity:    SeverityCritical,
					Location:    script.Path,
					Evidence:    "sourceMappingURL=data:...",
					Description: "Inline source map menyertakan kode sumber asli langsung di dalam berkas JavaScript produksi.",
					Remediation: "Nonaktifkan inline source maps pada build produksi (mis. `productionBrowserSourceMaps: false` di `next.config.js`).",
				})
				continue
			}
			if resolved, err := ResolvePath(script.URL, refRaw); err == nil {
				if _, ok := seenMaps[resolved]; !ok {
					seenMaps[resolved] = struct{}{}
					remoteTargets = append(remoteTargets, sourceMapTarget{
						scriptURL: script.URL,
						mapURL:    resolved,
						mapPath:   extractPath(resolved),
					})
				}
			}
		}

		// Also probe <script>.js.map directly (ignoring query string).
		if candidate := appendDotMap(script.URL); candidate != "" {
			if _, ok := seenMaps[candidate]; !ok {
				seenMaps[candidate] = struct{}{}
				remoteTargets = append(remoteTargets, sourceMapTarget{
					scriptURL: script.URL,
					mapURL:    candidate,
					mapPath:   extractPath(candidate),
				})
			}
		}
	}

	if len(remoteTargets) == 0 {
		if len(scripts) > 0 && len(findings) == 0 {
			findings = append(findings, Finding{
				RuleID:      "SMAP-PASS",
				Module:      "files",
				Title:       "Tidak Ditemukan Source Map (.js.map) Terekspos",
				Severity:    SeverityPass,
				Location:    baseURL,
				Description: "Tidak ditemukan inline maupun remote `.js.map` yang dapat diakses publik pada skrip yang diperiksa.",
			})
		}
		return findings, warnings
	}

	resps, errs := RunTasks(ctx, client, remoteTargets, func(ctx context.Context, t sourceMapTarget) (*Response, error) {
		return client.Get(ctx, t.mapURL)
	})

	for i, t := range remoteTargets {
		if errs[i] != nil {
			warnings = append(warnings, fmt.Sprintf("gagal memeriksa source map %s: %v", t.mapPath, errs[i]))
			continue
		}
		resp := resps[i]
		if resp == nil || resp.StatusCode != 200 || baseline.IsCustom404(resp, t.mapPath) {
			continue
		}
		if !looksLikeSourceMap(resp.Body) {
			continue
		}
		findings = append(findings, Finding{
			RuleID:      "SMAP-EXPOSED",
			Module:      "files",
			Title:       "Exposed Source Map Ditemukan",
			Severity:    SeverityCritical,
			Location:    t.mapPath,
			Evidence:    fmt.Sprintf("HTTP %d (%d bytes)", resp.StatusCode, resp.Length),
			Description: "Kode sumber frontend (TypeScript/JSX asli, struktur folder, dan komentar) dapat direkonstruksi sepenuhnya dari berkas `.js.map`.",
			Remediation: "Setel `productionBrowserSourceMaps: false` di `next.config.js` (atau nonaktifkan `sourcemap` publik pada Vite/Webpack) dan hapus file `.map` dari artefak publik.",
		})
	}

	if len(scripts) > 0 && len(findings) == 0 {
		findings = append(findings, Finding{
			RuleID:      "SMAP-PASS",
			Module:      "files",
			Title:       "Tidak Ditemukan Source Map (.js.map) Terekspos",
			Severity:    SeverityPass,
			Location:    baseURL,
			Description: "Tidak ditemukan inline maupun remote `.js.map` yang dapat diakses publik pada skrip yang diperiksa.",
		})
	}

	return findings, warnings
}

func appendDotMap(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil || u.Path == "" {
		return ""
	}
	if strings.HasSuffix(strings.ToLower(u.Path), ".map") {
		return ""
	}
	u.RawQuery = ""
	u.Fragment = ""
	u.Path = u.Path + ".map"
	return u.String()
}

func extractPath(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil || u.Path == "" {
		return rawURL
	}
	return u.Path
}

func looksLikeHTML(body []byte) bool {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return false
	}
	lower := strings.ToLower(string(trimmed[:min(len(trimmed), 64)]))
	return strings.HasPrefix(lower, "<!doctype") || strings.HasPrefix(lower, "<html")
}

func looksLikeEnvFile(body []byte) bool {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 || looksLikeHTML(trimmed) {
		return false
	}
	return envAssignmentLineRegex.Match(trimmed)
}

func looksLikeGitConfig(body []byte) bool {
	s := string(body)
	return strings.Contains(s, "[core]") || strings.Contains(s, "[remote ")
}

func looksLikeOpenAPISpec(body []byte) bool {
	var parsed map[string]any
	if err := json.Unmarshal(body, &parsed); err != nil {
		return false
	}
	_, hasOpenAPI := parsed["openapi"]
	_, hasSwagger := parsed["swagger"]
	return hasOpenAPI || hasSwagger
}

func looksLikePackageJSON(body []byte) bool {
	var parsed map[string]any
	if err := json.Unmarshal(body, &parsed); err != nil {
		return false
	}
	if _, ok := parsed["dependencies"]; ok {
		return true
	}
	if _, ok := parsed["devDependencies"]; ok {
		return true
	}
	_, hasName := parsed["name"]
	_, hasScripts := parsed["scripts"]
	return hasName && hasScripts
}

func looksLikeSourceMap(body []byte) bool {
	var parsed map[string]any
	if err := json.Unmarshal(body, &parsed); err != nil {
		return false
	}
	_, hasMappings := parsed["mappings"]
	_, hasSources := parsed["sources"]
	ver, hasVersion := parsed["version"]
	if !hasVersion {
		return false
	}
	if num, ok := ver.(float64); ok && num != 3 {
		return false
	}
	return hasMappings || hasSources
}

func findSensitiveRobotsEntries(body []byte) []string {
	keywords := []string{"/admin", "/internal", "/private", "/.env", "/.git", "/debug", "/graphql"}
	var matched []string
	seen := make(map[string]struct{})
	for _, line := range strings.Split(string(body), "\n") {
		trimmed := strings.TrimSpace(line)
		lower := strings.ToLower(trimmed)
		if !strings.HasPrefix(lower, "disallow:") {
			continue
		}
		pathPart := strings.TrimSpace(trimmed[len("disallow:"):])
		for _, kw := range keywords {
			if strings.Contains(strings.ToLower(pathPart), kw) {
				if _, ok := seen[pathPart]; !ok {
					seen[pathPart] = struct{}{}
					matched = append(matched, pathPart)
				}
			}
		}
	}
	return matched
}
