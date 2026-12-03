package scanner

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/telyourleaks/telyourleaks/internal/rules"
)

func hasRule(findings []Finding, ruleID string) bool {
	for _, f := range findings {
		if f.RuleID == ruleID {
			return true
		}
	}
	return false
}

func makeFakeJWT(payloadJSON string) string {
	h := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	p := base64.RawURLEncoding.EncodeToString([]byte(payloadJSON))
	s := base64.RawURLEncoding.EncodeToString([]byte("fakesignature1234567890"))
	return h + "." + p + "." + s
}

func TestAuditHeadersCORSAndCookies(t *testing.T) {
	headers := make(http.Header)
	headers.Set("Access-Control-Allow-Origin", "*")
	headers.Add("Set-Cookie", "session=abc123; Path=/")

	resp := &Response{
		URL:        "https://example.com",
		StatusCode: http.StatusOK,
		Headers:    headers,
	}

	findings := AuditHeaders(resp)
	for _, want := range []string{"HDR-HSTS", "HDR-CSP", "HDR-XCTO", "HDR-XFO", "HDR-REFERRER", "HDR-PERMISSIONS", "CORS-WILDCARD", "COOKIE-HTTPONLY", "COOKIE-SECURE", "COOKIE-SAMESITE"} {
		if !hasRule(findings, want) {
			t.Errorf("expected finding %s, got %+v", want, findings)
		}
	}

	// Verify clean hardened headers produce PASS checks.
	cleanHeaders := make(http.Header)
	cleanHeaders.Set("Strict-Transport-Security", "max-age=31536000")
	cleanHeaders.Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
	cleanHeaders.Set("X-Content-Type-Options", "nosniff")
	cleanHeaders.Set("Referrer-Policy", "strict-origin-when-cross-origin")
	cleanHeaders.Set("Permissions-Policy", "camera=(), microphone=()")
	cleanHeaders.Add("Set-Cookie", "session=xyz; HttpOnly; Secure; SameSite=Strict")

	cleanFindings := AuditHeaders(&Response{
		URL:        "https://example.com",
		StatusCode: http.StatusOK,
		Headers:    cleanHeaders,
	})
	for _, want := range []string{"HDR-PASS", "CORS-PASS", "COOKIE-PASS"} {
		if !hasRule(cleanFindings, want) {
			t.Errorf("expected pass finding %s, got %+v", want, cleanFindings)
		}
	}
}

func TestAuditFilesAndSourceMapsWithCustom404(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<html><script src="/_next/static/app.js"></script></html>`))
		case "/_next/static/app.js":
			w.Header().Set("Content-Type", "application/javascript")
			_, _ = w.Write([]byte(`console.log("hi");`))
		case "/_next/static/app.js.map":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"version":3,"sources":["src/app.tsx"],"mappings":"AAAA"}`))
		case "/.env":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("DATABASE_URL=postgres://user:pass@localhost/db\n"))
		case "/robots.txt":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("User-agent: *\nDisallow: /admin-panel\n"))
		default:
			// Custom 404 returning 200 OK for /.git/config, /swagger.json, etc.
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("<html><body>Not Found Fallback</body></html>"))
		}
	}))
	defer srv.Close()

	c := NewClient(ClientConfig{RateLimitDelay: 1 * time.Millisecond})
	baseline, err := c.Calibrate404(context.Background(), srv.URL)
	if err != nil {
		t.Fatalf("Calibrate404 failed: %v", err)
	}

	homeResp, err := c.Get(context.Background(), srv.URL+"/")
	if err != nil {
		t.Fatalf("Get / failed: %v", err)
	}
	scriptURLs := ExtractScriptURLs(srv.URL, homeResp.Body)
	if len(scriptURLs) != 1 {
		t.Fatalf("expected 1 script URL, got %v", scriptURLs)
	}
	scripts, warnings := FetchScripts(context.Background(), c, scriptURLs)
	if len(warnings) > 0 || len(scripts) != 1 {
		t.Fatalf("FetchScripts unexpected result: scripts=%d warnings=%v", len(scripts), warnings)
	}

	findings, fWarnings := AuditFilesAndSourceMaps(context.Background(), c, srv.URL, baseline, scripts)
	if len(fWarnings) > 0 {
		t.Fatalf("unexpected warnings: %v", fWarnings)
	}
	if !hasRule(findings, "FILE-ENV") {
		t.Errorf("expected FILE-ENV finding")
	}
	if !hasRule(findings, "SMAP-EXPOSED") {
		t.Errorf("expected SMAP-EXPOSED finding")
	}
	if !hasRule(findings, "FILE-ROBOTS-SENSITIVE") {
		t.Errorf("expected FILE-ROBOTS-SENSITIVE finding")
	}
	// /.git/config and /swagger.json returned Custom 404 HTML -> must NOT trigger false positives.
	if hasRule(findings, "FILE-GIT-CONFIG") || hasRule(findings, "FILE-API-SPEC") {
		t.Errorf("Custom 404 caused false positive in %+v", findings)
	}
}

func TestAnalyzeScriptsSecretsEntropyAndAIRoutes(t *testing.T) {
	rs, err := rules.LoadDefault()
	if err != nil {
		t.Fatalf("LoadDefault failed: %v", err)
	}

	serviceJWT := makeFakeJWT(`{"role":"service_role","iss":"supabase"}`)
	anonJWT := makeFakeJWT(`{"role":"anon","iss":"supabase"}`)
	jsBundle := strings.Join([]string{
		`const openAi = "sk-proj-TestFakeKey1234567890AbCdEfGhIjKlMnOp";`,
		`const supaUrl = "https://myvibeapp123.supabase.co";`,
		`const supaService = "` + serviceJWT + `";`,
		`const supaAnon = "` + anonJWT + `";`,
		`const customApiKey = "x9K2mP8qR4vZ7wL3nB6tY1cF5hJ0dG8sA";`,
		`fetch("/api/chat", { method: "POST" });`,
	}, "\n")

	res := AnalyzeScripts(rs, nil, "https://example.com", []ScriptAsset{
		{URL: "https://example.com/main.js", Path: "/main.js", Content: jsBundle},
	})

	for _, want := range []string{"SEC-OPENAI-KEY", "SEC-SUPABASE-SERVICE-JWT", "SEC-HIGH-ENTROPY"} {
		if !hasRule(res.Findings, want) {
			t.Errorf("expected finding %s, got %+v", want, res.Findings)
		}
	}
	for _, f := range res.Findings {
		if strings.Contains(f.Evidence, "TestFakeKey1234567890") || strings.Contains(f.Evidence, "x9K2mP8qR4vZ7wL3nB6tY1cF5hJ0dG8sA") {
			t.Errorf("raw secret leaked in Evidence: %s", f.Evidence)
		}
	}
	if len(res.AIRoutes) != 1 || res.AIRoutes[0] != "/api/chat" {
		t.Errorf("expected AI route [/api/chat], got %v", res.AIRoutes)
	}
	if len(res.BaaSIndicators.SupabaseURLs) != 1 || len(res.BaaSIndicators.SupabaseAnonKeys) != 1 {
		t.Errorf("expected extracted Supabase indicators, got %+v", res.BaaSIndicators)
	}
}

func TestAuditAIRoutesAndBaaSExposure(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/chat":
			w.Header().Set("Access-Control-Allow-Origin", "*")
			w.WriteHeader(http.StatusMethodNotAllowed)
		case "/rest/v1/":
			if r.Header.Get("apikey") == "" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"swagger":"2.0","paths":{"/users":{}}}`))
		case "/storage/v1/bucket":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`[{"id":"avatars","public":true}]`))
		case "/.json":
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"Permission denied"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	c := NewClient(ClientConfig{RateLimitDelay: 1 * time.Millisecond})

	aiFindings, aiWarn := AuditAIRoutes(context.Background(), c, srv.URL, nil, []string{"/api/chat"})
	if len(aiWarn) > 0 {
		t.Fatalf("unexpected AI warnings: %v", aiWarn)
	}
	if !hasRule(aiFindings, "AI-ROUTE-DISCOVERED") || !hasRule(aiFindings, "AI-CORS-WILDCARD") {
		t.Errorf("expected AI findings, got %+v", aiFindings)
	}

	baasFindings, baasWarn := AuditBaaSExposure(context.Background(), c, BaaSIndicators{
		SupabaseURLs:     []string{srv.URL},
		SupabaseAnonKeys: []string{"anon-test-token"},
		FirebaseDBURLs:   []string{srv.URL},
	})
	if len(baasWarn) > 0 {
		t.Fatalf("unexpected BaaS warnings: %v", baasWarn)
	}
	for _, want := range []string{"BAAS-SUPABASE-REST-OPEN", "BAAS-SUPABASE-STORAGE-LISTABLE", "BAAS-FIREBASE-RTDB-PROTECTED"} {
		if !hasRule(baasFindings, want) {
			t.Errorf("expected BaaS finding %s, got %+v", want, baasFindings)
		}
	}
}

func TestCheckCookiesIgnoresDeletedAndExpiredCookies(t *testing.T) {
	headers := make(http.Header)
	headers.Add("Set-Cookie", "__client_uat=; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT; SameSite=None; Secure")
	headers.Add("Set-Cookie", "old_token=gone; Path=/; Max-Age=0")

	findings := checkCookies(&Response{
		URL:     "https://example.com",
		Headers: headers,
	}, true)
	if len(findings) != 0 {
		t.Fatalf("expected deleted/expired cookies to be ignored, got %+v", findings)
	}
}

func TestAnalyzeScriptsIgnoresFalsePositivesAndEmitsJSPass(t *testing.T) {
	rs, err := rules.LoadDefault()
	if err != nil {
		t.Fatalf("LoadDefault failed: %v", err)
	}

	anonJWT := makeFakeJWT(`{"role":"anon","iss":"supabase"}`)
	cleanJS := strings.Join([]string{
		`const clerkPub = { apiKey: "pk_test_Y2xlcmsuZXhhbXBsZS5kZXYk" };`,
		`const supa = { apiKey: "` + anonJWT + `" };`,
		`const cssClass = "sk-button-primary-container-active-state";`,
		`const endpointPath = "/api/internal/healthcheck/status/v2";`,
	}, "\n")

	res := AnalyzeScripts(rs, nil, "https://example.com", []ScriptAsset{
		{URL: "https://example.com/app.js", Path: "/app.js", Content: cleanJS},
	})

	if len(res.Findings) != 1 || res.Findings[0].RuleID != "JS-PASS" {
		t.Fatalf("expected only JS-PASS finding on clean JS, got %+v", res.Findings)
	}
}

func TestExtractScriptURLsUnescapesHTMLAndCapsCount(t *testing.T) {
	var b strings.Builder
	b.WriteString(`<html>`)
	b.WriteString(`<script src="/_next/static/chunks/polyfills.js?dpl=1&amp;v=2"></script>`)
	for i := 0; i < DefaultMaxScripts+5; i++ {
		b.WriteString(`<script src="/_next/static/chunks/app-` + string(rune('a'+i%26)) + string(rune('0'+i/26)) + `.js"></script>`)
	}
	b.WriteString(`</html>`)

	urls := ExtractScriptURLs("https://example.com/", []byte(b.String()))
	if len(urls) != DefaultMaxScripts {
		t.Fatalf("expected %d capped script URLs, got %d", DefaultMaxScripts, len(urls))
	}
	for _, u := range urls {
		if strings.Contains(u, "&amp;") {
			t.Fatalf("expected HTML entity &amp; to be unescaped, got %s", u)
		}
		// polyfills should be deprioritized after DefaultMaxScripts app chunks
		if strings.Contains(u, "polyfills") {
			t.Fatalf("expected infra polyfills script to be deprioritized behind %d app scripts", DefaultMaxScripts)
		}
	}
}

func TestHeaderVariantsAndCORSReflection(t *testing.T) {
	weakHeaders := make(http.Header)
	weakHeaders.Set("Strict-Transport-Security", "max-age=86400")
	weakHeaders.Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval'")
	weakHeaders.Set("X-Content-Type-Options", "nosniff")
	weakHeaders.Set("X-Frame-Options", "DENY")
	weakHeaders.Set("Referrer-Policy", "no-referrer")
	weakHeaders.Set("Permissions-Policy", "camera=()")
	weakHeaders.Set("X-Powered-By", "Next.js")
	weakHeaders.Set("Server", "nginx/1.24.0")

	findings := AuditHeaders(&Response{
		URL:        "https://example.com",
		StatusCode: http.StatusOK,
		Headers:    weakHeaders,
	})
	for _, want := range []string{"HDR-HSTS-WEAK", "HDR-CSP-UNSAFE", "HDR-TECH-DISCLOSURE"} {
		if !hasRule(findings, want) {
			t.Errorf("expected finding %s, got %+v", want, findings)
		}
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if origin := r.Header.Get("Origin"); origin != "" {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	c := NewClient(ClientConfig{RateLimitDelay: 1 * time.Millisecond})
	mainResp, err := c.Get(context.Background(), srv.URL)
	if err != nil {
		t.Fatalf("Get failed: %v", err)
	}
	corsFindings, corsWarnings := AuditCORSReflection(context.Background(), c, srv.URL, mainResp)
	if len(corsWarnings) > 0 {
		t.Fatalf("unexpected warnings: %v", corsWarnings)
	}
	if !hasRule(corsFindings, "CORS-REFLECT-CREDS") {
		t.Fatalf("expected CORS-REFLECT-CREDS finding, got %+v", corsFindings)
	}
}

func TestHTMLHygienePackageJSONAndNewSecrets(t *testing.T) {
	rs, err := rules.LoadDefault()
	if err != nil {
		t.Fatalf("LoadDefault failed: %v", err)
	}

	htmlBody := []byte(`<html>
		<script src="http://cdn.insecure.example/lib.js"></script>
		<script src="https://cdn.jsdelivr.net/npm/pkg@1.0.0/dist/pkg.min.js"></script>
	</html>`)
	jsBundle := strings.Join([]string{
		`const db = "postgres://admin:supersecretpass@db.internal-prod.local:5432/prod";`,
		`const aws = "` + "AKIA" + `IOSFODNN7TESTKY9";`,
		`const gh = "` + "ghp_" + `1234567890abcdef1234567890abcdef123456";`,
		`const stripe = "` + "sk_" + "live_" + `51TestFakeSecretKey1234567890abcd";`,
		`const resend = "` + "re_" + `TestFakeResendKey1234567890abcdef";`,
	}, "\n")

	res := AnalyzeScripts(rs, htmlBody, "https://example.com", []ScriptAsset{
		{URL: "https://example.com/bundle.js", Path: "/bundle.js", Content: jsBundle},
	})
	for _, want := range []string{
		"HTML-MIXED-CONTENT",
		"JS-MISSING-SRI",
		"SEC-DATABASE-URL",
		"SEC-AWS-ACCESS-KEY",
		"SEC-GITHUB-TOKEN",
		"SEC-PROVIDER-SECRET-KEY",
		"SEC-RESEND-KEY",
	} {
		if !hasRule(res.Findings, want) {
			t.Errorf("expected finding %s, got %+v", want, res.Findings)
		}
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/package.json" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"name":"demo","dependencies":{"next":"14.0.0"}}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	c := NewClient(ClientConfig{RateLimitDelay: 1 * time.Millisecond})
	fileFindings, _ := AuditFilesAndSourceMaps(context.Background(), c, srv.URL, nil, nil)
	if !hasRule(fileFindings, "FILE-PACKAGE-JSON") {
		t.Errorf("expected FILE-PACKAGE-JSON finding, got %+v", fileFindings)
	}
}

func TestExtractLazyChunkURLsAndSSRPayloads(t *testing.T) {
	already := []string{"https://example.com/_next/static/chunks/main-123.js"}
	scripts := []ScriptAsset{
		{
			URL:  already[0],
			Path: "/_next/static/chunks/main-123.js",
			Content: `
				load("static/chunks/app/admin-999.js");
				load("/_next/static/chunks/main-123.js");
				load("/_next/static/chunks/polyfills-000.js");
				load("https://cdn.other.com/assets/thirdparty.js");
			`,
		},
	}

	lazy := ExtractLazyChunkURLs("https://example.com", scripts, already)
	if len(lazy) != 2 {
		t.Fatalf("expected 2 same-origin lazy chunks, got %v", lazy)
	}
	if lazy[0] != "https://example.com/_next/static/chunks/app/admin-999.js" {
		t.Errorf("expected app lazy chunk prioritized first, got %v", lazy)
	}

	htmlPayload := []byte(`<html>
		<script id="__NEXT_DATA__" type="application/json">
			{"props":{"pageProps":{"user":{"email":"a@b.com","passwordHash":"$2b$10$abcdef1234567890"},"publishableKey":"pk_test_safe123456","label":"Enter password"}}}
		</script>
		<script>self.__next_f.push([1,"{\"refreshToken\":\"rt_secret_token_99887766\"}"])</script>
	</html>`)

	ssrFindings := AuditSSRPayloads(htmlPayload, "https://example.com")
	if !hasRule(ssrFindings, "SSR-NEXT-DATA-LEAK") {
		t.Errorf("expected SSR-NEXT-DATA-LEAK finding, got %+v", ssrFindings)
	}
	if !hasRule(ssrFindings, "SSR-RSC-DATA-LEAK") {
		t.Errorf("expected SSR-RSC-DATA-LEAK finding, got %+v", ssrFindings)
	}
	for _, f := range ssrFindings {
		if strings.Contains(f.Evidence, "pk_test_safe123456") || strings.Contains(f.Evidence, "Enter password") {
			t.Errorf("false positive in SSR findings: %+v", f)
		}
	}
}
