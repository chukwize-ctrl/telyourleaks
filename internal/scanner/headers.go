package scanner

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var (
	hstsMaxAgeRegex        = regexp.MustCompile(`(?i)max-age=(\d+)`)
	serverVersionRegex     = regexp.MustCompile(`/\d+\.\d+`)
	cspWildcardScriptRegex = regexp.MustCompile(`(?i)(?:^|;)\s*(?:default-src|script-src)\s+[^;]*\*`)
)

// AuditHeaders evaluates HTTP security headers, CORS policy, and Set-Cookie hardening on resp.
func AuditHeaders(resp *Response) []Finding {
	if resp == nil {
		return nil
	}

	var findings []Finding
	isHTTPS := false
	if parsed, err := url.Parse(resp.URL); err == nil {
		isHTTPS = strings.EqualFold(parsed.Scheme, "https")
	}

	findings = append(findings, checkSecurityHeaders(resp, isHTTPS)...)
	findings = append(findings, checkCORS(resp)...)
	findings = append(findings, checkCookies(resp, isHTTPS)...)

	return findings
}

func checkSecurityHeaders(resp *Response, isHTTPS bool) []Finding {
	var findings []Finding
	csp := strings.TrimSpace(resp.Headers.Get("Content-Security-Policy"))
	hsts := strings.TrimSpace(resp.Headers.Get("Strict-Transport-Security"))
	xcto := strings.TrimSpace(resp.Headers.Get("X-Content-Type-Options"))
	xfo := strings.TrimSpace(resp.Headers.Get("X-Frame-Options"))
	referrer := strings.TrimSpace(resp.Headers.Get("Referrer-Policy"))
	permissions := strings.TrimSpace(resp.Headers.Get("Permissions-Policy"))
	poweredBy := strings.TrimSpace(resp.Headers.Get("X-Powered-By"))
	serverHdr := strings.TrimSpace(resp.Headers.Get("Server"))

	headerIssues := 0

	if isHTTPS {
		if hsts == "" {
			headerIssues++
			findings = append(findings, Finding{
				RuleID:      "HDR-HSTS",
				Module:      "headers",
				Title:       "Header Strict-Transport-Security (HSTS) Tidak Ditemukan",
				Severity:    SeverityMedium,
				Location:    resp.URL,
				Description: "Tanpa HSTS, browser dapat melakukan koneksi HTTP biasa sebelum diarahkan ke HTTPS sehingga rentan terhadap downgrade attack.",
				Remediation: "Tambahkan header `Strict-Transport-Security: max-age=31536000; includeSubDomains` pada respons HTTPS.",
			})
		} else if m := hstsMaxAgeRegex.FindStringSubmatch(hsts); len(m) >= 2 {
			if maxAge, err := strconv.Atoi(m[1]); err == nil && maxAge < 15552000 {
				headerIssues++
				findings = append(findings, Finding{
					RuleID:      "HDR-HSTS-WEAK",
					Module:      "headers",
					Title:       "Durasi max-age HSTS Terlalu Pendek (< 6 Bulan)",
					Severity:    SeverityLow,
					Location:    resp.URL,
					Evidence:    hsts,
					Description: "Nilai `max-age` HSTS di bawah 15552000 detik (180 hari) mempersempit perlindungan terhadap downgrade attack.",
					Remediation: "Tingkatkan `max-age` minimal menjadi `31536000` (1 tahun) beserta `includeSubDomains`.",
				})
			}
		}
	}

	if csp == "" {
		headerIssues++
		findings = append(findings, Finding{
			RuleID:      "HDR-CSP",
			Module:      "headers",
			Title:       "Header Content-Security-Policy (CSP) Tidak Ditemukan",
			Severity:    SeverityMedium,
			Location:    resp.URL,
			Description: "Ketiadaan CSP memperbesar dampak eksploitasi Cross-Site Scripting (XSS) dan pemuatan skrip pihak ketiga yang tidak sah.",
			Remediation: "Terapkan Content-Security-Policy yang membatasi `default-src 'self'` dan daftar domain skrip yang tepercaya.",
		})
	} else if weakDirectives := findUnsafeCSPDirectives(csp); len(weakDirectives) > 0 {
		headerIssues++
		findings = append(findings, Finding{
			RuleID:      "HDR-CSP-UNSAFE",
			Module:      "headers",
			Title:       "Konfigurasi Content-Security-Policy (CSP) Terlalu Longgar",
			Severity:    SeverityMedium,
			Location:    resp.URL,
			Evidence:    strings.Join(weakDirectives, ", "),
			Description: "Direktif CSP mengizinkan eksekusi skrip inline/eval atau wildcard sehingga proteksi terhadap injeksi XSS menjadi sangat lemah.",
			Remediation: "Hapus `'unsafe-inline'`, `'unsafe-eval'`, dan wildcard `*` pada `script-src`/`default-src`; gunakan nonce atau hash kriptografis.",
		})
	}

	if !strings.EqualFold(xcto, "nosniff") {
		headerIssues++
		findings = append(findings, Finding{
			RuleID:      "HDR-XCTO",
			Module:      "headers",
			Title:       "Header X-Content-Type-Options Tidak Disetel ke nosniff",
			Severity:    SeverityLow,
			Location:    resp.URL,
			Evidence:    xcto,
			Description: "Tanpa `X-Content-Type-Options: nosniff`, browser dapat melakukan MIME-type sniffing yang berisiko mengeksekusi berkas non-skrip sebagai JavaScript.",
			Remediation: "Tambahkan header `X-Content-Type-Options: nosniff` di konfigurasi web server atau framework.",
		})
	}

	hasFrameAncestors := strings.Contains(strings.ToLower(csp), "frame-ancestors")
	if xfo == "" && !hasFrameAncestors {
		headerIssues++
		findings = append(findings, Finding{
			RuleID:      "HDR-XFO",
			Module:      "headers",
			Title:       "Proteksi Clickjacking (X-Frame-Options / CSP frame-ancestors) Tidak Ada",
			Severity:    SeverityLow,
			Location:    resp.URL,
			Description: "Halaman berpotensi disematkan ke dalam iframe situs pihak ketiga (Clickjacking).",
			Remediation: "Setel `X-Frame-Options: DENY` (atau `SAMEORIGIN`) dan/atau direktif CSP `frame-ancestors 'none'`.",
		})
	}

	if referrer == "" {
		headerIssues++
		findings = append(findings, Finding{
			RuleID:      "HDR-REFERRER",
			Module:      "headers",
			Title:       "Header Referrer-Policy Tidak Ditemukan",
			Severity:    SeverityLow,
			Location:    resp.URL,
			Description: "Tanpa `Referrer-Policy`, URL lengkap termasuk query parameter atau token di URL berisiko bocor ke situs eksternal melalui header `Referer`.",
			Remediation: "Setel `Referrer-Policy: strict-origin-when-cross-origin` atau `no-referrer` pada respons HTTP.",
		})
	}

	if permissions == "" {
		headerIssues++
		findings = append(findings, Finding{
			RuleID:      "HDR-PERMISSIONS",
			Module:      "headers",
			Title:       "Header Permissions-Policy Tidak Ditemukan",
			Severity:    SeverityLow,
			Location:    resp.URL,
			Description: "Tanpa `Permissions-Policy`, fitur sensitif browser (kamera, mikrofon, geolokasi) tidak dibatasi secara eksplisit dari skrip pihak ketiga atau iframe.",
			Remediation: "Tambahkan `Permissions-Policy: camera=(), microphone=(), geolocation=()` sesuai kebutuhan aplikasi.",
		})
	}

	var disclosed []string
	if poweredBy != "" {
		disclosed = append(disclosed, "X-Powered-By: "+poweredBy)
	}
	if serverVersionRegex.MatchString(serverHdr) {
		disclosed = append(disclosed, "Server: "+serverHdr)
	}
	if len(disclosed) > 0 {
		findings = append(findings, Finding{
			RuleID:      "HDR-TECH-DISCLOSURE",
			Module:      "headers",
			Title:       "Header Mengungkap Versi Teknologi Server",
			Severity:    SeverityInfo,
			Location:    resp.URL,
			Evidence:    strings.Join(disclosed, " | "),
			Description: "Banner teknologi dan versi server mempermudah pemetaan CVE spesifik oleh penyerang.",
			Remediation: "Hapus header `X-Powered-By` (mis. `poweredByHeader: false` di Next.js) dan samarkan versi pada `Server`.",
		})
	}

	if headerIssues == 0 {
		findings = append(findings, Finding{
			RuleID:      "HDR-PASS",
			Module:      "headers",
			Title:       "HTTP Security Headers Dasar Lengkap",
			Severity:    SeverityPass,
			Location:    resp.URL,
			Description: "Header pertahanan utama (CSP, X-Content-Type-Options, proteksi framing, Referrer-Policy, Permissions-Policy, dan HSTS untuk HTTPS) terpasang.",
		})
	}

	return findings
}

func findUnsafeCSPDirectives(csp string) []string {
	lower := strings.ToLower(csp)
	var weak []string
	if strings.Contains(lower, "'unsafe-inline'") {
		weak = append(weak, "'unsafe-inline'")
	}
	if strings.Contains(lower, "'unsafe-eval'") {
		weak = append(weak, "'unsafe-eval'")
	}
	if cspWildcardScriptRegex.MatchString(csp) {
		weak = append(weak, "wildcard-*")
	}
	return weak
}

// AuditCORSReflection sends one passive GET request with a test Origin header to detect arbitrary Origin reflection.
func AuditCORSReflection(ctx context.Context, client *Client, targetURL string, mainResp *Response) ([]Finding, []string) {
	if client == nil || mainResp == nil {
		return nil, nil
	}
	if strings.TrimSpace(mainResp.Headers.Get("Access-Control-Allow-Origin")) == "*" {
		return nil, nil
	}

	const probeOrigin = "https://telyourleaks-cors-check.invalid"
	resp, err := client.GetWithHeaders(ctx, targetURL, map[string]string{"Origin": probeOrigin})
	if err != nil {
		return nil, []string{fmt.Sprintf("gagal memeriksa CORS origin reflection: %v", err)}
	}
	if resp == nil {
		return nil, nil
	}

	acao := strings.TrimSpace(resp.Headers.Get("Access-Control-Allow-Origin"))
	if acao != probeOrigin {
		return nil, nil
	}

	acac := strings.TrimSpace(resp.Headers.Get("Access-Control-Allow-Credentials"))
	if strings.EqualFold(acac, "true") {
		return []Finding{{
			RuleID:      "CORS-REFLECT-CREDS",
			Module:      "headers",
			Title:       "Refleksi Origin CORS Sembarangan dengan Allow-Credentials Aktif",
			Severity:    SeverityCritical,
			Location:    resp.URL,
			Evidence:    fmt.Sprintf("Origin: %s -> ACAO: %s | ACAC: true", probeOrigin, acao),
			Description: "Server memantulkan header `Origin` apa pun ke `Access-Control-Allow-Origin` sambil mengizinkan credentials.",
			Remediation: "Validasi `Origin` terhadap whitelist domain produksi yang ketat sebelum menetapkan header CORS.",
		}}, nil
	}

	return []Finding{{
		RuleID:      "CORS-REFLECT",
		Module:      "headers",
		Title:       "Server Memantulkan Origin CORS Sembarangan (Arbitrary Origin Reflection)",
		Severity:    SeverityHigh,
		Location:    resp.URL,
		Evidence:    fmt.Sprintf("Origin: %s -> ACAO: %s", probeOrigin, acao),
		Description: "Server memantulkan origin eksternal tak tepercaya ke header `Access-Control-Allow-Origin`.",
		Remediation: "Ganti refleksi origin dinamis tanpa validasi dengan daftar whitelist domain tepercaya.",
	}}, nil
}

func checkCORS(resp *Response) []Finding {
	acao := strings.TrimSpace(resp.Headers.Get("Access-Control-Allow-Origin"))
	acac := strings.TrimSpace(resp.Headers.Get("Access-Control-Allow-Credentials"))

	if acao == "*" {
		if strings.EqualFold(acac, "true") {
			return []Finding{{
				RuleID:      "CORS-WILDCARD-CREDS",
				Module:      "headers",
				Title:       "Kebijakan CORS Wildcard dengan Allow-Credentials Aktif",
				Severity:    SeverityCritical,
				Location:    resp.URL,
				Evidence:    "Access-Control-Allow-Origin: * | Access-Control-Allow-Credentials: true",
				Description: "Kombinasi origin wildcard dan credentials memungkinkan eksposur lintas-domain pada konfigurasi proxy/server yang tidak aman.",
				Remediation: "Jangan gunakan wildcard `*`; tetapkan whitelist origin produksi yang spesifik.",
			}}
		}
		return []Finding{{
			RuleID:      "CORS-WILDCARD",
			Module:      "headers",
			Title:       "Kebijakan CORS Terlalu Terbuka (Wildcard)",
			Severity:    SeverityHigh,
			Location:    resp.URL,
			Evidence:    "Access-Control-Allow-Origin: *",
			Description: "Origin wildcard (`*`) mengizinkan situs web eksternal mana pun membaca respons dari endpoint ini.",
			Remediation: "Batasi `Access-Control-Allow-Origin` hanya ke domain produksi aplikasi Anda.",
		}}
	}

	return []Finding{{
		RuleID:      "CORS-PASS",
		Module:      "headers",
		Title:       "Tidak Ditemukan Wildcard CORS pada Respons Utama",
		Severity:    SeverityPass,
		Location:    resp.URL,
		Description: "Header `Access-Control-Allow-Origin` tidak menggunakan wildcard `*`.",
	}}
}

func checkCookies(resp *Response, isHTTPS bool) []Finding {
	rawResp := &http.Response{Header: resp.Headers}
	cookies := rawResp.Cookies()
	if len(cookies) == 0 {
		return nil
	}

	var findings []Finding
	activeCookies := 0
	cookieIssues := 0
	now := time.Now()

	for _, c := range cookies {
		if c.Value == "" || c.MaxAge < 0 || (!c.Expires.IsZero() && c.Expires.Before(now)) {
			continue
		}
		activeCookies++
		loc := fmt.Sprintf("%s (cookie: %s)", resp.URL, c.Name)
		if !c.HttpOnly {
			cookieIssues++
			findings = append(findings, Finding{
				RuleID:      "COOKIE-HTTPONLY",
				Module:      "headers",
				Title:       fmt.Sprintf("Cookie %q Tidak Memiliki Flag HttpOnly", c.Name),
				Severity:    SeverityMedium,
				Location:    loc,
				Description: "Cookie tanpa `HttpOnly` dapat dibaca melalui `document.cookie` jika terjadi kerentanan XSS.",
				Remediation: "Aktifkan atribut `HttpOnly` saat membuat cookie sesi atau token autentikasi.",
			})
		}

		if isHTTPS && !c.Secure {
			cookieIssues++
			findings = append(findings, Finding{
				RuleID:      "COOKIE-SECURE",
				Module:      "headers",
				Title:       fmt.Sprintf("Cookie %q Tidak Memiliki Flag Secure", c.Name),
				Severity:    SeverityMedium,
				Location:    loc,
				Description: "Cookie pada aplikasi HTTPS tanpa atribut `Secure` berisiko terkirim melalui koneksi HTTP tidak terenkripsi.",
				Remediation: "Setel atribut `Secure` pada seluruh cookie di lingkungan produksi HTTPS.",
			})
		}

		if c.SameSite == 0 || c.SameSite == http.SameSiteDefaultMode {
			cookieIssues++
			findings = append(findings, Finding{
				RuleID:      "COOKIE-SAMESITE",
				Module:      "headers",
				Title:       fmt.Sprintf("Cookie %q Belum Menetapkan Atribut SameSite", c.Name),
				Severity:    SeverityLow,
				Location:    loc,
				Description: "Atribut `SameSite` (`Lax` atau `Strict`) membantu mencegah serangan Cross-Site Request Forgery (CSRF).",
				Remediation: "Tambahkan atribut `SameSite=Lax` atau `SameSite=Strict` sesuai kebutuhan alur autentikasi.",
			})
		} else if c.SameSite == http.SameSiteNoneMode && !c.Secure {
			cookieIssues++
			findings = append(findings, Finding{
				RuleID:      "COOKIE-SAMESITE-INSECURE",
				Module:      "headers",
				Title:       fmt.Sprintf("Cookie %q Menggunakan SameSite=None Tanpa Secure", c.Name),
				Severity:    SeverityMedium,
				Location:    loc,
				Description: "Cookie dengan `SameSite=None` wajib disertai atribut `Secure`, jika tidak browser modern akan menolaknya atau menurunkan proteksi transport.",
				Remediation: "Tambahkan atribut `Secure` atau ubah menjadi `SameSite=Lax`.",
			})
		}
	}

	if activeCookies == 0 {
		return nil
	}

	if cookieIssues == 0 {
		findings = append(findings, Finding{
			RuleID:      "COOKIE-PASS",
			Module:      "headers",
			Title:       "Atribut Keamanan Cookie Terkonfigurasi Baik",
			Severity:    SeverityPass,
			Location:    resp.URL,
			Description: "Seluruh cookie pada respons utama memiliki atribut `HttpOnly`, `Secure` (untuk HTTPS), dan `SameSite`.",
		})
	}

	return findings
}

// DetectStack infers the target framework/hosting stack from response headers and HTML markers.
func DetectStack(resp *Response) string {
	if resp == nil {
		return ""
	}

	vercelID := strings.TrimSpace(resp.Headers.Get("X-Vercel-Id"))
	nfID := strings.TrimSpace(resp.Headers.Get("X-Nf-Request-Id"))
	cfRay := strings.TrimSpace(resp.Headers.Get("CF-Ray"))
	poweredBy := strings.ToLower(strings.TrimSpace(resp.Headers.Get("X-Powered-By")))
	serverHdr := strings.ToLower(strings.TrimSpace(resp.Headers.Get("Server")))
	bodyStr := string(resp.Body)

	isNextJS := strings.Contains(bodyStr, "/_next/static/") || strings.Contains(poweredBy, "next.js")

	switch {
	case vercelID != "" && isNextJS:
		return "nextjs-vercel"
	case vercelID != "":
		return "vercel"
	case isNextJS:
		return "nextjs"
	case nfID != "":
		return "netlify"
	case cfRay != "":
		return "cloudflare"
	case strings.Contains(poweredBy, "express"):
		return "express"
	case strings.Contains(serverHdr, "nginx"):
		return "nginx"
	default:
		return ""
	}
}
