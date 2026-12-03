package scanner

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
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

	headerIssues := 0

	if isHTTPS && hsts == "" {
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

	if headerIssues == 0 {
		findings = append(findings, Finding{
			RuleID:      "HDR-PASS",
			Module:      "headers",
			Title:       "HTTP Security Headers Dasar Lengkap",
			Severity:    SeverityPass,
			Location:    resp.URL,
			Description: "Header pertahanan utama (CSP, X-Content-Type-Options, proteksi framing, dan HSTS untuk HTTPS) terpasang.",
		})
	}

	return findings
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
