package scanner

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"
)

// DNSResolver abstracts DNS lookups for testability.
type DNSResolver interface {
	LookupCNAME(ctx context.Context, host string) (string, error)
	LookupTXT(ctx context.Context, name string) ([]string, error)
	LookupHost(ctx context.Context, host string) ([]string, error)
}

var takeoverSuffixes = []string{
	".github.io.",
	".herokuapp.com.",
	".s3.amazonaws.com.",
	".azurewebsites.net.",
	".netlify.app.",
	".vercel-dns.com.",
}

var sharedHostingSuffixes = []string{
	".vercel.app",
	".netlify.app",
	".pages.dev",
	".herokuapp.com",
	".github.io",
	".onrender.com",
	".fly.dev",
	".railway.app",
}

// AuditTLS performs a passive TLS handshake to inspect protocol version, certificate validity, hostname match, and CA trust.
func AuditTLS(ctx context.Context, targetURL string) ([]Finding, []string) {
	parsed, err := url.Parse(strings.TrimSpace(targetURL))
	if err != nil || !strings.EqualFold(parsed.Scheme, "https") || parsed.Host == "" {
		return nil, nil
	}

	host := parsed.Hostname()
	port := parsed.Port()
	if port == "" {
		port = "443"
	}

	if ctx == nil {
		ctx = context.Background()
	}

	dialer := tls.Dialer{
		NetDialer: &net.Dialer{Timeout: 8 * time.Second},
		Config: &tls.Config{
			ServerName:         host,
			InsecureSkipVerify: true, // Intentionally inspect expired/self-signed certs rather than aborting handshake.
		},
	}

	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		return nil, []string{fmt.Sprintf("gagal memeriksa TLS %s: %v", host, err)}
	}
	defer conn.Close()

	tlsConn, ok := conn.(*tls.Conn)
	if !ok {
		return nil, nil
	}

	return evaluateTLSState(host, tlsConn.ConnectionState(), time.Now()), nil
}

func evaluateTLSState(host string, state tls.ConnectionState, now time.Time) []Finding {
	var findings []Finding
	hasIssue := false
	tlsName := tlsVersionName(state.Version)

	if state.Version != 0 && state.Version < tls.VersionTLS12 {
		hasIssue = true
		findings = append(findings, Finding{
			RuleID:      "TLS-DEPRECATED-VERSION",
			Module:      "tls",
			Title:       fmt.Sprintf("Protokol TLS Usang Terdeteksi (%s)", tlsName),
			Severity:    SeverityHigh,
			Location:    host,
			Evidence:    tlsName,
			Description: "Server masih menerima koneksi dengan protokol TLS di bawah 1.2 yang memiliki kelemahan kriptografi.",
			Remediation: "Nonaktifkan TLS 1.0 dan TLS 1.1 pada konfigurasi server/CDN; izinkan hanya TLS 1.2 dan TLS 1.3.",
		})
	}

	expiryNote := ""
	if len(state.PeerCertificates) > 0 {
		leaf := state.PeerCertificates[0]
		expiryNote = leaf.NotAfter.UTC().Format("2006-01-02")

		expired := now.After(leaf.NotAfter)
		if expired {
			hasIssue = true
			findings = append(findings, Finding{
				RuleID:      "TLS-CERT-EXPIRED",
				Module:      "tls",
				Title:       "Sertifikat SSL/TLS Sudah Kedaluwarsa",
				Severity:    SeverityCritical,
				Location:    host,
				Evidence:    "Expired: " + expiryNote,
				Description: "Sertifikat TLS sudah melewati masa berlaku sehingga browser menampilkan peringatan keamanan keras kepada semua pengguna.",
				Remediation: "Perbarui sertifikat TLS segera (mis. Let's Encrypt/Certbot atau auto-renewal penyedia CDN).",
			})
		} else if leaf.NotAfter.Sub(now) <= 14*24*time.Hour {
			hasIssue = true
			findings = append(findings, Finding{
				RuleID:      "TLS-CERT-EXPIRING-SOON",
				Module:      "tls",
				Title:       "Sertifikat SSL/TLS Akan Kedaluwarsa Dalam <= 14 Hari",
				Severity:    SeverityMedium,
				Location:    host,
				Evidence:    "Expires: " + expiryNote,
				Description: "Sertifikat TLS mendekati tanggal kedaluwarsa dan berisiko menyebabkan gangguan layanan jika auto-renewal gagal.",
				Remediation: "Verifikasi pembaruan otomatis sertifikat TLS sebelum tanggal kedaluwarsa.",
			})
		}

		hostnameErr := leaf.VerifyHostname(host)
		if hostnameErr != nil {
			hasIssue = true
			findings = append(findings, Finding{
				RuleID:      "TLS-CERT-HOSTNAME-MISMATCH",
				Module:      "tls",
				Title:       "Hostname Sertifikat TLS Tidak Cocok dengan Domain",
				Severity:    SeverityHigh,
				Location:    host,
				Evidence:    hostnameErr.Error(),
				Description: "Subject Alternative Name (SAN) sertifikat tidak mencakup domain target.",
				Remediation: "Terbitkan sertifikat TLS yang mencantumkan domain target pada ekstensi SAN.",
			})
		}

		if !expired && hostnameErr == nil {
			intermediates := x509.NewCertPool()
			for _, cert := range state.PeerCertificates[1:] {
				intermediates.AddCert(cert)
			}
			opts := x509.VerifyOptions{
				DNSName:       host,
				Intermediates: intermediates,
				CurrentTime:   now,
			}
			if _, verifyErr := leaf.Verify(opts); verifyErr != nil {
				hasIssue = true
				findings = append(findings, Finding{
					RuleID:      "TLS-CERT-UNTRUSTED",
					Module:      "tls",
					Title:       "Rantai Sertifikat TLS Tidak Dipercaya (Self-Signed / Untrusted CA)",
					Severity:    SeverityMedium,
					Location:    host,
					Evidence:    verifyErr.Error(),
					Description: "Sertifikat TLS tidak ditandatangani oleh Certificate Authority tepercaya atau rantai sertifikat intermediate tidak lengkap.",
					Remediation: "Gunakan sertifikat dari CA publik tepercaya dan pastikan fullchain intermediate certificate ikut dikirim.",
				})
			}
		}
	}

	if !hasIssue {
		ev := tlsName
		if expiryNote != "" {
			ev = fmt.Sprintf("%s | Cert expires: %s", tlsName, expiryNote)
		}
		findings = append(findings, Finding{
			RuleID:      "TLS-PASS",
			Module:      "tls",
			Title:       "Konfigurasi Protokol TLS & Sertifikat Valid",
			Severity:    SeverityPass,
			Location:    host,
			Evidence:    ev,
			Description: "Target menggunakan protokol TLS modern dengan sertifikat valid dan rantai CA tepercaya.",
		})
	}

	return findings
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS 1.3"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS10:
		return "TLS 1.0"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

// AuditDNS performs passive DNS checks for dangling CNAME subdomain takeover and SPF/DMARC email spoofing hygiene.
func AuditDNS(ctx context.Context, targetURL string, resolver DNSResolver) ([]Finding, []string) {
	parsed, err := url.Parse(strings.TrimSpace(targetURL))
	if err != nil || parsed.Host == "" {
		return nil, nil
	}

	host := strings.ToLower(parsed.Hostname())
	if shouldSkipDNSHost(host) {
		return nil, nil
	}

	if resolver == nil {
		resolver = net.DefaultResolver
	}
	if ctx == nil {
		ctx = context.Background()
	}

	dnsCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	var findings []Finding
	var warnings []string

	// 1. Dangling CNAME takeover check.
	cname, cnameErr := resolver.LookupCNAME(dnsCtx, host)
	if cnameErr == nil && cname != "" {
		normCNAME := strings.ToLower(cname)
		if !strings.HasSuffix(normCNAME, ".") {
			normCNAME += "."
		}
		normHost := host + "."
		if normCNAME != normHost && isTakeoverTarget(normCNAME) {
			addrs, hostErr := resolver.LookupHost(dnsCtx, host)
			if hostErr != nil || len(addrs) == 0 {
				findings = append(findings, Finding{
					RuleID:      "DNS-DANGLING-CNAME",
					Module:      "dns",
					Title:       "Potensi Subdomain Takeover (Dangling CNAME)",
					Severity:    SeverityHigh,
					Location:    host,
					Evidence:    "CNAME -> " + strings.TrimSuffix(normCNAME, "."),
					Description: "Record CNAME mengarah ke layanan cloud eksternal yang gagal di-resolve, mengindikasikan resource tujuan mungkin sudah dihapus dan berpotensi diklaim ulang oleh pihak lain.",
					Remediation: "Hapus record CNAME yang sudah tidak dipakai atau klaim ulang resource pada penyedia cloud terkait.",
				})
			}
		}
	}

	// 2. Email spoofing (SPF/DMARC) only for custom domains (skip shared PaaS subdomains).
	if isSharedHostingDomain(host) {
		return findings, warnings
	}

	dmarcTXTs, dmarcErr := resolver.LookupTXT(dnsCtx, "_dmarc."+host)
	spfTXTs, spfErr := resolver.LookupTXT(dnsCtx, host)

	dmarcRecord := findTXTPolicy(dmarcTXTs, "v=dmarc1")
	spfRecord := findTXTPolicy(spfTXTs, "v=spf1")

	dmarcOK := false
	if dmarcRecord == "" {
		if dmarcErr == nil || !isTemporaryDNSError(dmarcErr) {
			findings = append(findings, Finding{
				RuleID:      "DNS-DMARC-MISSING",
				Module:      "dns",
				Title:       "Record DNS DMARC Tidak Ditemukan",
				Severity:    SeverityLow,
				Location:    "_dmarc." + host,
				Description: "Ketiadaan DMARC memudahkan penyerang memalsukan alamat pengirim email atas nama domain aplikasi Anda (email spoofing/phishing).",
				Remediation: "Tambahkan record TXT pada `_dmarc." + host + "` dengan kebijakan minimal `v=DMARC1; p=quarantine;`.",
			})
		} else {
			warnings = append(warnings, fmt.Sprintf("gagal memeriksa DMARC %s: %v", host, dmarcErr))
		}
	} else if strings.Contains(strings.ToLower(dmarcRecord), "p=none") {
		findings = append(findings, Finding{
			RuleID:      "DNS-DMARC-NONE",
			Module:      "dns",
			Title:       "Kebijakan DMARC Masih Mode Monitoring (p=none)",
			Severity:    SeverityInfo,
			Location:    "_dmarc." + host,
			Evidence:    dmarcRecord,
			Description: "Kebijakan `p=none` hanya memantau tanpa menolak atau mengkarantina email spoofing.",
			Remediation: "Tingkatkan kebijakan DMARC secara bertahap dari `p=none` menjadi `p=quarantine` atau `p=reject`.",
		})
	} else {
		dmarcOK = true
	}

	spfOK := false
	if spfRecord == "" {
		if spfErr == nil || !isTemporaryDNSError(spfErr) {
			findings = append(findings, Finding{
				RuleID:      "DNS-SPF-MISSING",
				Module:      "dns",
				Title:       "Record DNS SPF Tidak Ditemukan",
				Severity:    SeverityInfo,
				Location:    host,
				Description: "Domain belum mendeklarasikan daftar server pengirim email resmi melalui record SPF.",
				Remediation: "Tambahkan record TXT SPF (mis. `v=spf1 -all` jika domain tidak mengirim email).",
			})
		} else {
			warnings = append(warnings, fmt.Sprintf("gagal memeriksa SPF %s: %v", host, spfErr))
		}
	} else if strings.Contains(strings.ToLower(spfRecord), "+all") {
		findings = append(findings, Finding{
			RuleID:      "DNS-SPF-PERMISSIVE",
			Module:      "dns",
			Title:       "Kebijakan SPF Terlalu Terbuka (+all)",
			Severity:    SeverityMedium,
			Location:    host,
			Evidence:    spfRecord,
			Description: "Mekanisme `+all` mengizinkan host mana pun di internet mengirim email mengatasnamakan domain Anda.",
			Remediation: "Ganti `+all` dengan `~all` (softfail) atau `-all` (hardfail).",
		})
	} else {
		spfOK = true
	}

	if dmarcOK && spfOK {
		findings = append(findings, Finding{
			RuleID:      "DNS-PASS",
			Module:      "dns",
			Title:       "Kebijakan DNS Email Hygiene (DMARC & SPF) Terkonfigurasi Baik",
			Severity:    SeverityPass,
			Location:    host,
			Evidence:    dmarcRecord,
			Description: "Domain memiliki record DMARC ter-enforce (`quarantine`/`reject`) dan SPF tanpa `+all`.",
		})
	}

	return findings, warnings
}

func shouldSkipDNSHost(host string) bool {
	if host == "" || host == "localhost" || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".invalid") {
		return true
	}
	return net.ParseIP(host) != nil
}

func isTakeoverTarget(cname string) bool {
	for _, s := range takeoverSuffixes {
		if strings.HasSuffix(cname, s) {
			return true
		}
	}
	return false
}

func isSharedHostingDomain(host string) bool {
	for _, s := range sharedHostingSuffixes {
		if strings.HasSuffix(host, s) {
			return true
		}
	}
	return false
}

func findTXTPolicy(records []string, prefix string) string {
	for _, r := range records {
		trimmed := strings.TrimSpace(r)
		if strings.HasPrefix(strings.ToLower(trimmed), prefix) {
			return trimmed
		}
	}
	return ""
}

func isTemporaryDNSError(err error) bool {
	if dnsErr, ok := err.(*net.DNSError); ok {
		return !dnsErr.IsNotFound
	}
	return false
}
