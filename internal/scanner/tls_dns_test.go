package scanner

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net/http"
	"testing"
	"time"
)

func mustCreateTestCert(t *testing.T, dnsNames []string, notBefore, notAfter time.Time) *x509.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsNames[0]},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dnsNames,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	return cert
}

func TestEvaluateTLSState(t *testing.T) {
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)

	expiredCert := mustCreateTestCert(t, []string{"example.com"}, now.Add(-60*24*time.Hour), now.Add(-24*time.Hour))
	findingsExpired := evaluateTLSState("example.com", tls.ConnectionState{
		Version:          tls.VersionTLS11,
		PeerCertificates: []*x509.Certificate{expiredCert},
	}, now)
	if !hasRule(findingsExpired, "TLS-DEPRECATED-VERSION") || !hasRule(findingsExpired, "TLS-CERT-EXPIRED") {
		t.Fatalf("expected TLS-DEPRECATED-VERSION and TLS-CERT-EXPIRED, got %+v", findingsExpired)
	}

	expiringCert := mustCreateTestCert(t, []string{"other.com"}, now.Add(-30*24*time.Hour), now.Add(5*24*time.Hour))
	findingsExpiring := evaluateTLSState("example.com", tls.ConnectionState{
		Version:          tls.VersionTLS13,
		PeerCertificates: []*x509.Certificate{expiringCert},
	}, now)
	if !hasRule(findingsExpiring, "TLS-CERT-EXPIRING-SOON") || !hasRule(findingsExpiring, "TLS-CERT-HOSTNAME-MISMATCH") {
		t.Fatalf("expected TLS-CERT-EXPIRING-SOON and TLS-CERT-HOSTNAME-MISMATCH, got %+v", findingsExpiring)
	}

	validSelfSigned := mustCreateTestCert(t, []string{"example.com"}, now.Add(-10*24*time.Hour), now.Add(60*24*time.Hour))
	findingsUntrusted := evaluateTLSState("example.com", tls.ConnectionState{
		Version:          tls.VersionTLS13,
		PeerCertificates: []*x509.Certificate{validSelfSigned},
	}, now)
	if !hasRule(findingsUntrusted, "TLS-CERT-UNTRUSTED") {
		t.Fatalf("expected TLS-CERT-UNTRUSTED for self-signed cert, got %+v", findingsUntrusted)
	}

	// TLS 1.3 with no peer cert issues in state yields TLS-PASS.
	findingsPass := evaluateTLSState("example.com", tls.ConnectionState{
		Version: tls.VersionTLS13,
	}, now)
	if !hasRule(findingsPass, "TLS-PASS") {
		t.Fatalf("expected TLS-PASS, got %+v", findingsPass)
	}
}

type mockDNSResolver struct {
	cnames map[string]string
	txts   map[string][]string
	hosts  map[string][]string
}

func (m mockDNSResolver) LookupCNAME(_ context.Context, host string) (string, error) {
	if c, ok := m.cnames[host]; ok {
		return c, nil
	}
	return host + ".", nil
}

func (m mockDNSResolver) LookupTXT(_ context.Context, name string) ([]string, error) {
	if records, ok := m.txts[name]; ok {
		return records, nil
	}
	return nil, errors.New("not found")
}

func (m mockDNSResolver) LookupHost(_ context.Context, host string) ([]string, error) {
	if addrs, ok := m.hosts[host]; ok {
		return addrs, nil
	}
	return nil, errors.New("no such host")
}

func TestAuditDNS(t *testing.T) {
	res := mockDNSResolver{
		cnames: map[string]string{
			"sub.example.com": "old-app.herokuapp.com.",
			"ok.example.com":  "ok.example.com.",
		},
		txts: map[string][]string{
			"sub.example.com":        {"v=spf1 +all"},
			"ok.example.com":         {"v=spf1 include:_spf.google.com -all"},
			"_dmarc.ok.example.com":  {"v=DMARC1; p=reject; rua=mailto:dmarc@example.com"},
		},
		hosts: map[string][]string{
			"ok.example.com": {"93.184.216.34"},
		},
	}

	fBad, _ := AuditDNS(context.Background(), "https://sub.example.com", res)
	for _, want := range []string{"DNS-DANGLING-CNAME", "DNS-DMARC-MISSING", "DNS-SPF-PERMISSIVE"} {
		if !hasRule(fBad, want) {
			t.Errorf("expected %s, got %+v", want, fBad)
		}
	}

	fGood, _ := AuditDNS(context.Background(), "https://ok.example.com", res)
	if !hasRule(fGood, "DNS-PASS") {
		t.Errorf("expected DNS-PASS, got %+v", fGood)
	}

	// Localhost, IP, and shared hosting domains should be skipped for email spoofing checks.
	for _, skipURL := range []string{"http://localhost:3000", "http://127.0.0.1:8080", "https://my-app.vercel.app"} {
		fSkip, _ := AuditDNS(context.Background(), skipURL, res)
		if len(fSkip) != 0 {
			t.Errorf("expected no DNS findings for %s, got %+v", skipURL, fSkip)
		}
	}
}

func TestDetectStack(t *testing.T) {
	tests := []struct {
		name    string
		headers map[string]string
		body    string
		want    string
	}{
		{
			name:    "nextjs on vercel",
			headers: map[string]string{"X-Vercel-Id": "sin1::abc"},
			body:    `<script src="/_next/static/chunks/main.js"></script>`,
			want:    "nextjs-vercel",
		},
		{
			name:    "express",
			headers: map[string]string{"X-Powered-By": "Express"},
			want:    "express",
		},
		{
			name:    "netlify",
			headers: map[string]string{"X-Nf-Request-Id": "01ABC"},
			want:    "netlify",
		},
		{
			name:    "nginx",
			headers: map[string]string{"Server": "nginx/1.25.0"},
			want:    "nginx",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := make(http.Header)
			for k, v := range tc.headers {
				h.Set(k, v)
			}
			got := DetectStack(&Response{Headers: h, Body: []byte(tc.body)})
			if got != tc.want {
				t.Fatalf("DetectStack() = %q, want %q", got, tc.want)
			}
		})
	}
}
