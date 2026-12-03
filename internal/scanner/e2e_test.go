package scanner_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/telyourleaks/telyourleaks/internal/rules"
	"github.com/telyourleaks/telyourleaks/internal/scanner"
	"github.com/telyourleaks/telyourleaks/internal/scorer"
)

func TestE2EHardenedTargetScoresAPlusWithZeroFalsePositives(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			w.Header().Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.Header().Set("X-Frame-Options", "DENY")
			w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
			w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
			w.Header().Set("Set-Cookie", "sid=safe; HttpOnly; SameSite=Strict")
			_, _ = w.Write([]byte(`<html><script src="/static/clean.js"></script></html>`))
		case "/static/clean.js":
			w.Header().Set("Content-Type", "application/javascript")
			_, _ = w.Write([]byte(`export const version = "1.0.0";`))
		default:
			// Custom 404 returning 200 OK; must NOT produce false positives for .env/.git/maps.
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<html><body>Custom 404 for ` + r.URL.Path + `</body></html>`))
		}
	}))
	defer srv.Close()

	rs, err := rules.LoadDefault()
	if err != nil {
		t.Fatalf("LoadDefault failed: %v", err)
	}
	client := scanner.NewClient(scanner.ClientConfig{RateLimitDelay: 1 * time.Millisecond})

	res, err := scanner.RunAudit(context.Background(), client, rs, srv.URL, nil)
	if err != nil {
		t.Fatalf("RunAudit failed: %v", err)
	}

	report := scorer.BuildReport("1.0.0", res)
	if report.Score != 100 || report.Grade != "A+" {
		t.Fatalf("expected hardened target score 100 (A+), got %d (%s); findings=%+v", report.Score, report.Grade, report.Findings)
	}
	if report.Counts.Critical != 0 || report.Counts.High != 0 || report.Counts.Medium != 0 || report.Counts.Low != 0 {
		t.Fatalf("expected zero negative findings on hardened target, got counts=%+v", report.Counts)
	}
}
