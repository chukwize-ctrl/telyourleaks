package scanner

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestNewClientAppliesSafetyCaps(t *testing.T) {
	c := NewClient(ClientConfig{
		Timeout:        120 * time.Second,
		MaxConcurrency: 50,
	})

	if c.httpClient.Timeout != MaxTimeout {
		t.Fatalf("expected timeout capped at %v, got %v", MaxTimeout, c.httpClient.Timeout)
	}
	def := NewClient(ClientConfig{})
	if def.httpClient.Timeout != DefaultTimeout {
		t.Fatalf("expected default timeout %v, got %v", DefaultTimeout, def.httpClient.Timeout)
	}
	if c.MaxConcurrency() != DefaultMaxConcurrency {
		t.Fatalf("expected concurrency capped at %d, got %d", DefaultMaxConcurrency, c.MaxConcurrency())
	}
	if c.rateLimitDelay != DefaultRateLimitDelay {
		t.Fatalf("expected default rate limit %v, got %v", DefaultRateLimitDelay, c.rateLimitDelay)
	}
	if c.userAgent != DefaultUserAgent {
		t.Fatalf("expected default user agent %q, got %q", DefaultUserAgent, c.userAgent)
	}
}

func TestClientGetSetsUserAgentAndRespectsTimeout(t *testing.T) {
	var seenUA string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenUA = r.Header.Get("User-Agent")
		if r.URL.Path == "/slow" {
			time.Sleep(150 * time.Millisecond)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	c := NewClient(ClientConfig{
		Timeout:        50 * time.Millisecond,
		RateLimitDelay: 1 * time.Millisecond,
	})

	resp, err := c.Get(context.Background(), srv.URL+"/fast")
	if err != nil {
		t.Fatalf("expected fast request to succeed, got %v", err)
	}
	if seenUA != DefaultUserAgent {
		t.Fatalf("expected User-Agent %q, got %q", DefaultUserAgent, seenUA)
	}
	if resp.StatusCode != http.StatusOK || string(resp.Body) != "ok" {
		t.Fatalf("unexpected response: %+v", resp)
	}

	if _, err := c.Get(context.Background(), srv.URL+"/slow"); err == nil {
		t.Fatalf("expected timeout error on slow endpoint")
	}
}

func TestClientEnforcesRateLimitAndConcurrencyCap(t *testing.T) {
	var inFlight atomic.Int32
	var maxSeen atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cur := inFlight.Add(1)
		for {
			prev := maxSeen.Load()
			if cur <= prev || maxSeen.CompareAndSwap(prev, cur) {
				break
			}
		}
		time.Sleep(15 * time.Millisecond)
		inFlight.Add(-1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	c := NewClient(ClientConfig{
		RateLimitDelay: 20 * time.Millisecond,
		MaxConcurrency: 10, // should be capped to DefaultMaxConcurrency (5)
	})

	tasks := []string{"/1", "/2", "/3", "/4", "/5", "/6", "/7", "/8"}
	start := time.Now()
	_, errs := RunTasks(context.Background(), c, tasks, func(ctx context.Context, path string) (*Response, error) {
		return c.Get(ctx, srv.URL+path)
	})
	elapsed := time.Since(start)

	for i, err := range errs {
		if err != nil {
			t.Fatalf("task %d failed: %v", i, err)
		}
	}
	if maxSeen.Load() > DefaultMaxConcurrency {
		t.Fatalf("concurrency exceeded cap %d: saw %d", DefaultMaxConcurrency, maxSeen.Load())
	}
	// 8 tasks with 20ms rate limit spacing must take at least ~7*20ms = 140ms (allow slight timer jitter).
	if elapsed < 110*time.Millisecond {
		t.Fatalf("rate limiter did not space requests sufficiently: elapsed=%v", elapsed)
	}
}

func TestCalibrate404DetectsCustom404AndRealFiles(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.env":
			w.Header().Set("Content-Type", "text/plain")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("SUPABASE_SERVICE_ROLE_KEY=secret-test-value"))
		case "/robots.txt":
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte("not found"))
		default:
			// Simulate an SPA/Custom 404 page returning 200 OK and reflecting the path.
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("<html><body><h1>Page Not Found: " + r.URL.Path + "</h1></body></html>"))
		}
	}))
	defer srv.Close()

	c := NewClient(ClientConfig{RateLimitDelay: 1 * time.Millisecond})
	baseline, err := c.Calibrate404(context.Background(), srv.URL)
	if err != nil {
		t.Fatalf("Calibrate404 failed: %v", err)
	}
	if baseline.StatusCode != http.StatusOK || !strings.HasPrefix(baseline.ProbePath, "/telyourleaks-not-found-check-") {
		t.Fatalf("unexpected baseline: %+v", baseline)
	}

	// Custom 404 on a non-existent sensitive path (e.g. /.git/config) should be recognized as Custom 404.
	fakeGitResp, err := c.Get(context.Background(), srv.URL+"/.git/config")
	if err != nil {
		t.Fatalf("Get /.git/config failed: %v", err)
	}
	if !baseline.IsCustom404(fakeGitResp, "/.git/config") {
		t.Fatalf("expected /.git/config SPA fallback to be detected as Custom 404")
	}

	// Real exposed /.env must NOT be flagged as Custom 404.
	realEnvResp, err := c.Get(context.Background(), srv.URL+"/.env")
	if err != nil {
		t.Fatalf("Get /.env failed: %v", err)
	}
	if baseline.IsCustom404(realEnvResp, "/.env") {
		t.Fatalf("expected real /.env response NOT to match Custom 404 baseline")
	}

	// Standard HTTP 404 must always return true.
	notFoundResp, err := c.Get(context.Background(), srv.URL+"/robots.txt")
	if err != nil {
		t.Fatalf("Get /robots.txt failed: %v", err)
	}
	if !baseline.IsCustom404(notFoundResp, "/robots.txt") {
		t.Fatalf("expected HTTP 404 to be treated as not found")
	}
}

func TestClientHandlesCookieHandshakeRedirects(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("__handshake") == "1" {
			http.SetCookie(w, &http.Cookie{Name: "__session_handshake", Value: "ok", Path: "/"})
			http.Redirect(w, r, "/", http.StatusTemporaryRedirect)
			return
		}
		if _, err := r.Cookie("__session_handshake"); err != nil {
			http.Redirect(w, r, "/?__handshake=1", http.StatusTemporaryRedirect)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("<html>ok</html>"))
	}))
	defer srv.Close()

	c := NewClient(ClientConfig{RateLimitDelay: 1 * time.Millisecond})
	resp, err := c.Get(context.Background(), srv.URL+"/")
	if err != nil {
		t.Fatalf("expected cookie handshake redirect to succeed, got %v", err)
	}
	if resp.StatusCode != http.StatusOK || string(resp.Body) != "<html>ok</html>" {
		t.Fatalf("unexpected response after handshake: %+v", resp)
	}
}

func TestIsCustom404HandlesDynamicHTMLSizeSimilarity(t *testing.T) {
	baseline := &Baseline404{
		ProbePath:      "/telyourleaks-not-found-check-1234",
		StatusCode:     http.StatusOK,
		Length:         200,
		SHA256:         "aaa",
		NormalizedHash: "bbb",
		ContentType:    "text/html; charset=utf-8",
	}

	dynamic404 := &Response{
		Path:        "/.env",
		StatusCode:  http.StatusOK,
		ContentType: "text/html; charset=utf-8",
		Length:      232,
		SHA256:      "different-nonce-hash",
		Body:        []byte("<html><script nonce='xyz123'>404</script></html>"),
	}
	if !baseline.IsCustom404(dynamic404, "/.env") {
		t.Fatalf("expected dynamic HTML page with similar length to be detected as Custom 404")
	}

	realJSON := &Response{
		Path:        "/swagger.json",
		StatusCode:  http.StatusOK,
		ContentType: "application/json",
		Length:      200,
		SHA256:      "json-hash",
	}
	if baseline.IsCustom404(realJSON, "/swagger.json") {
		t.Fatalf("expected JSON response NOT to match HTML Custom 404 similarity")
	}
}
