package scanner

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultTimeout is the default maximum duration for a single HTTP request (including redirects & body read).
	DefaultTimeout = 20 * time.Second
	// MaxTimeout is the hard upper bound allowed for per-request HTTP timeout.
	MaxTimeout = 60 * time.Second
	// DefaultRateLimitDelay enforces a polite pause between consecutive requests.
	DefaultRateLimitDelay = 150 * time.Millisecond
	// DefaultMaxConcurrency caps simultaneous in-flight requests to avoid overloading targets.
	DefaultMaxConcurrency = 5
	// DefaultMaxBodyBytes bounds response reads to protect memory on large assets.
	DefaultMaxBodyBytes int64 = 5 * 1024 * 1024
	// DefaultUserAgent identifies TelYourLeaks transparently during read-only audits.
	DefaultUserAgent = "TelYourLeaks-Security-Auditor/1.0 (+https://github.com/chukwize-ctrl/telyourleaks)"
)

// ClientConfig configures the safe, read-only HTTP client behavior.
type ClientConfig struct {
	Timeout        time.Duration
	RateLimitDelay time.Duration
	MaxConcurrency int
	MaxBodyBytes   int64
	UserAgent      string
	HTTPClient     *http.Client
}

// Response holds the bounded read-only result of an HTTP GET request.
type Response struct {
	URL         string
	Path        string
	StatusCode  int
	Headers     http.Header
	Body        []byte
	ContentType string
	Length      int
	SHA256      string
	Truncated   bool
}

// Baseline404 stores the fingerprint of a server's response to a non-existent path.
type Baseline404 struct {
	ProbePath      string
	StatusCode     int
	Length         int
	SHA256         string
	NormalizedHash string
	ContentType    string
}

// Client is a polite, concurrency-bounded, read-only HTTP client for security hygiene auditing.
type Client struct {
	httpClient     *http.Client
	userAgent      string
	rateLimitDelay time.Duration
	maxBodyBytes   int64
	maxConcurrency int

	sem         chan struct{}
	rateMu      sync.Mutex
	lastRequest time.Time
}

// NewClient creates a safe HTTP client applying PRD limits when fields are unset or exceed caps.
func NewClient(cfg ClientConfig) *Client {
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	} else if timeout > MaxTimeout {
		timeout = MaxTimeout
	}

	delay := cfg.RateLimitDelay
	if delay <= 0 {
		delay = DefaultRateLimitDelay
	}

	concurrency := cfg.MaxConcurrency
	if concurrency <= 0 || concurrency > DefaultMaxConcurrency {
		concurrency = DefaultMaxConcurrency
	}

	maxBody := cfg.MaxBodyBytes
	if maxBody <= 0 {
		maxBody = DefaultMaxBodyBytes
	}

	ua := strings.TrimSpace(cfg.UserAgent)
	if ua == "" {
		ua = DefaultUserAgent
	}

	httpClient := cfg.HTTPClient
	if httpClient == nil {
		jar, _ := cookiejar.New(nil)
		transport := http.DefaultTransport.(*http.Transport).Clone()
		tlsTimeout := timeout
		if tlsTimeout > 15*time.Second {
			tlsTimeout = 15 * time.Second
		}
		transport.TLSHandshakeTimeout = tlsTimeout
		transport.ResponseHeaderTimeout = timeout
		httpClient = &http.Client{
			Timeout:   timeout,
			Jar:       jar,
			Transport: transport,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 10 {
					return errors.New("stopped after 10 redirects")
				}
				scheme := strings.ToLower(req.URL.Scheme)
				if scheme != "http" && scheme != "https" {
					return fmt.Errorf("blocked redirect to unsupported scheme %q", req.URL.Scheme)
				}
				return nil
			},
		}
	} else {
		clone := *httpClient
		if clone.Timeout <= 0 || clone.Timeout > timeout {
			clone.Timeout = timeout
		}
		if clone.Jar == nil {
			jar, _ := cookiejar.New(nil)
			clone.Jar = jar
		}
		httpClient = &clone
	}

	return &Client{
		httpClient:     httpClient,
		userAgent:      ua,
		rateLimitDelay: delay,
		maxBodyBytes:   maxBody,
		maxConcurrency: concurrency,
		sem:            make(chan struct{}, concurrency),
	}
}

// MaxConcurrency returns the active worker concurrency cap.
func (c *Client) MaxConcurrency() int {
	return c.maxConcurrency
}

// Get performs a rate-limited, concurrency-bounded, read-only HTTP GET request.
func (c *Client) Get(ctx context.Context, rawURL string) (*Response, error) {
	return c.GetWithHeaders(ctx, rawURL, nil)
}

// GetWithHeaders performs a rate-limited, concurrency-bounded, read-only HTTP GET request with optional headers.
func (c *Client) GetWithHeaders(ctx context.Context, rawURL string, headers map[string]string) (*Response, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return nil, fmt.Errorf("invalid target URL %q", rawURL)
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, fmt.Errorf("unsupported URL scheme %q", parsed.Scheme)
	}

	select {
	case c.sem <- struct{}{}:
		defer func() { <-c.sem }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}

	if err := c.waitRateLimit(ctx); err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, parsed.String(), nil)
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("User-Agent", c.userAgent)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/json,application/javascript,*/*;q=0.8")
	for k, v := range headers {
		req.Header.Set(k, v)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	limited := io.LimitReader(resp.Body, c.maxBodyBytes+1)
	body, err := io.ReadAll(limited)
	if err != nil {
		return nil, fmt.Errorf("read response body: %w", err)
	}

	truncated := false
	if int64(len(body)) > c.maxBodyBytes {
		body = body[:c.maxBodyBytes]
		truncated = true
	}

	finalURL := parsed.String()
	finalPath := parsed.Path
	if resp.Request != nil && resp.Request.URL != nil {
		finalURL = resp.Request.URL.String()
		finalPath = resp.Request.URL.Path
	}

	return &Response{
		URL:         finalURL,
		Path:        finalPath,
		StatusCode:  resp.StatusCode,
		Headers:     resp.Header.Clone(),
		Body:        body,
		ContentType: resp.Header.Get("Content-Type"),
		Length:      len(body),
		SHA256:      sha256Hex(body),
		Truncated:   truncated,
	}, nil
}

// Calibrate404 probes a randomized non-existent path on baseURL to capture Custom 404 fingerprints.
func (c *Client) Calibrate404(ctx context.Context, baseURL string) (*Baseline404, error) {
	probePath := generateProbePath()
	probeURL, err := ResolvePath(baseURL, probePath)
	if err != nil {
		return nil, err
	}

	resp, err := c.Get(ctx, probeURL)
	if err != nil {
		return nil, fmt.Errorf("baseline 404 probe failed: %w", err)
	}

	return &Baseline404{
		ProbePath:      probePath,
		StatusCode:     resp.StatusCode,
		Length:         resp.Length,
		SHA256:         resp.SHA256,
		NormalizedHash: normalizedBodyHash(resp.Body, probePath),
		ContentType:    resp.ContentType,
	}, nil
}

// IsCustom404 returns true when resp indicates a missing resource or matches a catch-all Custom 404 baseline.
func (b *Baseline404) IsCustom404(resp *Response, requestedPath string) bool {
	if resp == nil {
		return true
	}
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone {
		return true
	}
	if b == nil {
		return false
	}

	// Only compare fingerprints against non-404 catch-all baselines (e.g. SPA fallback returning 200 OK).
	if b.StatusCode == http.StatusNotFound || b.StatusCode == http.StatusGone {
		return false
	}
	if resp.StatusCode != b.StatusCode {
		return false
	}
	if resp.SHA256 == b.SHA256 {
		return true
	}

	normPath := requestedPath
	if normPath == "" {
		normPath = resp.Path
	}
	if normPath != "" && normalizedBodyHash(resp.Body, normPath) == b.NormalizedHash {
		return true
	}

	// Handle dynamic Custom 404 HTML pages (e.g. nonces, request IDs, timestamps) via HTML size similarity.
	if b.StatusCode == http.StatusOK &&
		strings.Contains(strings.ToLower(b.ContentType), "text/html") &&
		strings.Contains(strings.ToLower(resp.ContentType), "text/html") &&
		b.Length > 0 {
		diff := resp.Length - b.Length
		if diff < 0 {
			diff = -diff
		}
		tolerance := b.Length / 20
		if tolerance < 128 {
			tolerance = 128
		}
		if diff <= tolerance {
			return true
		}
	}

	return false
}

// RunTasks executes fn across tasks using at most c.maxConcurrency workers while preserving result order.
func RunTasks[T any, R any](ctx context.Context, c *Client, tasks []T, fn func(context.Context, T) (R, error)) ([]R, []error) {
	results := make([]R, len(tasks))
	errs := make([]error, len(tasks))
	if len(tasks) == 0 {
		return results, errs
	}

	workers := c.maxConcurrency
	if workers <= 0 || workers > DefaultMaxConcurrency {
		workers = DefaultMaxConcurrency
	}
	if len(tasks) < workers {
		workers = len(tasks)
	}

	jobs := make(chan int, len(tasks))
	for i := range tasks {
		jobs <- i
	}
	close(jobs)

	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobs {
				if ctx.Err() != nil {
					errs[idx] = ctx.Err()
					continue
				}
				res, err := fn(ctx, tasks[idx])
				results[idx] = res
				errs[idx] = err
			}
		}()
	}
	wg.Wait()

	return results, errs
}

// ResolvePath joins a relative or root-relative path onto baseURL cleanly.
func ResolvePath(baseURL, relPath string) (string, error) {
	base, err := url.Parse(strings.TrimSpace(baseURL))
	if err != nil || base.Scheme == "" || base.Host == "" {
		return "", fmt.Errorf("invalid base URL %q", baseURL)
	}

	ref, err := url.Parse(relPath)
	if err != nil {
		return "", fmt.Errorf("invalid relative path %q: %w", relPath, err)
	}

	return base.ResolveReference(ref).String(), nil
}

func (c *Client) waitRateLimit(ctx context.Context) error {
	if c.rateLimitDelay <= 0 {
		return nil
	}

	c.rateMu.Lock()
	defer c.rateMu.Unlock()

	now := time.Now()
	if !c.lastRequest.IsZero() {
		elapsed := now.Sub(c.lastRequest)
		if elapsed < c.rateLimitDelay {
			wait := c.rateLimitDelay - elapsed
			timer := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
		}
	}
	c.lastRequest = time.Now()
	return nil
}

func generateProbePath() string {
	var buf [6]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return fmt.Sprintf("/telyourleaks-not-found-check-%d", time.Now().UnixNano())
	}
	return "/telyourleaks-not-found-check-" + hex.EncodeToString(buf[:])
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func normalizedBodyHash(body []byte, path string) string {
	normalized := string(body)
	if path != "" {
		normalized = strings.ReplaceAll(normalized, path, "{{PROBE_PATH}}")
		trimmed := strings.TrimPrefix(path, "/")
		if trimmed != "" {
			normalized = strings.ReplaceAll(normalized, trimmed, "{{PROBE_PATH}}")
		}
	}
	return sha256Hex([]byte(normalized))
}
