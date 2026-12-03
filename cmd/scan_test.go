package cmd

import (
	"bytes"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func newMockTargetServer() *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Access-Control-Allow-Origin", "*")
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<html><script src="/app.js"></script></html>`))
		case "/app.js":
			w.Header().Set("Content-Type", "application/javascript")
			_, _ = w.Write([]byte(`console.log("ok");`))
		case "/app.js.map":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"version":3,"sources":["app.ts"],"mappings":"AAAA"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
}

func resetScanFlags() {
	outputFormat = "terminal"
	outputFile = ""
	failOnLevel = ""
	dirOutputFormat = "terminal"
	dirOutputFile = ""
	dirFailOnLevel = ""
	diffFormat = "terminal"
	diffOutputFile = ""
	diffFailOnRegression = false
	noColor = false
}

func TestValidateTargetURL(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		wantErr bool
	}{
		{name: "https url", input: "https://my-vibe-app.vercel.app", wantErr: false},
		{name: "http localhost", input: "http://localhost:3000", wantErr: false},
		{name: "missing scheme", input: "example.com", wantErr: true},
		{name: "unsupported scheme", input: "ftp://example.com", wantErr: true},
		{name: "empty", input: "   ", wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := validateTargetURL(tc.input)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error for %q, got %q", tc.input, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error for %q: %v", tc.input, err)
			}
			if got == "" {
				t.Fatalf("expected non-empty normalized URL")
			}
		})
	}
}

func TestScanCommandOutputAndFailOn(t *testing.T) {
	srv := newMockTargetServer()
	defer srv.Close()
	defer resetScanFlags()

	buf := new(bytes.Buffer)
	rootCmd.SetOut(buf)
	rootCmd.SetErr(buf)
	rootCmd.SetArgs([]string{"scan", srv.URL, "--no-color", "--rate-limit", "1ms"})

	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("scan command failed: %v", err)
	}

	out := buf.String()
	for _, want := range []string{
		"v1.0.0",
		srv.URL,
		"SKOR KEAMANAN:",
		"Exposed Source Map Ditemukan",
		"Kebijakan CORS Terlalu Terbuka (Wildcard)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("expected output to contain %q, got:\n%s", want, out)
		}
	}

	// Verify --format json + --fail-on critical returns ExitCodeError{Code: 1} after writing JSON.
	jsonBuf := new(bytes.Buffer)
	rootCmd.SetOut(jsonBuf)
	rootCmd.SetErr(jsonBuf)
	rootCmd.SetArgs([]string{"scan", srv.URL, "--format", "json", "--fail-on", "critical", "--rate-limit", "1ms"})

	err := rootCmd.Execute()
	var exitErr *ExitCodeError
	if !errors.As(err, &exitErr) || exitErr.Code != 1 {
		t.Fatalf("expected ExitCodeError with code 1, got %v", err)
	}
	if !strings.Contains(jsonBuf.String(), `"SMAP-EXPOSED"`) {
		t.Errorf("expected valid JSON report before exit, got:\n%s", jsonBuf.String())
	}
}

func TestScanCommandRejectsInvalidFormat(t *testing.T) {
	defer resetScanFlags()
	buf := new(bytes.Buffer)
	rootCmd.SetOut(buf)
	rootCmd.SetErr(buf)
	rootCmd.SetArgs([]string{"scan", "https://example.com", "--format", "xml"})

	if err := rootCmd.Execute(); err == nil {
		t.Fatalf("expected error for unsupported format xml")
	}
}

func TestScanDirAndDiffCommands(t *testing.T) {
	defer resetScanFlags()

	tmpDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(tmpDir, ".env"), []byte("TOKEN=abc\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	jsonOutPath := filepath.Join(tmpDir, "current.json")
	buf := new(bytes.Buffer)
	rootCmd.SetOut(buf)
	rootCmd.SetErr(buf)
	rootCmd.SetArgs([]string{"scan-dir", tmpDir, "--format", "json", "-o", jsonOutPath, "--fail-on", "high"})

	err := rootCmd.Execute()
	var exitErr *ExitCodeError
	if !errors.As(err, &exitErr) || exitErr.Code != 1 {
		t.Fatalf("expected scan-dir --fail-on high to return ExitCodeError 1, got %v", err)
	}

	baselinePath := filepath.Join(tmpDir, "baseline.json")
	baselineJSON := `{"tool":"TelYourLeaks","version":"1.0.0","target":"local","score":100,"grade":"A+","findings":[]}`
	if err := os.WriteFile(baselinePath, []byte(baselineJSON), 0o644); err != nil {
		t.Fatal(err)
	}

	resetScanFlags()
	diffBuf := new(bytes.Buffer)
	rootCmd.SetOut(diffBuf)
	rootCmd.SetErr(diffBuf)
	rootCmd.SetArgs([]string{"diff", baselinePath, jsonOutPath, "--no-color", "--fail-on-regression"})

	err = rootCmd.Execute()
	if !errors.As(err, &exitErr) || exitErr.Code != 1 {
		t.Fatalf("expected diff --fail-on-regression to return ExitCodeError 1, got %v", err)
	}
	if !strings.Contains(diffBuf.String(), "LOCAL-ENV-NOT-IGNORED") {
		t.Errorf("expected diff output to list LOCAL-ENV-NOT-IGNORED, got:\n%s", diffBuf.String())
	}
}
