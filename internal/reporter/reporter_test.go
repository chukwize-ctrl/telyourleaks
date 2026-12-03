package reporter

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/telyourleaks/telyourleaks/internal/scanner"
	"github.com/telyourleaks/telyourleaks/internal/scorer"
)

func sampleReport() scorer.Report {
	return scorer.BuildReport("1.0.0", &scanner.ScanResult{
		Target: "https://my-vibe-app.vercel.app",
		Findings: []scanner.Finding{
			{
				RuleID:      "SMAP-EXPOSED",
				Module:      "files",
				Title:       "Exposed Source Map Ditemukan",
				Severity:    scanner.SeverityCritical,
				Location:    "/_next/static/chunks/main.js.map",
				Evidence:    "HTTP 200 (1024 bytes)",
				Description: "Kode sumber frontend dapat direkonstruksi sepenuhnya.",
			},
			{
				RuleID:      "FILE-PASS",
				Module:      "files",
				Title:       "Berkas .env dan .git Tidak Terekspos",
				Severity:    scanner.SeverityPass,
				Location:    "https://my-vibe-app.vercel.app",
				Description: "Aman.",
			},
		},
	})
}

func TestRenderTerminalReport(t *testing.T) {
	var buf bytes.Buffer
	RenderTerminalReport(&buf, sampleReport(), DefaultTheme(true))
	out := buf.String()

	for _, want := range []string{
		"SKOR KEAMANAN: 75 / 100 (GRADE: C)",
		"[CRITICAL]",
		"Exposed Source Map Ditemukan",
		"Bagian :",
		"Vektor :",
		"OWASP A05:2021",
		"productionBrowserSourceMaps: false",
		"[PASS]",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("expected terminal report to contain %q, got:\n%s", want, out)
		}
	}
}

func TestRenderJSONReport(t *testing.T) {
	var buf bytes.Buffer
	if err := RenderJSON(&buf, sampleReport()); err != nil {
		t.Fatalf("RenderJSON failed: %v", err)
	}

	var decoded scorer.Report
	if err := json.Unmarshal(buf.Bytes(), &decoded); err != nil {
		t.Fatalf("invalid JSON output: %v", err)
	}
	if decoded.Score != 75 || decoded.Grade != "C" || len(decoded.Findings) != 2 {
		t.Fatalf("unexpected JSON report payload: %+v", decoded)
	}
}

func TestRenderMarkdownReport(t *testing.T) {
	var buf bytes.Buffer
	if err := RenderMarkdown(&buf, sampleReport()); err != nil {
		t.Fatalf("RenderMarkdown failed: %v", err)
	}
	out := buf.String()
	for _, want := range []string{
		"# Laporan Audit Keamanan TelYourLeaks",
		"**75 / 100 (Grade: C)**",
		"### [CRITICAL] Exposed Source Map Ditemukan (`SMAP-EXPOSED`)",
		"**Bagian Rentan:**",
		"**Vektor Serangan:**",
		"```text",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("expected markdown output to contain %q, got:\n%s", want, out)
		}
	}
}

func TestRenderSARIFReport(t *testing.T) {
	var buf bytes.Buffer
	if err := RenderSARIF(&buf, sampleReport()); err != nil {
		t.Fatalf("RenderSARIF failed: %v", err)
	}

	var doc sarifLog
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatalf("invalid SARIF JSON: %v", err)
	}
	if doc.Version != "2.1.0" || len(doc.Runs) != 1 {
		t.Fatalf("unexpected SARIF metadata: %+v", doc)
	}
	// PASS finding must be omitted from SARIF results.
	if len(doc.Runs[0].Results) != 1 {
		t.Fatalf("expected 1 SARIF result (excluding PASS), got %d", len(doc.Runs[0].Results))
	}
	if doc.Runs[0].Results[0].RuleID != "SMAP-EXPOSED" || doc.Runs[0].Results[0].Level != "error" {
		t.Fatalf("unexpected SARIF result: %+v", doc.Runs[0].Results[0])
	}
	if !strings.Contains(doc.Runs[0].Tool.Driver.Rules[0].FullDescription.Text, "Vektor Serangan:") {
		t.Fatalf("expected SARIF rule FullDescription to contain Vektor Serangan, got %q", doc.Runs[0].Tool.Driver.Rules[0].FullDescription.Text)
	}
}

func TestRenderSARIFCleanReportHasEmptyResultsArray(t *testing.T) {
	cleanReport := scorer.BuildReport("1.0.0", &scanner.ScanResult{
		Target: "https://clean.example.com",
		Findings: []scanner.Finding{
			{RuleID: "FILE-PASS", Module: "files", Title: "Clean", Severity: scanner.SeverityPass},
		},
	})

	var buf bytes.Buffer
	if err := RenderSARIF(&buf, cleanReport); err != nil {
		t.Fatalf("RenderSARIF failed: %v", err)
	}
	if !strings.Contains(buf.String(), `"results": []`) {
		t.Fatalf("expected SARIF results to serialize as [] instead of null, got:\n%s", buf.String())
	}
}
