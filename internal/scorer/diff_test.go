package scorer

import (
	"testing"

	"github.com/telyourleaks/telyourleaks/internal/scanner"
)

func TestCompareReportsAndHasRegression(t *testing.T) {
	oldRep := BuildReport("1.0.0", &scanner.ScanResult{
		Target: "https://example.com",
		Findings: []scanner.Finding{
			{RuleID: "HDR-CSP", Severity: scanner.SeverityMedium, Location: "https://example.com"},
			{RuleID: "CORS-WILDCARD", Severity: scanner.SeverityHigh, Location: "https://example.com"},
			{RuleID: "FILE-PASS", Severity: scanner.SeverityPass, Location: "https://example.com"},
		},
	})

	newRep := BuildReport("1.0.0", &scanner.ScanResult{
		Target: "https://example.com",
		Findings: []scanner.Finding{
			{RuleID: "HDR-CSP", Severity: scanner.SeverityMedium, Location: "https://example.com"},
			{RuleID: "SMAP-EXPOSED", Severity: scanner.SeverityCritical, Location: "/main.js.map"},
		},
	})

	diff := CompareReports(oldRep, newRep)
	if diff.OldScore != 77 || diff.NewScore != 67 || diff.ScoreDelta != -10 {
		t.Fatalf("unexpected score delta: old=%d new=%d delta=%d", diff.OldScore, diff.NewScore, diff.ScoreDelta)
	}
	if diff.UnchangedCount != 1 {
		t.Fatalf("expected 1 unchanged finding, got %d", diff.UnchangedCount)
	}
	if len(diff.Added) != 1 || diff.Added[0].RuleID != "SMAP-EXPOSED" {
		t.Fatalf("expected [SMAP-EXPOSED] in Added, got %+v", diff.Added)
	}
	if len(diff.Resolved) != 1 || diff.Resolved[0].RuleID != "CORS-WILDCARD" {
		t.Fatalf("expected [CORS-WILDCARD] in Resolved, got %+v", diff.Resolved)
	}
	if !HasRegression(diff) {
		t.Fatalf("expected HasRegression to be true when SMAP-EXPOSED was added")
	}

	// Removing all new issues leaves zero regressions.
	cleanDiff := CompareReports(oldRep, BuildReport("1.0.0", &scanner.ScanResult{Target: "https://example.com"}))
	if HasRegression(cleanDiff) {
		t.Fatalf("expected HasRegression to be false when no new issues exist")
	}
}
