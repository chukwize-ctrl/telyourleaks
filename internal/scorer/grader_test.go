package scorer

import (
	"testing"

	"github.com/telyourleaks/telyourleaks/internal/scanner"
)

func TestBuildReportScoreGradeSortAndEnrichment(t *testing.T) {
	res := &scanner.ScanResult{
		Target: "https://my-vibe-app.vercel.app",
		Findings: []scanner.Finding{
			{RuleID: "FILE-PASS", Severity: scanner.SeverityPass, Title: "Clean"},
			{RuleID: "HDR-XCTO", Severity: scanner.SeverityLow, Title: "Missing XCTO"},
			{RuleID: "CORS-WILDCARD", Severity: scanner.SeverityHigh, Title: "Wildcard CORS"},
			{RuleID: "SMAP-EXPOSED", Severity: scanner.SeverityCritical, Title: "Source Map"},
		},
	}

	report := BuildReport("1.0.0", res)
	// 100 - 25 (Critical) - 15 (High) - 3 (Low) = 57 -> Grade F
	if report.Score != 57 {
		t.Fatalf("expected score 57, got %d", report.Score)
	}
	if report.Grade != "F" {
		t.Fatalf("expected grade F, got %s", report.Grade)
	}
	if report.Counts.Critical != 1 || report.Counts.High != 1 || report.Counts.Low != 1 || report.Counts.Pass != 1 {
		t.Fatalf("unexpected counts: %+v", report.Counts)
	}
	if report.Findings[0].RuleID != "SMAP-EXPOSED" || report.Findings[3].RuleID != "FILE-PASS" {
		t.Fatalf("expected findings sorted by severity, got %+v", report.Findings)
	}
	if report.Findings[0].FixSnippet == "" {
		t.Fatalf("expected FixSnippet enrichment for SMAP-EXPOSED")
	}
	if report.Findings[0].Component == "" || report.Findings[0].AttackVector == "" || report.Findings[0].OWASP == "" {
		t.Fatalf("expected Component, AttackVector, and OWASP enrichment for SMAP-EXPOSED, got %+v", report.Findings[0])
	}
	if report.Findings[3].Component != "" || report.Findings[3].AttackVector != "" {
		t.Fatalf("expected PASS finding not to have vulnerability Component/AttackVector, got %+v", report.Findings[3])
	}
}

func TestScoreClampingAndGrades(t *testing.T) {
	res := &scanner.ScanResult{
		Target: "https://example.com",
		Findings: []scanner.Finding{
			{RuleID: "1", Severity: scanner.SeverityCritical},
			{RuleID: "2", Severity: scanner.SeverityCritical},
			{RuleID: "3", Severity: scanner.SeverityCritical},
			{RuleID: "4", Severity: scanner.SeverityCritical},
			{RuleID: "5", Severity: scanner.SeverityCritical},
		},
	}
	report := BuildReport("1.0.0", res)
	if report.Score != 0 {
		t.Fatalf("expected score clamped at 0, got %d", report.Score)
	}

	gradeCases := map[int]string{
		100: "A+",
		95:  "A+",
		92:  "A",
		85:  "B",
		74:  "C",
		62:  "D",
		59:  "F",
	}
	for score, want := range gradeCases {
		if got := ScoreToGrade(score); got != want {
			t.Errorf("ScoreToGrade(%d) = %s, want %s", score, got, want)
		}
	}
}

func TestShouldFailThresholds(t *testing.T) {
	report := BuildReport("1.0.0", &scanner.ScanResult{
		Findings: []scanner.Finding{
			{RuleID: "HDR-CSP", Severity: scanner.SeverityMedium},
			{RuleID: "FILE-PASS", Severity: scanner.SeverityPass},
		},
	})

	if ShouldFail(report, "") {
		t.Errorf("empty fail-on should not fail")
	}
	if ShouldFail(report, "critical") {
		t.Errorf("medium finding should not fail --fail-on critical")
	}
	if ShouldFail(report, "high") {
		t.Errorf("medium finding should not fail --fail-on high")
	}
	if !ShouldFail(report, "medium") {
		t.Errorf("medium finding must fail --fail-on medium")
	}
	if !ShouldFail(report, "low") {
		t.Errorf("medium finding must fail --fail-on low")
	}
}

func TestStackAwareFixSnippets(t *testing.T) {
	nextReport := BuildReport("1.0.0", &scanner.ScanResult{
		Target: "https://my-app.vercel.app",
		Stack:  "nextjs-vercel",
		Findings: []scanner.Finding{
			{RuleID: "HDR-CSP", Module: "headers", Severity: scanner.SeverityMedium},
		},
	})
	if nextReport.Stack != "nextjs-vercel" {
		t.Fatalf("expected stack nextjs-vercel, got %q", nextReport.Stack)
	}
	if len(nextReport.Findings) != 1 || nextReport.Findings[0].FixSnippet == "" || nextReport.Findings[0].FixSnippet[0:15] != "// next.config." {
		t.Fatalf("expected Next.js snippet for HDR-CSP, got %q", nextReport.Findings[0].FixSnippet)
	}

	expressReport := BuildReport("1.0.0", &scanner.ScanResult{
		Target: "https://api.example.com",
		Stack:  "express",
		Findings: []scanner.Finding{
			{RuleID: "HDR-CSP", Module: "headers", Severity: scanner.SeverityMedium},
		},
	})
	if len(expressReport.Findings) != 1 || expressReport.Findings[0].FixSnippet[0:10] != "// Express" {
		t.Fatalf("expected Express helmet snippet for HDR-CSP, got %q", expressReport.Findings[0].FixSnippet)
	}
}

func TestDiminishingRulePenaltyDeduplication(t *testing.T) {
	report := BuildReport("1.0.0", &scanner.ScanResult{
		Target: "https://example.com",
		Findings: []scanner.Finding{
			{RuleID: "SMAP-EXPOSED", Severity: scanner.SeverityCritical, Location: "/a.js.map"},
			{RuleID: "SMAP-EXPOSED", Severity: scanner.SeverityCritical, Location: "/b.js.map"},
			{RuleID: "SMAP-EXPOSED", Severity: scanner.SeverityCritical, Location: "/c.js.map"},
		},
	})
	// 100 - 25 (1st) - 5 (2nd) - 5 (3rd) = 65
	if report.Score != 65 {
		t.Fatalf("expected diminishing score 65 for 3 identical CRITICAL findings, got %d", report.Score)
	}
}
