package reporter

import (
	"fmt"
	"io"
	"strings"

	"github.com/telyourleaks/telyourleaks/internal/scorer"
)

// RenderMarkdown writes the scored audit report in GitHub-flavored Markdown format.
func RenderMarkdown(w io.Writer, report scorer.Report) error {
	var b strings.Builder

	fmt.Fprintf(&b, "# Laporan Audit Keamanan TelYourLeaks\n\n")
	fmt.Fprintf(&b, "| Metrik | Nilai |\n")
	fmt.Fprintf(&b, "| :--- | :--- |\n")
	fmt.Fprintf(&b, "| **Target** | `%s` |\n", report.Target)
	if report.Stack != "" {
		fmt.Fprintf(&b, "| **Stack Terdeteksi** | `%s` |\n", report.Stack)
	}
	fmt.Fprintf(&b, "| **Mode** | %s |\n", report.Mode)
	fmt.Fprintf(&b, "| **Skor Keamanan** | **%d / 100 (Grade: %s)** |\n", report.Score, report.Grade)
	fmt.Fprintf(&b, "| **Waktu Audit (UTC)** | `%s` |\n", report.ScannedAt)
	fmt.Fprintf(&b, "| **Ringkasan** | Critical: %d, High: %d, Medium: %d, Low: %d, Info: %d, Pass: %d |\n\n",
		report.Counts.Critical, report.Counts.High, report.Counts.Medium,
		report.Counts.Low, report.Counts.Info, report.Counts.Pass,
	)

	fmt.Fprintf(&b, "## Daftar Temuan\n\n")
	for _, f := range report.Findings {
		fmt.Fprintf(&b, "### [%s] %s (`%s`)\n\n", f.Severity, f.Title, f.RuleID)
		if f.Location != "" {
			fmt.Fprintf(&b, "- **Lokasi:** `%s`\n", f.Location)
		}
		if f.Evidence != "" {
			fmt.Fprintf(&b, "- **Bukti:** `%s`\n", f.Evidence)
		}
		if f.Component != "" {
			fmt.Fprintf(&b, "- **Bagian Rentan:** %s\n", f.Component)
		}
		if f.OWASP != "" {
			fmt.Fprintf(&b, "- **Referensi:** `%s`\n", f.OWASP)
		}
		if f.AttackVector != "" {
			fmt.Fprintf(&b, "- **Vektor Serangan:** %s\n", f.AttackVector)
		}
		if f.Description != "" {
			fmt.Fprintf(&b, "- **Dampak:** %s\n", f.Description)
		}
		if f.Remediation != "" {
			fmt.Fprintf(&b, "- **Solusi:** %s\n", f.Remediation)
		}
		if f.FixSnippet != "" {
			fmt.Fprintf(&b, "\n```text\n%s\n```\n", f.FixSnippet)
		}
		fmt.Fprintln(&b)
	}

	if len(report.Warnings) > 0 {
		fmt.Fprintf(&b, "## Peringatan Audit\n\n")
		for _, warn := range report.Warnings {
			fmt.Fprintf(&b, "- %s\n", warn)
		}
		fmt.Fprintln(&b)
	}

	_, err := io.WriteString(w, b.String())
	return err
}
