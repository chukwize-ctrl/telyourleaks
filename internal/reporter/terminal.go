package reporter

import (
	"fmt"
	"io"
	"strings"

	"github.com/charmbracelet/lipgloss"
	"github.com/telyourleaks/telyourleaks/internal/scorer"
)

// Brand and severity hex colors specified in the TelYourLeaks PRD.
const (
	ColorPrimaryRed = "#E31E24"
	ColorTextLight  = "#F8FAFC"
	ColorMutedSlate = "#64748B"

	ColorSeverityCritical = "#E31E24"
	ColorSeverityHigh     = "#F97316"
	ColorSeverityMedium   = "#EAB308"
	ColorSeverityLow      = "#38BDF8"
	ColorSeverityPass     = "#22C55E"
)

const asciiLogo = `  _______   _ __     __               _                _        
 |__   __| | |\ \   / /              | |              | |       
    | | ___| | \ \_/ /__  _   _ _ __ | |     ___  __ _| | _____ 
    | |/ _ \ |  \   / _ \| | | | '__|| |    / _ \/ _` + "`" + ` | |/ / __|
    | |  __/ |   | | (_) | |_| | |   | |___|  __/ (_| |   <\__ \
    |_|\___|_|   |_|\___/ \__,_|_|   |______\___|\__,_|_|\_\___/`

// Theme holds reusable Lipgloss styles for terminal output.
type Theme struct {
	Banner   lipgloss.Style
	Version  lipgloss.Style
	Label    lipgloss.Style
	Value    lipgloss.Style
	Muted    lipgloss.Style
	Divider  lipgloss.Style
	Critical lipgloss.Style
	High     lipgloss.Style
	Medium   lipgloss.Style
	Low      lipgloss.Style
	Pass     lipgloss.Style
}

// DefaultTheme builds the TelYourLeaks terminal color theme.
func DefaultTheme(noColor bool) Theme {
	if noColor {
		plain := lipgloss.NewStyle()
		return Theme{
			Banner:   plain,
			Version:  plain,
			Label:    plain,
			Value:    plain,
			Muted:    plain,
			Divider:  plain,
			Critical: plain,
			High:     plain,
			Medium:   plain,
			Low:      plain,
			Pass:     plain,
		}
	}

	return Theme{
		Banner:   lipgloss.NewStyle().Foreground(lipgloss.Color(ColorPrimaryRed)).Bold(true),
		Version:  lipgloss.NewStyle().Foreground(lipgloss.Color(ColorMutedSlate)).Bold(true),
		Label:    lipgloss.NewStyle().Foreground(lipgloss.Color(ColorPrimaryRed)).Bold(true),
		Value:    lipgloss.NewStyle().Foreground(lipgloss.Color(ColorTextLight)),
		Muted:    lipgloss.NewStyle().Foreground(lipgloss.Color(ColorMutedSlate)),
		Divider:  lipgloss.NewStyle().Foreground(lipgloss.Color(ColorMutedSlate)),
		Critical: lipgloss.NewStyle().Foreground(lipgloss.Color(ColorSeverityCritical)).Bold(true),
		High:     lipgloss.NewStyle().Foreground(lipgloss.Color(ColorSeverityHigh)).Bold(true),
		Medium:   lipgloss.NewStyle().Foreground(lipgloss.Color(ColorSeverityMedium)).Bold(true),
		Low:      lipgloss.NewStyle().Foreground(lipgloss.Color(ColorSeverityLow)),
		Pass:     lipgloss.NewStyle().Foreground(lipgloss.Color(ColorSeverityPass)).Bold(true),
	}
}

// StyleForSeverity returns the configured style for a finding severity label.
func (t Theme) StyleForSeverity(severity string) lipgloss.Style {
	switch strings.ToUpper(strings.TrimSpace(severity)) {
	case "CRITICAL":
		return t.Critical
	case "HIGH":
		return t.High
	case "MEDIUM":
		return t.Medium
	case "LOW", "INFO":
		return t.Low
	case "PASS", "SAFE":
		return t.Pass
	default:
		return t.Value
	}
}

// PrintBanner writes the TelYourLeaks ASCII logo and version to w.
func PrintBanner(w io.Writer, version string, theme Theme) {
	fmt.Fprintln(w, theme.Banner.Render(asciiLogo))
	fmt.Fprintf(w, "%58s%s\n", "", theme.Version.Render("v"+strings.TrimPrefix(version, "v")))
}

// PrintScanHeader writes the initial target metadata block before auditing starts.
func PrintScanHeader(w io.Writer, target string, theme Theme) {
	fmt.Fprintf(w, "  %s %s\n", theme.Label.Render("[>] Target :"), theme.Value.Render(target))
	fmt.Fprintf(w, "  %s %s\n\n", theme.Label.Render("[>] Mode   :"), theme.Value.Render("Non-Intrusive Hygiene & Exposure Audit"))
}

// PrintDivider writes a horizontal divider line matching the terminal branding.
func PrintDivider(w io.Writer, theme Theme) {
	fmt.Fprintln(w, "  "+theme.Divider.Render(strings.Repeat("=", 66)))
}

// PrintModuleStatus renders a single module progress line matching the PRD layout.
func PrintModuleStatus(w io.Writer, label, status string, theme Theme) {
	const width = 52
	dots := 3
	if len(label) < width {
		dots = width - len(label)
	}
	fmt.Fprintf(w, "  %s %s%s %s\n",
		theme.Pass.Render("[+]"),
		theme.Value.Render(label),
		theme.Muted.Render(strings.Repeat(".", dots)),
		theme.Pass.Render("["+status+"]"),
	)
}

// RenderTerminalReport prints the scored summary, detailed findings, and remediation snippets.
func RenderTerminalReport(w io.Writer, report scorer.Report, theme Theme) {
	fmt.Fprintln(w)
	PrintDivider(w, theme)
	scoreLine := fmt.Sprintf("RINGKASAN HASIL AUDIT   |   SKOR KEAMANAN: %d / 100 (GRADE: %s)", report.Score, report.Grade)
	fmt.Fprintf(w, "   %s\n", theme.Value.Render(scoreLine))
	if report.Stack != "" {
		fmt.Fprintf(w, "   %s\n", theme.Muted.Render("Stack Terdeteksi: "+report.Stack))
	}
	fmt.Fprintf(w, "   %s\n", theme.Muted.Render(fmt.Sprintf(
		"Critical: %d  |  High: %d  |  Medium: %d  |  Low: %d  |  Info: %d  |  Pass: %d",
		report.Counts.Critical, report.Counts.High, report.Counts.Medium,
		report.Counts.Low, report.Counts.Info, report.Counts.Pass,
	)))
	PrintDivider(w, theme)

	for _, f := range report.Findings {
		badge := fmt.Sprintf("%-10s", "["+string(f.Severity)+"]")
		fmt.Fprintf(w, "  %s %s\n", theme.StyleForSeverity(string(f.Severity)).Render(badge), theme.Value.Render(f.Title))
		if f.Location != "" {
			fmt.Fprintf(w, "    %s %s\n", theme.Muted.Render("Lokasi :"), theme.Value.Render(f.Location))
		}
		if f.Evidence != "" {
			fmt.Fprintf(w, "    %s %s\n", theme.Muted.Render("Bukti  :"), theme.Value.Render(f.Evidence))
		}
		if string(f.Severity) != "PASS" {
			if f.Component != "" {
				compText := f.Component
				if f.OWASP != "" {
					compText = fmt.Sprintf("%s [%s]", f.Component, f.OWASP)
				}
				fmt.Fprintf(w, "    %s %s\n", theme.Muted.Render("Bagian :"), theme.Value.Render(compText))
			}
			if f.AttackVector != "" {
				fmt.Fprintf(w, "    %s %s\n", theme.Muted.Render("Vektor :"), theme.Value.Render(f.AttackVector))
			}
			if f.Description != "" {
				fmt.Fprintf(w, "    %s %s\n", theme.Muted.Render("Dampak :"), theme.Value.Render(f.Description))
			}
			if f.Remediation != "" {
				fmt.Fprintf(w, "    %s %s\n", theme.Muted.Render("Solusi :"), theme.Value.Render(f.Remediation))
			}
			if f.FixSnippet != "" {
				fmt.Fprintf(w, "    %s\n", theme.Muted.Render("Snippet:"))
				for _, line := range strings.Split(f.FixSnippet, "\n") {
					fmt.Fprintf(w, "      %s\n", theme.Muted.Render(line))
				}
			}
		}
		fmt.Fprintln(w)
	}

	if len(report.Warnings) > 0 {
		fmt.Fprintf(w, "  %s\n", theme.Medium.Render("[WARN] Catatan Koneksi/Sub-Request:"))
		for _, warn := range report.Warnings {
			fmt.Fprintf(w, "    - %s\n", theme.Muted.Render(warn))
		}
	}

	PrintDivider(w, theme)
}
