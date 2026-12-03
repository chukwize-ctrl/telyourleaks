package cmd

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/spf13/cobra"
	"github.com/telyourleaks/telyourleaks/internal/reporter"
	"github.com/telyourleaks/telyourleaks/internal/scorer"
)

var (
	diffFormat           string
	diffOutputFile       string
	diffFailOnRegression bool
)

var diffSupportedFormats = []string{"terminal", "json", "markdown"}

var diffCmd = &cobra.Command{
	Use:   "diff <old-report.json> <new-report.json>",
	Short: "Membandingkan dua laporan JSON untuk melacak perbaikan dan regresi keamanan",
	Long: "Membandingkan dua hasil audit JSON TelYourLeaks guna menampilkan perubahan skor,\n" +
		"temuan baru (regresi), serta kerentanan yang sudah berhasil ditutup.",
	Example: "  telyourleaks diff baseline.json current.json\n" +
		"  telyourleaks diff baseline.json current.json --fail-on-regression",
	Args: cobra.ExactArgs(2),
	RunE: runDiff,
}

func init() {
	diffCmd.Flags().StringVarP(&diffFormat, "format", "f", "terminal", "Format output diff (terminal|json|markdown)")
	diffCmd.Flags().StringVarP(&diffOutputFile, "output", "o", "", "Simpan hasil perbandingan ke berkas tertentu")
	diffCmd.Flags().BoolVar(&diffFailOnRegression, "fail-on-regression", false, "Keluar dengan exit code 1 jika muncul temuan kerentanan baru")
	rootCmd.AddCommand(diffCmd)
}

func runDiff(cmd *cobra.Command, args []string) error {
	format := strings.ToLower(strings.TrimSpace(diffFormat))
	if !slices.Contains(diffSupportedFormats, format) {
		return fmt.Errorf("format output diff tidak didukung %q (pilihan: %s)", diffFormat, strings.Join(diffSupportedFormats, ", "))
	}

	oldRep, err := loadJSONReport(args[0])
	if err != nil {
		return err
	}
	newRep, err := loadJSONReport(args[1])
	if err != nil {
		return err
	}

	diff := scorer.CompareReports(oldRep, newRep)
	out := cmd.OutOrStdout()
	theme := reporter.DefaultTheme(noColor)

	var buf bytes.Buffer
	switch format {
	case "terminal":
		renderDiffTerminal(&buf, diff, theme)
	case "json":
		enc := json.NewEncoder(&buf)
		enc.SetIndent("", "  ")
		if err := enc.Encode(diff); err != nil {
			return err
		}
	case "markdown":
		renderDiffMarkdown(&buf, diff)
	}

	if strings.TrimSpace(diffOutputFile) != "" {
		if err := os.WriteFile(diffOutputFile, buf.Bytes(), 0o644); err != nil {
			return fmt.Errorf("gagal menulis diff ke %s: %w", diffOutputFile, err)
		}
	} else {
		if _, err := io.Copy(out, &buf); err != nil {
			return err
		}
	}

	if diffFailOnRegression && scorer.HasRegression(diff) {
		return &ExitCodeError{
			Code:    1,
			Message: fmt.Sprintf("CI/CD regression gate gagal: ditemukan %d temuan baru pada laporan terbaru", len(diff.Added)),
		}
	}

	return nil
}

func loadJSONReport(path string) (scorer.Report, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return scorer.Report{}, fmt.Errorf("gagal membaca laporan %s: %w", path, err)
	}
	var rep scorer.Report
	if err := json.Unmarshal(data, &rep); err != nil {
		return scorer.Report{}, fmt.Errorf("format JSON laporan tidak valid pada %s: %w", path, err)
	}
	return rep, nil
}

func renderDiffTerminal(w io.Writer, diff scorer.DiffReport, theme reporter.Theme) {
	reporter.PrintBanner(w, Version, theme)
	fmt.Fprintf(w, "  %s %s -> %s\n", theme.Label.Render("[>] Target :"), theme.Value.Render(diff.OldTarget), theme.Value.Render(diff.NewTarget))
	deltaPrefix := "+"
	if diff.ScoreDelta < 0 {
		deltaPrefix = ""
	}
	fmt.Fprintf(w, "  %s %d (%s) -> %d (%s) [%s%d]\n\n",
		theme.Label.Render("[>] Skor   :"),
		diff.OldScore, diff.OldGrade, diff.NewScore, diff.NewGrade, deltaPrefix, diff.ScoreDelta,
	)

	reporter.PrintDivider(w, theme)
	fmt.Fprintf(w, "   RINGKASAN DIFF  |  Baru: %d  |  Teratasi: %d  |  Tetap: %d\n",
		len(diff.Added), len(diff.Resolved), diff.UnchangedCount,
	)
	reporter.PrintDivider(w, theme)

	if len(diff.Added) > 0 {
		fmt.Fprintf(w, "\n  %s\n", theme.Critical.Render("TEMUAN BARU (REGRESI):"))
		for _, f := range diff.Added {
			fmt.Fprintf(w, "    %s %s (%s) — %s\n",
				theme.StyleForSeverity(string(f.Severity)).Render("["+string(f.Severity)+"]"),
				theme.Value.Render(f.Title),
				theme.Muted.Render(f.RuleID),
				theme.Muted.Render(f.Location),
			)
		}
	}

	if len(diff.Resolved) > 0 {
		fmt.Fprintf(w, "\n  %s\n", theme.Pass.Render("TEMUAN BERHASIL DITUTUP:"))
		for _, f := range diff.Resolved {
			fmt.Fprintf(w, "    %s %s (%s) — %s\n",
				theme.Pass.Render("[RESOLVED]"),
				theme.Value.Render(f.Title),
				theme.Muted.Render(f.RuleID),
				theme.Muted.Render(f.Location),
			)
		}
	}

	if len(diff.Added) == 0 && len(diff.Resolved) == 0 {
		fmt.Fprintf(w, "\n  %s\n", theme.Muted.Render("Tidak ada perubahan temuan antara kedua laporan."))
	}
	fmt.Fprintln(w)
	reporter.PrintDivider(w, theme)
}

func renderDiffMarkdown(w io.Writer, diff scorer.DiffReport) {
	deltaPrefix := "+"
	if diff.ScoreDelta < 0 {
		deltaPrefix = ""
	}
	fmt.Fprintf(w, "# Laporan Perbandingan Audit TelYourLeaks\n\n")
	fmt.Fprintf(w, "- **Skor:** %d (%s) → **%d (%s)** (`%s%d`)\n", diff.OldScore, diff.OldGrade, diff.NewScore, diff.NewGrade, deltaPrefix, diff.ScoreDelta)
	fmt.Fprintf(w, "- **Temuan Baru:** %d | **Teratasi:** %d | **Tetap:** %d\n\n", len(diff.Added), len(diff.Resolved), diff.UnchangedCount)

	if len(diff.Added) > 0 {
		fmt.Fprintf(w, "## Temuan Baru (Regresi)\n\n")
		for _, f := range diff.Added {
			fmt.Fprintf(w, "- **[%s]** %s (`%s`) — `%s`\n", f.Severity, f.Title, f.RuleID, f.Location)
		}
		fmt.Fprintln(w)
	}
	if len(diff.Resolved) > 0 {
		fmt.Fprintf(w, "## Temuan Teratasi\n\n")
		for _, f := range diff.Resolved {
			fmt.Fprintf(w, "- **[RESOLVED]** %s (`%s`) — `%s`\n", f.Title, f.RuleID, f.Location)
		}
		fmt.Fprintln(w)
	}
}
