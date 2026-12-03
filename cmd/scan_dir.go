package cmd

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"
	"github.com/telyourleaks/telyourleaks/internal/reporter"
	"github.com/telyourleaks/telyourleaks/internal/rules"
	"github.com/telyourleaks/telyourleaks/internal/scanner"
	"github.com/telyourleaks/telyourleaks/internal/scorer"
)

var (
	dirOutputFormat string
	dirOutputFile   string
	dirFailOnLevel  string
)

var scanDirCmd = &cobra.Command{
	Use:   "scan-dir [dir]",
	Short: "Memindai direktori proyek lokal sebelum deploy (pre-deploy audit)",
	Long: "Menjalankan audit keamanan statis pada direktori proyek lokal (.gitignore vs .env,\n" +
		"konfigurasi source map Next.js/Vite, kebocoran secret di kode sumber, dan RLS migrasi Supabase).",
	Example: "  telyourleaks scan-dir .\n" +
		"  telyourleaks scan-dir ./my-next-app --format json --fail-on high",
	Args: cobra.MaximumNArgs(1),
	RunE: runScanDir,
}

func init() {
	scanDirCmd.Flags().StringVarP(&dirOutputFormat, "format", "f", "terminal", "Format output laporan (terminal|json|markdown|sarif)")
	scanDirCmd.Flags().StringVarP(&dirOutputFile, "output", "o", "", "Simpan laporan hasil audit ke path berkas tertentu")
	scanDirCmd.Flags().StringVar(&dirFailOnLevel, "fail-on", "", "Keluar dengan exit code 1 jika ada temuan minimal pada severity ini (critical|high|medium|low)")
	rootCmd.AddCommand(scanDirCmd)
}

func runScanDir(cmd *cobra.Command, args []string) error {
	targetDir := "."
	if len(args) > 0 {
		targetDir = args[0]
	}

	format, err := validateFormat(dirOutputFormat)
	if err != nil {
		return err
	}

	failLevel, err := validateFailOn(dirFailOnLevel)
	if err != nil {
		return err
	}

	rs, err := rules.LoadDefault()
	if err != nil {
		return err
	}

	scanRes, err := scanner.RunLocalAudit(targetDir, rs)
	if err != nil {
		return err
	}

	out := cmd.OutOrStdout()
	theme := reporter.DefaultTheme(noColor)
	if format == "terminal" {
		reporter.PrintBanner(out, Version, theme)
		fmt.Fprintf(out, "  %s %s\n", theme.Label.Render("[>] Target :"), theme.Value.Render(scanRes.Target))
		fmt.Fprintf(out, "  %s %s\n\n", theme.Label.Render("[>] Mode   :"), theme.Value.Render("Local Pre-Deploy Static Audit"))
		reporter.PrintModuleStatus(out, "Memindai .gitignore, Config, Secret & SQL RLS", "SELESAI", theme)
	}

	report := scorer.BuildReport(Version, scanRes)
	report.Mode = "Local Pre-Deploy Static Audit"

	if err := writeFormattedReport(out, format, dirOutputFile, report, theme); err != nil {
		return err
	}

	if scorer.ShouldFail(report, failLevel) {
		return &ExitCodeError{
			Code:    1,
			Message: fmt.Sprintf("CI/CD gate gagal: ditemukan kerentanan lokal dengan tingkat keparahan >= %s", strings.ToUpper(failLevel)),
		}
	}

	return nil
}
