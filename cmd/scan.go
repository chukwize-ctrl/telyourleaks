package cmd

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/telyourleaks/telyourleaks/internal/reporter"
	"github.com/telyourleaks/telyourleaks/internal/rules"
	"github.com/telyourleaks/telyourleaks/internal/scanner"
	"github.com/telyourleaks/telyourleaks/internal/scorer"
)

var (
	outputFormat   string
	outputFile     string
	failOnLevel    string
	rateLimitDelay time.Duration
	requestTimeout time.Duration
)

var (
	supportedFormats = []string{"terminal", "json", "markdown", "sarif"}
	supportedLevels  = []string{"", "critical", "high", "medium", "low"}
)

var scanCmd = &cobra.Command{
	Use:   "scan <url>",
	Short: "Memindai URL target secara pasif (read-only) untuk mendeteksi eksposur keamanan",
	Long: "Menjalankan audit keamanan non-intrusif terhadap target web (HTTP security headers,\n" +
		"CORS, berkas sensitif, source maps, BaaS exposure, dan pola kunci/secret pada bundle JavaScript).",
	Example: "  telyourleaks scan https://my-vibe-app.vercel.app\n" +
		"  telyourleaks scan http://localhost:3000 --format json --fail-on high\n" +
		"  telyourleaks scan http://localhost:3000 --format sarif -o results.sarif",
	Args: cobra.ExactArgs(1),
	RunE: runScan,
}

func init() {
	scanCmd.Flags().StringVarP(&outputFormat, "format", "f", "terminal", "Format output laporan (terminal|json|markdown|sarif)")
	scanCmd.Flags().StringVarP(&outputFile, "output", "o", "", "Simpan laporan hasil audit ke path berkas tertentu")
	scanCmd.Flags().StringVar(&failOnLevel, "fail-on", "", "Keluar dengan exit code 1 jika ada temuan minimal pada severity ini (critical|high|medium|low)")
	scanCmd.Flags().DurationVar(&rateLimitDelay, "rate-limit", scanner.DefaultRateLimitDelay, "Jeda antar permintaan HTTP agar target tidak terbebani")
	scanCmd.Flags().DurationVar(&requestTimeout, "timeout", scanner.DefaultTimeout, "Batas waktu per permintaan HTTP (maksimal 60s)")
	rootCmd.AddCommand(scanCmd)
}

func runScan(cmd *cobra.Command, args []string) error {
	targetURL, err := validateTargetURL(args[0])
	if err != nil {
		return err
	}

	format, err := validateFormat(outputFormat)
	if err != nil {
		return err
	}

	failLevel, err := validateFailOn(failOnLevel)
	if err != nil {
		return err
	}

	rs, err := rules.LoadDefault()
	if err != nil {
		return err
	}

	client := scanner.NewClient(scanner.ClientConfig{
		Timeout:        requestTimeout,
		RateLimitDelay: rateLimitDelay,
	})

	out := cmd.OutOrStdout()
	theme := reporter.DefaultTheme(noColor)

	var progressCb func(string)
	if format == "terminal" {
		reporter.PrintBanner(out, Version, theme)
		reporter.PrintScanHeader(out, targetURL, theme)
		progressCb = func(stage string) {
			reporter.PrintModuleStatus(out, stage, "SELESAI", theme)
		}
	}

	totalTimeout := requestTimeout * 6
	if totalTimeout < 3*time.Minute {
		totalTimeout = 3 * time.Minute
	}
	ctx, cancel := context.WithTimeout(cmd.Context(), totalTimeout)
	defer cancel()

	scanRes, err := scanner.RunAudit(ctx, client, rs, targetURL, progressCb)
	if err != nil {
		return err
	}

	report := scorer.BuildReport(Version, scanRes)

	if err := writeFormattedReport(out, format, outputFile, report, theme); err != nil {
		return err
	}

	if scorer.ShouldFail(report, failLevel) {
		return &ExitCodeError{
			Code:    1,
			Message: fmt.Sprintf("CI/CD gate gagal: ditemukan kerentanan dengan tingkat keparahan >= %s", strings.ToUpper(failLevel)),
		}
	}

	return nil
}

func writeFormattedReport(out io.Writer, format, outPath string, report scorer.Report, theme reporter.Theme) error {
	var buf bytes.Buffer
	var err error

	switch format {
	case "terminal":
		reporter.RenderTerminalReport(&buf, report, theme)
	case "json":
		err = reporter.RenderJSON(&buf, report)
	case "markdown":
		err = reporter.RenderMarkdown(&buf, report)
	case "sarif":
		err = reporter.RenderSARIF(&buf, report)
	}
	if err != nil {
		return err
	}

	if strings.TrimSpace(outPath) != "" {
		if err := os.WriteFile(outPath, buf.Bytes(), 0o644); err != nil {
			return fmt.Errorf("gagal menulis laporan ke %s: %w", outPath, err)
		}
		if format == "terminal" {
			fmt.Fprintf(out, "\n  Laporan disimpan ke: %s\n", outPath)
		}
		return nil
	}

	_, err = out.Write(buf.Bytes())
	return err
}

func validateTargetURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	parsed, err := url.Parse(trimmed)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return "", fmt.Errorf("URL target tidak valid %q (contoh: https://example.com atau http://localhost:3000)", raw)
	}

	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", fmt.Errorf("skema URL %q tidak didukung; gunakan http atau https", parsed.Scheme)
	}

	return parsed.String(), nil
}

func validateFormat(raw string) (string, error) {
	format := strings.ToLower(strings.TrimSpace(raw))
	if !slices.Contains(supportedFormats, format) {
		return "", fmt.Errorf("format output tidak didukung %q (pilihan: %s)", raw, strings.Join(supportedFormats, ", "))
	}
	return format, nil
}

func validateFailOn(raw string) (string, error) {
	failLevel := strings.ToLower(strings.TrimSpace(raw))
	if !slices.Contains(supportedLevels, failLevel) {
		return "", fmt.Errorf("ambang batas --fail-on tidak valid %q (pilihan: critical, high, medium, low)", raw)
	}
	return failLevel, nil
}
