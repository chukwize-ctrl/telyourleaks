package cmd

import (
	"errors"
	"fmt"
	"os"

	"github.com/spf13/cobra"
	"github.com/telyourleaks/telyourleaks/internal/reporter"
)

// Version is the current CLI version; overridden at build time via ldflags.
var Version = "1.0.0"

var noColor bool

// ExitCodeError represents a command failure that expects a specific process exit code.
type ExitCodeError struct {
	Code    int
	Message string
}

func (e *ExitCodeError) Error() string {
	return e.Message
}

var rootCmd = &cobra.Command{
	Use:           "telyourleaks",
	Short:         "Vibe-Code & Modern Web Exposure Auditor for Developers",
	Version:       Version,
	SilenceErrors: true,
	SilenceUsage:  true,
	Long: "TelYourLeaks adalah CLI audit keamanan defensif, cepat, dan non-destruktif (read-only)\n" +
		"untuk mendeteksi kebocoran informasi dan miskonfigurasi pada aplikasi web modern.",
	Run: func(cmd *cobra.Command, args []string) {
		theme := reporter.DefaultTheme(noColor)
		reporter.PrintBanner(cmd.OutOrStdout(), Version, theme)
		fmt.Fprintln(cmd.OutOrStdout())
		_ = cmd.Help()
	},
}

// Execute runs the root Cobra command and exits with the appropriate status code.
func Execute() {
	if err := rootCmd.Execute(); err != nil {
		var exitErr *ExitCodeError
		if errors.As(err, &exitErr) {
			if exitErr.Message != "" {
				fmt.Fprintln(os.Stderr, exitErr.Message)
			}
			os.Exit(exitErr.Code)
		}
		fmt.Fprintln(os.Stderr, "Error:", err)
		os.Exit(1)
	}
}

func init() {
	rootCmd.PersistentFlags().BoolVar(&noColor, "no-color", false, "Nonaktifkan pewarnaan ANSI pada output terminal")
	rootCmd.SetVersionTemplate("TelYourLeaks v{{.Version}}\n")
}
