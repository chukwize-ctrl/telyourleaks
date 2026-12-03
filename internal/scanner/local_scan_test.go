package scanner

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/telyourleaks/telyourleaks/internal/rules"
)

func TestRunLocalAuditVulnerableAndClean(t *testing.T) {
	rs, err := rules.LoadDefault()
	if err != nil {
		t.Fatalf("LoadDefault failed: %v", err)
	}

	vulnDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(vulnDir, ".env"), []byte("API_KEY=secret\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(vulnDir, "next.config.js"), []byte("module.exports = { productionBrowserSourceMaps: true };\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(vulnDir, "src"), 0o755); err != nil {
		t.Fatal(err)
	}
	secretLine := `export const gh = "` + "ghp_" + `1234567890abcdef1234567890abcdef123456";`
	if err := os.WriteFile(filepath.Join(vulnDir, "src", "app.ts"), []byte(secretLine), 0o644); err != nil {
		t.Fatal(err)
	}
	migDir := filepath.Join(vulnDir, "supabase", "migrations")
	if err := os.MkdirAll(migDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(migDir, "001_init.sql"), []byte("CREATE TABLE public.orders (id uuid primary key);\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	res, err := RunLocalAudit(vulnDir, rs)
	if err != nil {
		t.Fatalf("RunLocalAudit failed: %v", err)
	}
	if res.Stack != "nextjs" {
		t.Errorf("expected stack nextjs, got %q", res.Stack)
	}
	for _, want := range []string{"LOCAL-ENV-NOT-IGNORED", "LOCAL-SOURCEMAP-ENABLED", "SEC-GITHUB-TOKEN", "LOCAL-SUPABASE-NO-RLS"} {
		if !hasRule(res.Findings, want) {
			t.Errorf("expected finding %s, got %+v", want, res.Findings)
		}
	}

	// Clean project scenario should emit LOCAL-PASS.
	cleanDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(cleanDir, ".gitignore"), []byte(".env\n.env*.local\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cleanDir, ".env"), []byte("SECRET=123\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cleanDir, "next.config.js"), []byte("module.exports = { productionBrowserSourceMaps: false };\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cleanMig := filepath.Join(cleanDir, "supabase", "migrations")
	if err := os.MkdirAll(cleanMig, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cleanMig, "001.sql"), []byte("CREATE TABLE public.orders (id uuid);\nALTER TABLE public.orders ENABLE ROW LEVEL SECURITY;\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	cleanRes, err := RunLocalAudit(cleanDir, rs)
	if err != nil {
		t.Fatalf("RunLocalAudit clean failed: %v", err)
	}
	if len(cleanRes.Findings) != 1 || cleanRes.Findings[0].RuleID != "LOCAL-PASS" {
		t.Fatalf("expected only LOCAL-PASS on clean repo, got %+v", cleanRes.Findings)
	}
}
