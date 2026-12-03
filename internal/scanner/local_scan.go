package scanner

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/telyourleaks/telyourleaks/internal/rules"
)

const maxLocalFileBytes int64 = 2 * 1024 * 1024

var (
	nextSourceMapTrueReg = regexp.MustCompile(`(?i)productionBrowserSourceMaps\s*:\s*true\b`)
	viteSourceMapTrueReg = regexp.MustCompile(`(?i)\bsourcemap\s*:\s*true\b`)
	createTableSQLRegex  = regexp.MustCompile(`(?i)CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([a-zA-Z0-9_".]+)`)
	enableRLSSQLRegex    = regexp.MustCompile(`(?i)ALTER\s+TABLE\s+(?:ONLY\s+)?([a-zA-Z0-9_".]+)\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY`)
)

var skippedLocalDirs = map[string]bool{
	".git":         true,
	"node_modules": true,
	".next":        true,
	"dist":         true,
	"build":        true,
	"vendor":       true,
	".vercel":      true,
	"out":          true,
	"coverage":     true,
}

var localCodeExts = map[string]bool{
	".ts":   true,
	".tsx":  true,
	".js":   true,
	".jsx":  true,
	".mjs":  true,
	".cjs":  true,
	".html": true,
	".json": true,
}

// RunLocalAudit performs a static pre-deploy security hygiene scan on a local project directory.
func RunLocalAudit(rootDir string, rs *rules.RuleSet) (*ScanResult, error) {
	if strings.TrimSpace(rootDir) == "" {
		rootDir = "."
	}
	absRoot, err := filepath.Abs(rootDir)
	if err != nil {
		return nil, fmt.Errorf("path direktori tidak valid %q: %w", rootDir, err)
	}
	info, err := os.Stat(absRoot)
	if err != nil || !info.IsDir() {
		return nil, fmt.Errorf("direktori target tidak ditemukan: %s", rootDir)
	}

	if rs == nil {
		rs, err = rules.LoadDefault()
		if err != nil {
			return nil, fmt.Errorf("load default rules: %w", err)
		}
	}

	res := &ScanResult{
		Target: absRoot,
	}

	seenFindings := make(map[string]struct{})
	addFinding := func(f Finding) {
		key := f.RuleID + "|" + f.Location + "|" + f.Evidence
		if _, ok := seenFindings[key]; ok {
			return
		}
		seenFindings[key] = struct{}{}
		res.Findings = append(res.Findings, f)
	}

	// 1. Check .env* files vs .gitignore in project root.
	checkLocalEnvGitignore(absRoot, addFinding)

	// Collect SQL migrations for cross-file RLS verification.
	type sqlTableDecl struct {
		table string
		file  string
	}
	var createdTables []sqlTableDecl
	rlsEnabledTables := make(map[string]bool)

	// 2. Walk project files safely.
	walkErr := filepath.WalkDir(absRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			res.Warnings = append(res.Warnings, fmt.Sprintf("gagal membaca %s: %v", path, err))
			return nil
		}

		name := d.Name()
		if d.IsDir() {
			if skippedLocalDirs[strings.ToLower(name)] {
				return filepath.SkipDir
			}
			return nil
		}

		fInfo, statErr := d.Info()
		if statErr != nil || fInfo.Size() > maxLocalFileBytes {
			return nil
		}

		rel, relErr := filepath.Rel(absRoot, path)
		if relErr != nil {
			rel = path
		}
		relSlash := filepath.ToSlash(rel)
		lowerName := strings.ToLower(name)

		if isIgnoredLockOrTestFile(lowerName) {
			return nil
		}

		// Check Next.js / Vite source map build config.
		if strings.HasPrefix(lowerName, "next.config.") {
			if res.Stack == "" {
				res.Stack = "nextjs"
			}
			if data, readErr := os.ReadFile(path); readErr == nil && nextSourceMapTrueReg.Match(data) {
				addFinding(Finding{
					RuleID:      "LOCAL-SOURCEMAP-ENABLED",
					Module:      "local",
					Title:       "Source Map Produksi Diaktifkan di Konfigurasi Next.js",
					Severity:    SeverityHigh,
					Location:    relSlash,
					Evidence:    "productionBrowserSourceMaps: true",
					Description: "Mengaktifkan `productionBrowserSourceMaps: true` akan menyertakan berkas `.js.map` ke build produksi publik.",
					Remediation: "Setel `productionBrowserSourceMaps: false` di `next.config.js` sebelum deploy.",
				})
			}
		} else if strings.HasPrefix(lowerName, "vite.config.") {
			if data, readErr := os.ReadFile(path); readErr == nil && viteSourceMapTrueReg.Match(data) {
				addFinding(Finding{
					RuleID:      "LOCAL-SOURCEMAP-ENABLED",
					Module:      "local",
					Title:       "Source Map Publik Diaktifkan di Konfigurasi Vite",
					Severity:    SeverityHigh,
					Location:    relSlash,
					Evidence:    "sourcemap: true",
					Description: "Setelan `sourcemap: true` menghasilkan file `.js.map` yang dapat membocorkan kode sumber asli di folder `dist/`.",
					Remediation: "Setel `build: { sourcemap: false }` (atau `'hidden'` untuk Sentry) di `vite.config`.",
				})
			}
		}

		// Collect Supabase migration SQL statements.
		if strings.HasSuffix(lowerName, ".sql") && strings.Contains(strings.ToLower(relSlash), "supabase/migrations/") {
			if data, readErr := os.ReadFile(path); readErr == nil {
				sqlStr := string(data)
				for _, m := range createTableSQLRegex.FindAllStringSubmatch(sqlStr, -1) {
					if len(m) >= 2 {
						createdTables = append(createdTables, sqlTableDecl{
							table: normalizeSQLTableName(m[1]),
							file:  relSlash,
						})
					}
				}
				for _, m := range enableRLSSQLRegex.FindAllStringSubmatch(sqlStr, -1) {
					if len(m) >= 2 {
						rlsEnabledTables[normalizeSQLTableName(m[1])] = true
					}
				}
			}
			return nil
		}

		ext := strings.ToLower(filepath.Ext(name))
		if !localCodeExts[ext] {
			return nil
		}

		data, readErr := os.ReadFile(path)
		if readErr != nil {
			return nil
		}
		scanLocalContent(rs, relSlash, string(data), addFinding)
		return nil
	})
	if walkErr != nil {
		return nil, walkErr
	}

	// 3. Report Supabase migration tables without ENABLE ROW LEVEL SECURITY.
	for _, decl := range createdTables {
		if !rlsEnabledTables[decl.table] {
			addFinding(Finding{
				RuleID:      "LOCAL-SUPABASE-NO-RLS",
				Module:      "local",
				Title:       fmt.Sprintf("Tabel Supabase %q Belum Mengaktifkan Row Level Security (RLS)", decl.table),
				Severity:    SeverityHigh,
				Location:    decl.file,
				Evidence:    "CREATE TABLE " + decl.table + " (tanpa ENABLE ROW LEVEL SECURITY)",
				Description: "Tabel baru pada migrasi Supabase tanpa `ENABLE ROW LEVEL SECURITY` berisiko diakses bebas melalui REST API publik menggunakan `anon` key.",
				Remediation: fmt.Sprintf("Tambahkan `ALTER TABLE %s ENABLE ROW LEVEL SECURITY;` beserta policy akses pada file migrasi.", decl.table),
			})
		}
	}

	if len(res.Findings) == 0 {
		res.Findings = append(res.Findings, Finding{
			RuleID:      "LOCAL-PASS",
			Module:      "local",
			Title:       "Tidak Ditemukan Kebocoran Secret atau Miskonfigurasi Pre-Deploy Lokal",
			Severity:    SeverityPass,
			Location:    absRoot,
			Description: "Pemeriksaan `.gitignore`, konfigurasi build source map, secret kode sumber, dan migrasi RLS SQL bersih.",
		})
	}

	return res, nil
}

func checkLocalEnvGitignore(absRoot string, addFinding func(Finding)) {
	envFiles := []string{".env", ".env.local", ".env.production", ".env.development"}
	var present []string
	for _, name := range envFiles {
		if st, err := os.Stat(filepath.Join(absRoot, name)); err == nil && !st.IsDir() {
			present = append(present, name)
		}
	}
	if len(present) == 0 {
		return
	}

	gitignoreBytes, err := os.ReadFile(filepath.Join(absRoot, ".gitignore"))
	gitignoreOK := false
	if err == nil {
		for _, line := range strings.Split(string(gitignoreBytes), "\n") {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				continue
			}
			if strings.Contains(strings.ToLower(trimmed), ".env") {
				gitignoreOK = true
				break
			}
		}
	}

	if !gitignoreOK {
		addFinding(Finding{
			RuleID:      "LOCAL-ENV-NOT-IGNORED",
			Module:      "local",
			Title:       "Berkas .env Ditemukan Tetapi Tidak Tercantum di .gitignore",
			Severity:    SeverityHigh,
			Location:    ".gitignore",
			Evidence:    strings.Join(present, ", "),
			Description: "File environment yang ada di direktori proyek berisiko tidak sengaja ikut ter-commit ke repositori Git publik.",
			Remediation: "Tambahkan `.env` dan `.env*.local` ke dalam berkas `.gitignore` sebelum menjalankan `git add`.",
		})
	}
}

func scanLocalContent(rs *rules.RuleSet, relPath, content string, addFinding func(Finding)) {
	if rs == nil {
		return
	}

	seenSecrets := make(map[string]struct{})

	for _, rule := range rs.SecretPatterns {
		if rule.Regex == nil {
			continue
		}
		for _, m := range rule.Regex.FindAllStringSubmatch(content, -1) {
			rawSecret := m[0]
			if len(m) > 1 && m[1] != "" {
				rawSecret = m[1]
			}
			if isLikelyPlaceholder(rawSecret) {
				continue
			}
			seenSecrets[rawSecret] = struct{}{}
			addFinding(Finding{
				RuleID:      rule.ID,
				Module:      "local",
				Title:       rule.Title,
				Severity:    Severity(strings.ToUpper(rule.Severity)),
				Location:    relPath,
				Evidence:    maskSecret(rawSecret),
				Description: rule.Description,
				Remediation: rule.Remediation,
			})
		}
	}

	if rs.BaaS.JWTTokenRegex != nil {
		for _, token := range rs.BaaS.JWTTokenRegex.FindAllString(content, -1) {
			role := extractJWTRole(token)
			switch role {
			case "service_role":
				seenSecrets[token] = struct{}{}
				addFinding(Finding{
					RuleID:      "SEC-SUPABASE-SERVICE-JWT",
					Module:      "local",
					Title:       "Token JWT Supabase service_role Terdeteksi di Kode Lokal",
					Severity:    SeverityCritical,
					Location:    relPath,
					Evidence:    maskSecret(token),
					Description: "Payload JWT mengandung klaim `role: service_role` yang tidak boleh di-hardcode di kode sumber.",
					Remediation: "Pindahkan kunci ke environment variable server dan rotasi `service_role` key di Supabase Dashboard.",
				})
			case "anon":
				seenSecrets[token] = struct{}{}
			}
		}
	}

	for _, m := range entropyAssignRegex.FindAllStringSubmatch(content, -1) {
		if len(m) < 2 {
			continue
		}
		candidate := m[1]
		if _, ok := seenSecrets[candidate]; ok {
			continue
		}
		if isLikelyPlaceholder(candidate) || isIgnorableEntropyValue(candidate) {
			continue
		}
		if shannonEntropy(candidate) >= 4.2 {
			seenSecrets[candidate] = struct{}{}
			addFinding(Finding{
				RuleID:      "SEC-HIGH-ENTROPY",
				Module:      "local",
				Title:       "Potensi Secret/Token Berentropi Tinggi di Kode Lokal",
				Severity:    SeverityHigh,
				Location:    relPath,
				Evidence:    maskSecret(candidate),
				Description: "Terdeteksi nilai berentropi tinggi pada variabel kredensial di berkas proyek lokal.",
				Remediation: "Pindahkan nilai rahasia ke `.env` (server-side) dan jangan hardcode di kode sumber.",
			})
		}
	}
}

func isIgnoredLockOrTestFile(lowerName string) bool {
	if lowerName == "package-lock.json" || lowerName == "pnpm-lock.yaml" || lowerName == "yarn.lock" {
		return true
	}
	return strings.HasSuffix(lowerName, "_test.go") ||
		strings.Contains(lowerName, ".test.") ||
		strings.Contains(lowerName, ".spec.")
}

func normalizeSQLTableName(raw string) string {
	cleaned := strings.ReplaceAll(strings.TrimSpace(raw), `"`, "")
	lower := strings.ToLower(cleaned)
	lower = strings.TrimPrefix(lower, "public.")
	return lower
}
