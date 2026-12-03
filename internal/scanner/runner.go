package scanner

import (
	"context"
	"fmt"

	"github.com/telyourleaks/telyourleaks/internal/rules"
)

// RunAudit executes all 5 passive read-only security audit modules against targetURL.
func RunAudit(ctx context.Context, client *Client, rs *rules.RuleSet, targetURL string, onProgress func(stage string)) (*ScanResult, error) {
	if client == nil {
		client = NewClient(ClientConfig{})
	}
	if rs == nil {
		var err error
		rs, err = rules.LoadDefault()
		if err != nil {
			return nil, fmt.Errorf("load default rules: %w", err)
		}
	}

	notify := func(stage string) {
		if onProgress != nil {
			onProgress(stage)
		}
	}

	result := &ScanResult{
		Target: targetURL,
	}

	// 1. Fetch main HTML/page & calibrate Custom 404 baseline on the resolved final URL.
	mainResp, err := client.Get(ctx, targetURL)
	if err != nil {
		return nil, fmt.Errorf("gagal mengakses target %s: %w", targetURL, err)
	}

	baseline, err := client.Calibrate404(ctx, mainResp.URL)
	if err != nil {
		result.Warnings = append(result.Warnings, fmt.Sprintf("kalibrasi 404 tidak lengkap: %v", err))
	}

	// 2. Modul 5 & CORS: Security Headers, CORS, Reflection & Cookie Hardening.
	headerFindings := AuditHeaders(mainResp)
	corsReflectFindings, corsWarnings := AuditCORSReflection(ctx, client, mainResp.URL, mainResp)
	result.Warnings = append(result.Warnings, corsWarnings...)
	if len(corsReflectFindings) > 0 {
		for _, f := range headerFindings {
			if f.RuleID == "CORS-PASS" {
				continue
			}
			result.Findings = append(result.Findings, f)
		}
		result.Findings = append(result.Findings, corsReflectFindings...)
	} else {
		result.Findings = append(result.Findings, headerFindings...)
	}
	notify("Memindai HTTP Security Headers & CORS")

	// 3. Extract & fetch same-origin JavaScript assets once for both source maps & secret scanning.
	scriptURLs := ExtractScriptURLs(mainResp.URL, mainResp.Body)
	scripts, scriptWarnings := FetchScripts(ctx, client, scriptURLs)
	result.Warnings = append(result.Warnings, scriptWarnings...)

	// 4. Modul 3: Sensitive Artifacts & Source Maps.
	fileFindings, fileWarnings := AuditFilesAndSourceMaps(ctx, client, mainResp.URL, baseline, scripts)
	result.Findings = append(result.Findings, fileFindings...)
	result.Warnings = append(result.Warnings, fileWarnings...)
	notify("Memeriksa Eksposur Berkas & Source Maps")

	// 5. Modul 1: Client-Side Secret, Entropy & AI Route Discovery.
	jsRes := AnalyzeScripts(rs, mainResp.Body, mainResp.URL, scripts)
	result.Findings = append(result.Findings, jsRes.Findings...)
	notify("Menganalisis Bundle JavaScript & Pola Kunci")

	// 6. Modul 4: AI Endpoint CORS & Header Hygiene.
	if len(jsRes.AIRoutes) > 0 {
		aiFindings, aiWarnings := AuditAIRoutes(ctx, client, mainResp.URL, baseline, jsRes.AIRoutes)
		result.Findings = append(result.Findings, aiFindings...)
		result.Warnings = append(result.Warnings, aiWarnings...)
		notify("Memeriksa Rute API AI & Kebijakan CORS")
	}

	// 7. Modul 2: BaaS Public Exposure Check.
	if len(jsRes.BaaSIndicators.SupabaseURLs) > 0 || len(jsRes.BaaSIndicators.FirebaseDBURLs) > 0 {
		baasFindings, baasWarnings := AuditBaaSExposure(ctx, client, jsRes.BaaSIndicators)
		result.Findings = append(result.Findings, baasFindings...)
		result.Warnings = append(result.Warnings, baasWarnings...)
		notify("Memvalidasi Eksposur Publik BaaS (Supabase/Firebase)")
	}

	return result, nil
}
