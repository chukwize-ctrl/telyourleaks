package scanner

import (
	"context"
	"fmt"
	"net/url"
	"strings"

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

	result.Stack = DetectStack(mainResp)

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

	// 2b. Passive TLS/SSL & Certificate Audit (HTTPS only).
	if strings.HasPrefix(strings.ToLower(mainResp.URL), "https://") {
		tlsFindings, tlsWarnings := AuditTLS(ctx, mainResp.URL)
		result.Findings = append(result.Findings, tlsFindings...)
		result.Warnings = append(result.Warnings, tlsWarnings...)
		notify("Memeriksa Konfigurasi TLS/SSL & Sertifikat")
	}

	// 2c. Passive DNS Hygiene Audit (SPF/DMARC/Dangling CNAME).
	dnsFindings, dnsWarnings := AuditDNS(ctx, mainResp.URL, nil)
	result.Findings = append(result.Findings, dnsFindings...)
	result.Warnings = append(result.Warnings, dnsWarnings...)
	if parsedURL, parseErr := url.Parse(mainResp.URL); len(dnsFindings) > 0 || (parseErr == nil && !shouldSkipDNSHost(strings.ToLower(parsedURL.Hostname()))) {
		notify("Memeriksa Kebijakan DNS (SPF/DMARC/CNAME)")
	}

	// 3. Extract & fetch same-origin JavaScript assets (+ 1-level lazy chunks) once for source maps & secret scanning.
	scriptURLs := ExtractScriptURLs(mainResp.URL, mainResp.Body)
	scripts, scriptWarnings := FetchScripts(ctx, client, scriptURLs)
	result.Warnings = append(result.Warnings, scriptWarnings...)

	lazyChunkURLs := ExtractLazyChunkURLs(mainResp.URL, scripts, scriptURLs)
	if len(lazyChunkURLs) > 0 {
		lazyScripts, lazyWarnings := FetchScripts(ctx, client, lazyChunkURLs)
		scripts = append(scripts, lazyScripts...)
		result.Warnings = append(result.Warnings, lazyWarnings...)
	}

	// 4. Modul 3: Sensitive Artifacts & Source Maps.
	fileFindings, fileWarnings := AuditFilesAndSourceMaps(ctx, client, mainResp.URL, baseline, scripts)
	result.Findings = append(result.Findings, fileFindings...)
	result.Warnings = append(result.Warnings, fileWarnings...)
	notify("Memeriksa Eksposur Berkas & Source Maps")

	// 5. Modul 1: Client-Side Secret, Entropy, SSR Payloads (__NEXT_DATA__/RSC) & AI Route Discovery.
	jsRes := AnalyzeScripts(rs, mainResp.Body, mainResp.URL, scripts)
	ssrFindings := AuditSSRPayloads(mainResp.Body, mainResp.URL)
	if len(ssrFindings) > 0 {
		for _, f := range jsRes.Findings {
			if f.RuleID == "JS-PASS" {
				continue
			}
			result.Findings = append(result.Findings, f)
		}
		result.Findings = append(result.Findings, ssrFindings...)
	} else {
		result.Findings = append(result.Findings, jsRes.Findings...)
	}
	notify("Menganalisis Bundle JavaScript & Pola Kunci")

	// 6. Modul 4: AI Endpoint CORS & Header Hygiene.
	if len(jsRes.AIRoutes) > 0 {
		aiFindings, aiWarnings := AuditAIRoutes(ctx, client, mainResp.URL, baseline, jsRes.AIRoutes)
		result.Findings = append(result.Findings, aiFindings...)
		result.Warnings = append(result.Warnings, aiWarnings...)
		notify("Memeriksa Rute API AI & Kebijakan CORS")
	}

	// 6b. JS-Driven API, GraphQL & Cloud Storage Surface Mapper.
	surfaceInd := ExtractSurfaceIndicators(mainResp.Body, scripts, jsRes.AIRoutes)
	if len(surfaceInd.APIRoutes) > 0 || len(surfaceInd.GraphQLRoutes) > 0 || len(surfaceInd.CloudBuckets) > 0 {
		surfFindings, surfWarnings := AuditAppSurface(ctx, client, mainResp.URL, baseline, surfaceInd)
		result.Findings = append(result.Findings, surfFindings...)
		result.Warnings = append(result.Warnings, surfWarnings...)
		notify("Memetakan Permukaan API, GraphQL & Cloud Storage")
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
