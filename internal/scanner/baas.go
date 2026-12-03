package scanner

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
)

// AuditBaaSExposure safely checks discovered BaaS metadata endpoints (Supabase & Firebase RTDB) in read-only mode.
func AuditBaaSExposure(ctx context.Context, client *Client, indicators BaaSIndicators) ([]Finding, []string) {
	if client == nil {
		return nil, nil
	}

	var findings []Finding
	var warnings []string

	anonKey := ""
	if len(indicators.SupabaseAnonKeys) > 0 {
		anonKey = indicators.SupabaseAnonKeys[0]
	}

	for _, supaURL := range indicators.SupabaseURLs {
		f, w := checkSupabaseExposure(ctx, client, strings.TrimRight(supaURL, "/"), anonKey)
		findings = append(findings, f...)
		warnings = append(warnings, w...)
	}

	for _, fbURL := range indicators.FirebaseDBURLs {
		f, w := checkFirebaseRTDBExposure(ctx, client, strings.TrimRight(fbURL, "/"))
		findings = append(findings, f...)
		warnings = append(warnings, w...)
	}

	return findings, warnings
}

func checkSupabaseExposure(ctx context.Context, client *Client, supaURL, anonKey string) ([]Finding, []string) {
	var findings []Finding
	var warnings []string

	headers := map[string]string{}
	if anonKey != "" {
		headers["apikey"] = anonKey
		headers["Authorization"] = "Bearer " + anonKey
	}

	restEndpoint := supaURL + "/rest/v1/"
	resp, err := client.GetWithHeaders(ctx, restEndpoint, headers)
	if err != nil {
		warnings = append(warnings, fmt.Sprintf("gagal memeriksa metadata Supabase REST %s: %v", supaURL, err))
	} else {
		switch resp.StatusCode {
		case http.StatusOK:
			if looksLikeOpenAPISpec(resp.Body) || strings.Contains(string(resp.Body), "\"paths\"") {
				findings = append(findings, Finding{
					RuleID:      "BAAS-SUPABASE-REST-OPEN",
					Module:      "baas",
					Title:       "Skema Metadata REST Supabase Dapat Diakses Anonim",
					Severity:    SeverityHigh,
					Location:    supaURL + "/rest/v1/",
					Evidence:    fmt.Sprintf("HTTP %d (skema OpenAPI publik terbaca)", resp.StatusCode),
					Description: "Endpoint REST publik Supabase mengembalikan skema tabel/kolom secara anonim. Pastikan Row Level Security (RLS) aktif di semua tabel.",
					Remediation: "Aktifkan `ALTER TABLE ... ENABLE ROW LEVEL SECURITY;` pada seluruh tabel dan tinjau kebijakan `anon` serta pengaturan PostgREST OpenAPI.",
				})
			}
		case http.StatusUnauthorized, http.StatusForbidden:
			findings = append(findings, Finding{
				RuleID:      "BAAS-SUPABASE-REST-PROTECTED",
				Module:      "baas",
				Title:       "Metadata REST Supabase Terproteksi dari Akses Anonim",
				Severity:    SeverityPass,
				Location:    supaURL + "/rest/v1/",
				Evidence:    fmt.Sprintf("HTTP %d", resp.StatusCode),
				Description: "Endpoint metadata REST Supabase menolak akses anonim tanpa otorisasi.",
			})
		}
	}

	bucketEndpoint := supaURL + "/storage/v1/bucket"
	bucketResp, err := client.GetWithHeaders(ctx, bucketEndpoint, headers)
	if err != nil {
		warnings = append(warnings, fmt.Sprintf("gagal memeriksa Supabase Storage %s: %v", supaURL, err))
	} else if bucketResp.StatusCode == http.StatusOK && looksLikeNonEmptyJSONArray(bucketResp.Body) {
		findings = append(findings, Finding{
			RuleID:      "BAAS-SUPABASE-STORAGE-LISTABLE",
			Module:      "baas",
			Title:       "Daftar Storage Bucket Supabase Terbuka ke Publik",
			Severity:    SeverityHigh,
			Location:    supaURL + "/storage/v1/bucket",
			Evidence:    fmt.Sprintf("HTTP %d (daftar bucket publik terbaca)", bucketResp.StatusCode),
			Description: "API Storage Bucket mengembalikan daftar bucket secara anonim sehingga mempermudah enumerasi aset penyimpanan.",
			Remediation: "Perketat policy `storage.buckets` dan `storage.objects` agar hanya pengguna terautentikasi/berwenang yang dapat melakukan listing.",
		})
	}

	return findings, warnings
}

func checkFirebaseRTDBExposure(ctx context.Context, client *Client, fbURL string) ([]Finding, []string) {
	var findings []Finding
	var warnings []string

	// Use shallow=true to check access control safely without downloading dataset contents.
	probeURL := fbURL + "/.json?shallow=true"
	resp, err := client.Get(ctx, probeURL)
	if err != nil {
		warnings = append(warnings, fmt.Sprintf("gagal memeriksa Firebase RTDB %s: %v", fbURL, err))
		return findings, warnings
	}

	switch resp.StatusCode {
	case http.StatusOK:
		trimmed := strings.TrimSpace(string(resp.Body))
		if trimmed != "" && trimmed != "null" && !strings.Contains(trimmed, "\"error\"") {
			findings = append(findings, Finding{
				RuleID:      "BAAS-FIREBASE-RTDB-OPEN",
				Module:      "baas",
				Title:       "Firebase Realtime Database Dapat Dibaca Publik Tanpa Autentikasi",
				Severity:    SeverityCritical,
				Location:    fbURL + "/.json",
				Evidence:    fmt.Sprintf("HTTP %d (shallow read berhasil)", resp.StatusCode),
				Description: "Aturan keamanan Firebase Realtime Database mengizinkan pembacaan root secara publik (`\".read\": true`).",
				Remediation: "Ubah Firebase Database Rules menjadi `\".read\": \"auth != null\"` dan terapkan validasi kepemilikan data per user.",
			})
		}
	case http.StatusUnauthorized, http.StatusForbidden:
		findings = append(findings, Finding{
			RuleID:      "BAAS-FIREBASE-RTDB-PROTECTED",
			Module:      "baas",
			Title:       "Firebase Realtime Database Terproteksi dari Akses Publik",
			Severity:    SeverityPass,
			Location:    fbURL + "/.json",
			Evidence:    fmt.Sprintf("HTTP %d", resp.StatusCode),
			Description: "Permintaan baca tanpa autentikasi ditolak oleh Firebase Security Rules.",
		})
	}

	return findings, warnings
}

func looksLikeNonEmptyJSONArray(body []byte) bool {
	var arr []any
	if err := json.Unmarshal(body, &arr); err != nil {
		return false
	}
	return len(arr) > 0
}
