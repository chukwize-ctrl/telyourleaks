package scanner

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

var (
	nextDataTagRegex = regexp.MustCompile(`(?is)<script[^>]+id\s*=\s*["']__NEXT_DATA__["'][^>]*>(.*?)</script>`)
	nextFPushRegex   = regexp.MustCompile(`self\.__next_f\.push\(\[\s*\d+\s*,\s*"((?:\\.|[^"\\])*)"\s*\]\)`)
	rscSensitiveKV   = regexp.MustCompile(`(?i)"(passwordHash|password_hash|accessToken|access_token|refreshToken|refresh_token|privateKey|private_key|serviceRoleKey|service_role_key|secretKey|secret_key|internalNotes|internal_notes)"\s*:\s*"([^"]{6,})"`)
)

var sensitiveSSRKeys = map[string]bool{
	"passwordhash":     true,
	"password_hash":    true,
	"passhash":         true,
	"salt":             true,
	"secret":           true,
	"secretkey":        true,
	"secret_key":       true,
	"apikey":           true,
	"api_key":          true,
	"accesstoken":      true,
	"access_token":     true,
	"refreshtoken":     true,
	"refresh_token":    true,
	"privatekey":       true,
	"private_key":      true,
	"servicerole":      true,
	"service_role":     true,
	"servicerolekey":   true,
	"service_role_key": true,
	"jwtsecret":        true,
	"jwt_secret":       true,
	"databaseurl":      true,
	"database_url":     true,
	"internalnotes":    true,
	"internal_notes":   true,
	"ssn":              true,
}

// AuditSSRPayloads inspects Next.js __NEXT_DATA__ and React Server Component (__next_f) payloads for leaked server-side properties.
func AuditSSRPayloads(htmlBody []byte, baseURL string) []Finding {
	if len(htmlBody) == 0 {
		return nil
	}

	htmlStr := string(htmlBody)
	var findings []Finding
	seen := make(map[string]struct{})

	addFinding := func(f Finding) {
		k := f.RuleID + "|" + f.Evidence
		if _, ok := seen[k]; ok {
			return
		}
		seen[k] = struct{}{}
		findings = append(findings, f)
	}

	// 1. Inspect <script id="__NEXT_DATA__"> JSON tree.
	for _, m := range nextDataTagRegex.FindAllStringSubmatch(htmlStr, -1) {
		if len(m) < 2 {
			continue
		}
		rawJSON := strings.TrimSpace(m[1])
		if rawJSON == "" {
			continue
		}
		var doc any
		if err := json.Unmarshal([]byte(rawJSON), &doc); err != nil {
			continue
		}
		walkSSRValue(doc, "", func(path, key, val string) {
			if !isSensitiveSSRField(key, val) {
				return
			}
			addFinding(Finding{
				RuleID:      "SSR-NEXT-DATA-LEAK",
				Module:      "js_analyzer",
				Title:       fmt.Sprintf("Data Sensitif (%s) Terserialisasi di __NEXT_DATA__", key),
				Severity:    SeverityHigh,
				Location:    baseURL + " (__NEXT_DATA__:" + path + ")",
				Evidence:    fmt.Sprintf("%s=%s", key, maskSecret(val)),
				Description: "Properti server-side sensitif ikut diserialisasi ke tag `__NEXT_DATA__` dan dapat dibaca langsung oleh pengguna melalui View Source.",
				Remediation: "Filter/projeksikan DTO sebelum mengembalikan props dari `getServerSideProps` atau `getStaticProps` agar field sensitif tidak dikirim ke klien.",
			})
		})
	}

	// 2. Inspect React Server Components streaming payloads (self.__next_f.push).
	for _, m := range nextFPushRegex.FindAllStringSubmatch(htmlStr, -1) {
		if len(m) < 2 {
			continue
		}
		unquoted, err := strconv.Unquote(`"` + m[1] + `"`)
		if err != nil {
			unquoted = m[1]
		}
		for _, kv := range rscSensitiveKV.FindAllStringSubmatch(unquoted, -1) {
			if len(kv) < 3 {
				continue
			}
			key, val := kv[1], kv[2]
			if isLikelyPlaceholder(val) || isIgnorableSSRValue(val) {
				continue
			}
			addFinding(Finding{
				RuleID:      "SSR-RSC-DATA-LEAK",
				Module:      "js_analyzer",
				Title:       fmt.Sprintf("Properti Sensitif (%s) Terkirim di Payload RSC (__next_f)", key),
				Severity:    SeverityHigh,
				Location:    baseURL + " (RSC:__next_f)",
				Evidence:    fmt.Sprintf("%s=%s", key, maskSecret(val)),
				Description: "React Server Component mengirimkan properti sensitif langsung ke payload hidrasi klien di HTML.",
				Remediation: "Jangan teruskan objek database mentah ke Client Component; pilih hanya field publik yang aman (DTO projection).",
			})
		}
	}

	return findings
}

func walkSSRValue(v any, prefix string, fn func(path, key, val string)) {
	switch node := v.(type) {
	case map[string]any:
		for k, child := range node {
			nextPath := k
			if prefix != "" {
				nextPath = prefix + "." + k
			}
			if strVal, ok := child.(string); ok {
				fn(nextPath, k, strVal)
			} else {
				walkSSRValue(child, nextPath, fn)
			}
		}
	case []any:
		for i, child := range node {
			nextPath := fmt.Sprintf("%s[%d]", prefix, i)
			walkSSRValue(child, nextPath, fn)
		}
	}
}

func isSensitiveSSRField(key, val string) bool {
	trimmed := strings.TrimSpace(val)
	if len(trimmed) < 6 || isLikelyPlaceholder(trimmed) || isIgnorableSSRValue(trimmed) {
		return false
	}

	lowerKey := strings.ToLower(strings.TrimSpace(key))
	if strings.Contains(lowerKey, "public") || strings.Contains(lowerKey, "publishable") || strings.Contains(lowerKey, "anon") {
		return false
	}
	if sensitiveSSRKeys[lowerKey] {
		return true
	}
	if lowerKey == "password" && !strings.Contains(trimmed, " ") && len(trimmed) >= 8 {
		return true
	}
	return false
}

func isIgnorableSSRValue(val string) bool {
	lower := strings.ToLower(strings.TrimSpace(val))
	return strings.HasPrefix(lower, "pk_test_") ||
		strings.HasPrefix(lower, "pk_live_") ||
		strings.HasPrefix(lower, "http://") ||
		strings.HasPrefix(lower, "https://")
}
