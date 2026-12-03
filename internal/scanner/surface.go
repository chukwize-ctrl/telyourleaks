package scanner

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"
)

const (
	maxDiscoveredAPIRoutes     = 10
	maxDiscoveredGraphQLRoutes = 3
	maxDiscoveredCloudBuckets  = 5
)

var (
	apiRoutePattern     = regexp.MustCompile(`["'\x60](/api/[a-zA-Z0-9/_-]{2,80})["'\x60]`)
	graphqlRoutePattern = regexp.MustCompile(`["'\x60]((?:/api)?/graphql[a-zA-Z0-9/_-]*)["'\x60]`)
	s3BucketPattern     = regexp.MustCompile(`https://[a-z0-9][a-z0-9.-]{1,61}\.s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com`)
	gcsBucketPattern    = regexp.MustCompile(`https://storage\.googleapis\.com/[a-z0-9][a-z0-9._-]{1,61}`)
)

// SurfaceIndicators holds client-discovered API routes, GraphQL endpoints, and cloud storage buckets.
type SurfaceIndicators struct {
	APIRoutes     []string
	GraphQLRoutes []string
	CloudBuckets  []string
}

// ExtractSurfaceIndicators passively extracts API routes, GraphQL endpoints, and cloud storage URLs from HTML and JS bundles.
func ExtractSurfaceIndicators(htmlBody []byte, scripts []ScriptAsset, excludeRoutes []string) SurfaceIndicators {
	var ind SurfaceIndicators

	excluded := make(map[string]struct{}, len(excludeRoutes))
	for _, r := range excludeRoutes {
		excluded[r] = struct{}{}
	}

	sources := make([]string, 0, 1+len(scripts))
	if len(htmlBody) > 0 {
		sources = append(sources, string(htmlBody))
	}
	for _, s := range scripts {
		sources = append(sources, s.Content)
	}

	seenAPI := make(map[string]struct{})
	seenGraphQL := make(map[string]struct{})
	seenBuckets := make(map[string]struct{})

	for _, content := range sources {
		if len(ind.GraphQLRoutes) < maxDiscoveredGraphQLRoutes {
			for _, m := range graphqlRoutePattern.FindAllStringSubmatch(content, -1) {
				if len(m) < 2 {
					continue
				}
				route := m[1]
				if _, skip := excluded[route]; skip {
					continue
				}
				if _, ok := seenGraphQL[route]; ok {
					continue
				}
				seenGraphQL[route] = struct{}{}
				excluded[route] = struct{}{}
				ind.GraphQLRoutes = append(ind.GraphQLRoutes, route)
				if len(ind.GraphQLRoutes) >= maxDiscoveredGraphQLRoutes {
					break
				}
			}
		}

		if len(ind.APIRoutes) < maxDiscoveredAPIRoutes {
			for _, m := range apiRoutePattern.FindAllStringSubmatch(content, -1) {
				if len(m) < 2 {
					continue
				}
				route := m[1]
				if _, skip := excluded[route]; skip || isIgnorableAPIRoute(route) {
					continue
				}
				if _, ok := seenAPI[route]; ok {
					continue
				}
				seenAPI[route] = struct{}{}
				ind.APIRoutes = append(ind.APIRoutes, route)
				if len(ind.APIRoutes) >= maxDiscoveredAPIRoutes {
					break
				}
			}
		}

		if len(ind.CloudBuckets) < maxDiscoveredCloudBuckets {
			for _, u := range s3BucketPattern.FindAllString(content, -1) {
				if _, ok := seenBuckets[u]; ok {
					continue
				}
				seenBuckets[u] = struct{}{}
				ind.CloudBuckets = append(ind.CloudBuckets, u)
				if len(ind.CloudBuckets) >= maxDiscoveredCloudBuckets {
					break
				}
			}
		}

		if len(ind.CloudBuckets) < maxDiscoveredCloudBuckets {
			for _, u := range gcsBucketPattern.FindAllString(content, -1) {
				if _, ok := seenBuckets[u]; ok {
					continue
				}
				seenBuckets[u] = struct{}{}
				ind.CloudBuckets = append(ind.CloudBuckets, u)
				if len(ind.CloudBuckets) >= maxDiscoveredCloudBuckets {
					break
				}
			}
		}
	}

	return ind
}

// AuditAppSurface performs passive GET checks on discovered API routes, GraphQL introspection, and cloud buckets.
func AuditAppSurface(ctx context.Context, client *Client, baseURL string, baseline *Baseline404, ind SurfaceIndicators) ([]Finding, []string) {
	if client == nil {
		return nil, nil
	}

	var findings []Finding
	var warnings []string

	// 1. Passive GET checks on discovered /api/... routes.
	if len(ind.APIRoutes) > 0 {
		resps, errs := RunTasks(ctx, client, ind.APIRoutes, func(ctx context.Context, route string) (*Response, error) {
			target, err := ResolvePath(baseURL, route)
			if err != nil {
				return nil, err
			}
			return client.Get(ctx, target)
		})

		for i, route := range ind.APIRoutes {
			if errs[i] != nil {
				warnings = append(warnings, fmt.Sprintf("gagal memeriksa rute API %s: %v", route, errs[i]))
				continue
			}
			resp := resps[i]
			if resp == nil || baseline.IsCustom404(resp, route) {
				continue
			}

			if marker := findDebugErrorMarker(resp.Body); marker != "" {
				findings = append(findings, Finding{
					RuleID:      "API-ERROR-LEAK",
					Module:      "api_surface",
					Title:       "Endpoint API Membocorkan Stack Trace / Detail Error Internal",
					Severity:    SeverityHigh,
					Location:    route,
					Evidence:    fmt.Sprintf("HTTP %d (marker: %s)", resp.StatusCode, marker),
					Description: "Respons endpoint API memuat stack trace atau pesan exception internal (ORM/SQL/Node.js) yang mempermudah pemetaan struktur backend.",
					Remediation: "Tangkap error secara global di API handler dan kembalikan pesan error generik tanpa stack trace pada produksi.",
				})
			}

			if resp.StatusCode == http.StatusOK && isSensitiveAdminAPIRoute(route) && isNonErrorJSON(resp.Body) {
				findings = append(findings, Finding{
					RuleID:      "API-SENSITIVE-OPEN",
					Module:      "api_surface",
					Title:       "Endpoint API Sensitif Merespons Data Tanpa Autentikasi",
					Severity:    SeverityHigh,
					Location:    route,
					Evidence:    fmt.Sprintf("GET -> HTTP 200 (%d bytes JSON)", resp.Length),
					Description: "Rute API bernuansa administratif/internal mengembalikan payload JSON HTTP 200 tanpa token sesi.",
					Remediation: "Terapkan middleware autentikasi dan pengecekan role/otorisasi sebelum mengembalikan data pada endpoint ini.",
				})
			}

			if resp.StatusCode == http.StatusOK &&
				isCacheSensitiveAPIRoute(route) &&
				strings.Contains(strings.ToLower(resp.ContentType), "application/json") &&
				!hasPrivateCacheControl(resp.Headers.Get("Cache-Control")) {
				findings = append(findings, Finding{
					RuleID:      "API-CACHE-UNPROTECTED",
					Module:      "api_surface",
					Title:       "Endpoint API Sensitif Tanpa Header Cache-Control: no-store / private",
					Severity:    SeverityLow,
					Location:    route,
					Evidence:    fmt.Sprintf("Cache-Control: %q", resp.Headers.Get("Cache-Control")),
					Description: "Respons JSON dari endpoint berpotensi sensitif tidak menyertakan `no-store` atau `private`, sehingga berisiko tersimpan di cache proxy/CDN bersama.",
					Remediation: "Tambahkan `Cache-Control: no-store, private` pada respons endpoint API terautentikasi atau sensitif.",
				})
			}
		}
	}

	// 2. Passive GraphQL introspection check.
	if len(ind.GraphQLRoutes) > 0 {
		gqlResps, gqlErrs := RunTasks(ctx, client, ind.GraphQLRoutes, func(ctx context.Context, route string) (*Response, error) {
			target, err := ResolvePath(baseURL, route+"?query=%7B__schema%7BqueryType%7Bname%7D%7D%7D")
			if err != nil {
				return nil, err
			}
			return client.Get(ctx, target)
		})

		for i, route := range ind.GraphQLRoutes {
			if gqlErrs[i] != nil {
				warnings = append(warnings, fmt.Sprintf("gagal memeriksa GraphQL %s: %v", route, gqlErrs[i]))
				continue
			}
			resp := gqlResps[i]
			if resp == nil || resp.StatusCode != http.StatusOK || baseline.IsCustom404(resp, route) {
				continue
			}
			bodyStr := string(resp.Body)
			if strings.Contains(bodyStr, `"__schema"`) && strings.Contains(bodyStr, `"queryType"`) {
				findings = append(findings, Finding{
					RuleID:      "API-GRAPHQL-INTROSPECTION",
					Module:      "api_surface",
					Title:       "GraphQL Introspection Aktif di Produksi",
					Severity:    SeverityMedium,
					Location:    route,
					Evidence:    "GET ?query={__schema{queryType{name}}} -> HTTP 200",
					Description: "Introspection GraphQL memungkinkan siapa pun mengunduh seluruh skema tipe, query, dan mutation backend secara lengkap.",
					Remediation: "Nonaktifkan GraphQL introspection pada lingkungan produksi (`introspection: false`).",
				})
			}
		}
	}

	// 3. Passive Cloud Storage bucket listing check (S3 & GCS).
	if len(ind.CloudBuckets) > 0 {
		bResps, bErrs := RunTasks(ctx, client, ind.CloudBuckets, func(ctx context.Context, bucketURL string) (*Response, error) {
			probeURL := strings.TrimRight(bucketURL, "/")
			if strings.Contains(probeURL, ".amazonaws.com") {
				probeURL += "/?list-type=2&max-keys=1"
			}
			return client.Get(ctx, probeURL)
		})

		for i, bucketURL := range ind.CloudBuckets {
			if bErrs[i] != nil {
				warnings = append(warnings, fmt.Sprintf("gagal memeriksa bucket %s: %v", bucketURL, bErrs[i]))
				continue
			}
			resp := bResps[i]
			if resp != nil && resp.StatusCode == http.StatusOK && strings.Contains(string(resp.Body), "<ListBucketResult") {
				findings = append(findings, Finding{
					RuleID:      "CLOUD-BUCKET-LISTABLE",
					Module:      "api_surface",
					Title:       "Cloud Storage Bucket (S3/GCS) Mengizinkan Directory Listing Publik",
					Severity:    SeverityHigh,
					Location:    bucketURL,
					Evidence:    "HTTP 200 (<ListBucketResult>)",
					Description: "Bucket penyimpanan cloud mengizinkan enumerasi daftar objek/berkas secara publik tanpa autentikasi.",
					Remediation: "Nonaktifkan izin listing publik (`s3:ListBucket` / `storage.objects.list` untuk `allUsers`) dan gunakan signed URL untuk akses file privat.",
				})
			}
		}
	}

	return findings, warnings
}

func isIgnorableAPIRoute(route string) bool {
	lower := strings.ToLower(route)
	for _, ext := range []string{".png", ".jpg", ".jpeg", ".svg", ".css", ".js", ".ico", ".woff", ".woff2", ".map"} {
		if strings.HasSuffix(lower, ext) {
			return true
		}
	}
	return strings.Contains(lower, "/graphql")
}

func findDebugErrorMarker(body []byte) string {
	markers := []string{
		"PrismaClientKnownRequestError",
		"SQLSTATE[",
		"Traceback (most recent call last)",
		"at Object.<anonymous>",
		"node_modules/",
		"SyntaxError: Unexpected",
	}
	s := string(body)
	for _, m := range markers {
		if strings.Contains(s, m) {
			return m
		}
	}
	return ""
}

func isSensitiveAdminAPIRoute(route string) bool {
	lower := strings.ToLower(route)
	for _, kw := range []string{"/api/admin", "/api/users", "/api/debug", "/api/internal", "/api/export", "/api/metrics", "/api/config"} {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}

func isCacheSensitiveAPIRoute(route string) bool {
	lower := strings.ToLower(route)
	for _, kw := range []string{"/api/user", "/api/users", "/api/me", "/api/profile", "/api/account", "/api/admin", "/api/orders", "/api/billing", "/api/keys"} {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}

func isNonErrorJSON(body []byte) bool {
	trimmed := strings.TrimSpace(string(body))
	if len(trimmed) < 2 {
		return false
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(trimmed), &obj); err == nil {
		if len(obj) == 0 {
			return false
		}
		if _, hasErr := obj["error"]; hasErr && len(obj) <= 2 {
			return false
		}
		return true
	}
	var arr []any
	if err := json.Unmarshal([]byte(trimmed), &arr); err == nil {
		return len(arr) > 0
	}
	return false
}

func hasPrivateCacheControl(cc string) bool {
	lower := strings.ToLower(cc)
	return strings.Contains(lower, "no-store") || strings.Contains(lower, "private")
}
