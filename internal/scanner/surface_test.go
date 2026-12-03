package scanner

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestExtractSurfaceIndicators(t *testing.T) {
	scripts := []ScriptAsset{
		{
			Path: "/main.js",
			Content: `
				fetch("/api/chat");
				fetch("/api/admin/users");
				fetch("/api/me");
				fetch("/api/logo.png");
				fetch("/api/graphql");
				const s3 = "https://my-public-uploads.s3.ap-southeast-1.amazonaws.com/avatar.png";
				const gcs = "https://storage.googleapis.com/my-gcs-bucket/file.pdf";
			`,
		},
	}

	ind := ExtractSurfaceIndicators(nil, scripts, []string{"/api/chat"})
	if len(ind.APIRoutes) != 2 {
		t.Fatalf("expected 2 non-AI API routes, got %v", ind.APIRoutes)
	}
	if len(ind.GraphQLRoutes) != 1 || ind.GraphQLRoutes[0] != "/api/graphql" {
		t.Fatalf("expected [/api/graphql], got %v", ind.GraphQLRoutes)
	}
	if len(ind.CloudBuckets) != 2 {
		t.Fatalf("expected 2 cloud buckets, got %v", ind.CloudBuckets)
	}
}

func TestAuditAppSurfaceDetections(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/admin/users":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`[{"id":1,"email":"admin@example.com"}]`))
		case "/api/debug":
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`PrismaClientKnownRequestError: Invalid invocation in node_modules/prisma`))
		case "/api/graphql":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"data":{"__schema":{"queryType":{"name":"Query"}}}}`))
		case "/":
			if strings.Contains(r.URL.RawQuery, "list-type=2") {
				w.Header().Set("Content-Type", "application/xml")
				_, _ = w.Write([]byte(`<ListBucketResult><Name>my-bucket</Name></ListBucketResult>`))
				return
			}
			w.WriteHeader(http.StatusNotFound)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	c := NewClient(ClientConfig{RateLimitDelay: 1 * time.Millisecond})
	findings, warnings := AuditAppSurface(context.Background(), c, srv.URL, nil, SurfaceIndicators{
		APIRoutes:     []string{"/api/admin/users", "/api/debug"},
		GraphQLRoutes: []string{"/api/graphql"},
	})
	if len(warnings) > 0 {
		t.Fatalf("unexpected warnings: %v", warnings)
	}
	for _, want := range []string{"API-SENSITIVE-OPEN", "API-CACHE-UNPROTECTED", "API-ERROR-LEAK", "API-GRAPHQL-INTROSPECTION"} {
		if !hasRule(findings, want) {
			t.Errorf("expected finding %s, got %+v", want, findings)
		}
	}

	// Test cloud bucket listing directly against mock endpoint.
	bucketFindings, _ := AuditAppSurface(context.Background(), c, srv.URL, nil, SurfaceIndicators{
		CloudBuckets: []string{srv.URL + "/?list-type=2&max-keys=1"},
	})
	if !hasRule(bucketFindings, "CLOUD-BUCKET-LISTABLE") {
		t.Fatalf("expected CLOUD-BUCKET-LISTABLE finding, got %+v", bucketFindings)
	}
}
