package rules

import "testing"

func TestLoadDefaultRules(t *testing.T) {
	rs, err := LoadDefault()
	if err != nil {
		t.Fatalf("LoadDefault failed: %v", err)
	}
	if len(rs.SecretPatterns) < 5 {
		t.Fatalf("expected at least 5 secret patterns, got %d", len(rs.SecretPatterns))
	}
	for _, p := range rs.SecretPatterns {
		if p.Regex == nil {
			t.Fatalf("pattern %s has nil compiled regex", p.ID)
		}
	}
	if rs.BaaS.SupabaseURLRegex == nil || rs.BaaS.FirebaseDBURLRegex == nil || rs.BaaS.JWTTokenRegex == nil {
		t.Fatalf("expected compiled BaaS regexes")
	}
}
