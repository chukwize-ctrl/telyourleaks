package rules

import (
	_ "embed"
	"fmt"
	"regexp"

	"gopkg.in/yaml.v3"
)

//go:embed patterns.yaml
var embeddedPatternsYAML []byte

// SecretPattern defines a YAML-configured secret detection rule.
type SecretPattern struct {
	ID          string `yaml:"id"`
	Title       string `yaml:"title"`
	Severity    string `yaml:"severity"`
	Pattern     string `yaml:"pattern"`
	Description string `yaml:"description"`
	Remediation string `yaml:"remediation"`
	Regex       *regexp.Regexp
}

// EndpointPattern defines a regex pattern for discovering frontend-referenced AI API routes.
type EndpointPattern struct {
	ID      string `yaml:"id"`
	Pattern string `yaml:"pattern"`
	Regex   *regexp.Regexp
}

// BaaSPatterns defines regex strings for discovering BaaS endpoints and tokens.
type BaaSPatterns struct {
	SupabaseURL   string `yaml:"supabase_url"`
	FirebaseDBURL string `yaml:"firebase_db_url"`
	JWTToken      string `yaml:"jwt_token"`

	SupabaseURLRegex   *regexp.Regexp
	FirebaseDBURLRegex *regexp.Regexp
	JWTTokenRegex      *regexp.Regexp
}

// RuleSet contains all compiled audit patterns loaded from patterns.yaml.
type RuleSet struct {
	Version           string            `yaml:"version"`
	SecretPatterns    []SecretPattern   `yaml:"secret_patterns"`
	AIEndpointPattern []EndpointPattern `yaml:"ai_endpoint_patterns"`
	BaaS              BaaSPatterns      `yaml:"baas_patterns"`
}

// LoadDefault parses and compiles the embedded patterns.yaml ruleset.
func LoadDefault() (*RuleSet, error) {
	return Parse(embeddedPatternsYAML)
}

// Parse unmarshals YAML rule definitions and compiles all regex expressions.
func Parse(data []byte) (*RuleSet, error) {
	var rs RuleSet
	if err := yaml.Unmarshal(data, &rs); err != nil {
		return nil, fmt.Errorf("parse rules yaml: %w", err)
	}

	for i := range rs.SecretPatterns {
		re, err := regexp.Compile(rs.SecretPatterns[i].Pattern)
		if err != nil {
			return nil, fmt.Errorf("compile secret pattern %s: %w", rs.SecretPatterns[i].ID, err)
		}
		rs.SecretPatterns[i].Regex = re
	}

	for i := range rs.AIEndpointPattern {
		re, err := regexp.Compile(rs.AIEndpointPattern[i].Pattern)
		if err != nil {
			return nil, fmt.Errorf("compile endpoint pattern %s: %w", rs.AIEndpointPattern[i].ID, err)
		}
		rs.AIEndpointPattern[i].Regex = re
	}

	var err error
	if rs.BaaS.SupabaseURL != "" {
		rs.BaaS.SupabaseURLRegex, err = regexp.Compile(rs.BaaS.SupabaseURL)
		if err != nil {
			return nil, fmt.Errorf("compile supabase_url pattern: %w", err)
		}
	}
	if rs.BaaS.FirebaseDBURL != "" {
		rs.BaaS.FirebaseDBURLRegex, err = regexp.Compile(rs.BaaS.FirebaseDBURL)
		if err != nil {
			return nil, fmt.Errorf("compile firebase_db_url pattern: %w", err)
		}
	}
	if rs.BaaS.JWTToken != "" {
		rs.BaaS.JWTTokenRegex, err = regexp.Compile(rs.BaaS.JWTToken)
		if err != nil {
			return nil, fmt.Errorf("compile jwt_token pattern: %w", err)
		}
	}

	return &rs, nil
}
