package scanner

// Severity represents the impact level of an audit finding.
type Severity string

const (
	SeverityCritical Severity = "CRITICAL"
	SeverityHigh     Severity = "HIGH"
	SeverityMedium   Severity = "MEDIUM"
	SeverityLow      Severity = "LOW"
	SeverityInfo     Severity = "INFO"
	SeverityPass     Severity = "PASS"
)

// Finding describes a single security hygiene observation or verified pass check.
type Finding struct {
	RuleID      string   `json:"rule_id"`
	Module      string   `json:"module"`
	Title       string   `json:"title"`
	Severity    Severity `json:"severity"`
	Location    string   `json:"location"`
	Evidence    string   `json:"evidence,omitempty"`
	Description string   `json:"description"`
	Remediation string   `json:"remediation,omitempty"`
}

// ScanResult aggregates all findings and metadata collected across audit modules.
type ScanResult struct {
	Target   string    `json:"target"`
	Stack    string    `json:"stack,omitempty"`
	Findings []Finding `json:"findings"`
	Warnings []string  `json:"warnings,omitempty"`
}

// ScriptAsset stores a discovered frontend JavaScript asset and its fetched content.
type ScriptAsset struct {
	URL     string
	Path    string
	Content string
}
