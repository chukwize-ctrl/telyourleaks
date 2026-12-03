package reporter

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/telyourleaks/telyourleaks/internal/scanner"
	"github.com/telyourleaks/telyourleaks/internal/scorer"
)

const sarifSchemaURL = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json"

type sarifLog struct {
	Version string     `json:"version"`
	Schema  string     `json:"$schema"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	InformationURI string      `json:"informationUri"`
	Version        string      `json:"version"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string           `json:"id"`
	Name             string           `json:"name"`
	ShortDescription sarifMessage     `json:"shortDescription"`
	FullDescription  sarifMessage     `json:"fullDescription,omitempty"`
	Help             sarifMessage     `json:"help,omitempty"`
	DefaultConfig    sarifRuleDefault `json:"defaultConfiguration"`
}

type sarifRuleDefault struct {
	Level string `json:"level"`
}

type sarifResult struct {
	RuleID    string          `json:"ruleId"`
	Level     string          `json:"level"`
	Message   sarifMessage    `json:"message"`
	Locations []sarifLocation `json:"locations,omitempty"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

// RenderSARIF exports non-PASS findings in SARIF v2.1.0 format for GitHub Security integration.
func RenderSARIF(w io.Writer, report scorer.Report) error {
	rulesMap := make(map[string]sarifRule)
	var ruleOrder []string
	results := make([]sarifResult, 0)

	for _, f := range report.Findings {
		if f.Severity == scanner.SeverityPass {
			continue
		}

		level := sarifLevel(f.Severity)
		if _, exists := rulesMap[f.RuleID]; !exists {
			helpText := f.Remediation
			if f.FixSnippet != "" {
				helpText = strings.TrimSpace(helpText + "\n\n" + f.FixSnippet)
			}
			fullDesc := f.Description
			var metaParts []string
			if f.Component != "" {
				metaParts = append(metaParts, "Bagian Rentan: "+f.Component)
			}
			if f.OWASP != "" {
				metaParts = append(metaParts, "Referensi: "+f.OWASP)
			}
			if f.AttackVector != "" {
				metaParts = append(metaParts, "Vektor Serangan: "+f.AttackVector)
			}
			if len(metaParts) > 0 {
				if fullDesc != "" {
					fullDesc += "\n\n"
				}
				fullDesc += strings.Join(metaParts, "\n")
			}

			rulesMap[f.RuleID] = sarifRule{
				ID:               f.RuleID,
				Name:             f.Title,
				ShortDescription: sarifMessage{Text: f.Title},
				FullDescription:  sarifMessage{Text: fullDesc},
				Help:             sarifMessage{Text: helpText},
				DefaultConfig:    sarifRuleDefault{Level: level},
			}
			ruleOrder = append(ruleOrder, f.RuleID)
		}

		msgText := f.Title
		if f.Evidence != "" {
			msgText = fmt.Sprintf("%s (%s)", f.Title, f.Evidence)
		}
		if f.Remediation != "" {
			msgText += " — " + f.Remediation
		}

		uri := strings.TrimPrefix(f.Location, "/")
		if uri == "" {
			uri = report.Target
		}

		results = append(results, sarifResult{
			RuleID:  f.RuleID,
			Level:   level,
			Message: sarifMessage{Text: msgText},
			Locations: []sarifLocation{
				{
					PhysicalLocation: sarifPhysicalLocation{
						ArtifactLocation: sarifArtifactLocation{URI: uri},
					},
				},
			},
		})
	}

	rulesList := make([]sarifRule, 0, len(ruleOrder))
	for _, id := range ruleOrder {
		rulesList = append(rulesList, rulesMap[id])
	}

	doc := sarifLog{
		Version: "2.1.0",
		Schema:  sarifSchemaURL,
		Runs: []sarifRun{
			{
				Tool: sarifTool{
					Driver: sarifDriver{
						Name:           report.Tool,
						InformationURI: "https://github.com/chukwize-ctrl/telyourleaks",
						Version:        report.Version,
						Rules:          rulesList,
					},
				},
				Results: results,
			},
		},
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}

func sarifLevel(sev scanner.Severity) string {
	switch sev {
	case scanner.SeverityCritical, scanner.SeverityHigh:
		return "error"
	case scanner.SeverityMedium:
		return "warning"
	default:
		return "note"
	}
}
