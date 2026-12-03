package scorer

import (
	"slices"
	"strings"

	"github.com/telyourleaks/telyourleaks/internal/scanner"
)

// DiffReport summarizes regressions and resolved findings between two audit reports.
type DiffReport struct {
	OldTarget      string            `json:"old_target"`
	NewTarget      string            `json:"new_target"`
	OldScore       int               `json:"old_score"`
	NewScore       int               `json:"new_score"`
	ScoreDelta     int               `json:"score_delta"`
	OldGrade       string            `json:"old_grade"`
	NewGrade       string            `json:"new_grade"`
	Added          []EnrichedFinding `json:"added"`
	Resolved       []EnrichedFinding `json:"resolved"`
	UnchangedCount int               `json:"unchanged_count"`
}

// CompareReports compares two Report snapshots and identifies new regressions vs resolved findings.
func CompareReports(oldRep, newRep Report) DiffReport {
	oldBuckets := make(map[string][]EnrichedFinding)
	for _, f := range oldRep.Findings {
		if f.Severity == scanner.SeverityPass {
			continue
		}
		k := diffKey(f)
		oldBuckets[k] = append(oldBuckets[k], f)
	}

	added := make([]EnrichedFinding, 0)
	resolved := make([]EnrichedFinding, 0)
	unchanged := 0

	for _, f := range newRep.Findings {
		if f.Severity == scanner.SeverityPass {
			continue
		}
		k := diffKey(f)
		if bucket := oldBuckets[k]; len(bucket) > 0 {
			oldBuckets[k] = bucket[1:]
			unchanged++
		} else {
			added = append(added, f)
		}
	}

	for _, remaining := range oldBuckets {
		resolved = append(resolved, remaining...)
	}

	sortEnrichedBySeverity(added)
	sortEnrichedBySeverity(resolved)

	return DiffReport{
		OldTarget:      oldRep.Target,
		NewTarget:      newRep.Target,
		OldScore:       oldRep.Score,
		NewScore:       newRep.Score,
		ScoreDelta:     newRep.Score - oldRep.Score,
		OldGrade:       oldRep.Grade,
		NewGrade:       newRep.Grade,
		Added:          added,
		Resolved:       resolved,
		UnchangedCount: unchanged,
	}
}

// HasRegression returns true if any newly added finding has severity above INFO/PASS.
func HasRegression(diff DiffReport) bool {
	for _, f := range diff.Added {
		if f.Severity != scanner.SeverityPass && f.Severity != scanner.SeverityInfo {
			return true
		}
	}
	return false
}

func diffKey(f EnrichedFinding) string {
	return f.RuleID + "|" + f.Location
}

func sortEnrichedBySeverity(items []EnrichedFinding) {
	slices.SortStableFunc(items, func(a, b EnrichedFinding) int {
		oa := severityOrder[a.Severity]
		ob := severityOrder[b.Severity]
		if oa != ob {
			return oa - ob
		}
		if a.RuleID != b.RuleID {
			return strings.Compare(a.RuleID, b.RuleID)
		}
		return strings.Compare(a.Location, b.Location)
	})
}
