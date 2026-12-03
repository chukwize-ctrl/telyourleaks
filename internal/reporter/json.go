package reporter

import (
	"encoding/json"
	"io"

	"github.com/telyourleaks/telyourleaks/internal/scorer"
)

// RenderJSON encodes the scored audit report as pretty-printed JSON.
func RenderJSON(w io.Writer, report scorer.Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(report)
}
