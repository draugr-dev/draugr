package sarif

import (
	"bytes"
	"cmp"
	"encoding/json"
	"slices"
	"strings"
)

// SortResults puts a report's results in an order of their own: by file, then line, then rule.
//
// A scanner that reads files in parallel reports them as it finishes them, so two scans of one commit
// would otherwise give two files that differ with nothing in them changed.
func (r *Report) SortResults() {
	r.Results = slices.Clone(r.Results) // the scanner may still hold the slice it returned
	slices.SortStableFunc(r.Results, func(a, b Result) int {
		if c := cmp.Or(
			strings.Compare(a.Location.URI, b.Location.URI),
			cmp.Compare(a.Location.StartLine, b.Location.StartLine),
			strings.Compare(a.RuleID, b.RuleID),
			strings.Compare(a.Message, b.Message),
			strings.Compare(a.Detail, b.Detail),
		); c != 0 {
			return c
		}
		// One secret in two commits is the same file, line and rule twice. What else tells two apart
		// is settled by the whole of each, which few pairs reach.
		x, errX := json.Marshal(a)
		y, errY := json.Marshal(b)
		if errX != nil || errY != nil {
			return 0
		}
		return bytes.Compare(x, y)
	})
}
