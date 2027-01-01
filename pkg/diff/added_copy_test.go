package diff

import (
	"testing"

	"github.com/draugr-dev/draugr/pkg/sarif"
)

// A flaw is counted once, under its strongest copy, so adding a copy that ranks higher moves the
// count to it. Read as the base's finding reranked, a P1 the change added would pass a gate at P1.
// What is new is a copy in a file where the base did not have the flaw, above every band the base
// counted it at; a second scanner's copy in the same file is the flaw the base had.
func TestACopyAddedAtAHigherBandIsNew(t *testing.T) {
	type copied struct {
		tool, rule, file, band, pkg string
		level                       sarif.Level
		excluded                    bool
	}
	const cve = "CVE-2026-0001"
	trivy := func(file, band string) copied { return copied{tool: "trivy", rule: cve, file: file, band: band} }
	grype := func(file, band string) copied { return copied{tool: "grype", rule: cve + "-a", file: file, band: band} }
	excluded := func(c copied) copied { c.excluded = true; return c }
	warning := func(c copied) copied { c.level = sarif.LevelWarning; return c }
	// scan is a report of one flaw, its first copy the counted one.
	scan := func(copies ...copied) sarif.Report {
		var out sarif.Report
		for i, c := range copies {
			level, name := c.level, c.pkg
			if level == "" {
				level = sarif.LevelError
			}
			if name == "" {
				name = "a"
			}
			r := sarif.Result{Tool: c.tool, RuleID: c.rule, Level: level, Message: name + " 1.0.0", Component: "web", Repository: "shop",
				Priority: c.band, Location: sarif.Location{URI: c.file}, Package: &sarif.Package{Name: name, Version: "1.0.0"}}
			if c.excluded {
				r.Suppression = &sarif.Suppression{Kind: "external", Origin: sarif.OriginSaga, Justification: "x"}
			}
			if len(copies) > 1 && i == 0 {
				r.Correlation = &sarif.Correlation{}
				for _, o := range copies[1:] {
					r.Correlation.AlsoFoundBy = append(r.Correlation.AlsoFoundBy, sarif.Observation{Tool: o.tool, RuleID: o.rule})
				}
			} else if i > 0 {
				r.Correlation = &sarif.Correlation{CountedUnder: copies[0].tool}
			}
			out.Results = append(out.Results, r)
		}
		return out
	}
	const app, tools, docs = "package-lock.json", "tools/package-lock.json", "docs/package-lock.json"
	for name, tc := range map[string]struct {
		base, head sarif.Report
		new        int
	}{
		"a higher band in a new file":       {scan(trivy(tools, "P3")), scan(trivy(app, "P1"), trivy(tools, "P3")), 1},
		"the same band in a new file":       {scan(trivy(tools, "P1")), scan(trivy(app, "P1"), trivy(tools, "P1")), 0},
		"a second scanner in the same file": {scan(trivy(app, "P3")), scan(grype(app, "P1"), trivy(app, "P3")), 0},
		"a second scanner in a new file":    {scan(trivy(tools, "P3")), scan(grype(app, "P1"), trivy(tools, "P3")), 1},
		"a file renamed beside a weaker copy": {scan(trivy(app, "P1"), trivy(tools, "P3")),
			scan(trivy("web/"+app, "P1"), trivy(tools, "P3")), 0},
		"a base with a stronger copy than the one paired": {scan(trivy(docs, "P1"), trivy(tools, "P3")),
			scan(trivy(app, "P1"), trivy(tools, "P3"), trivy(docs, "P1")), 0},
		"a higher severity in the same band":        {scan(warning(trivy(tools, "P1"))), scan(trivy(app, "P1"), warning(trivy(tools, "P1"))), 1},
		"an exclusion deleted and a copy added":     {scan(excluded(trivy(tools, "P1"))), scan(trivy(app, "P1"), trivy(tools, "P1")), 1},
		"an exclusion deleted and a second scanner": {scan(excluded(trivy(app, "P1"))), scan(grype(app, "P1"), trivy(app, "P1")), 0},
		"excluded on both sides":                    {scan(excluded(trivy(tools, "P3"))), scan(excluded(trivy(app, "P1")), excluded(trivy(tools, "P3"))), 0},
	} {
		t.Run(name, func(t *testing.T) {
			r := Compare(tc.base, tc.head)
			if got := r.GateNew(sarif.SeverityHigh, "P1"); len(got) != tc.new {
				t.Errorf("the gate reads %d new findings, want %d", len(got), tc.new)
			}
			c := r.Counted()
			if tc.new == 1 && (len(c.New) != 1 || c.New[0].Location.URI != app || len(c.Reranked)+len(c.Unchanged)+len(c.Unaccepted) != 0) {
				t.Errorf("new %d, reranked %d, unchanged %d, unaccepted %d; want the added copy new and nothing else",
					len(c.New), len(c.Reranked), len(c.Unchanged), len(c.Unaccepted))
			}
			if len(c.Fixed) != 0 {
				t.Errorf("%d read as fixed with the flaw still there", len(c.Fixed))
			}
		})
	}

	// One advisory can cover two packages, and the other package's finding in the same file is
	// another flaw.
	other := trivy(app, "P1")
	other.pkg = "b"
	base := scan(trivy(tools, "P3"))
	base.Results = append(base.Results, scan(other).Results...)
	head := scan(trivy(app, "P1"), trivy(tools, "P3"))
	head.Results = append(head.Results, scan(other).Results...)
	if got := Compare(base, head).GateNew("", "P1"); len(got) != 1 {
		t.Errorf("another package's finding in the file hid the one added: %d new", len(got))
	}
}
