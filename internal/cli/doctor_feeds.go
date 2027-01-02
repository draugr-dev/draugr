package cli

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/draugr-dev/draugr/internal/english"
	"github.com/draugr-dev/draugr/internal/exploitdata"
	"github.com/draugr-dev/draugr/internal/feeds"
	"github.com/draugr-dev/draugr/internal/needs"
	"github.com/draugr-dev/draugr/internal/netpolicy"
	"github.com/draugr-dev/draugr/pkg/engine"
	"github.com/draugr-dev/draugr/pkg/plugin"
	"github.com/draugr-dev/draugr/pkg/saga"
	"github.com/draugr-dev/draugr/pkg/tui"
)

// doctorFeeds is each feed a scan of model would read from the cache, and none without a
// descriptor, which is what asks for one.
func doctorFeeds(reg *engine.Registry, model *saga.Model, now time.Time) ([]exploitdata.FeedState, error) {
	if model == nil {
		return nil, nil
	}
	govulncheck := reg != nil && slices.ContainsFunc(needs.Scanners(reg, model), func(i plugin.ScannerInfo) bool {
		return i.Binary == "govulncheck"
	})
	return exploitdata.States(
		exploitdata.FromDescriptor(model.Config.Exploitability, exploitdata.DefaultThreshold), govulncheck, now)
}

// feedLine is one feed in the Data block, in the words the scanners' data there is given in.
func feedLine(col tui.Painter, f exploitdata.FeedState) string {
	line := string(f.Name) + " feed"
	if !f.Fetched.IsZero() {
		line += " downloaded " + f.Fetched.UTC().Format(time.DateOnly)
	}
	if f.Problem != "" {
		return line + " " + col.Paint(tui.StyleFail, "✗ "+f.Problem)
	}
	if f.Note != "" {
		line += ", " + f.Note
	}
	return line
}

// feedAdvice names the feeds a scan would fail without and the command that fetches them, or "" when
// it has each one it needs.
func feedAdvice(states []exploitdata.FeedState) string {
	var names []string
	for _, f := range states {
		if f.Problem != "" {
			names = append(names, string(f.Name))
		}
	}
	if len(names) == 0 {
		return ""
	}
	advice := fmt.Sprintf("the scan would fail for lack of %s: run `draugr feeds update %s`",
		english.And(names), strings.Join(names, " "))
	if netpolicy.Offline() {
		advice += " on a machine with a network, then copy its feeds directory to this one"
		// Named as it is here, because DRAUGR_HOME moves it and the other machine may not set it.
		if dir, err := feeds.Dir(); err == nil {
			advice += ", at " + dir
		}
	}
	return advice
}

// feedReport is a feed as `draugr doctor --json` writes it.
type feedReport struct {
	Name       feeds.Name `json:"name"`
	Downloaded *time.Time `json:"downloaded,omitempty"`
	// Note is what the scan does about a missing or old copy, and Problem why it would fail for want
	// of another one. At most one is present.
	Note    string `json:"note,omitempty"`
	Problem string `json:"problem,omitempty"`
}

func feedReports(states []exploitdata.FeedState) []feedReport {
	var out []feedReport
	for _, f := range states {
		r := feedReport{Name: f.Name, Note: f.Note, Problem: f.Problem}
		if !f.Fetched.IsZero() {
			at := f.Fetched.UTC()
			r.Downloaded = &at
		}
		out = append(out, r)
	}
	return out
}
