package scanners

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"

	"github.com/draugr-dev/draugr/pkg/saga"
)

// The lines gitleaksBlame asks about are where Gitleaks found a credential, so the warning that git
// could not say who last changed one leaves the file and line out: at the default level it reaches a
// CI log, and on a public repository anybody signed in reads that. It says how many lines, and the
// file and line are a debug record, for somebody who asks for one on their own machine.
func TestTheBlameWarningNamesNoFileAtTheDefaultLevel(t *testing.T) {
	withLineHistories(t, saga.LineHistory{Unavailable: "git blame: exit status 128"})
	dir := keyedCheckout(t, "")

	for _, tc := range []struct {
		level        slog.Level
		namesTheFile bool
	}{{slog.LevelInfo, false}, {slog.LevelDebug, true}} {
		var logged bytes.Buffer
		previous := slog.Default()
		slog.SetDefault(slog.New(slog.NewTextHandler(&logged, &slog.HandlerOptions{Level: tc.level})))
		gitleaksBlame(context.Background(), dir, map[string][]int{"config/planted.env": {2, 9}})
		slog.SetDefault(previous)

		got := logged.String()
		if !strings.Contains(got, "level=WARN") || !strings.Contains(got, "lines=2") {
			t.Errorf("at %s: logged %q, want one warning counting the two lines", tc.level, got)
		}
		if strings.Count(got, "level=WARN") != 1 {
			t.Errorf("at %s: logged %q, want the warning once for the file, not once per line", tc.level, got)
		}
		if named := strings.Contains(got, "planted.env"); named != tc.namesTheFile {
			t.Errorf("at %s: names the file %v, want %v:\n%s", tc.level, named, tc.namesTheFile, got)
		}
	}
}
