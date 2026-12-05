package cli

import (
	"path/filepath"
	"testing"

	"github.com/draugr-dev/draugr/pkg/saga"
)

// The explain row reads the file a file publisher writes the full SARIF to, so the path has to be
// the one it writes: its dir, under the filename the descriptor gave or the default, and never a
// copy narrowed by minPriority, which leaves rules out.
func TestPublishedSARIFIsTheFileAFilePublisherWrites(t *testing.T) {
	sarif := saga.ReportConfig{Format: "sarif"}
	for _, tc := range []struct {
		name       string
		publishing bool
		pubs       []saga.PublisherConfig
		want       string
	}{
		{"a file publisher writing sarif", true,
			[]saga.PublisherConfig{{Kind: "file", Dir: "elsewhere/out", Reports: []saga.ReportConfig{{Format: "json"}, sarif}}},
			filepath.Join("elsewhere", "out", "results.sarif")},
		{"under the name it was given", true,
			[]saga.PublisherConfig{{Kind: "file", Dir: "out", Reports: []saga.ReportConfig{{Format: "sarif", Filename: "app.sarif"}}}},
			filepath.Join("out", "app.sarif")},
		{"the first full copy, past a narrowed one", true,
			[]saga.PublisherConfig{
				{Kind: "github"},
				{Kind: "file", Dir: "top", Reports: []saga.ReportConfig{{Format: "sarif", MinPriority: "P1"}}},
				{Kind: "file", Dir: "all", Reports: []saga.ReportConfig{sarif}},
			},
			filepath.Join("all", "results.sarif")},
		{"a file publisher writing no sarif", true,
			[]saga.PublisherConfig{{Kind: "file", Dir: "out", Reports: []saga.ReportConfig{{Format: "markdown"}}}}, ""},
		{"a file publisher with no dir", true,
			[]saga.PublisherConfig{{Kind: "file", Reports: []saga.ReportConfig{sarif}}}, ""},
		{"a run that publishes nothing", false,
			[]saga.PublisherConfig{{Kind: "file", Dir: "out", Reports: []saga.ReportConfig{sarif}}}, ""},
	} {
		if got := publishedSARIF(tc.publishing, tc.pubs); got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}
}
