package mcp

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/draugr-dev/draugr/internal/netpolicy"
	"github.com/draugr-dev/draugr/pkg/report"
	"github.com/draugr-dev/draugr/pkg/saga"
)

// Offline, the scan tool says which destinations it delivered to and which it held, rather than
// naming every publisher as if the report had reached it.
func TestDeliverNamesWhatItHeldOffline(t *testing.T) {
	netpolicy.SetOffline(true)
	t.Cleanup(func() { netpolicy.SetOffline(false) })
	dir := t.TempDir()
	model := &saga.Model{Config: saga.Config{Publishers: []saga.PublisherConfig{
		{Kind: "file", Dir: dir, Reports: []saga.ReportConfig{{Format: "json"}}},
		{Kind: "github-issue", Repo: "acme/api"},
	}}}
	lines, err := deliver(context.Background(), model, report.Data{})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"file: " + dir, "not delivered: offline (github-issue: acme/api); scan online to deliver it"}
	if !slices.Equal(lines, want) {
		t.Errorf("lines = %q, want %q", lines, want)
	}
	if _, err := os.Stat(filepath.Join(dir, "report.json")); err != nil {
		t.Errorf("the file publisher did not write: %v", err)
	}
}
