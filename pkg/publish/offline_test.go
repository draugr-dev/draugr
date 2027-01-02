package publish

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/draugr-dev/draugr/internal/netpolicy"
	"github.com/draugr-dev/draugr/pkg/report"
	"github.com/draugr-dev/draugr/pkg/saga"
)

// Offline, the report is written where the descriptor names a directory on this machine, and sent
// nowhere else: each destination off the machine is named in a warning instead, and the run does
// not fail for it.
func TestOfflineDeliversOnlyToThisMachine(t *testing.T) {
	netpolicy.SetOffline(true)
	t.Cleanup(func() { netpolicy.SetOffline(false) })
	var logs bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })
	asked := 0
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { asked++ }))
	defer srv.Close()

	dir := t.TempDir()
	publishers := []saga.PublisherConfig{
		{Kind: "file", Dir: dir, Reports: []saga.ReportConfig{{Format: "json"}}},
		{Kind: "draugr-api", URL: srv.URL},
		{Kind: "github-issue", Repo: "acme/api"},
		{Kind: "github-pr-comment"},
	}
	if err := Run(context.Background(), publishers, sampleData()); err != nil {
		t.Fatalf("offline delivery failed the run: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "report.json")); err != nil {
		t.Errorf("the file publisher did not write: %v", err)
	}
	if asked != 0 {
		t.Errorf("the server was asked %d times offline", asked)
	}
	for _, where := range []string{"to=\"draugr-api: " + srv.URL + "\"", "to=\"github-issue: acme/api\"", "to=github-pr-comment"} {
		if !strings.Contains(logs.String(), where) {
			t.Errorf("no warning names %s:\n%s", where, logs.String())
		}
	}
	if !strings.Contains(logs.String(), "not delivered: offline") || !strings.Contains(logs.String(), netpolicy.Because()) {
		t.Errorf("the warning does not say why:\n%s", logs.String())
	}
}

func TestHeldOffline(t *testing.T) {
	publishers := []saga.PublisherConfig{
		{Kind: "file", Dir: "out"},
		{Kind: "azure-work-item", Org: "acme", Project: "api"},
	}
	if kept, held := HeldOffline(publishers); len(kept) != 2 || held != nil {
		t.Errorf("online: kept %v, held %v; want every publisher", kept, held)
	}
	netpolicy.SetOffline(true)
	t.Cleanup(func() { netpolicy.SetOffline(false) })
	kept, held := HeldOffline(publishers)
	if len(kept) != 1 || kept[0].Kind != "file" || !slices.Equal(held, []string{"azure-work-item: acme/api"}) {
		t.Errorf("offline: kept %v, held %v", kept, held)
	}
}

// What a command delivers by itself is held offline as a descriptor's publisher is, and where there is
// nothing to deliver to, that is said on a laptop as well as in CI.
func TestDeliverHoldsOfflineAndSaysWhatItSkipped(t *testing.T) {
	asked := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		asked++
		_, _ = w.Write([]byte("[]"))
	}))
	defer srv.Close()
	t.Setenv("CI", "")
	t.Setenv("GITHUB_TOKEN", "x")
	t.Setenv("GITHUB_API_URL", srv.URL)
	t.Setenv("GITHUB_REPOSITORY", "acme/api")
	t.Setenv("GITHUB_REF", "refs/pull/4/merge")
	deliver := func() string {
		var logs bytes.Buffer
		prev := slog.Default()
		slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
		defer slog.SetDefault(prev)
		if err := Deliver(context.Background(), saga.PublisherConfig{Kind: "github-pr-comment"},
			[]report.Artifact{{Format: "markdown", Bytes: []byte("x")}}); err != nil {
			t.Fatal(err)
		}
		return logs.String()
	}

	t.Setenv("GITHUB_ACTIONS", "true")
	netpolicy.SetOffline(true)
	t.Cleanup(func() { netpolicy.SetOffline(false) })
	if got := deliver(); asked != 0 || !strings.Contains(got, "not delivered: offline") || !strings.Contains(got, "to=github-pr-comment") {
		t.Errorf("offline: asked %d times, logged:\n%s", asked, got)
	}
	netpolicy.SetOffline(false)
	if got := deliver(); asked == 0 || strings.Contains(got, "not delivered") {
		t.Errorf("online: asked %d times, logged:\n%s", asked, got)
	}
	t.Setenv("GITHUB_ACTIONS", "")
	t.Setenv("GITHUB_REF", "")
	if got := deliver(); !strings.Contains(got, "not delivered") || !strings.Contains(got, reasonNotGitHubActions) {
		t.Errorf("outside CI, logged:\n%s", got)
	}
	if err := Deliver(context.Background(), saga.PublisherConfig{Kind: "pigeon"}, nil); err == nil {
		t.Error("an unknown kind was delivered")
	}
}
