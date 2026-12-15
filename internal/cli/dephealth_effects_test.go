package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/draugr-dev/draugr/internal/enrich"
	"github.com/draugr-dev/draugr/internal/netpolicy"
	"github.com/draugr-dev/draugr/pkg/engine"
)

// depsDevRun scans a descriptor that enables dependency health, against a stand-in for deps.dev, and
// returns report.json's effects and consulted blocks and how many requests the stand-in received.
func depsDevRun(t *testing.T) (effects struct {
	Used []struct{ Kind, Detail string } `json:"used"`
}, consulted []map[string]any, requests int32) {
	t.Helper()
	cacheHome(t)
	var asked atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		asked.Add(1)
		_, _ = io.WriteString(w, deprecatedJQuery)
	}))
	t.Cleanup(srv.Close)
	orig := enrich.DepsDevEndpoint
	enrich.DepsDevEndpoint = srv.URL
	t.Cleanup(func() { enrich.DepsDevEndpoint = orig })

	reg := engine.NewRegistry()
	reg.RegisterController(fakeController{})
	reg.RegisterScanner(pkgScanner{})
	path := writeSaga(t, strings.Replace(sagaWithKEV, "  exploitability:\n    kev: cache\n",
		"  dependencyHealth:\n    enabled: true\n", 1))
	var buf bytes.Buffer
	// The verdict is not what these tests are about, so a failing one is accepted.
	if err := runScan(context.Background(), path,
		scanOptions{failOn: "error", minPriority: "P4", format: "json", epssThreshold: 0.5, setFlags: map[string]bool{}},
		reg, &buf); err != nil && !strings.Contains(err.Error(), "gate") && !strings.Contains(err.Error(), "policy verdict: fail") {
		t.Fatal(err)
	}
	var doc struct {
		Effects struct {
			Used []struct{ Kind, Detail string } `json:"used"`
		} `json:"effects"`
		Consulted []map[string]any `json:"consulted"`
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatalf("%v\n%s", err, buf.String())
	}
	return doc.Effects, doc.Consulted, asked.Load()
}

// report.json lists what the lookup sent to deps.dev among the run's effects, as it lists what a
// scanner sends to a third party.
func TestTheReportListsWhatDependencyHealthSendsToDepsDev(t *testing.T) {
	effects, _, requests := depsDevRun(t)
	if requests == 0 {
		t.Fatal("the lookup never reached the stand-in, so this test checks nothing")
	}
	for _, e := range effects.Used {
		if e.Kind == "disclosure" && strings.Contains(e.Detail, "deps.dev") {
			return
		}
	}
	t.Errorf("effects.used = %+v, want a disclosure to deps.dev", effects.Used)
}

// A run told to make no network calls sends deps.dev nothing, lists no disclosure, and records the
// lookup as not asked.
func TestAnOfflineScanSendsDepsDevNothing(t *testing.T) {
	netpolicy.SetOffline(true)
	t.Cleanup(func() { netpolicy.SetOffline(false) })
	effects, consulted, requests := depsDevRun(t)
	if requests != 0 {
		t.Errorf("deps.dev received %d requests from an offline scan", requests)
	}
	for _, e := range effects.Used {
		if strings.Contains(e.Detail, "deps.dev") {
			t.Errorf("an offline scan lists %+v, which it did not send", e)
		}
	}
	for _, c := range consulted {
		if c["signal"] == "dependency-health" {
			if c["offline"] != true {
				t.Errorf("consulted %v, want it marked offline", c)
			}
			return
		}
	}
	t.Errorf("consulted = %v, want dependency-health recorded as not asked", consulted)
}
