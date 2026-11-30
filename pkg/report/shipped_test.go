package report

import (
	"bytes"
	"slices"
	"strings"
	"testing"

	"github.com/draugr-dev/draugr/pkg/engine"
	"github.com/draugr-dev/draugr/pkg/norn"
	"github.com/draugr-dev/draugr/pkg/plugin"
	"github.com/draugr-dev/draugr/pkg/sarif"
)

func TestShippedEvidenceNamesWhatEachBinaryHas(t *testing.T) {
	lowered := func(bins ...sarif.ShippedBinary) *sarif.Shipped {
		return &sarif.Shipped{State: sarif.ShippedAbsent, RankedAs: sarif.SeverityMedium, Binaries: bins}
	}
	for _, tc := range []struct {
		shipped *sarif.Shipped
		want    string
	}{
		{lowered(sarif.ShippedBinary{Image: "docker:dind@sha256:fbbc96e0af32", Path: "usr/local/bin/dockerd", Version: "v1.46.0"},
			sarif.ShippedBinary{Image: "docker:dind@sha256:fbbc96e0af32", Path: "usr/local/bin/docker-proxy"}),
			"dockerd in docker:dind installs v1.46.0, docker-proxy in docker:dind does not install it"},
		{lowered(sarif.ShippedBinary{Image: "sha256:fbbc96e0af32cdc190aff92b", Path: "app"}), "app in sha256:fbbc96e0af32 does not install it"},
		{lowered(sarif.ShippedBinary{Path: "a"}, sarif.ShippedBinary{Path: "b"}, sarif.ShippedBinary{Path: "c"}),
			"in none of the 3 binaries built from it"},
		// Nothing to explain where the band did not move.
		{&sarif.Shipped{State: sarif.ShippedAbsent}, ""},
		{&sarif.Shipped{State: sarif.ShippedInstalled}, ""},
		{&sarif.Shipped{State: sarif.ShippedUnknown, Unread: []string{"worker:1"}}, ""},
		{nil, ""},
	} {
		if got := shippedEvidence(tc.shipped); got != tc.want {
			t.Errorf("evidence = %q, want %q", got, tc.want)
		}
	}
}

func TestTheConsoleSaysWhichImageALoweredFindingIsMissingFrom(t *testing.T) {
	var out bytes.Buffer
	if err := (consoleReporter{}).Render(&out, marksData()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "app in app:1 installs v0.9.0") {
		t.Errorf("no evidence under the lowered row:\n%s", out.String())
	}
}

// Every finding the mark lowers is reachable, since a finding is never lowered twice, so it has a
// call path. At a usual terminal width the reason for the mark still shows, ahead of a path long
// enough to run past the edge.
func TestALoweredFindingSaysWhyAheadOfItsCallPath(t *testing.T) {
	d := marksData()
	sca := d.Run.Controls["sca"]
	var frames []sarif.CallFrame
	for _, fn := range []string{"cmd.Execute", "yqlib.shellVariablesEncoder.Encode",
		"yqlib.shellVariablesEncoder.doEncode", "yqlib.shellVariablesEncoder.encodeValue", "text.Transform"} {
		frames = append(frames, sarif.CallFrame{Function: fn})
	}
	for i, r := range sca.Report.Results {
		if r.RuleID == "CVE-2099-0005" {
			sca.Report.Results[i].Reachability = &sarif.Reachability{State: sarif.ReachabilityReachable,
				Analyzer: "govulncheck", Paths: []sarif.CallPath{{Frames: frames}}}
		}
	}
	d.Run.Controls["sca"] = sca
	out := renderNarrow(t, d, 120)
	lines := strings.Split(out, "\n")
	for i, line := range lines {
		if !strings.Contains(line, "CVE-2099-0005") {
			continue
		}
		under := strings.Join(lines[i+1:min(i+6, len(lines))], "\n")
		if !strings.Contains(under, "app in app:1 installs v0.9.0") {
			t.Errorf("the reason for the mark is not under the row at 120 columns:\n%s\n%s", line, under)
		}
		return
	}
	t.Fatalf("no row for CVE-2099-0005:\n%s", out)
}

// The HTML row of a lowered finding says what the console's line says: which binary installs which
// version. A finding that stayed where it is has nothing to explain.
func TestTheHTMLSaysWhyAFindingWasLoweredAsNotShipped(t *testing.T) {
	var b bytes.Buffer
	if err := (htmlReporter{}).Render(&b, marksData()); err != nil {
		t.Fatal(err)
	}
	page := b.String()
	if n := strings.Count(page, "app in app:1 installs v0.9.0"); n != 1 {
		t.Errorf("the lowered finding's evidence appears %d times, want once", n)
	}
	if strings.Contains(page, "worker in worker:1") {
		t.Error("a finding a binary installs carries evidence for a lowering it did not get")
	}
}

// SIGNALS counts the findings the mark lowered, and lists no row where it lowered none.
func TestSignalsCountWhatNotShippedLowered(t *testing.T) {
	rows, _ := signals(marksData(), summarize(marksData()))
	var did []string
	for _, r := range rows {
		if r.Name == "not shipped" {
			did = append(did, r.Did)
		}
	}
	if !slices.Equal(did, []string{"1 finding lowered"}) {
		t.Errorf("not shipped rows = %q, want one saying 1 finding lowered", did)
	}
	rows, _ = signals(Data{}, summarize(Data{}))
	for _, r := range rows {
		if r.Name == "not shipped" {
			t.Errorf("a run that lowered nothing lists %+v", r)
		}
	}
}

// shipsData is a run of two components whose images were read, neither declaring `ships: images`:
// findings no binary installs, and the findings around them that the declaration would not move.
func shipsData() Data {
	absent := func() *sarif.Shipped {
		return &sarif.Shipped{State: sarif.ShippedAbsent,
			Binaries: []sarif.ShippedBinary{{Image: "app:1", Path: "usr/local/bin/app", Version: "v0.9.0"}}}
	}
	finding := func(rule, component string, shipped *sarif.Shipped) sarif.Result {
		return sarif.Result{RuleID: rule, Level: sarif.LevelError, Priority: "P1", Component: component,
			Tool: "trivy", Location: sarif.Location{URI: "go.mod", StartLine: 1}, Message: rule, Shipped: shipped}
	}
	results := []sarif.Result{
		finding("CVE-2099-0001", "api", absent()),
		finding("CVE-2099-0002", "api", absent()),
		finding("CVE-2099-0003", "worker", absent()),
		// A binary installs it.
		finding("CVE-2099-0004", "api", &sarif.Shipped{State: sarif.ShippedInstalled}),
		// An image was not read, so nothing was compared.
		finding("CVE-2099-0005", "api", &sarif.Shipped{State: sarif.ShippedUnknown, Unread: []string{"api:2"}}),
	}
	// Reachability lowered it already, and a finding is lowered once.
	unreachable := finding("CVE-2099-0006", "api", absent())
	unreachable.Reachability = &sarif.Reachability{State: sarif.ReachabilityUnreachable, Analyzer: "govulncheck",
		RankedAs: sarif.SeverityMedium}
	// KEV lists it, which keeps a finding from being lowered.
	onKEV := finding("CVE-2099-0007", "worker", absent())
	onKEV.Exploited = &sarif.Match{Signal: "kev"}
	results = append(results, unreachable, onKEV)
	return Data{
		Project: "acme", View: ViewFindings, MinPriority: "P4",
		Run: engine.Result{Controls: map[string]plugin.ControlResult{
			"sca": {Control: "sca", Report: sarif.Report{Tool: "trivy", Results: results}},
		}},
		Verdict: norn.Result{Verdict: norn.Fail, Controls: []norn.ControlOutcome{{Control: "sca", Verdict: norn.Fail}}},
	}
}

// A component whose images no binary of which installs a finding's version, and which does not
// declare `ships: images`, is named once, with the count the declaration would lower and when the
// declaration is true. A finding a binary installs, one in an image nobody read, and one the
// declaration would not move are not counted.
func TestSignalsSayWhereShipsImagesWouldLowerFindings(t *testing.T) {
	d := shipsData()
	rows, _ := signals(d, summarize(d))
	var did []string
	for _, r := range rows {
		if r.Name == "not shipped" {
			did = append(did, r.Did)
		}
	}
	want := []string{
		"off for api · 2 findings no image installs · ships: images lowers them if api's images are all it ships",
		"off for worker · 1 finding no image installs · ships: images lowers them if worker's images are all it ships",
	}
	if !slices.Equal(did, want) {
		t.Errorf("not shipped rows:\n got %q\nwant %q", did, want)
	}

	var console bytes.Buffer
	if err := (consoleReporter{}).Render(&console, d); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(console.String(), "ships: images lowers them"); n != 2 {
		t.Errorf("the console names the key %d times, want once per component:\n%s", n, console.String())
	}
	var page bytes.Buffer
	if err := (htmlReporter{}).Render(&page, d); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(page.String(), "ships: images lowers them if api&#39;s images are all it ships") {
		t.Error("the HTML report does not carry the hint")
	}
	for _, key := range []string{`data-sig="ships-unset-api"`, `data-sig="ships-unset-worker"`} {
		if !strings.Contains(page.String(), key) {
			t.Errorf("no link carries %s", key)
		}
	}
}

// Once a component declares `ships: images`, the row counts what it lowered and offers nothing.
func TestARunThatLoweredOffersNoShipsHint(t *testing.T) {
	d := shipsData()
	sca := d.Run.Controls["sca"]
	for i := range sca.Report.Results {
		if sh := sca.Report.Results[i].Shipped; sh != nil {
			sh.Complete = true
			if sh.State == sarif.ShippedAbsent && sca.Report.Results[i].Reachability == nil && sca.Report.Results[i].Exploited == nil {
				sh.RankedAs = sarif.SeverityMedium
			}
		}
	}
	rows, _ := signals(d, summarize(d))
	var did []string
	for _, r := range rows {
		if r.Name == "not shipped" {
			did = append(did, r.Did)
		}
	}
	if !slices.Equal(did, []string{"3 findings lowered"}) {
		t.Errorf("not shipped rows %q, want only the count it lowered", did)
	}
}
