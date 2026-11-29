package report

import (
	"bytes"
	"strings"
	"testing"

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
