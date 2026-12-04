package cli

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/draugr-dev/draugr/pkg/saga"
	"github.com/draugr-dev/draugr/pkg/sarif"
)

// sagaGatedPerControl is sagaWithImage with a gate block, so a test can set per-control thresholds
// in either vocabulary.
func sagaGatedPerControl(gate string) string {
	return strings.Replace(sagaWithImage, "components:", "  gate:\n"+gate+"components:", 1)
}

// TestAGateFlagInTheOtherVocabularyFromPerControlThresholdsIsRefused: a per-control threshold
// keeps applying under a flag, so the two have to ask one question. A band flag over a severity
// for one control left every other control with no threshold, and a severity flag over a band for
// one control never read the band; both passed runs the descriptor and the flag would each have
// failed. Refused before the scan, naming both settings and both ways out.
func TestAGateFlagInTheOtherVocabularyFromPerControlThresholdsIsRefused(t *testing.T) {
	cases := []struct {
		name, gate string
		opts       scanOptions
		want       []string
	}{
		{
			name: "a band flag over a per-control severity",
			gate: "    failOn: high\n    controls:\n      images: critical\n",
			opts: scanOptions{failOn: "P2"},
			want: []string{"--fail-on P2 is a priority band", "a severity for images (critical)",
				"Pass --fail-on as a severity (critical, high, medium, low)",
				"write config.gate.controls as priority bands (P1, P2, P3, P4)"},
		},
		{
			name: "a severity flag over a per-control band",
			gate: "    controls:\n      images: P4\n",
			opts: scanOptions{failOn: "critical"},
			want: []string{"--fail-on critical is a severity", "a priority band for images (P4)",
				"Pass --fail-on as a priority band (P1, P2, P3, P4)",
				"write config.gate.controls as severities (critical, high, medium, low)"},
		},
		{
			// The deprecated spelling takes only a band, so the way out names the flag that takes
			// a severity.
			name: "the older band flag over a per-control severity",
			gate: "    failOn: high\n    controls:\n      images: critical\n",
			opts: scanOptions{failOnPriority: "P2"},
			want: []string{"--fail-on-priority P2 is a priority band", "Pass --fail-on as a severity"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			// An error-level finding fails any gate here, so a run that went ahead would fail for
			// its findings; the message is what tells a refusal from a verdict.
			err := runScan(context.Background(), writeSaga(t, sagaGatedPerControl(tc.gate)), tc.opts,
				fakeRegistry(sarif.LevelError), &out)
			if err == nil {
				t.Fatal("the run went ahead")
			}
			for _, want := range tc.want {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("the refusal does not say %q:\n%v", want, err)
				}
			}
			if strings.Contains(out.String(), "DRAUGR") {
				t.Errorf("refused after scanning rather than before:\n%s", out.String())
			}
		})
	}
}

// TestAGateFlagInTheSameVocabularyAsPerControlThresholdsStillRuns: only the mix is refused. A flag
// that asks the per-control thresholds' question replaces failOn as before, and the per-control
// threshold still decides its own control.
func TestAGateFlagInTheSameVocabularyAsPerControlThresholdsStillRuns(t *testing.T) {
	path := writeSaga(t, sagaGatedPerControl("    failOn: high\n    controls:\n      images: critical\n"))
	// A warning is medium: under images' own critical it passes, whatever the flag says.
	if err := runScan(context.Background(), path, scanOptions{failOn: "low"},
		fakeRegistry(sarif.LevelWarning), &bytes.Buffer{}); err != nil {
		t.Errorf("--fail-on low over images: critical: %v, want the per-control threshold to decide", err)
	}
	bands := writeSaga(t, sagaGatedPerControl("    controls:\n      images: P4\n"))
	// A note ranks P3 or lower on an unclassified component; images' own P4 fails it under any band.
	if err := runScan(context.Background(), bands, scanOptions{failOn: "P1"},
		fakeRegistry(sarif.LevelNote), &bytes.Buffer{}); err == nil {
		t.Error("--fail-on P1 over images: P4 passed, want the per-control band to decide")
	}
}

func TestFlagAgreesWithControls(t *testing.T) {
	two := &saga.GateConfig{FailOn: "high", Controls: map[string]string{"sca": "critical", "licenses": "high"}}
	err := flagAgreesWithControls("P2", "P2", saga.GatePriority, two)
	if err == nil || !strings.Contains(err.Error(), "severities for licenses (high) and sca (critical)") {
		t.Errorf("two controls: %v, want both named, in order, with the plural", err)
	}
	for _, tc := range []struct {
		name string
		kind saga.GateKind
		gate *saga.GateConfig
	}{
		{"no flag", saga.GateNone, two},
		{"no gate block", saga.GatePriority, nil},
		{"no per-control thresholds", saga.GatePriority, &saga.GateConfig{FailOn: "high"}},
		{"the same vocabulary", saga.GateSeverity, two},
	} {
		if err := flagAgreesWithControls("x", "x", tc.kind, tc.gate); err != nil {
			t.Errorf("%s: %v, want nothing to refuse", tc.name, err)
		}
	}
}
