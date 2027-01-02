package cli

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/draugr-dev/draugr/pkg/engine"
	"github.com/draugr-dev/draugr/pkg/norn"
	"github.com/draugr-dev/draugr/pkg/report"
	"github.com/draugr-dev/draugr/pkg/saga"
	"github.com/draugr-dev/draugr/pkg/sbom"
)

// A pipeline template asks for every report its platform reads. One with nothing to put in it must
// cost neither the run's other reports nor its exit code.
func TestAReportWithNothingInItLeavesTheOthersWritten(t *testing.T) {
	cases := map[string]engine.Result{
		"no SBOM": {},
		"an SBOM with no packages": {SBOMs: []sbom.Document{{Project: true, Format: saga.SBOMCycloneDXJSON,
			Bytes: []byte(`{"specVersion":"1.6","components":[{"type":"file","name":"go.mod"}]}`)}}},
		"an SBOM that could not be made": {SBOMFailures: []engine.SBOMFailure{{Reason: "syft is not installed"}}},
	}
	for name, run := range cases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			sbomFile := filepath.Join(dir, report.Filename("gitlab-cyclonedx"))
			// Left by an earlier run, and no description of this one.
			if err := os.WriteFile(sbomFile, []byte(`{}`), 0o600); err != nil {
				t.Fatal(err)
			}
			data := report.Data{Run: run}
			// The empty one first, so a writer that stops at it writes nothing after it.
			formats := []string{"gitlab-cyclonedx", "sarif"}

			written, unwritten := writable(formats, data)
			if !slices.Equal(written, []string{"sarif"}) || len(unwritten) != 1 {
				t.Errorf("written = %v, unwritten = %v", written, unwritten)
			}
			if err := writeArtifacts(dir, formats, data, saga.Release{}, run, norn.Result{Verdict: norn.Pass}, "", ""); err != nil {
				t.Fatalf("the run failed on a report with nothing in it: %v", err)
			}
			if _, err := os.Stat(filepath.Join(dir, "results.sarif")); err != nil {
				t.Errorf("the other report was not written: %v", err)
			}
			if _, err := os.Stat(sbomFile); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("an earlier run's SBOM is still there to be collected: %v", err)
			}
		})
	}
}

// An SBOM Draugr cannot read is a fault, and is reported as one.
func TestAnUnreadableSBOMStillFailsTheReport(t *testing.T) {
	run := engine.Result{SBOMs: []sbom.Document{{Project: true, Format: saga.SBOMCycloneDXJSON, Bytes: []byte(`{`)}}}
	data := report.Data{Run: run}
	if _, unwritten := writable([]string{"gitlab-cyclonedx"}, data); len(unwritten) != 0 {
		t.Errorf("a broken SBOM was passed off as an empty one: %v", unwritten)
	}
	err := writeArtifacts(t.TempDir(), []string{"gitlab-cyclonedx"}, data, saga.Release{}, run, norn.Result{}, "", "")
	if err == nil {
		t.Error("a broken SBOM was not reported")
	}
}
