package cli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/draugr-dev/draugr/pkg/saga"
	"github.com/draugr-dev/draugr/pkg/sarif"
)

// reportWithRepository writes a Draugr SARIF report holding results, whose repository scanner read
// url at a commit and recorded fields beside it, such as uncommitted or workingTree.
func reportWithRepository(t *testing.T, name, url string, results []sarif.Result, fields ...sarif.Field) string {
	t.Helper()
	rep := sarif.Report{Tool: "draugr", Results: results}
	if url != "" {
		rep.Provenance = []sarif.Provenance{{Tool: "trivy-fs", Fields: append([]sarif.Field{
			{Key: "repository", Value: url},
			{Key: "revision", Value: "9cf48f06d377fc7b53eb718de869f482cba5d5c2"},
		}, fields...)}}
	}
	data, err := rep.MarshalSARIF()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

var leftOutFinding = []sarif.Result{{RuleID: "CVE-1", Level: sarif.LevelError, Message: "x", Priority: "P1"}}

// A head scan that read a commit while the checkout held uncommitted files did not read the change,
// so a diff with nothing new says so on its first line and does not say every finding was already
// there. The exit code is unchanged where the descriptor does not ask for it to fail.
func TestADiffSaysTheHeadScanLeftUncommittedFilesOut(t *testing.T) {
	base := reportWithRepository(t, "base.sarif", "https://example.com/app", leftOutFinding)
	head := reportWithRepository(t, "head.sarif", "https://example.com/app", leftOutFinding,
		sarif.Field{Key: "uncommitted", Value: "2"})
	var out bytes.Buffer
	opts := diffOptions{format: "console", gate: &saga.GateConfig{FailOnNew: "P1"}, descriptorRead: true}
	if err := runDiff(context.Background(), base, head, opts, &out); err != nil {
		t.Fatalf("a caveat the descriptor does not fail on should not fail the diff: %v", err)
	}
	got := out.String()
	first, _, _ := strings.Cut(got, "\n")
	if !strings.Contains(first, "pass") || !strings.Contains(first, "2 uncommitted files not compared") {
		t.Errorf("the first line should say the head left files out: %q", first)
	}
	if !strings.Contains(got, "Uncommitted changes were not compared: the head scan read commit 9cf48f06 of https://example.com/app and left out 2 uncommitted files.\nTo compare them, run draugr scan --working-tree, then draugr diff again.") {
		t.Errorf("no sentence naming the repository and the commit:\n%s", got)
	}
	if strings.Contains(got, "Every finding was already there") {
		t.Errorf("a diff of a head that left the change out vouches for it:\n%s", got)
	}
	if !strings.Contains(got, "Nothing new was reported, but the uncommitted changes were not compared.") {
		t.Errorf("the closing line should say the scan did not read them:\n%s", got)
	}
}

// Where the head's descriptor lists uncommitted-files in config.gate.failOnCaveats, the files a head
// scan left out fail the diff as they fail the scan, alone or beside a new finding.
func TestUncommittedFilesFailTheDiffWhereTheDescriptorSaysSo(t *testing.T) {
	gate := &saga.GateConfig{FailOnNew: "P1", FailOnCaveats: []saga.CaveatKind{saga.CaveatUncommittedFiles}}
	base := reportWithRepository(t, "base.sarif", "https://example.com/app", leftOutFinding)
	head := reportWithRepository(t, "head.sarif", "https://example.com/app", leftOutFinding,
		sarif.Field{Key: "uncommitted", Value: "1"})
	var out bytes.Buffer
	err := runDiff(context.Background(), base, head, diffOptions{format: "console", gate: gate, descriptorRead: true}, &out)
	if err == nil {
		t.Fatalf("the descriptor fails on uncommitted files and the diff passed:\n%s", out.String())
	}
	want := "differential gate: the head scan left out 1 uncommitted file (config.gate.failOnCaveats lists uncommitted-files); run draugr scan --working-tree, then draugr diff again"
	if err.Error() != want {
		t.Errorf("exit message:\n got %q\nwant %q", err, want)
	}
	if first, _, _ := strings.Cut(out.String(), "\n"); !strings.Contains(first, "FAIL") {
		t.Errorf("the verdict should read FAIL: %q", first)
	}

	newFinding := append([]sarif.Result{{RuleID: "CVE-2", Level: sarif.LevelError, Message: "y", Priority: "P1"}}, leftOutFinding...)
	head = reportWithRepository(t, "head2.sarif", "https://example.com/app", newFinding,
		sarif.Field{Key: "uncommitted", Value: "1"})
	err = runDiff(context.Background(), base, head, diffOptions{format: "console", gate: gate, descriptorRead: true}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "1 new finding at or above the threshold, and the head scan left out 1 uncommitted file (") {
		t.Errorf("both reasons should be named: %v", err)
	}
}

// A head scanned with --working-tree read the uncommitted files, and a clean checkout has none, so
// neither is said to have left anything out.
func TestAHeadThatReadItsChangesLeavesNothingOut(t *testing.T) {
	gate := &saga.GateConfig{FailOnNew: "P1", FailOnCaveats: []saga.CaveatKind{saga.CaveatUncommittedFiles}}
	base := reportWithRepository(t, "base.sarif", "https://example.com/app", leftOutFinding)
	heads := map[string]string{
		"working tree": reportWithRepository(t, "wt.sarif", "https://example.com/app", leftOutFinding,
			sarif.Field{Key: "uncommitted", Value: "3"}, sarif.Field{Key: "workingTree", Value: "true"}),
		"clean": reportWithRepository(t, "clean.sarif", "https://example.com/app", leftOutFinding),
	}
	for name, head := range heads {
		var out bytes.Buffer
		if err := runDiff(context.Background(), base, head, diffOptions{format: "console", gate: gate, descriptorRead: true}, &out); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if strings.Contains(out.String(), "uncommitted") {
			t.Errorf("%s: nothing was left out:\n%s", name, out.String())
		}
	}
}
