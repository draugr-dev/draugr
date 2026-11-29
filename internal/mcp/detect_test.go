package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/draugr-dev/draugr/internal/builtins"
	"github.com/draugr-dev/draugr/internal/controllers"
	"github.com/draugr-dev/draugr/pkg/engine"
	"github.com/draugr-dev/draugr/pkg/plugin"
	"github.com/draugr-dev/draugr/pkg/sarif"
)

// detectRepository is a Go module beside a descriptor that sets config.detect and names no control,
// the descriptor `draugr init` writes for it. The test runs from the directory, since a relative url
// resolves against where Draugr runs.
func detectRepository(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range map[string]string{
		"go.mod":           "module app\n\ngo 1.22\n",
		"main.go":          "package main\n",
		"draugr.saga.yaml": "project: app\nconfig:\n  detect: true\ncomponents:\n  - name: app\n    repositories:\n      - url: .\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Chdir(dir)
	return filepath.Join(dir, "draugr.saga.yaml")
}

// check_tools lists what a scan of a detect descriptor runs: the go.mod turns on gosec and
// govulncheck, which the descriptor never names, and which TestCheckToolsMarksWhatOnlyDetectAsksForOptional
// finds marked optional.
func TestCheckToolsRequiresWhatDetectTurnsOn(t *testing.T) {
	path := detectRepository(t)
	t.Setenv("PATH", t.TempDir())
	_, out, err := checkToolsTool(builtins.Registry(), nil)(context.Background(), nil, CheckToolsInput{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	names := toolNamesOf(out)
	for _, want := range []string{"gitleaks", "gosec", "govulncheck", "semgrep", "trivy"} {
		if !slices.Contains(names, want) {
			t.Errorf("tools = %v, want %s among them", names, want)
		}
	}
}

// goScanner is a repository scanner with the info a real one declares, which counts its runs and
// fails where err is set, so a test can tell a scanner turned off from one that ran and failed.
type goScanner struct {
	info plugin.ScannerInfo
	ran  *atomic.Int32
	err  error
}

func (s goScanner) Info() plugin.ScannerInfo { return s.info }
func (s goScanner) Scan(context.Context, plugin.Target, plugin.Config) (sarif.Report, error) {
	s.ran.Add(1)
	if s.err != nil {
		return sarif.Report{}, s.err
	}
	return sarif.Report{Tool: s.info.Name}, nil
}

// goRegistry is sast and sca with the scanners a go.mod brings in: semgrep and trivy-fs, which every
// descriptor `draugr init` writes runs, and gosec and govulncheck, which the go.mod adds and which
// fail if anything runs them here. ran counts each scanner's runs by name.
func goRegistry() (*engine.Registry, map[string]*atomic.Int32) {
	ran := map[string]*atomic.Int32{}
	repo := []plugin.TargetKind{plugin.TargetRepository}
	reg := engine.NewRegistry()
	reg.RegisterController(controllers.NewSAST())
	reg.RegisterController(controllers.NewSCA())
	for _, s := range []goScanner{
		{info: plugin.ScannerInfo{Name: "semgrep", Controls: []string{"sast"}, TargetKinds: repo}},
		{info: plugin.ScannerInfo{Name: "trivy-fs", Controls: []string{"sca"}, TargetKinds: repo}},
		{info: plugin.ScannerInfo{Name: "gosec", Binary: "gosec", Controls: []string{"sast"}, TargetKinds: repo},
			err: errors.New("gosec needs Go, and no `go` is on PATH")},
		{info: plugin.ScannerInfo{Name: "govulncheck", Binary: "govulncheck", Reachability: true,
			Controls: []string{"sca"}, TargetKinds: repo},
			err: errors.New("govulncheck needs Go, and no `go` is on PATH")},
	} {
		s.ran = &atomic.Int32{}
		ran[s.info.Name] = s.ran
		reg.RegisterScanner(s)
	}
	return reg, ran
}

// withoutGo stands the scan's tool lookup for a machine with no Go, whatever this one has.
func withoutGo(t *testing.T) {
	t.Helper()
	orig := lookPath
	t.Cleanup(func() { lookPath = orig })
	lookPath = func(name string) (string, error) {
		if name == "go" {
			return "", exec.ErrNotFound
		}
		return "/usr/bin/" + name, nil
	}
}

// A scan of the descriptor `draugr init` writes, on a machine without Go, turns off gosec and
// govulncheck, which only the go.mod asked for, and names the go.mod as not checked by each, as
// `draugr scan` does. Neither runs, so neither fails sast or sca, and the verdict passes. The
// report the descriptor's publisher delivers names the same files.
func TestScanNamesTheFilesADetectScannerCannotRunOn(t *testing.T) {
	path := detectRepository(t)
	reports := t.TempDir()
	withPublisher := "project: app\nconfig:\n  detect: true\n" +
		"  publishers:\n    - kind: file\n      dir: " + reports + "\n      reports:\n        - format: json\n" +
		"components:\n  - name: app\n    repositories:\n      - url: .\n"
	if err := os.WriteFile(path, []byte(withPublisher), 0o600); err != nil {
		t.Fatal(err)
	}
	withoutGo(t)
	reg, ran := goRegistry()
	_, out, err := scanTool(reg, ScanAlways, nil)(context.Background(), nil, ScanInput{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, n := range out.NotChecked {
		got = append(got, n.Component+" "+strings.Join(n.Paths, ",")+": "+n.Reason)
	}
	slices.Sort(got)
	if want := []string{"app go.mod: gosec needs Go", "app go.mod: govulncheck needs Go"}; !slices.Equal(got, want) {
		t.Errorf("notChecked = %q, want %q", got, want)
	}
	if out.Verdict != "pass" {
		t.Errorf("verdict = %q, want pass: nothing the descriptor named failed", out.Verdict)
	}
	for _, off := range []string{"gosec", "govulncheck"} {
		if n := ran[off].Load(); n != 0 {
			t.Errorf("%s ran %d times after it was turned off", off, n)
		}
	}
	for _, on := range []string{"semgrep", "trivy-fs"} {
		if ran[on].Load() == 0 {
			t.Errorf("%s did not run", on)
		}
	}

	data, err := os.ReadFile(filepath.Join(reports, "report.json")) // #nosec G304 -- this test's own temp file
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		NotChecked []struct {
			Reason string   `json:"reason"`
			Paths  []string `json:"paths"`
		} `json:"notChecked"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	var delivered []string
	for _, n := range doc.NotChecked {
		delivered = append(delivered, strings.Join(n.Paths, ",")+": "+n.Reason)
	}
	slices.Sort(delivered)
	if want := []string{"go.mod: gosec needs Go", "go.mod: govulncheck needs Go"}; !slices.Equal(delivered, want) {
		t.Errorf("the delivered report.json's notChecked = %q, want %q", delivered, want)
	}
}

// A descriptor whose gate lists not-checked fails on the files a detect scanner could not check, as
// `draugr scan` fails on them: the verdict is fail with no finding over the gate, the answer names
// each caveat that failed it, and the report the publisher delivers gives the same verdict.
func TestScanFailsOnTheNotCheckedFilesTheGateLists(t *testing.T) {
	path := detectRepository(t)
	reports := t.TempDir()
	gated := "project: app\nconfig:\n  detect: true\n  gate:\n    failOnCaveats: [not-checked]\n" +
		"  publishers:\n    - kind: file\n      dir: " + reports + "\n      reports:\n        - format: json\n" +
		"components:\n  - name: app\n    repositories:\n      - url: .\n"
	if err := os.WriteFile(path, []byte(gated), 0o600); err != nil {
		t.Fatal(err)
	}
	withoutGo(t)
	reg, _ := goRegistry()
	_, out, err := scanTool(reg, ScanAlways, nil)(context.Background(), nil, ScanInput{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	if out.Verdict != "fail" {
		t.Errorf("verdict = %q, want fail: the gate lists not-checked and go.mod was not checked", out.Verdict)
	}
	var got []string
	for _, c := range out.FailedCaveats {
		got = append(got, c.Component+" "+string(c.Kind)+": "+c.Detail)
	}
	slices.Sort(got)
	if want := []string{"app not-checked: gosec needs Go", "app not-checked: govulncheck needs Go"}; !slices.Equal(got, want) {
		t.Errorf("failedCaveats = %q, want %q", got, want)
	}

	data, err := os.ReadFile(filepath.Join(reports, "report.json")) // #nosec G304 -- this test's own temp file
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Verdict       string            `json:"verdict"`
		FailedCaveats []json.RawMessage `json:"failedCaveats"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Verdict != "fail" || len(doc.FailedCaveats) != 2 {
		t.Errorf("the delivered report.json gives %q with %d failed caveats, want fail with 2", doc.Verdict, len(doc.FailedCaveats))
	}
}

// A scanner the descriptor names is somebody's choice, and missing its runtime still fails its
// control: gosec is attempted and no caveat stands in for it.
func TestScanStillFailsAScannerTheDescriptorNames(t *testing.T) {
	path := detectRepository(t)
	named := "project: app\nconfig:\n  detect: true\n  controls:\n    sast:\n      enabled: true\n" +
		"      gosec:\n        enabled: true\ncomponents:\n  - name: app\n    repositories:\n      - url: .\n"
	if err := os.WriteFile(path, []byte(named), 0o600); err != nil {
		t.Fatal(err)
	}
	withoutGo(t)
	reg, ran := goRegistry()
	_, _, err := scanTool(reg, ScanAlways, nil)(context.Background(), nil, ScanInput{Path: path})
	if ran["gosec"].Load() == 0 {
		t.Error("the descriptor names gosec and it was not attempted")
	}
	if err == nil || !strings.Contains(err.Error(), "sast/gosec: gosec needs Go") {
		t.Errorf("the scan ended %v, want gosec's failure under sast", err)
	}
	// govulncheck is still detect's choice here, so it is turned off rather than run.
	if n := ran["govulncheck"].Load(); n != 0 {
		t.Errorf("govulncheck ran %d times, and only detect asked for it", n)
	}
}

// check_tools marks a tool only detect asks for optional, as `draugr doctor` does, so a machine
// without it is ready: the scan names the files it would have read rather than failing. One the
// descriptor names stays required. Read off the flags, which do not depend on what this machine has.
func TestCheckToolsMarksWhatOnlyDetectAsksForOptional(t *testing.T) {
	for name, tc := range map[string]struct {
		descriptor string
		optional   []string
		required   []string
	}{
		"detect alone": {
			optional: []string{"gosec", "govulncheck"},
			required: []string{"gitleaks", "semgrep", "trivy"},
		},
		"the descriptor names gosec": {
			descriptor: "project: app\nconfig:\n  detect: true\n  controls:\n    sast:\n      enabled: true\n" +
				"      gosec:\n        enabled: true\ncomponents:\n  - name: app\n    repositories:\n      - url: .\n",
			optional: []string{"govulncheck"},
			required: []string{"gitleaks", "gosec", "semgrep", "trivy"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			path := detectRepository(t)
			if tc.descriptor != "" {
				if err := os.WriteFile(path, []byte(tc.descriptor), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			_, out, err := checkToolsTool(builtins.Registry(), nil)(context.Background(), nil, CheckToolsInput{Path: path})
			if err != nil {
				t.Fatal(err)
			}
			optional := map[string]bool{}
			for _, s := range out.Tools {
				optional[s.Name] = s.Optional
			}
			for _, b := range tc.optional {
				if v, ok := optional[b]; !ok || !v {
					t.Errorf("%s: optional = %v, listed = %v; want listed and optional", b, v, ok)
				}
				if slices.Contains(out.Missing, b) {
					t.Errorf("%s is listed missing (%v), and only detect asks for it", b, out.Missing)
				}
			}
			for _, b := range tc.required {
				if v, ok := optional[b]; !ok || v {
					t.Errorf("%s: optional = %v, listed = %v; want listed and required", b, v, ok)
				}
			}
		})
	}
}

// validate_saga says the descriptor detects, since its controls list is empty and would otherwise
// read as a descriptor that checks nothing.
func TestValidateSagaSaysTheDescriptorDetects(t *testing.T) {
	path := detectRepository(t)
	_, out, err := ValidateSagaTool(context.Background(), nil, ValidateInput{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	if !out.Valid || !out.Detect || len(out.Controls) != 0 {
		t.Errorf("valid = %v, detect = %v, controls = %v; want valid, detect and the controls as written, none",
			out.Valid, out.Detect, out.Controls)
	}
}
