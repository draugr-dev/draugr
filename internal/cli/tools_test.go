package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/draugr-dev/draugr/internal/builtins"
	"github.com/draugr-dev/draugr/internal/needs"
	"github.com/draugr-dev/draugr/internal/tools"
	"github.com/draugr-dev/draugr/pkg/tui"
)

func TestRunToolsInstallSuccess(t *testing.T) {
	// Stubbed absent: these assert what happens when there is work to do, and without a
	// stub they ask the machine the tests run on.
	stubDetect(t, map[string]string{})
	var out bytes.Buffer
	install := func(name string) (tools.Installed, error) {
		i := tools.Installed{Name: name, Version: "1.2.3", Path: "/home/u/.draugr/bin/" + name,
			Checked: tools.CheckPinned}
		if name == "trivy" { // trivy carries cosign provenance
			i.SignatureVerified = true
			i.Checked = tools.CheckPinnedSigned
		}
		return i, nil
	}
	if err := runToolsInstall(&out, nil, []string{"trivy", "gitleaks"}, false, toolsInstallOptions{yes: true}, install); err != nil {
		t.Fatalf("runToolsInstall: %v", err)
	}
	s := out.String()
	for _, want := range []string{"✓ trivy 1.2.3", "sha256 + cosign verified", "✓ gitleaks 1.2.3", "sha256 verified"} {
		if !strings.Contains(s, want) {
			t.Errorf("output missing %q\n%s", want, s)
		}
	}
}

func TestProvenanceLabel(t *testing.T) {
	cases := []struct {
		in   tools.Installed
		want string
	}{
		{tools.Installed{Checked: tools.CheckPinnedSigned}, "sha256 + cosign verified"},
		{tools.Installed{Checked: tools.CheckPinned, ProvenanceNote: "cosign not installed, skipped signature check"},
			"sha256 verified; cosign not installed, skipped signature check"},
		{tools.Installed{Checked: tools.CheckPinned}, "sha256 verified"},
		{tools.Installed{Checked: tools.CheckChecksum}, "upstream sha256 verified"},
		{tools.Installed{Checked: tools.CheckPyPI}, "sha256 (+deps) verified"},
		// What was not verified says so, such as a --version install with nothing published to
		// check it against.
		{tools.Installed{Checked: tools.CheckNone, ProvenanceNote: "nothing published to check this version against"},
			"unverified; nothing published to check this version against"},
		{tools.Installed{}, "unverified"},
	}
	for _, c := range cases {
		if got := provenanceLabel(c.in); got != c.want {
			t.Errorf("provenanceLabel(%+v) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestRunToolsInstallPlanAndDryRun(t *testing.T) {
	var out bytes.Buffer
	called := false
	install := func(string) (tools.Installed, error) { called = true; return tools.Installed{}, nil }
	if err := runToolsInstall(&out, nil, []string{"trivy", "cosign"}, false, toolsInstallOptions{dryRun: true}, install); err != nil {
		t.Fatal(err)
	}
	if called {
		t.Error("--dry-run must not install anything")
	}
	s := out.String()
	for _, want := range []string{"PLAN", "trivy", "cosign", "scanner", "utility", "dry run"} {
		if !strings.Contains(s, want) {
			t.Errorf("plan output missing %q\n%s", want, s)
		}
	}
}

func TestRunToolsInstallInteractiveAbort(t *testing.T) {
	// Stubbed absent: these assert what happens when there is work to do, and without a
	// stub they ask the machine the tests run on.
	stubDetect(t, map[string]string{})
	orig := isTTY
	isTTY = func(io.Reader) bool { return true }
	t.Cleanup(func() { isTTY = orig })

	var out bytes.Buffer
	called := false
	install := func(string) (tools.Installed, error) { called = true; return tools.Installed{}, nil }
	// interactive + "n" → abort before installing.
	if err := runToolsInstall(&out, strings.NewReader("n\n"), []string{"trivy"}, false, toolsInstallOptions{}, install); err != nil {
		t.Fatal(err)
	}
	if called {
		t.Error("a declined prompt must not install anything")
	}
	if !strings.Contains(out.String(), "Aborted") {
		t.Errorf("expected abort, got:\n%s", out.String())
	}
}

func TestRunToolsInstallHandlesSemgrepLikeAnyOtherTool(t *testing.T) {
	// Stubbed absent. Without this the test asks the machine it runs on, and passes or fails
	// depending on whether the developer happens to have semgrep. Which is how it read as a
	// regression the first time the installer learned to check.
	stubDetect(t, map[string]string{})
	var out bytes.Buffer
	var got []string
	install := func(name string) (tools.Installed, error) {
		got = append(got, name)
		return tools.Installed{Name: name, Version: tools.SemgrepVersion(), Path: "/x/" + name}, nil
	}
	if err := runToolsInstall(&out, nil, []string{"semgrep"}, false, toolsInstallOptions{yes: true}, install); err != nil {
		t.Fatalf("runToolsInstall: %v", err)
	}
	if len(got) != 1 || got[0] != "semgrep" {
		t.Errorf("semgrep should go through the installer like anything else, got %v", got)
	}
	// The plan has to describe an install rather than an instruction to go elsewhere.
	if strings.Contains(out.String(), "pipx") {
		t.Errorf("the pipx instruction should be gone:\n%s", out.String())
	}
}

func TestRunToolsInstallFailure(t *testing.T) {
	// Stubbed absent: these assert what happens when there is work to do, and without a
	// stub they ask the machine the tests run on.
	stubDetect(t, map[string]string{})
	var out bytes.Buffer
	install := func(string) (tools.Installed, error) {
		return tools.Installed{}, errors.New("boom")
	}
	err := runToolsInstall(&out, nil, []string{"trivy"}, false, toolsInstallOptions{yes: true}, install)
	if err == nil {
		t.Fatal("expected error when an install fails")
	}
	if err.Error() != "1 tool failed to install" {
		t.Errorf("err = %q, want a count that agrees with its noun", err)
	}
	if !strings.Contains(out.String(), "✗ trivy") {
		t.Errorf("output should flag the failed tool\n%s", out.String())
	}
}

func TestRunToolsInstallAllInstallsInstallable(t *testing.T) {
	// Stubbed absent: this asserts the bulk install reaches every installable tool, which it
	// only does when there is something to install.
	stubDetect(t, map[string]string{})
	var out bytes.Buffer
	var got []string
	install := func(name string) (tools.Installed, error) {
		got = append(got, name)
		return tools.Installed{Name: name, Version: "1.0.0", Path: "/x/" + name}, nil
	}
	// Empty names → install everything installable, semgrep included.
	if err := runToolsInstall(&out, nil, nil, true, toolsInstallOptions{yes: true}, install); err != nil {
		t.Fatalf("runToolsInstall: %v", err)
	}
	if len(got) == 0 {
		t.Fatal("expected installable tools to be installed")
	}
	if !slices.Contains(got, "semgrep") {
		t.Errorf("installing everything should install semgrep too, got %v", got)
	}
}

func TestRunToolsList(t *testing.T) {
	var out bytes.Buffer
	if err := runToolsList(context.Background(), &out, t.TempDir()); err != nil {
		t.Fatalf("runToolsList: %v", err)
	}
	s := out.String()
	for _, want := range []string{
		"Tool", "Category", "Controls", "Pinned",
		"trivy", "gitleaks", "semgrep", "git",
		"secrets", // gitleaks → secrets control
		"utility", // cosign/git category
	} {
		if !strings.Contains(s, want) {
			t.Errorf("list output missing %q\n%s", want, s)
		}
	}
}

// listMachine lays out the machine `tools list` reads, and returns Draugr's directory: a scratch
// one, never the home directory's. Each tool in draugr has its binary there and an install record,
// and each in elsewhere is found under /somewhere, the directory stubDetect uses, which a golden
// keeps rather than scrubbing. The value is the version the tool reports, and "" is one it did not.
func listMachine(t *testing.T, draugr, elsewhere map[string]string) (bin, other string) {
	t.Helper()
	bin, other = filepath.Join(t.TempDir(), "bin"), "/somewhere"
	record := map[string]map[string]string{}
	for name := range draugr {
		writeTestFile(t, filepath.Join(bin, name), "#!/bin/sh")
		record[name] = map[string]string{"version": tools.PinnedVersion(name)}
	}
	manifest, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(bin, ".draugr-tools.json"), string(manifest))

	prior := detectTool
	t.Cleanup(func() { detectTool = prior })
	detectTool = func(_ context.Context, tool tools.Tool) tools.Status {
		if v, ok := draugr[tool.Binary]; ok {
			return tools.Status{Tool: tool, Found: true, Version: v, Path: filepath.Join(bin, tool.Binary)}
		}
		if v, ok := elsewhere[tool.Binary]; ok {
			return tools.Status{Tool: tool, Found: true, Version: v, Path: other + "/" + tool.Binary}
		}
		return tools.Status{Tool: tool}
	}
	return bin, other
}

func writeTestFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

// The Status cell says whose copy was found, by the rule `tools uninstall` applies, and it never
// ticks a version it could not read.
func TestToolsListSaysWhoseCopyWasFound(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	bin, other := listMachine(t,
		map[string]string{"trivy": tools.PinnedVersion("trivy"), "grype": ""},
		map[string]string{"kube-bench": "0.15.6", "git": "2.55.0"})
	var out bytes.Buffer
	if err := runToolsList(context.Background(), &out, bin); err != nil {
		t.Fatal(err)
	}
	rows := map[string]string{}
	lines := strings.Split(out.String(), "\n")
	for _, line := range lines[1:] {
		if f := strings.Fields(line); len(f) > 0 {
			rows[f[0]] = line
		}
	}
	if !regexp.MustCompile(`^Tool +Category +Controls +Pinned +Install with +Status\s*$`).MatchString(lines[0]) {
		t.Errorf("header = %q", lines[0])
	}

	for tool, want := range map[string]string{
		"trivy": fmt.Sprintf("draugr tools install  ✓ %s (%s)", tools.PinnedVersion("trivy"),
			filepath.Join(bin, "trivy")),
		"kube-bench": fmt.Sprintf("draugr tools install  ~ 0.15.6 (%s, not installed by Draugr)",
			other+"/kube-bench"),
		"git":      fmt.Sprintf("-  ✓ 2.55.0 (%s)", other+"/git"),
		"gitleaks": "draugr tools install  ✗ not found",
		"grype":    fmt.Sprintf("draugr tools install  ? version unknown (%s)", filepath.Join(bin, "grype")),
	} {
		if !strings.Contains(squeeze(rows[tool]), want) {
			t.Errorf("%s row:\n got %q\nwant %q in it", tool, squeeze(rows[tool]), want)
		}
	}
	if strings.Contains(rows["grype"], "✓") {
		t.Errorf("a version nobody could read is ticked: %q", rows["grype"])
	}
	if n := strings.Count(out.String(), "not installed by Draugr"); n != 1 {
		t.Errorf("the mark is on %d rows, want only kube-bench's:\n%s", n, out.String())
	}
	if strings.Contains(out.String(), "system PATH") {
		t.Errorf("a tool Draugr does not install is still described as system PATH:\n%s", out.String())
	}
}

// A copy found elsewhere is marked whatever its version, and a Draugr copy at another version is
// not, because the mark is about who installed it.
func TestFoundStatus(t *testing.T) {
	st := tools.Status{Found: true, Path: "/opt/bin/trivy"}
	for _, tc := range []struct {
		version string
		foreign bool
		want    string
		style   tui.Style
	}{
		{"", true, "? version unknown (/opt/bin/trivy, not installed by Draugr)", tui.StyleAccent},
		{"0.1.0", false, "~ 0.1.0 (/opt/bin/trivy)", tui.StyleAccent},
		{"1.0.0", true, "✓ 1.0.0 (/opt/bin/trivy, not installed by Draugr)", tui.StylePass},
	} {
		st.Version = tc.version
		got, style := foundStatus(st, "1.0.0", tc.foreign)
		if got != tc.want || style != tc.style {
			t.Errorf("foundStatus(%q, foreign=%v) = %q %q, want %q %q", tc.version, tc.foreign, got, style, tc.want, tc.style)
		}
	}
}

// squeeze collapses the padding a table puts between columns, so a test reads two cells as two
// words apart rather than as a column width.
func squeeze(s string) string {
	return strings.TrimSpace(regexp.MustCompile(` {2,}`).ReplaceAllString(s, "  "))
}

func TestToolsCommandWiring(t *testing.T) {
	cmd := newToolsCommand()
	sub := map[string]bool{}
	for _, c := range cmd.Commands() {
		sub[c.Name()] = true
	}
	if !sub["install"] || !sub["list"] {
		t.Errorf("tools command missing subcommands: %v", sub)
	}
}

// A misspelled tool has nothing to plan, so it renders as a row of dashes and then asks for
// confirmation of it. It is a typo. Say so and stop.
func TestToolsInstallRejectsUnknownTool(t *testing.T) {
	var out bytes.Buffer
	called := false
	install := func(string) (tools.Installed, error) {
		called = true
		return tools.Installed{}, nil
	}
	err := runToolsInstall(&out, nil, []string{"notarealtool"}, false, toolsInstallOptions{yes: true}, install)
	if err == nil {
		t.Fatal("an unknown tool should be an error")
	}
	if called {
		t.Error("nothing should be installed when a name is unknown")
	}
	if !strings.Contains(err.Error(), "installable:") {
		t.Errorf("the error should list what can be installed: %v", err)
	}
	if strings.Contains(out.String(), "Install plan") {
		t.Error("no plan should be printed for an unknown tool")
	}
}

func TestToolsInstallSuggestsNearMiss(t *testing.T) {
	err := runToolsInstall(&bytes.Buffer{}, nil, []string{"trivvy"}, false, toolsInstallOptions{yes: true},
		func(string) (tools.Installed, error) { return tools.Installed{}, nil })
	if err == nil || !strings.Contains(err.Error(), `did you mean "trivy"`) {
		t.Errorf("expected a suggestion for a near-miss, got %v", err)
	}
}

// One bad name fails the whole command: half-installing after a typo is the surprising outcome.
func TestToolsInstallRejectsMixedValidAndInvalid(t *testing.T) {
	installed := 0
	err := runToolsInstall(&bytes.Buffer{}, nil, []string{"trivy", "nope"}, false, toolsInstallOptions{yes: true},
		func(string) (tools.Installed, error) { installed++; return tools.Installed{}, nil })
	if err == nil {
		t.Fatal("a mix containing an unknown tool should fail")
	}
	if installed != 0 {
		t.Errorf("installed %d tool(s); a typo should stop the whole command", installed)
	}
}

func TestClosestName(t *testing.T) {
	known := []string{"trivy", "gitleaks", "gosec", "cosign"}
	if got := closestName("trivvy", known); got != "trivy" {
		t.Errorf("closestName(trivvy) = %q", got)
	}
	if got := closestName("gitleak", known); got != "gitleaks" {
		t.Errorf("closestName(gitleak) = %q", got)
	}
	// Nothing close enough shouldn't produce a misleading suggestion.
	if got := closestName("kubernetes", known); got != "" {
		t.Errorf("closestName(kubernetes) = %q, want no suggestion", got)
	}
}

const toolsSagaTwoControls = `project: t
release: {version: "1.0"}
config:
  controllers:
    sca: {enabled: true}
    secrets: {enabled: true}
components:
  - name: c
    repositories: [{url: "https://example.com/x.git"}]
`

// The point of the flag: install what this project runs, not the catalog. On a security tool
// every binary put on PATH is one more thing to trust and patch, so the smaller set is the
// defensible one.
func TestInstallNamesFromSaga(t *testing.T) {
	stubDetect(t, nil) // a machine with nothing installed

	var out bytes.Buffer
	got, _, err := installNames(&out, nil, toolsInstallOptions{saga: writeSaga(t, toolsSagaTwoControls)})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got, []string{"gitleaks", "trivy"}) {
		t.Errorf("names = %v, want [gitleaks trivy]", got)
	}
	if len(got) >= len(tools.Installable()) {
		t.Error("a scoped install that installs everything has done nothing")
	}
	// git is needed, absent and cannot be provisioned. Installing the rest and reporting success
	// would leave someone one failed scan away from finding that out.
	if !strings.Contains(out.String(), `"git"`) || !strings.Contains(out.String(), "cannot provision") {
		t.Errorf("the gap should be reported, got %q", out.String())
	}
}

// A tool Draugr cannot provision and the machine already has is not a gap. Asking somebody to
// install what they have sends them after a problem that does not exist.
func TestInstallNamesNamesOnlyWhatIsMissing(t *testing.T) {
	stubDetect(t, map[string]string{"git": "2.43.0"})

	var out bytes.Buffer
	got, _, err := installNames(&out, nil, toolsInstallOptions{saga: writeSaga(t, toolsSagaTwoControls)})
	if err != nil {
		t.Fatal(err)
	}
	// What Draugr installs is decided as before; the plan marks what is already current.
	if !slices.Equal(got, []string{"gitleaks", "trivy"}) {
		t.Errorf("names = %v, want [gitleaks trivy]", got)
	}
	if strings.Contains(out.String(), "cannot provision") {
		t.Errorf("git is present, so nothing is missing, got %q", out.String())
	}
}

// Two ways of saying what to install, pointing at different sets. Guessing which one was meant
// is how you install the wrong thing quietly.
func TestInstallNamesRejectsSagaWithExplicitTools(t *testing.T) {
	t.Parallel()

	var out bytes.Buffer
	_, _, err := installNames(&out, []string{"trivy"}, toolsInstallOptions{saga: writeSaga(t, toolsSagaTwoControls)})
	if err == nil {
		t.Fatal("want an error")
	}
	if !strings.Contains(err.Error(), "trivy") {
		t.Errorf("the error should name what was asked for, got: %v", err)
	}
}

// Every control here runs on a scanner built into Draugr, so there is nothing to provision.
const toolsSagaNeedsNothing = `project: t
release: {version: "1.0"}
components:
  - name: c
    hosts: [{name: site, url: "https://example.com", type: browser}]
    controls:
      headers: {}
`

// An empty selection and no selection are different answers, and the difference is the whole
// catalog. Reading one as the other would answer --saga by downloading what it was passed to
// avoid, directly under a line saying there was nothing to install.
func TestInstallNamesSagaNeedingNothingIsNotEverything(t *testing.T) {
	t.Parallel()

	var out bytes.Buffer
	got, all, err := installNames(&out, nil, toolsInstallOptions{saga: writeSaga(t, toolsSagaNeedsNothing)})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Errorf("names = %v, want none", got)
	}
	if all {
		t.Error("a descriptor that needs no tool has not asked for the catalog")
	}
	if !strings.Contains(out.String(), "Nothing to install") {
		t.Errorf("output should say so, got %q", out.String())
	}
}

// And the half of it downstream: an empty selection installs nothing rather than falling through
// to every tool the host can have.
func TestRunToolsInstallEmptySelectionInstallsNothing(t *testing.T) {
	stubDetect(t, map[string]string{})
	var out bytes.Buffer
	var got []string
	install := func(name string) (tools.Installed, error) {
		got = append(got, name)
		return tools.Installed{Name: name, Version: "1.0.0", Path: "/x/" + name}, nil
	}
	if err := runToolsInstall(&out, nil, nil, false, toolsInstallOptions{yes: true}, install); err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Errorf("nothing was selected, so nothing should install; got %v", got)
	}
	if strings.Contains(out.String(), "PLAN") {
		t.Errorf("a plan with no rows contradicts the line above it, got %q", out.String())
	}
}

// --all asks for the whole catalog, so the one thing it must not do is change the set. A flag that
// quietly narrowed or widened it would be worse than not having one.
func TestInstallNamesAllSelectsEverything(t *testing.T) {
	t.Parallel()

	var out bytes.Buffer
	got, _, err := installNames(&out, nil, toolsInstallOptions{all: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Errorf("names = %v, want none, an empty list means the whole catalog downstream", got)
	}
	// The note argues for narrowing the selection. Somebody who passed --all has answered that.
	if out.String() != "" {
		t.Errorf("--all is a decision; got unsolicited advice: %q", out.String())
	}
}

// Three ways of saying what to install, pointing at different sets. Picking a winner quietly is
// how a pipeline provisions something other than what it reads as asking for.
func TestInstallNamesAllRejectsAnyOtherSelection(t *testing.T) {
	t.Parallel()

	var out bytes.Buffer
	saga := writeSaga(t, toolsSagaTwoControls)
	_, _, err := installNames(&out, nil, toolsInstallOptions{all: true, saga: saga})
	if err == nil || !strings.Contains(err.Error(), saga) {
		t.Errorf("--all with --saga should fail and name the descriptor, got: %v", err)
	}

	_, _, err = installNames(&out, []string{"trivy"}, toolsInstallOptions{all: true})
	if err == nil || !strings.Contains(err.Error(), "trivy") {
		t.Errorf("--all with a tool list should fail and name the tool, got: %v", err)
	}
}

func TestInstallNamesReportsABadSaga(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer
	if _, _, err := installNames(&out, nil, toolsInstallOptions{saga: "/nonexistent/saga.yaml"}); err == nil {
		t.Error("an unreadable descriptor must fail rather than installing everything")
	}
}

// With no arguments the directory answers, as it does for `draugr scan`. A descriptor here installs
// exactly what --saga would; a directory with none installs what a scan here synthesizes; two
// descriptors are refused with both named, since picking one would prepare the machine for a guess.
func TestInstallNamesReadsTheDirectoryAsScanDoes(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)

	var out bytes.Buffer
	names, all, err := installNames(&out, nil, toolsInstallOptions{})
	if err != nil || all {
		t.Fatalf("no descriptor: names=%v all=%v err=%v", names, all, err)
	}
	want := provisionable(needs.Tools(builtins.Registry(), zeroConfigModel(t, ".")))
	if len(want) == 0 || !slices.Equal(names, want) {
		t.Errorf("no descriptor: names = %v, want what a zero-config scan runs, %v", names, want)
	}
	if !strings.Contains(out.String(), "without one, the scanners `draugr init` would enable for this tree.") {
		t.Errorf("the zero-config install does not say what it installs for:\n%s", out.String())
	}

	// A descriptor called anything a scan would find, not only the name init writes.
	if err := os.WriteFile(filepath.Join(dir, "acme.saga.yaml"), []byte(toolsSagaTwoControls), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	names, _, err = installNames(&out, nil, toolsInstallOptions{})
	if err != nil {
		t.Fatal(err)
	}
	viaSaga, _, err := installNames(&bytes.Buffer{}, nil, toolsInstallOptions{saga: "acme.saga.yaml"})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(names, viaSaga) || !strings.Contains(out.String(), "Installing what acme.saga.yaml runs") {
		t.Errorf("one descriptor: names = %v (%q), want --saga's %v, named", names, out.String(), viaSaga)
	}

	if err := os.WriteFile(filepath.Join(dir, "other.saga.yaml"), []byte(toolsSagaTwoControls), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := installNames(&bytes.Buffer{}, nil, toolsInstallOptions{}); err == nil ||
		!strings.Contains(err.Error(), "acme.saga.yaml, other.saga.yaml") {
		t.Errorf("two descriptors: err = %v, want both named", err)
	}
}

// A directory given to --saga is read as `draugr scan <dir>` reads it, so a pipeline with no
// descriptor installs what the scan of that directory runs, without changing directory first. The
// tree calls for scanners the base does not run, so a plan made from the working directory, or
// from the base alone, would not pass.
func TestInstallNamesReadsADirectoryGivenToSaga(t *testing.T) {
	t.Chdir(t.TempDir())
	dir := t.TempDir()
	layout(t, dir, goAndCopiedJS)

	var out bytes.Buffer
	names, all, err := installNames(&out, nil, toolsInstallOptions{saga: dir})
	if err != nil || all {
		t.Fatalf("names=%v all=%v err=%v", names, all, err)
	}
	want := provisionable(needs.Tools(builtins.Registry(), zeroConfigModel(t, dir)))
	if !slices.Equal(names, want) || slices.Equal(want, provisionable(needs.Tools(builtins.Registry(), zeroConfigModel(t, ".")))) {
		t.Errorf("names = %v, want what a zero-config scan of %s runs, %v", names, dir, want)
	}
	if !strings.Contains(out.String(), "No *.saga.yaml in "+dir+", installing what `draugr scan "+dir+"` runs without one") {
		t.Errorf("the install does not name the directory it read:\n%s", out.String())
	}

	if _, _, err := installNames(&bytes.Buffer{}, []string{"trivy"}, toolsInstallOptions{saga: dir}); err == nil ||
		!strings.Contains(err.Error(), "Pick one") {
		t.Errorf("a directory and a tool list: err = %v, want them refused together", err)
	}

	// A descriptor in the directory is what it means, as it is to a scan.
	sagaPath := filepath.Join(dir, "acme.saga.yaml")
	if err := os.WriteFile(sagaPath, []byte(toolsSagaTwoControls), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	names, _, err = installNames(&out, nil, toolsInstallOptions{saga: dir})
	if err != nil {
		t.Fatal(err)
	}
	viaFile, _, err := installNames(&bytes.Buffer{}, nil, toolsInstallOptions{saga: sagaPath})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(names, viaFile) || !strings.Contains(out.String(), "Installing what "+sagaPath+" runs") {
		t.Errorf("a descriptor in the directory: names = %v (%q), want its own %v, named", names, out.String(), viaFile)
	}
}

// A descriptor that does not load is reported as such, with the command that says why, rather than
// read as a directory that says nothing.
func TestInstallNamesReportsABrokenDescriptor(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	if err := os.WriteFile(filepath.Join(dir, "draugr.saga.yaml"), []byte("{{not yaml"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := installNames(&bytes.Buffer{}, nil, toolsInstallOptions{}); err == nil ||
		!strings.Contains(err.Error(), "draugr validate") {
		t.Errorf("err = %v, want the descriptor's own error", err)
	}
}

// stubDetect makes presence deterministic without arranging binaries on PATH or writing an install
// record: each tool in found is on PATH at that version, and recorded by Draugr at it.
func stubDetect(t *testing.T, found map[string]string) {
	t.Helper()
	prior := detectTool
	t.Cleanup(func() { detectTool = prior })
	detectTool = func(_ context.Context, tool tools.Tool) tools.Status {
		v, ok := found[tool.Binary]
		return tools.Status{Tool: tool, Found: ok, Version: v, Path: "/somewhere/" + tool.Binary}
	}
	stubRecorded(t, found)
}

// stubRecorded decides what Draugr's install record holds: each tool in recorded is installed at
// that version and unchanged, and current when that is the version an install would fetch.
func stubRecorded(t *testing.T, recorded map[string]string) {
	t.Helper()
	prior := currentTool
	t.Cleanup(func() { currentTool = prior })
	currentTool = func(name, version string) (string, bool) {
		v, ok := recorded[name]
		want, planned := tools.PlannedVersion(name, version)
		return v, ok && planned && v == want
	}
}

func TestInstallPlanMarksWhatIsAlreadyThere(t *testing.T) {
	// The plan is the moment someone decides whether to let a security tool write to their machine,
	// and it was describing work it would not do, six rows for one download.
	// The pinned version, read from the manifest rather than written here, so a version bump does
	// not leave this asserting a string the product stopped producing.
	pinned, _ := tools.Spec("trivy")
	stubDetect(t, map[string]string{"trivy": pinned.Version})
	var out bytes.Buffer
	names := []string{"trivy", "gitleaks"}
	writeInstallPlan(&out, names, false, present(names, toolsInstallOptions{}), toolsInstallOptions{})

	got := out.String()
	if !strings.Contains(got, "already at "+pinned.Version) {
		t.Errorf("a satisfied tool should say so:\n%s", got)
	}
	if !strings.Contains(got, "1 tool to install, 1 already current") {
		t.Errorf("the summary should count the real work:\n%s", got)
	}
}

func TestPresentIgnoresAWrongVersion(t *testing.T) {
	stubDetect(t, map[string]string{"trivy": "0.1.0"})
	if have := present([]string{"trivy"}, toolsInstallOptions{}); len(have) != 0 {
		t.Errorf("an old version is still work to do: %v", have)
	}
}

func TestPresentIgnoresEverythingUnderForce(t *testing.T) {
	stubDetect(t, map[string]string{"trivy": "0.69.3"})
	if have := present([]string{"trivy"}, toolsInstallOptions{force: true}); len(have) != 0 {
		t.Errorf("--force reinstalls regardless: %v", have)
	}
}

func TestInstallAsksNothingWhenEverythingIsCurrent(t *testing.T) {
	// A confirmation that gates no action teaches people to answer without reading, on the one
	// command where reading matters.
	current := map[string]string{}
	for _, name := range tools.Installable() {
		if spec, ok := tools.Spec(name); ok {
			current[spec.Binary] = spec.Version
			continue
		}
		// Every managed path, not the Python one alone. Asking only that one stubbed the others at "",
		// and the version check that would have noticed did not cover them either, so a tool at any
		// version at all counted as current.
		current[name] = tools.ManagedVersion(name)
	}
	stubDetect(t, current)

	var out bytes.Buffer
	installed := 0
	err := runToolsInstall(&out, strings.NewReader(""), nil, true, toolsInstallOptions{},
		func(string) (tools.Installed, error) { installed++; return tools.Installed{}, nil })
	if err != nil {
		t.Fatalf("runToolsInstall: %v", err)
	}
	if installed != 0 {
		t.Errorf("nothing should have been installed, ran %d", installed)
	}
	got := out.String()
	if !strings.Contains(got, "Everything is already current") {
		t.Errorf("it should say so plainly:\n%s", got)
	}
	if strings.Contains(got, "Proceed?") {
		t.Error("a prompt that gates nothing must not be shown")
	}
	if strings.Contains(got, "pipx") {
		t.Error("semgrep is installed by Draugr now; pipx should appear nowhere")
	}
}

func TestInstallPlansSemgrepAsAnInstall(t *testing.T) {
	// It used to print an instruction to go and run pipx. The plan now describes an install
	// Draugr performs, with the verification it will do and where the tool lands.
	current := map[string]string{}
	for _, name := range tools.Installable() {
		if spec, ok := tools.Spec(name); ok {
			current[spec.Binary] = spec.Version
		}
	}
	stubDetect(t, current) // everything but semgrep is current

	var out bytes.Buffer
	err := runToolsInstall(&out, strings.NewReader(""), nil, true, toolsInstallOptions{yes: true},
		func(name string) (tools.Installed, error) {
			return tools.Installed{Name: name, Version: tools.PythonVersion(name), Path: "/x/" + name}, nil
		})
	if err != nil {
		t.Fatalf("runToolsInstall: %v", err)
	}
	got := out.String()
	if !strings.Contains(got, "semgrep") || !strings.Contains(got, "sha256 (+deps)") {
		t.Errorf("the plan should describe installing semgrep and how it is verified:\n%s", got)
	}
	if strings.Contains(got, "pipx") {
		t.Errorf("pipx should appear nowhere:\n%s", got)
	}
}

func TestWantedVersionsFromConfig(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "draugr.config.yaml"),
		[]byte("tools:\n  trivy:\n    version: \"0.68.0\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)

	got, err := wantedVersions(nil, "")
	if err != nil {
		t.Fatal(err)
	}
	if got["trivy"] != "0.68.0" {
		t.Errorf("the pin in draugr.config.yaml was ignored: %v", got)
	}
}

func TestWantedVersionsFlagBeatsTheConfig(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "draugr.config.yaml"),
		[]byte("tools:\n  trivy:\n    version: \"0.68.0\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)

	got, err := wantedVersions([]string{"trivy"}, "0.69.3")
	if err != nil {
		t.Fatal(err)
	}
	if got["trivy"] != "0.69.3" {
		t.Errorf("--version should win for this run: %v", got)
	}
}

func TestWantedVersionsRefusesAVersionForSeveralTools(t *testing.T) {
	// One value cannot mean the right thing for two tools, and installing 0.69.3 of gitleaks
	// because it was typed for trivy is worse than saying so.
	for _, args := range [][]string{nil, {"trivy", "gitleaks"}} {
		if _, err := wantedVersions(args, "0.69.3"); err == nil {
			t.Errorf("args %v: expected a refusal", args)
		}
	}
}

func TestPresentIgnoresABinaryThatIsNotThePinnedVersion(t *testing.T) {
	// The config asks for 0.68.0; 0.69.3 on disk is still work to do, or the pin does nothing.
	stubDetect(t, map[string]string{"trivy": "0.69.3"})
	opts := toolsInstallOptions{wanted: map[string]string{"trivy": "0.68.0"}}
	if have := present([]string{"trivy"}, opts); len(have) != 0 {
		t.Errorf("a pinned version that is not installed was reported as satisfied: %v", have)
	}
	opts.wanted["trivy"] = "v0.69.3"
	if have := present([]string{"trivy"}, opts); len(have) != 1 {
		t.Errorf("a leading v is how tags are written and should not force a reinstall: %v", have)
	}
}

func TestInstallPlanSaysHowWellItCanVerify(t *testing.T) {
	// The plan is where someone decides whether to let Draugr write a security tool to their
	// machine, so the strength of the check belongs there rather than in the result afterwards.
	stubDetect(t, nil)
	var out bytes.Buffer
	names := []string{"trivy"}
	opts := toolsInstallOptions{wanted: map[string]string{"trivy": "0.68.0"}}
	writeInstallPlan(&out, names, false, present(names, opts), opts)

	got := out.String()
	if !strings.Contains(got, "0.68.0") {
		t.Errorf("the plan shows the version Draugr ships, not the one it will install:\n%s", got)
	}
	if !strings.Contains(got, "upstream") {
		t.Errorf("another version is verified against the upstream, and should say so:\n%s", got)
	}
}

// --version and the config's pin reach every install method's row, with the check that version
// gets. A row showing the pinned version would describe an install that is not the one about to run.
func TestInstallPlanShowsTheRequestedVersionForEveryMethod(t *testing.T) {
	stubDetect(t, nil)
	names := []string{"govulncheck", "retire", "semgrep"}
	opts := toolsInstallOptions{wanted: map[string]string{
		"semgrep": "1.100.0", "govulncheck": "v1.5.0", "retire": "5.0.0",
	}}
	var out bytes.Buffer
	writeInstallPlan(&out, names, false, present(names, opts), opts)

	rows := map[string]string{}
	for _, line := range strings.Split(out.String(), "\n") {
		if f := strings.Fields(line); len(f) > 0 {
			rows[f[0]] = line
		}
	}
	for name, want := range map[string][]string{
		"semgrep":     {"1.100.0", tools.CheckNone},
		"retire":      {"5.0.0", tools.CheckNone},
		"govulncheck": {"1.5.0", tools.CheckGoSumDB},
	} {
		for _, w := range want {
			if !strings.Contains(rows[name], w) {
				t.Errorf("%s row lacks %q:\n%s", name, w, out.String())
			}
		}
	}
	if strings.Contains(out.String(), tools.PythonVersion("semgrep")) {
		t.Errorf("the plan shows the pinned semgrep for an install of another version:\n%s", out.String())
	}
}

// "Already at" is the install record, the test the install applies before leaving a tool alone. A
// copy on PATH at the pinned version that Draugr did not install is still work: the install
// fetches Draugr's own, so the plan has to say it will.
func TestInstallPlanReadsTheRecordNotThePath(t *testing.T) {
	pinned, _ := tools.Spec("trivy")
	prior := detectTool
	t.Cleanup(func() { detectTool = prior })
	detectTool = func(_ context.Context, tool tools.Tool) tools.Status {
		return tools.Status{Tool: tool, Found: true, Version: pinned.Version, Path: "/usr/bin/" + tool.Binary}
	}
	stubRecorded(t, map[string]string{"gitleaks": tools.PinnedVersion("gitleaks")})

	names := []string{"trivy", "gitleaks"}
	have := present(names, toolsInstallOptions{})
	if _, ok := have["trivy"]; ok {
		t.Error("a trivy on PATH that Draugr did not install was called current")
	}
	if _, ok := have["gitleaks"]; !ok {
		t.Error("a recorded, unchanged gitleaks was not called current")
	}
}

// The real record, not a stub: currentTool reads the manifest under the home directory.
func TestCurrentToolReadsDraugrsOwnDirectory(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	if _, ok := currentTool("trivy", ""); ok {
		t.Error("an empty home directory has nothing current")
	}
}

// A tool Draugr runs and cannot provision is refused with that reason, rather than planned and, when
// it was on PATH, counted as current by a command that can never install it.
func TestToolsInstallRefusesAToolItDoesNotProvision(t *testing.T) {
	stubDetect(t, map[string]string{"kubectl": "1.31.0"})
	var out bytes.Buffer
	err := runToolsInstall(&out, nil, []string{"kubectl"}, false, toolsInstallOptions{dryRun: true},
		func(string) (tools.Installed, error) { return tools.Installed{}, nil })
	want := "cannot install \"kubectl\": Draugr runs it and does not provision it. " +
		"Run `draugr doctor` to see where to get it\ninstallable: "
	if err == nil || !strings.HasPrefix(err.Error(), want) {
		t.Errorf("err = %v, want a refusal starting %q", err, want)
	}
	err = checkInstallable([]string{"kubectl", "git"})
	if err == nil || !strings.Contains(err.Error(), "Draugr runs them and does not provision them. "+
		"Run `draugr doctor` to see where to get them") {
		t.Errorf("err = %v, want the plural", err)
	}
	if strings.Contains(out.String(), "already current") {
		t.Errorf("kubectl was planned:\n%s", out.String())
	}
}

// KICS runs from its image, which `draugr tools install` does not pull, so asking for it says so
// and names the command that does, with the digest a scan runs.
func TestToolsInstallNamesThePullForAnImageTool(t *testing.T) {
	err := checkInstallable([]string{"kics"})
	want := "cannot install \"kics\": Draugr runs it and does not provision it. Run `draugr doctor` to see " +
		"where to get it. kics runs from its image, which `draugr tools install` does not pull; pull it " +
		"with `docker pull " + tools.KICSImage + "`\ninstallable: "
	if err == nil || !strings.HasPrefix(err.Error(), want) {
		t.Errorf("err = %v\nwant a refusal starting %q", err, want)
	}
	if got := pullAdvice([]string{"kubectl", "git"}); got != "" {
		t.Errorf("pull advice for tools on PATH = %q", got)
	}
}

// doctor, for a descriptor that turns KICS on, requires Docker and the image and names the pull
// where the image is missing, though both were optional in the inventory.
func TestDoctorRequiresTheKICSImageWhenADescriptorTurnsItOn(t *testing.T) {
	path := writeSaga(t, `project: p
config:
  controls:
    iac:
      enabled: true
      kics: { enabled: true }
components:
  - name: api
    repositories: [{ url: https://example.com/api.git }]
`)
	present := map[string]string{"docker": "27.3.1", "git": "2.55.0", "trivy": tools.PinnedVersion("trivy")}
	stubDetect(t, present)
	var out bytes.Buffer
	err := runDoctor(context.Background(), &out, builtins.Registry(), path, doctorRun{}, detectTool,
		func(context.Context) (string, error) { return "9.9.9", nil })
	if err == nil || !strings.Contains(out.String(), "kics    ✗ missing") ||
		!strings.Contains(out.String(), "install: needs Docker, then `docker pull "+tools.KICSImage+"`") {
		t.Errorf("err %v, output:\n%s", err, out.String())
	}

	present["kics"] = tools.KICSVersion
	stubDetect(t, present)
	out.Reset()
	if err := runDoctor(context.Background(), &out, builtins.Registry(), path, doctorRun{}, detectTool,
		func(context.Context) (string, error) { return "9.9.9", nil }); err != nil || !strings.Contains(out.String(), "kics    ✓ found") {
		t.Errorf("with the image: err %v, output:\n%s", err, out.String())
	}
}

// A descriptor that turns KICS on, installed from with --saga, says the image is not pulled and how
// to pull it, beside the tools it installs.
func TestToolsInstallForADescriptorNamesThePull(t *testing.T) {
	stubDetect(t, map[string]string{"docker": "27.3.1", "git": "2.55.0"})
	path := writeSaga(t, `project: p
config:
  controls:
    iac:
      enabled: true
      kics: { enabled: true }
components:
  - name: api
    repositories: [{ url: https://example.com/api.git }]
`)
	var out bytes.Buffer
	names, all, err := installNames(&out, nil, toolsInstallOptions{saga: path})
	if err != nil || all {
		t.Fatalf("names %v, all %v, err %v", names, all, err)
	}
	if !slices.Contains(names, "trivy") || slices.Contains(names, "kics") {
		t.Errorf("names = %v, want trivy and not kics", names)
	}
	if !strings.Contains(out.String(), `needs "kics", which Draugr cannot provision. Install it separately`) ||
		!strings.Contains(out.String(), "pull it with `docker pull "+tools.KICSImage+"`") {
		t.Errorf("output does not name the pull:\n%s (names %v)", out.String(), names)
	}
}

// The plan above already names every current tool, with its version and where it lives. Repeating
// the list afterwards reads as a second check that found something different, and on a full
// install it buries the one line describing what happened under seven describing what did not.
func TestInstallReportsWhatChangedAndCountsTheRest(t *testing.T) {
	stubDetect(t, map[string]string{"trivy": "0.69.3", "gitleaks": "8.30.1"})
	var out bytes.Buffer
	install := func(name string) (tools.Installed, error) {
		if name == "syft" {
			return tools.Installed{Name: name, Version: "1.49.0", Path: "/bin/syft"}, nil
		}
		return tools.Installed{Name: name, Version: "x", Path: "/bin/" + name, AlreadyPresent: true}, nil
	}
	err := runToolsInstall(&out, strings.NewReader(""), []string{"trivy", "gitleaks", "syft"}, false,
		toolsInstallOptions{yes: true}, install)
	if err != nil {
		t.Fatal(err)
	}

	got := out.String()
	after := got[strings.Index(got, "Proceed")+1:] // the plan legitimately names them; the log must not
	if strings.Contains(after, "already installed") {
		t.Errorf("the current tools were listed a second time:\n%s", got)
	}
	if !strings.Contains(got, "2 tools unchanged.") {
		t.Errorf("the unchanged tools should still be accounted for:\n%s", got)
	}
	if !strings.Contains(got, "✓ syft 1.49.0") {
		t.Errorf("the one thing that happened is missing:\n%s", got)
	}
}

// A tool that turns out not to be current after all is installed here, not skipped, so the case
// worth seeing stays loud even though the quiet one went silent.
func TestInstallStillNamesAToolItReplaced(t *testing.T) {
	stubDetect(t, map[string]string{"trivy": "0.69.3"})
	var out bytes.Buffer
	install := func(name string) (tools.Installed, error) {
		// Present at the pinned version by the plan's reckoning, but the checksum did not match.
		return tools.Installed{Name: name, Version: "0.69.3", Path: "/bin/" + name}, nil
	}
	if err := runToolsInstall(&out, strings.NewReader(""), []string{"trivy", "syft"}, false,
		toolsInstallOptions{yes: true}, install); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "✓ trivy 0.69.3") {
		t.Errorf("a replaced binary has to be named:\n%s", out.String())
	}
	if strings.Contains(out.String(), "unchanged") {
		t.Errorf("nothing was unchanged:\n%s", out.String())
	}
}

// The plan's count and the log's count describe the same tools, so they have to match.
//
// They used to drift over semgrep, which was planned like everything else and installed by
// something else, so a full install reported one fewer unchanged tool than the plan had just
// called current. Two numbers about the same thing disagreeing is worse than either alone, and the
// invariant is worth keeping now that the cause is gone.
func TestInstallCountsAgreeAcrossEveryTool(t *testing.T) {
	// Everything the real command would plan, current except syft, the shape the report described.
	current := map[string]string{}
	catalog := tools.Catalog()
	for _, name := range tools.Installable() {
		if name == "syft" {
			continue
		}
		current[catalog[name].Binary] = installVersion(t, name)
	}

	stubDetect(t, current)
	var out bytes.Buffer
	install := func(name string) (tools.Installed, error) {
		return tools.Installed{
			Name: name, Version: "x", Path: "/bin/" + name, AlreadyPresent: name != "syft",
		}, nil
	}
	// No names at all is the full install, which is where semgrep enters the plan.
	if err := runToolsInstall(&out, strings.NewReader(""), nil, true,
		toolsInstallOptions{yes: true}, install); err != nil {
		t.Fatal(err)
	}

	got := out.String()
	planned := regexp.MustCompile(`(\d+) already current`).FindStringSubmatch(got)
	logged := regexp.MustCompile(`(\d+) tools? unchanged`).FindStringSubmatch(got)
	if planned == nil || logged == nil {
		t.Fatalf("both counts should be printed:\n%s", got)
	}
	if planned[1] != logged[1] {
		t.Errorf("the plan says %s current, the log says %s unchanged:\n%s", planned[1], logged[1], got)
	}
}

// installVersion is the version `tools install` would fetch for a tool, which is what has to be
// present for it to count as current.
func installVersion(t *testing.T, name string) string {
	t.Helper()
	if spec, ok := tools.Spec(name); ok {
		return spec.Version
	}
	// One place to ask, rather than a branch per install path. This helper listed them individually
	// and so did not know about the one added after it was written.
	if v := tools.ManagedVersion(name); v != "" {
		return v
	}
	t.Fatalf("%s is installable but has no pinned version by any method", name)
	return ""
}

// Installing semgrep is work, so it is planned, confirmed and reported as work.
//
// It used to be none of those: the plan named it without counting it, the prompt did not gate it,
// and the run printed an instruction to go and run something else. Each of those was correct while
// Draugr could not install it, and each is now a claim about work that does happen.
func TestInstallingSemgrepIsPlannedAndConfirmedLikeAnythingElse(t *testing.T) {
	// semgrep absent, one other tool current. The count line is only rendered when something is
	// already satisfied, and the count is what this is about.
	trivy, _ := tools.Spec("trivy")
	stubDetect(t, map[string]string{"trivy": trivy.Version})
	var out bytes.Buffer
	called := 0
	install := func(name string) (tools.Installed, error) {
		if name != "semgrep" {
			return tools.Installed{Name: name, AlreadyPresent: true}, nil
		}
		called++
		return tools.Installed{Name: name, Version: tools.PythonVersion(name), Path: "/x/" + name}, nil
	}
	priorTTY := isTTY
	t.Cleanup(func() { isTTY = priorTTY })
	isTTY = func(io.Reader) bool { return true }

	// "y" on a terminal: the prompt has something to gate now.
	if err := runToolsInstall(&out, strings.NewReader("y\n"), []string{"semgrep", "trivy"}, false,
		toolsInstallOptions{}, install); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	if !strings.Contains(got, "Proceed?") {
		t.Errorf("real work should be confirmed:\n%s", got)
	}
	// trivy is current, so only semgrep is actually installed.
	if called != 1 {
		t.Errorf("installed %d time(s), want 1", called)
	}
	if !strings.Contains(got, "1 tool to install") {
		t.Errorf("semgrep should be counted as work:\n%s", got)
	}
}

// The gate still has to exist for what Draugr really does download. The point is that it gates
// downloads, not that it is gone.
func TestARealDownloadStillAsks(t *testing.T) {
	stubDetect(t, nil)
	var out bytes.Buffer
	priorTTY := isTTY
	t.Cleanup(func() { isTTY = priorTTY })
	isTTY = func(io.Reader) bool { return true }

	called := 0
	install := func(string) (tools.Installed, error) {
		called++
		return tools.Installed{Name: "syft", Version: "1", Path: "/bin/syft"}, nil
	}
	// "n". Declining proves the prompt was real rather than printed and ignored.
	if err := runToolsInstall(&out, strings.NewReader("n\n"), []string{"syft"}, false,
		toolsInstallOptions{}, install); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "Proceed?") {
		t.Errorf("a real download should be approved first:\n%s", out.String())
	}
	if called != 0 {
		t.Errorf("declined, but installed %d tool(s)", called)
	}
}

// `draugr tools install --all` means "everything this host can have". A tool whose
// runtime is not on the machine is not something the command was asked for and failed to do, and
// refusing the batch over it fails nine installs to report a tenth, usually a scanner the
// descriptor never names.
func TestRunToolsInstallAllSkipsAToolWhoseRuntimeIsAbsent(t *testing.T) {
	stubDetect(t, map[string]string{})
	var out bytes.Buffer
	var installed []string
	install := func(name string) (tools.Installed, error) {
		if name == "govulncheck" {
			return tools.Installed{}, fmt.Errorf("no `go` is on PATH: %w", tools.ErrRuntimeMissing)
		}
		installed = append(installed, name)
		return tools.Installed{Name: name, Version: "1.0.0", Path: "/x/" + name}, nil
	}
	if err := runToolsInstall(&out, nil, nil, true, toolsInstallOptions{yes: true}, install); err != nil {
		t.Fatalf("one absent runtime failed the whole batch: %v\n%s", err, out.String())
	}
	if slices.Contains(installed, "govulncheck") {
		t.Error("govulncheck reported as installed when its runtime is absent")
	}
	if len(installed) == 0 {
		t.Fatal("nothing else was installed")
	}
	// Named and with the command to run, so a reader does not have to work out which of ten rows
	// it was.
	for _, want := range []string{"govulncheck", "draugr tools install govulncheck"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("the skipped line never said %q:\n%s", want, out.String())
		}
	}
}

// Asking for a tool by name and being told it worked is the guarantee worth keeping, and the one
// every pipeline relies on. A missing runtime is still a failure there.
func TestRunToolsInstallNamedStillFailsOnAnAbsentRuntime(t *testing.T) {
	stubDetect(t, map[string]string{})
	var out bytes.Buffer
	install := func(string) (tools.Installed, error) {
		return tools.Installed{}, fmt.Errorf("no `go` is on PATH: %w", tools.ErrRuntimeMissing)
	}
	err := runToolsInstall(&out, nil, []string{"govulncheck"}, false, toolsInstallOptions{yes: true}, install)
	if err == nil {
		t.Fatal("a named install with no runtime reported success")
	}
	if !strings.Contains(out.String(), "✗ govulncheck") {
		t.Errorf("the named failure should be flagged as one:\n%s", out.String())
	}
}

// Everything that is not a missing runtime still fails the batch. A download that 404s, a checksum
// that does not match and a disk that is full are all the command failing at what it was asked.
func TestRunToolsInstallAllStillFailsOnAnOrdinaryError(t *testing.T) {
	stubDetect(t, map[string]string{})
	var out bytes.Buffer
	install := func(name string) (tools.Installed, error) {
		if name == "trivy" {
			return tools.Installed{}, errors.New("checksum mismatch")
		}
		return tools.Installed{Name: name, Version: "1.0.0", Path: "/x/" + name}, nil
	}
	if err := runToolsInstall(&out, nil, nil, true, toolsInstallOptions{yes: true}, install); err == nil {
		t.Fatal("a checksum mismatch in the batch reported success")
	}
}

// The JSON is what a pipeline gates on, and it reported success while every upstream was
// unreachable. "Could not reach npm" read as "current", which is the one confusion this format
// exists to prevent and the table mode already avoided.
func TestToolsOutdatedJSONFailsWhenAnUpstreamCouldNotBeAsked(t *testing.T) {
	// A transport that refuses, rather than proxy variables that ask the process to refuse.
	// http.ProxyFromEnvironment reads the environment once and caches it, so setting those
	// variables from inside a test works only while nothing has read them first, and whether
	// anything has is a property of the dependency graph. It is also faster than dialing.
	var out bytes.Buffer
	err := runToolsOutdated(context.Background(), &out, true, unreachableClient())
	if err == nil {
		t.Fatal("every upstream unreachable and the exit code said success")
	}
	if !strings.HasSuffix(err.Error(), " tools could not be compared") {
		t.Errorf("err = %v, want a count that agrees with its noun", err)
	}
	// The rows are written even so, because a pipeline wants both the reasons and the failure.
	var rows []struct {
		Tool   string `json:"tool"`
		Behind bool   `json:"behind"`
		Error  string `json:"error"`
	}
	if err := json.Unmarshal(out.Bytes(), &rows); err != nil {
		t.Fatalf("the document was not written: %v\n%s", err, out.String())
	}
	if len(rows) == 0 {
		t.Fatal("no rows")
	}
	for _, r := range rows {
		if r.Error == "" {
			t.Errorf("%s reports no error though nothing could be reached", r.Tool)
		}
		// The trap this documents: unreachable and current are both `behind: false`, so a
		// consumer reading that field alone cannot tell them apart.
		if r.Behind {
			t.Errorf("%s is marked behind on an answer nobody got", r.Tool)
		}
	}
}

// unreachableClient answers every request with a failure, whatever the URL.
// The command beside a tool that is behind installs the upstream's version. Without --version it
// installs the pin, which is the version the row reports as behind.
func TestToolsOutdatedSuggestsTheUpstreamVersion(t *testing.T) {
	client := &http.Client{Transport: roundTripperFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/aquasecurity/trivy/releases/latest" {
			return &http.Response{StatusCode: http.StatusFound, Request: r, Body: http.NoBody,
				Header: http.Header{"Location": {"https://github.com/aquasecurity/trivy/releases/tag/v99.1.0"}}}, nil
		}
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{},
			Body: io.NopCloser(strings.NewReader(`{"message":"not this one"}`)), Request: r}, nil
	})}
	var out bytes.Buffer
	_ = runToolsOutdated(context.Background(), &out, false, client) // the other upstreams answer nothing usable
	if !strings.Contains(out.String(), "draugr tools install trivy --version 99.1.0") {
		t.Errorf("the hint does not install the upstream's version:\n%s", out.String())
	}
}

// govulncheck at its own pin and built with a Go older than the newest stable one is behind, and
// the row names both Go releases and the command that builds with the newer one.
func TestToolsOutdatedNamesTheGoAGoBuiltToolIsBuiltWith(t *testing.T) {
	pinned, pinnedGo := tools.PinnedVersion("govulncheck"), tools.GoToolchain("govulncheck")
	client := &http.Client{Transport: roundTripperFunc(func(r *http.Request) (*http.Response, error) {
		body := `{"message":"not this one"}`
		switch {
		case strings.HasSuffix(r.URL.Path, "/golang/vuln/tags"):
			body = `[{"name":"v` + pinned + `"}]`
		case r.URL.Host == "go.dev":
			body = `[{"version":"go1.99.1","stable":true}]`
		}
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{},
			Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
	})}
	var out bytes.Buffer
	_ = runToolsOutdated(context.Background(), &out, false, client) // the other upstreams answer nothing usable
	for _, want := range []string{
		pinned + " · " + pinnedGo, pinned + " · go1.99.1",
		"GOTOOLCHAIN=go1.99.1 draugr tools install govulncheck --force",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("the table does not say %q:\n%s", want, out.String())
		}
	}

	out.Reset()
	_ = runToolsOutdated(context.Background(), &out, true, client)
	var rows []struct {
		Tool     string `json:"tool"`
		PinnedGo string `json:"pinnedGo"`
		LatestGo string `json:"latestGo"`
		Behind   bool   `json:"behind"`
	}
	if err := json.Unmarshal(out.Bytes(), &rows); err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if r.Tool == "govulncheck" && (r.PinnedGo != pinnedGo || r.LatestGo != "go1.99.1" || !r.Behind) {
			t.Errorf("govulncheck row = %+v", r)
		}
	}
}

// Both halves moved, the tool's release and the Go minor: the command names both, and --version
// makes --force unnecessary. A Go patch release beside a new tool release is not named, because it
// loads the same modules.
func TestOutdatedInstallWithBothHalvesMoved(t *testing.T) {
	d := tools.Drift{Tool: "govulncheck", Pinned: "1.9.0", Latest: "1.10.0", PinnedGo: "go1.27.3", LatestGo: "go1.28.0"}
	if got, want := outdatedInstall(d), "GOTOOLCHAIN=go1.28.0 draugr tools install govulncheck --version 1.10.0"; got != want {
		t.Errorf("outdatedInstall = %q, want %q", got, want)
	}
	d.LatestGo = "go1.27.4"
	if got, want := outdatedInstall(d), "draugr tools install govulncheck --version 1.10.0"; got != want {
		t.Errorf("outdatedInstall with a Go patch = %q, want %q", got, want)
	}
}

func unreachableClient() *http.Client {
	return &http.Client{Transport: roundTripperFunc(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("no route to host")
	})}
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// inADescriptorDir runs a test inside a temporary directory holding one descriptor, because the
// question this adds is asked from the reading of the working directory.
func inADescriptorDir(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	body := `project: p
release:
  version: "1.0"
config:
  controls:
    secrets:
      enabled: true
components:
  - name: api
    repositories:
      - url: .
`
	if err := os.WriteFile(filepath.Join(dir, "draugr.saga.yaml"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	prior, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(prior) })
}

// TestTheDescriptorBesideYouIsTheAnswer.
//
// Twelve binaries on a machine is a dozen more things to trust, patch and explain, and a small
// service runs three of them. The file that says which three is the one somebody already wrote.
func TestTheDescriptorBesideYouIsTheAnswer(t *testing.T) {
	inADescriptorDir(t)

	var out bytes.Buffer
	got, all, err := installNames(&out, nil, toolsInstallOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if all {
		t.Error("a descriptor was beside it and it asked for the whole catalog")
	}
	if !slices.Contains(got, "gitleaks") {
		t.Errorf("the descriptor's own scanner is missing: %v", got)
	}
	if slices.Contains(got, "nuclei") || slices.Contains(got, "kube-bench") {
		t.Errorf("tools nothing here runs were included: %v", got)
	}
	// Named, because a command that reads a file nobody pointed it at has to say which one.
	if !strings.Contains(out.String(), "draugr.saga.yaml") {
		t.Errorf("it did not say which descriptor it read:\n%s", out.String())
	}
}

// TestTheWholeCatalogIsAskedFor. It is a dozen downloads and a dozen things to keep patched, which
// is a decision rather than somewhere you arrive by typing less.
func TestTheWholeCatalogIsAskedFor(t *testing.T) {
	inADescriptorDir(t)

	var out bytes.Buffer
	_, all, err := installNames(&out, nil, toolsInstallOptions{all: true})
	if err != nil {
		t.Fatal(err)
	}
	if !all {
		t.Error("--all did not ask for the whole catalog")
	}
}

// TestAnExplicitRequestIsUnchanged. Naming tools, or naming a descriptor, already said what was
// wanted, and reading the directory over the top of that would be the tool not listening.
func TestAnExplicitRequestIsUnchanged(t *testing.T) {
	inADescriptorDir(t)

	var out bytes.Buffer
	got, all, err := installNames(&out, []string{"trivy"}, toolsInstallOptions{})
	if err != nil || all || len(got) != 1 || got[0] != "trivy" {
		t.Errorf("naming a tool gave %v (all=%v, err=%v)", got, all, err)
	}
	if strings.Contains(out.String(), "draugr.saga.yaml") {
		t.Errorf("it read the directory over an explicit request:\n%s", out.String())
	}
}

// The KICS image and the Go that builds Draugr are rows of their own. Neither is something a user
// installs, so the row says it comes with a release rather than offering an install command, and
// the KICS row shows enough of each digest to tell them apart while the JSON carries the whole.
func TestToolsOutdatedReportsTheKICSImageAndTheBuildGo(t *testing.T) {
	const newDigest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	client := &http.Client{Transport: roundTripperFunc(func(r *http.Request) (*http.Response, error) {
		body := `{"message":"not this one"}`
		switch {
		case r.URL.Path == "/Checkmarx/kics/releases/latest":
			return &http.Response{StatusCode: http.StatusFound, Request: r, Body: http.NoBody,
				Header: http.Header{"Location": {"https://github.com/Checkmarx/kics/releases/tag/v9.9.9"}}}, nil
		case r.URL.Host == "hub.docker.com":
			body = `{"name":"v9.9.9","digest":"` + newDigest + `"}`
		case r.URL.Host == "go.dev":
			body = `[{"version":"` + tools.BuildGo + `1","stable":true}]`
		}
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{},
			Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
	})}
	var out bytes.Buffer
	_ = runToolsOutdated(context.Background(), &out, false, client) // the other upstreams answer nothing usable
	for _, want := range []string{
		"9.9.9 · sha256:0123456789ab",
		strings.TrimPrefix(tools.BuildGo, "go") + "1",
		"comes with a Draugr release",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("the table does not say %q:\n%s", want, out.String())
		}
	}
	if strings.Contains(out.String(), "draugr tools install kics") || strings.Contains(out.String(), "draugr tools install go ") {
		t.Errorf("the table offers to install a pin nothing installs:\n%s", out.String())
	}

	out.Reset()
	_ = runToolsOutdated(context.Background(), &out, true, client)
	var rows []struct {
		Tool         string `json:"tool"`
		Pinned       string `json:"pinned"`
		Latest       string `json:"latest"`
		PinnedDigest string `json:"pinnedDigest"`
		LatestDigest string `json:"latestDigest"`
		Behind       bool   `json:"behind"`
	}
	if err := json.Unmarshal(out.Bytes(), &rows); err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, r := range rows {
		switch r.Tool {
		case tools.KICSRow:
			seen++
			if r.Pinned != tools.KICSVersion || r.Latest != "9.9.9" || r.LatestDigest != newDigest ||
				!strings.HasSuffix(tools.KICSImage, "@"+r.PinnedDigest) || !r.Behind {
				t.Errorf("kics row = %+v", r)
			}
		case tools.GoRow:
			seen++
			if "go"+r.Pinned != tools.BuildGo || "go"+r.Latest != tools.BuildGo+"1" || !r.Behind {
				t.Errorf("go row = %+v", r)
			}
		}
	}
	if seen != 2 {
		t.Errorf("%d of the kics and go rows in the JSON:\n%s", seen, out.String())
	}
}
