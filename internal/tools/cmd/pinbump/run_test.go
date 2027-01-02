package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/draugr-dev/draugr/internal/tools"
)

// TestHelperProcess stands in for git, python3, npm and docker when a test runs pinbump with
// fakeCommands. It does nothing when the test binary runs it as a test.
func TestHelperProcess(*testing.T) {
	mode := os.Getenv("PINBUMP_HELPER")
	if mode == "" {
		return
	}
	args := os.Args
	for i, a := range args {
		if a == "--" {
			args = args[i+1:]
			break
		}
	}
	if mode == "fail" {
		os.Exit(3)
	}
	if mode == "nolibs" && strings.HasSuffix(args[1], "find-semgrep-libraries.py") {
		os.Exit(3)
	}
	switch args[0] {
	case "git":
		fmt.Println(os.Getenv("PINBUMP_ROOT"))
	case "npm":
		if mode == "nolock" {
			break
		}
		if err := os.WriteFile("package-lock.json", []byte(`{"lockfileVersion": 3}`), 0o600); err != nil {
			os.Exit(4)
		}
	case "docker":
		if args[1] == "run" {
			fmt.Println(os.Getenv("PINBUMP_COUNT"))
		}
	}
	os.Exit(0)
}

// fakeCommands makes every tool pinbump starts this test binary, answering as TestHelperProcess
// says: mode "fail" exits non-zero, "nolock" is an npm that writes no lockfile, "nolibs" fails only
// the search for the sources of Semgrep's libraries, and anything else succeeds. root is what git names as the checkout.
func fakeCommands(t *testing.T, mode, root string) {
	t.Helper()
	count := os.Getenv("PINBUMP_COUNT")
	if count == "" {
		count = "1234"
	}
	env := append(os.Environ(), "PINBUMP_HELPER="+mode, "PINBUMP_ROOT="+root, "PINBUMP_COUNT="+count)
	argv := func(name string, args []string) []string {
		return append([]string{"-test.run=TestHelperProcess", "--", name}, args...)
	}
	was, wasCtx := command, commandContext
	command = func(name string, args ...string) *exec.Cmd {
		c := exec.Command(os.Args[0], argv(name, args)...) // #nosec G204 G702 -- the test binary itself
		c.Env = env
		return c
	}
	commandContext = func(ctx context.Context, name string, args ...string) *exec.Cmd {
		c := exec.CommandContext(ctx, os.Args[0], argv(name, args)...) // #nosec G204 G702 -- the test binary itself
		c.Env = env
		return c
	}
	t.Cleanup(func() { command, commandContext = was, wasCtx })
}

// noUpstream fails the test if pinbump asks an upstream, for runs that name every version.
func noUpstream(t *testing.T) {
	t.Helper()
	was, wasGo := latestOf, latestGo
	latestOf = func(context.Context, *http.Client, string) (string, error) {
		t.Error("asked an upstream for the latest release")
		return "", errors.New("no upstream in this test")
	}
	latestGo = func(context.Context, *http.Client) (string, error) { return "go1.0", nil }
	t.Cleanup(func() { latestOf, latestGo = was, wasGo })
}

func writeUnder(t *testing.T, root, rel, text string) string {
	t.Helper()
	path := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil { // #nosec G703 -- a path under the test's own temp dir
		t.Fatal(err)
	}
	return path
}

func TestRunRefusesWhatItCannotUse(t *testing.T) {
	noUpstream(t)
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"no tool", nil, "usage: pinbump <tool>"},
		{"too many arguments", []string{"grype", "1", "2", "3"}, "usage: pinbump <tool>"},
		{"too many for the KICS row", []string{tools.KICSRow, "1", "2", "3"}, "usage: pinbump"},
		{"a tool this build does not pin", []string{"no-such-tool"}, "is not a tool this build pins"},
		{"a version that is not one", []string{"grype", "1.2.3; rm"}, "is not a version"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := run(tc.args, &bytes.Buffer{})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("run(%q) = %v, want it to say %q", tc.args, err, tc.want)
			}
		})
	}
}

func TestRunSaysATaskWithNothingToDo(t *testing.T) {
	noUpstream(t)
	var out bytes.Buffer
	pinned := tools.PinnedVersion("grype")
	if err := run([]string{"grype", pinned}, &out); err != nil {
		t.Fatal(err)
	}
	if got := out.String(); got != "grype is already at "+pinned+"\n" {
		t.Errorf("output = %q", got)
	}
}

func TestRunPrintsWhatDescribeWrites(t *testing.T) {
	var out bytes.Buffer
	if err := run([]string{"heading", "grype", "1.0.0", "", "1.1.0", ""}, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "grype") || !strings.Contains(out.String(), "1.1.0") {
		t.Errorf("output = %q", out.String())
	}
}

// Asked for the latest release, a run takes only one shaped like a version: it arrives over the
// network from a name somebody upstream chose.
func TestRunHoldsTheUpstreamToAVersionShape(t *testing.T) {
	noUpstream(t)
	latestOf = func(context.Context, *http.Client, string) (string, error) { return "1.0.0-rc1; echo", nil }
	if err := run([]string{"grype"}, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "not a shape") {
		t.Errorf("an odd tag = %v", err)
	}
	latestOf = func(context.Context, *http.Client, string) (string, error) { return "", errors.New("offline") }
	if err := run([]string{"grype"}, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "offline") {
		t.Errorf("an upstream that cannot answer = %v", err)
	}
}

func TestRunNeedsTheCheckout(t *testing.T) {
	noUpstream(t)
	fakeCommands(t, "fail", "")
	err := run([]string{"grype", "999.0.0"}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "finding the repository root") {
		t.Errorf("no checkout = %v", err)
	}
	err = run([]string{tools.KICSRow, "9.9.9"}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "finding the repository root") {
		t.Errorf("no checkout for the KICS row = %v", err)
	}
}

// The run the weekly bump makes for a release binary: the manifest block moves, version included,
// and the output names both versions.
func TestRunMovesABinaryPin(t *testing.T) {
	noUpstream(t)
	was := tools.PinnedVersion("osv-scanner")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v9.9.9/osv-scanner_linux_amd64" {
			http.NotFound(w, r)
			return
		}
		_, _ = fmt.Fprint(w, "new bytes")
	}))
	defer srv.Close()
	block := "\t\"osv-scanner\": {\n" +
		"\t\tBinary:               \"osv-scanner\",\n" +
		"\t\tVersion:              \"" + was + "\",\n" +
		"\t\tAssets: map[string]Asset{\n" +
		"\t\t\t\"linux/amd64\": {\n" +
		"\t\t\t\tURL:         \"" + srv.URL + "/v" + was + "/osv-scanner_linux_amd64\",\n" +
		"\t\t\t\tURLTemplate: \"" + srv.URL + "/v{version}/osv-scanner_linux_amd64\",\n" +
		"\t\t\t\tSHA256:      \"" + sum("old bytes") + "\",\n" +
		"\t\t\t},\n" +
		"\t\t},\n" +
		"\t},\n"
	root := manifestWith(t, block)
	fakeCommands(t, "ok", root)

	var out bytes.Buffer
	if err := run([]string{"osv-scanner", "v9.9.9"}, &out); err != nil {
		t.Fatal(err)
	}
	if got := out.String(); got != "osv-scanner: "+was+" to 9.9.9\n" {
		t.Errorf("output = %q", got)
	}
	if got := readFile(t, filepath.Join(root, "internal", "tools", "install.go")); !strings.Contains(got, `Version:              "9.9.9"`) {
		t.Errorf("the version did not move:\n%s", got)
	}
}

// Semgrep moves its constant and regenerates its hashes with the checkout's own generator.
func TestRunMovesThePythonPin(t *testing.T) {
	noUpstream(t)
	was := tools.PinnedVersion("semgrep")
	root := t.TempDir()
	install := writeUnder(t, root, "internal/tools/install.go", "package tools\n\nconst semgrepVersion = \""+was+"\"\n")

	fakeCommands(t, "ok", root)
	var out bytes.Buffer
	if err := run([]string{"semgrep", "999.0.0"}, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(readFile(t, install), `const semgrepVersion = "999.0.0"`) {
		t.Errorf("the constant did not move:\n%s", readFile(t, install))
	}

	writeUnder(t, root, "internal/tools/install.go", "package tools\n\nconst semgrepVersion = \""+was+"\"\n")
	fakeCommands(t, "fail", root)
	if err := bumpPython(root, "semgrep", was, "999.0.0"); err == nil || !strings.Contains(err.Error(), "regenerating the semgrep pins") {
		t.Errorf("a generator that fails = %v", err)
	}

	writeUnder(t, root, "internal/tools/install.go", "package tools\n\nconst semgrepVersion = \""+was+"\"\n")
	fakeCommands(t, "nolibs", root)
	if err := bumpPython(root, "semgrep", was, "999.0.0"); err == nil || !strings.Contains(err.Error(), "finding the source of the libraries in semgrep 999.0.0") {
		t.Errorf("a library with no known source = %v", err)
	}
}

// retire.js moves its constant and its package manifest, and takes the lockfile npm resolved.
func TestRunMovesTheNodePin(t *testing.T) {
	noUpstream(t)
	was := tools.PinnedVersion("retire")
	root := t.TempDir()
	node := writeUnder(t, root, "internal/tools/node.go", "package tools\n\nconst retireVersion = \""+was+"\"\n")
	manifest := writeUnder(t, root, "internal/tools/nodepins/retire.package.json",
		"{\n  \"dependencies\": {\n    \"retire\": \""+was+"\"\n  }\n}\n")

	fakeCommands(t, "ok", root)
	if err := run([]string{"retire", "99.0.0"}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(readFile(t, node), `const retireVersion = "99.0.0"`) {
		t.Errorf("the constant did not move:\n%s", readFile(t, node))
	}
	if !strings.Contains(readFile(t, manifest), `"retire": "99.0.0"`) {
		t.Errorf("the manifest did not move:\n%s", readFile(t, manifest))
	}
	if got := readFile(t, filepath.Join(root, "internal/tools/nodepins/retire.package-lock.json")); got != `{"lockfileVersion": 3}` {
		t.Errorf("lockfile = %q", got)
	}
}

func TestBumpNodeStopsBeforeWritingWhatItCannotResolve(t *testing.T) {
	root := t.TempDir()
	writeUnder(t, root, "internal/tools/node.go", "package tools\n\nconst retireVersion = \"1.0.0\"\n")
	manifest := writeUnder(t, root, "internal/tools/nodepins/retire.package.json", `{"dependencies": {"retire": "1.0.0"}}`)

	fakeCommands(t, "fail", root)
	if err := bumpNode(root, "retire", "1.0.0", "2.0.0"); err == nil || !strings.Contains(err.Error(), "resolving retire@2.0.0") {
		t.Errorf("npm failing = %v", err)
	}
	if got := readFile(t, manifest); got != `{"dependencies": {"retire": "1.0.0"}}` {
		t.Errorf("the manifest changed although npm failed: %s", got)
	}

	writeUnder(t, root, "internal/tools/node.go", "package tools\n\nconst retireVersion = \"1.0.0\"\n")
	writeUnder(t, root, "internal/tools/nodepins/retire.package.json", `{"dependencies": {"retire": "0.9.0"}}`)
	if err := bumpNode(root, "retire", "1.0.0", "2.0.0"); err == nil || !strings.Contains(err.Error(), "is not") {
		t.Errorf("a manifest on another version = %v", err)
	}
}

func TestCountKICSQueries(t *testing.T) {
	fakeCommands(t, "ok", "")
	n, err := countKICSQueries(context.Background(), "checkmarx/kics:v9.9.9@sha256:0")
	if err != nil || n != 1234 {
		t.Errorf("count = %d, %v", n, err)
	}

	t.Setenv("PINBUMP_COUNT", "0")
	fakeCommands(t, "ok", "")
	if _, err := countKICSQueries(context.Background(), "checkmarx/kics:v9.9.9@sha256:0"); err == nil || !strings.Contains(err.Error(), "elsewhere") {
		t.Errorf("no queries found = %v", err)
	}

	fakeCommands(t, "fail", "")
	if _, err := countKICSQueries(context.Background(), "checkmarx/kics:v9.9.9@sha256:0"); err == nil || !strings.Contains(err.Error(), "docker pull") {
		t.Errorf("a pull that fails = %v", err)
	}
}

// A Go-built tool moves its version and the Go it is built with, in the checkout's gotool.go.
func TestRunMovesAGoBuiltPin(t *testing.T) {
	noUpstream(t)
	root := t.TempDir()
	path := writeUnder(t, root, "internal/tools/gotool.go", readFile(t, gotoolCopy(t)))
	fakeCommands(t, "ok", root)
	var out bytes.Buffer
	if err := run([]string{"govulncheck", "99.0.0", "go1.99.0"}, &out); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`const govulncheckToolchain = "go1.99.0"`, `const govulncheckVersion = "99.0.0"`} {
		if !strings.Contains(readFile(t, path), want) {
			t.Errorf("gotool.go lacks %s", want)
		}
	}
	if !strings.Contains(out.String(), "govulncheck: ") || !strings.Contains(out.String(), "99.0.0") {
		t.Errorf("output = %q", out.String())
	}
	if err := run([]string{"govulncheck", "99.0.0", "1.99"}, &bytes.Buffer{}); err == nil {
		t.Error("a Go named in another shape was taken")
	}
}

// The build Go's row runs through bumpPin, which says when there is nothing to move and refuses a
// digest, which only the KICS row takes.
func TestRunPassesTheBuildGoRowToBumpPin(t *testing.T) {
	noUpstream(t)
	fakeCommands(t, "ok", t.TempDir())
	current := strings.TrimPrefix(tools.BuildGo, "go")
	var out bytes.Buffer
	if err := run([]string{tools.GoRow, current}, &out); err != nil {
		t.Fatal(err)
	}
	if got := out.String(); got != "go is already at "+current+"\n" {
		t.Errorf("output = %q", got)
	}
	if err := run([]string{tools.GoRow, current, "sha256:0"}, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "not an image") {
		t.Errorf("a digest for the Go = %v", err)
	}
}

// A release missing an asset, or a manifest without the tool's block, leaves the manifest alone.
func TestRunLeavesTheManifestWhenABumpCannotFinish(t *testing.T) {
	noUpstream(t)
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	was := tools.PinnedVersion("osv-scanner")
	block := "\t\"osv-scanner\": {\n" +
		"\t\tBinary:  \"osv-scanner\",\n" +
		"\t\tVersion: \"" + was + "\",\n" +
		"\t\tAssets: map[string]Asset{\n" +
		"\t\t\t\"linux/amd64\": {\n" +
		"\t\t\t\tURLTemplate: \"" + srv.URL + "/v{version}/osv-scanner_linux_amd64\",\n" +
		"\t\t\t},\n" +
		"\t\t},\n" +
		"\t},\n"
	root := manifestWith(t, block)
	before := readFile(t, filepath.Join(root, "internal", "tools", "install.go"))
	fakeCommands(t, "ok", root)
	err := run([]string{"osv-scanner", "9.9.9"}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "the manifest is untouched") {
		t.Errorf("an asset that is not there = %v", err)
	}
	if readFile(t, filepath.Join(root, "internal", "tools", "install.go")) != before {
		t.Error("the manifest changed")
	}

	fakeCommands(t, "ok", manifestWith(t, ""))
	if err := run([]string{"osv-scanner", "9.9.9"}, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "no spec for it") {
		t.Errorf("a manifest without the block = %v", err)
	}
}

func TestBumpNodeNeedsItsFilesAndALockfile(t *testing.T) {
	root := t.TempDir()
	if err := bumpNode(root, "retire", "1.0.0", "2.0.0"); err == nil {
		t.Error("a checkout without node.go was bumped")
	}
	writeUnder(t, root, "internal/tools/node.go", "package tools\n\nconst retireVersion = \"1.0.0\"\n")
	if err := bumpNode(root, "retire", "1.0.0", "2.0.0"); err == nil {
		t.Error("a checkout without the package manifest was bumped")
	}

	writeUnder(t, root, "internal/tools/node.go", "package tools\n\nconst retireVersion = \"1.0.0\"\n")
	manifest := writeUnder(t, root, "internal/tools/nodepins/retire.package.json", `{"dependencies": {"retire": "1.0.0"}}`)
	fakeCommands(t, "nolock", root)
	if err := bumpNode(root, "retire", "1.0.0", "2.0.0"); err == nil || !strings.Contains(err.Error(), "npm wrote no lockfile") {
		t.Errorf("npm writing no lockfile = %v", err)
	}
	if got := readFile(t, manifest); got != `{"dependencies": {"retire": "1.0.0"}}` {
		t.Errorf("the manifest changed with no lockfile to go with it: %s", got)
	}
}
