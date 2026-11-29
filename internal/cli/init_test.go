package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/draugr-dev/draugr/internal/builtins"
	"github.com/draugr-dev/draugr/internal/needs"
)

// init on a Go module with a Dockerfile writes detect and no controls, and the descriptor it wrote,
// loaded and resolved as a scan loads it, turns on exactly the controls and scanners a scan of the
// same directory with no descriptor turns on.
func TestRunInitWritesDetectAndScansWhatAZeroConfigScanDoes(t *testing.T) {
	dir := t.TempDir()
	layout(t, dir, map[string]string{
		"go.mod":     "module x\ngo 1.26\nrequire golang.org/x/text v0.3.0\n",
		"main.go":    "package main\n",
		"Dockerfile": "FROM alpine\n",
	})
	t.Chdir(dir)
	var buf bytes.Buffer
	if err := runInit(".", initOptions{output: DescriptorName}, &buf); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(DescriptorName)
	if err != nil {
		t.Fatalf("expected %s written: %v", DescriptorName, err)
	}
	s := string(data)
	for _, want := range []string{"config:\n  detect: true", "url: .", "# images:"} {
		if !strings.Contains(s, want) {
			t.Errorf("generated Saga missing %q:\n%s", want, s)
		}
	}
	for _, not := range []string{"\n  controls:", "\n  reachability:"} {
		if strings.Contains(s, not) {
			t.Errorf("generated Saga writes %q, which detect decides:\n%s", not, s)
		}
	}
	if n := strings.Count(s, "\n"); n > 12 {
		t.Errorf("generated Saga is %d lines, want about 10:\n%s", n, s)
	}

	res, result, err := loadDetected(t.Context(), DescriptorName, false)
	if err != nil {
		t.Fatalf("generated Saga is not valid: %v", err)
	}
	if result == nil || len(result.Read) != 1 {
		t.Fatalf("detect read %+v, want the one repository", result)
	}
	zero, err := synthesize(".")
	if err != nil {
		t.Fatal(err)
	}
	reg := builtins.Registry()
	if got, want := usesNames(needs.Uses(reg, res.Model)), usesNames(needs.Uses(reg, zero.model)); !slices.Equal(got, want) {
		t.Errorf("the descriptor init wrote runs %v, a scan with no descriptor runs %v", got, want)
	}
	if !reflect.DeepEqual(res.Model.Config.Controls, zero.model.Config.Controls) {
		t.Errorf("controls = %v, zero-config = %v", res.Model.Config.Controls, zero.model.Config.Controls)
	}
	if !reflect.DeepEqual(res.Model.Config.Reachability, zero.model.Config.Reachability) {
		t.Errorf("reachability = %+v, zero-config = %+v", res.Model.Config.Reachability, zero.model.Config.Reachability)
	}
	for _, want := range []string{"gosec", "govulncheck", "semgrep", "gitleaks", "trivy-fs", "trivy-config"} {
		if !slices.Contains(usesNames(needs.Uses(reg, res.Model)), want) {
			t.Errorf("the descriptor init wrote does not run %s", want)
		}
	}
}

func TestRunInitStdout(t *testing.T) {
	var buf bytes.Buffer
	if err := runInit(t.TempDir(), initOptions{output: "-"}, &buf); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "project:") || !strings.Contains(buf.String(), "detect: true") {
		t.Errorf("stdout Saga looks wrong:\n%s", buf.String())
	}
}

func TestRunInitNoOverwrite(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "draugr.saga.yaml")
	if err := os.WriteFile(out, []byte("existing"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := runInit(dir, initOptions{output: out}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("expected refuse-to-overwrite, got %v", err)
	}
	// --force overwrites.
	if err := runInit(dir, initOptions{output: out, force: true}, &bytes.Buffer{}); err != nil {
		t.Errorf("--force should overwrite: %v", err)
	}
}

// init --help describes the file init writes, and says it as the reference does. The help is a copy
// of the behavior that no other test reads, so a change to what init writes leaves it describing the
// old file, and a reader who opens the new one finds something other than what the help promised.
func TestInitHelpDescribesTheFileInitWrites(t *testing.T) {
	dir := t.TempDir()
	layout(t, dir, map[string]string{
		"go.mod":     "module x\ngo 1.26\n",
		"main.go":    "package main\n",
		"Dockerfile": "FROM alpine\n",
	})
	// read before the test moves into the tree
	ref, err := os.ReadFile("../../docs/reference/cli.md")
	if err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	if err := runInit(".", initOptions{output: DescriptorName}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(DescriptorName)
	if err != nil {
		t.Fatal(err)
	}
	written := string(data)
	// The shape the help describes: detect on, and no control named in the file.
	if !strings.Contains(written, "config:\n  detect: true") || strings.Contains(written, "\n  controls:") {
		t.Fatalf("init no longer writes detect and no controls; rewrite its help and this test for what it writes:\n%s", written)
	}

	section := string(ref)
	start := strings.Index(section, "## `draugr init [dir]`")
	if start < 0 {
		t.Fatal("docs/reference/cli.md has no `draugr init [dir]` section")
	}
	section = section[start:]
	if end := strings.Index(section[3:], "\n## "); end >= 0 {
		section = section[:end+3]
	}

	long := newInitCommand().Long
	for _, want := range []string{"config.detect: true", "sca", "secrets", "sast", "draugr doctor", "FOUND", "UNREAD", "imports"} {
		if !strings.Contains(long, want) {
			t.Errorf("init --help does not say %q:\n%s", want, long)
		}
		if !strings.Contains(section, want) {
			t.Errorf("docs/reference/cli.md, under draugr init, does not say %q", want)
		}
	}
	// What init wrote before detect: a scanner per file found, each with a comment.
	for _, stale := range []string{"enables the scanners", "each with a comment"} {
		if strings.Contains(long, stale) {
			t.Errorf("init --help still says %q, which describes a file init no longer writes", stale)
		}
	}
}
