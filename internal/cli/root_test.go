package cli

import (
	"bytes"
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestExecuteUsesProcessArgs(t *testing.T) {
	saved := os.Args
	defer func() { os.Args = saved }()
	os.Args = []string{"draugr", "version"}
	if code := Execute(context.Background()); code != 0 {
		t.Errorf("Execute(version) exit = %d, want 0", code)
	}
}

func TestVersionCommand(t *testing.T) {
	cmd := newRootCommand()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs([]string{"version"})

	if err := cmd.Execute(); err != nil {
		t.Fatalf("execute version: %v", err)
	}
	if !strings.Contains(out.String(), "draugr") {
		t.Fatalf("version output = %q, want it to contain %q", out.String(), "draugr")
	}
}

func TestUnknownCommandFails(t *testing.T) {
	cmd := newRootCommand()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs([]string{"definitely-not-a-command"})

	if err := cmd.Execute(); err == nil {
		t.Fatal("expected error for unknown command, got nil")
	}
}

func TestExecute(t *testing.T) {
	if code := execute(context.Background(), []string{"version"}); code != 0 {
		t.Errorf("execute version = %d, want 0", code)
	}
	if code := execute(context.Background(), []string{"definitely-not-a-command"}); code != 1 {
		t.Errorf("execute bogus = %d, want 1", code)
	}
}

func TestInvalidLogLevelFails(t *testing.T) {
	cmd := newRootCommand()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs([]string{"--log-level", "bogus", "version"})

	if err := cmd.Execute(); err == nil {
		t.Fatal("expected error for invalid log level, got nil")
	}
}

func TestVersionFlagMatchesTheVersionCommand(t *testing.T) {
	// `--version` is what every other CLI accepts, git, docker, kubectl, and every scanner
	// Draugr execs. Without it a container smoke test or a tool-cache probe gets a non-zero exit
	// on "unknown flag", which reads as a broken binary rather than a missing alias.
	run := func(args ...string) string {
		cmd := newRootCommand()
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		cmd.SetArgs(args)
		if err := cmd.Execute(); err != nil {
			t.Fatalf("execute %v: %v", args, err)
		}
		return out.String()
	}
	flag, sub := run("--version"), run("version")
	if flag != sub {
		// Same bytes, so a script parsing one parses the other. Cobra's default template says
		// "draugr version X", which is neither.
		t.Errorf("--version printed %q, version printed %q", flag, sub)
	}
	if !strings.Contains(flag, "draugr") {
		t.Errorf("--version output = %q", flag)
	}
}

// The error a failing run ends on wraps between words on a terminal, keeping each line's indent,
// and reaches a file or a pipe as the error wrote it.
func TestTheExitErrorFitsTheTerminal(t *testing.T) {
	err := errors.New("policy verdict: fail; the scan is also incomplete: 2 caveats fail it under config.gate.failOnCaveats\n" +
		"  - a problem listed under it that runs on well past the edge of an eighty-column terminal window")

	t.Setenv("COLUMNS", "")
	var b bytes.Buffer
	writeExitError(&b, err)
	if want := "draugr: " + err.Error() + "\n"; b.String() != want {
		t.Errorf("with no terminal:\n%s\nwant it as the error wrote it", b.String())
	}

	t.Setenv("COLUMNS", "80")
	b.Reset()
	writeExitError(&b, err)
	lines := strings.Split(strings.TrimSuffix(b.String(), "\n"), "\n")
	for _, line := range lines {
		if n := utf8.RuneCountInString(line); n > 80 {
			t.Errorf("line %q is %d wide, want at most 80", line, n)
		}
	}
	if got, want := strings.Join(strings.Fields(b.String()), " "), strings.Join(strings.Fields("draugr: "+err.Error()), " "); got != want {
		t.Errorf("words = %q, want %q", got, want)
	}
	if last := lines[len(lines)-1]; !strings.HasPrefix(last, "  ") {
		t.Errorf("last line %q lost the indent of the line it wrapped from", last)
	}
}

// On a terminal as narrow as a phone-sized recording, the closing error still fits, and no line ends
// on a key whose value went to the next one or a count whose noun did.
func TestTheExitErrorKeepsKeysAndCountsWhole(t *testing.T) {
	err := errors.New("policy verdict: fail; the scan is also incomplete: 2 caveats fail it under config.gate.failOnCaveats")
	for _, cols := range []string{"50", "60"} {
		t.Setenv("COLUMNS", cols)
		var b bytes.Buffer
		writeExitError(&b, err)
		for _, line := range strings.Split(strings.TrimSuffix(b.String(), "\n"), "\n") {
			fields := strings.Fields(line)
			last := fields[len(fields)-1]
			if n := utf8.RuneCountInString(line); n > 60 || cols == "50" && n > 50 {
				t.Errorf("at %s columns, line %q is %d wide", cols, line, n)
			}
			if strings.HasSuffix(last, ":") || strings.Trim(last, "0123456789") == "" {
				t.Errorf("at %s columns, line %q ends apart from what follows it:\n%s", cols, line, b.String())
			}
		}
	}
}
