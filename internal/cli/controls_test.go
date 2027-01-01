package cli

import (
	"bytes"
	"strings"
	"testing"

	"github.com/draugr-dev/draugr/internal/builtins"
)

func TestRunControls(t *testing.T) {
	var out bytes.Buffer
	if err := runControls(&out, builtins.Registry(), false, ""); err != nil {
		t.Fatalf("runControls: %v", err)
	}
	s := out.String()
	// Header + a few known controls with their default scanners.
	for _, want := range []string{
		"Control", "Scanners", "Purpose",
		"images", "trivy",
		"secrets", "gitleaks",
		"sast", "semgrep",
		"headers", "draugr-headers",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("controls output missing %q\n%s", want, s)
		}
	}
	// gosec is an opt-in sast scanner → marked with * + a footnote.
	if !strings.Contains(s, "gosec*") || !strings.Contains(s, "opt-in scanner") {
		t.Errorf("expected gosec marked opt-in with a footnote\n%s", s)
	}
	// The key a descriptor takes is not the scanner's name where that has a hyphen.
	_, footnote, _ := strings.Cut(s, "a name with a hyphen is camelCase: ")
	if line, _, _ := strings.Cut(footnote, "\n"); !strings.Contains(line, "mendSca") || strings.Contains(line, "gosec") {
		t.Errorf("the footnote lists %q; want the keys that differ from their scanner's name", line)
	}
}

func TestControlsCommandViaCobra(t *testing.T) {
	cmd := newControlsCommand()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetArgs(nil)
	if err := cmd.Execute(); err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if !strings.Contains(out.String(), "sast") {
		t.Errorf("output = %q", out.String())
	}
}

// The argument has to reach runControls. Every other test here calls that function directly, so
// a name that never left the Cobra layer would list every control and look entirely correct.
func TestControlsArgumentNarrowsToOneControl(t *testing.T) {
	cmd := newControlsCommand()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"secrets"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("Execute: %v", err)
	}
	s := out.String()
	if !strings.Contains(s, "secrets") {
		t.Errorf("the control asked for is missing:\n%s", s)
	}
	if strings.Contains(s, "sast") {
		t.Errorf("asked for one control, got the whole table:\n%s", s)
	}
}

func TestControlsShowsWhoPublishesEachScanner(t *testing.T) {
	var buf bytes.Buffer
	if err := runControls(&buf, builtins.Registry(), false, ""); err != nil {
		t.Fatal(err)
	}
	out := buf.String()

	if !strings.Contains(out, "PUBLISHERS") {
		t.Fatalf("no provenance section:\n%s", out)
	}
	// The question this answers: reading the control table, draugr-headers and gitleaks look
	// alike, and one of them is somebody else's binary.
	for _, want := range []string{"draugr", "aquasecurity", "projectdiscovery", "securego"} {
		if !strings.Contains(out, want) {
			t.Errorf("origin %q missing:\n%s", want, out)
		}
	}
	// Draugr's own scanners come first. The reader is usually asking which are *not* ours.
	i := strings.Index(out, "PUBLISHERS")
	rest := out[i:]
	if strings.Index(rest, "draugr ") > strings.Index(rest, "aquasecurity") {
		t.Error("draugr is not listed first")
	}
}

func TestEveryRegisteredScannerDeclaresAnOrigin(t *testing.T) {
	// An unlabeled scanner would render as "unknown", which is honest but is a gap in the roster.
	// And the roster is only useful if it is complete.
	for _, s := range builtins.Registry().Scanners() {
		if s.Info().Origin == "" {
			t.Errorf("scanner %q declares no Origin, so nothing says who publishes it", s.Info().Name)
		}
	}
}

// The point of --options is that "accepts nothing" is a statement rather than a silence: a
// reader who cannot tell it apart from "not documented yet" takes the opposite next step.
func TestControlsOptionsListsEveryScannerIncludingTheOnesWithNoOptions(t *testing.T) {
	var out bytes.Buffer
	if err := runControls(&out, builtins.Registry(), true, ""); err != nil {
		t.Fatalf("controls --options: %v", err)
	}
	got := out.String()
	for _, want := range []string{
		"What each scanner accepts in its Saga block:",
		"productToken",                          // a required option, from mend-sca
		"expiryWarnDays",                        // an optional one, from draugr-tls
		"no options, configured by choosing it", // gitleaks and the rest
	} {
		if !strings.Contains(got, want) {
			t.Errorf("controls --options is missing %q\n%s", want, got)
		}
	}
}

// Without the flag the output stays an overview, and says where the detail is.
func TestControlsWithoutOptionsPointsAtThem(t *testing.T) {
	var out bytes.Buffer
	if err := runControls(&out, builtins.Registry(), false, ""); err != nil {
		t.Fatalf("controls: %v", err)
	}
	got := out.String()
	if strings.Contains(got, "What each scanner accepts") {
		t.Error("the option list should stay behind the flag")
	}
	if !strings.Contains(got, "draugr controls --options") {
		t.Error("a reader who needs the options has no way to find out they exist")
	}
}

// `--options` across eleven controls is a screenful you scroll past to find the one you were
// writing.
func TestControlsNarrowsToOneControl(t *testing.T) {
	var out bytes.Buffer
	if err := runControls(&out, builtins.Registry(), true, "secrets"); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	if !strings.Contains(got, "gitleaks") {
		t.Errorf("the named control's scanner is missing:\n%s", got)
	}
	for _, other := range []string{"semgrep", "trivy-fs", "nuclei"} {
		if strings.Contains(got, other) {
			t.Errorf("%q belongs to another control and should not be listed:\n%s", other, got)
		}
	}
}

// A name that is not a control must say so. An empty table reads as "this control has no
// scanners", which is a different and worse answer than "there is no such control".
func TestControlsRejectsANameThatIsNotAControl(t *testing.T) {
	var out bytes.Buffer
	err := runControls(&out, builtins.Registry(), false, "secretz")
	if err == nil {
		t.Fatal("an unknown control printed an empty table")
	}
	for _, want := range []string{"secretz", "secrets", "it has:"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the error should contain %q: %v", want, err)
		}
	}
}
