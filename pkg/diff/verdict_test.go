package diff

import (
	"bytes"
	"strings"
	"testing"

	"github.com/draugr-dev/draugr/pkg/sarif"
)

// verdictChange is a change that adds a leaked key at P1 and a vulnerable package at P2, fixes a SQL
// injection at P2, and leaves a P3 where it was, under a gate on new P1s.
func verdictChange() Result {
	base := sarif.Report{Results: []sarif.Result{
		{RuleID: "python.flask.tainted-sql-string", Level: sarif.LevelError, Priority: "P2", Tool: "semgrep",
			Control: "sast", Location: sarif.Location{URI: "app/db.py", StartLine: 42},
			Message: "Detected user input flowing into a raw SQL string"},
		{RuleID: "DS-0002", Level: sarif.LevelWarning, Priority: "P3", Tool: "trivy", Control: "iac",
			Location: sarif.Location{URI: "app/Dockerfile", StartLine: 1}, Message: "Image user should not be 'root'"},
	}}
	head := sarif.Report{Results: []sarif.Result{
		base.Results[1],
		{RuleID: "aws-access-token", Level: sarif.LevelError, Priority: "P1", Tool: "gitleaks", Control: "secrets",
			Location: sarif.Location{URI: "config/settings.py", StartLine: 7},
			Message:  "aws-access-token has detected secret for file config/settings.py."},
		{RuleID: "CVE-2025-66418", Level: sarif.LevelWarning, Priority: "P2", Tool: "trivy", Control: "sca",
			Location: sarif.Location{URI: "requirements.txt", StartLine: 3},
			Message:  "urllib3: unbounded decompression chain",
			Package:  &sarif.Package{Name: "urllib3", Version: "1.26.5", FixedVersion: "2.6.0", Ecosystem: "pip"}},
	}}
	r := Compare(base, head)
	r.Gate = Gate{FailOnPriority: "P1"}
	r.Tripped = r.GateNew("", "P1")
	return r
}

// named is every string the change's findings could be recognized by.
func named(r Result) []string {
	var out []string
	for _, fs := range [][]sarif.Result{r.New, r.Fixed, r.Unchanged} {
		for _, f := range fs {
			out = append(out, f.RuleID, f.Location.URI, f.Message)
			if f.Package != nil {
				out = append(out, f.Package.Name)
			}
		}
	}
	return out
}

// The comment `--publish` posts under --view verdict is the gate and the count of new and fixed
// findings in each band, and no finding row: on a public repository the comment is as readable as the
// pull request.
func TestTheVerdictCommentCountsAndNamesNothing(t *testing.T) {
	r := verdictChange()
	var b bytes.Buffer
	if err := Render(&b, "markdown", r, Options{View: View("verdict")}); err != nil {
		t.Fatal(err)
	}
	want := "## Draugr diff\n\n" +
		"❌ **FAIL** · 🔺 2 new · ✅ 1 fixed · 1 unchanged\n\n" +
		"_new_ · **1 P1** · **1 P2** · 0 P3 · 0 P4<br>\n" +
		"_fixed_ · 0 P1 · **1 P2** · 0 P3 · 0 P4<br>\n" +
		"_unchanged_ · 0 P1 · 0 P2 · **1 P3** · 0 P4\n\n" +
		"_Gate: fails on any P1 this change introduces._\n\n"
	if got := b.String(); got != want {
		t.Errorf("the verdict comment:\n--- want ---\n%s\n--- got ---\n%s", want, got)
	}
}

// The terminal under --view verdict says the same and lists nothing either, whatever a finding is
// recognized by.
func TestTheVerdictConsoleNamesNothing(t *testing.T) {
	t.Setenv("COLUMNS", "")
	r := verdictChange()
	for _, format := range []string{"console", "markdown"} {
		var b bytes.Buffer
		if err := Render(&b, format, r, Options{View: View("verdict")}); err != nil {
			t.Fatal(err)
		}
		out := b.String()
		for _, n := range named(r) {
			if strings.Contains(out, n) {
				t.Errorf("%s: the verdict view prints %q, which names a finding:\n%s", format, n, out)
			}
		}
		for _, want := range []string{"FAIL", "fixed", "fails on any P1 this change introduces"} {
			if !strings.Contains(out, want) {
				t.Errorf("%s: the verdict view leaves out %q:\n%s", format, want, out)
			}
		}
	}
}

// A change that fixed nothing and added nothing still says so in both strips, since a reader of the
// verdict alone has nothing else to read the counts from.
func TestTheVerdictViewCountsZeroes(t *testing.T) {
	t.Setenv("COLUMNS", "")
	r := Result{Gate: Gate{FailOnPriority: "P1"}, Unchanged: []sarif.Result{{RuleID: "u", Priority: "P3"}}}
	var b bytes.Buffer
	if err := Render(&b, "console", r, Options{View: View("verdict")}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{" new        0 P1 0 P2 0 P3 0 P4\n", " fixed      0 P1 0 P2 0 P3 0 P4\n"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("want %q:\n%s", want, b.String())
		}
	}
}

// JSON and SARIF are what a pipeline parses and code scanning receives, and the view changes neither.
func TestTheVerdictViewLeavesTheMachineFormatsAlone(t *testing.T) {
	r := verdictChange()
	for _, format := range []string{"json", "sarif"} {
		var want, got bytes.Buffer
		if err := Render(&want, format, r, Options{View: ViewFindings}); err != nil {
			t.Fatal(err)
		}
		if err := Render(&got, format, r, Options{View: View("verdict")}); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(want.Bytes(), got.Bytes()) {
			t.Errorf("%s under the verdict view differs from the findings view", format)
		}
		if !strings.Contains(got.String(), "aws-access-token") {
			t.Errorf("%s holds no finding", format)
		}
	}
}
