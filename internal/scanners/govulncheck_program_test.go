package scanners

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const programConfig = `{"config":{"scan_level":"symbol","scan_mode":"binary"}}`

// programAdvisories are one that names a function, one that names only a package, and one that
// names nothing.
const programAdvisories = `
{"osv":{"id":"GO-1","aliases":["CVE-1"],"affected":[{"package":{"name":"stdlib"},"ecosystem_specific":{"imports":[{"path":"net/http","symbols":["Get"]}]}}]}}
{"osv":{"id":"GO-2","aliases":["CVE-2"],"affected":[{"package":{"name":"stdlib"},"ecosystem_specific":{"imports":[{"path":"net/http"}]}}]}}
{"osv":{"id":"GO-3","aliases":["CVE-3"],"affected":[{"package":{"name":"stdlib"}}]}}
{"finding":{"osv":"GO-1","trace":[{"module":"stdlib","version":"v1.24.6"}]}}
{"finding":{"osv":"GO-2","trace":[{"module":"stdlib","version":"v1.24.6"}]}}
{"finding":{"osv":"GO-3","trace":[{"module":"stdlib","version":"v1.24.6"}]}}
`

const programFound = `{"finding":{"osv":"GO-1","trace":[{"module":"stdlib","version":"v1.24.6","package":"net/http","function":"Get"}]}}`

func stdlibFlaw(id string) programFlaw { return programFlaw{"stdlib", "1.24.6", id} }

func readProgram(t *testing.T, path, out string, listed bool) goProgram {
	t.Helper()
	p, err := parseGovulncheckProgram(path, []byte(out), listed)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestAProgramsFunctionsDecideAFlaw(t *testing.T) {
	without := readProgram(t, "bin/a", programConfig+programAdvisories, true)
	with := readProgram(t, "bin/b", programConfig+programAdvisories+programFound, true)
	for _, id := range []string{"GO-1", "CVE-1"} {
		if got := without.States[stdlibFlaw(id)]; got != programAbsent {
			t.Errorf("%s in a program without the function = %q, want absent", id, got)
		}
		if got := with.States[stdlibFlaw(id)]; got != programPresent {
			t.Errorf("%s in a program with the function = %q, want present", id, got)
		}
	}
	// An advisory that names no function gives nothing to look for, so its absence is not shown.
	for _, id := range []string{"CVE-2", "CVE-3"} {
		if got := without.States[stdlibFlaw(id)]; got != programUnknown {
			t.Errorf("%s = %q, want unknown", id, got)
		}
	}
}

func TestAProgramWhoseFunctionsWereNotListedDecidesNothing(t *testing.T) {
	stripped := readProgram(t, "bin/a", programConfig+programAdvisories+programFound, false)
	if stripped.Unread != strippedProgram {
		t.Errorf("Unread = %q, want it to say the program is stripped", stripped.Unread)
	}
	shallow := readProgram(t, "bin/a", strings.Replace(programConfig, `"symbol"`, `"module"`, 1)+programAdvisories, true)
	if shallow.Unread == "" {
		t.Error("a run below symbol level reads as one that listed the functions")
	}
	for _, p := range []goProgram{stripped, shallow} {
		for flaw, state := range p.States {
			if state != programUnknown {
				t.Errorf("%s: %v = %q, want unknown", p.Unread, flaw, state)
			}
		}
	}
}

func TestOneImageFindingStandsForEveryProgramThatHasTheModule(t *testing.T) {
	absent := readProgram(t, "bin/a", programConfig+programAdvisories, true)
	present := readProgram(t, "bin/b", programConfig+programAdvisories+programFound, true)
	stripped := readProgram(t, "bin/c", programConfig+programAdvisories+programFound, false)
	silent := readProgram(t, "bin/d", programConfig, true)
	unread := goProgram{Path: "bin/e", Unread: "the layer is larger than the limit"}
	for name, c := range map[string]struct {
		programs []goProgram
		want     programState
	}{
		"every program lacks it":     {[]goProgram{absent, absent}, programAbsent},
		"one has it":                 {[]goProgram{absent, unread, present}, programPresent},
		"one is stripped":            {[]goProgram{absent, stripped}, programUnknown},
		"one was not read":           {[]goProgram{unread, absent}, programUnknown},
		"govulncheck did not answer": {[]goProgram{absent, silent}, programUnknown},
		"no program has the module":  {nil, programUnknown},
	} {
		// Trivy writes the version with a v and govulncheck may not.
		if got := joinProgramStates(c.programs, []programFlaw{newProgramFlaw("stdlib", "v1.24.6", "CVE-1"), newProgramFlaw("stdlib", "v1.24.6", "GHSA-1")}); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}

func TestProgramOutputThatIsNotAProgramsIsAnError(t *testing.T) {
	for name, out := range map[string]string{
		"nothing":     "",
		"not json":    "{",
		"source mode": `{"config":{"scan_level":"symbol","scan_mode":"source"}}`,
	} {
		if _, err := parseGovulncheckProgram("bin/a", []byte(out), true); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestListsGoFunctionsTellsAStrippedProgram(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("needs the go command to build a program")
	}
	dir := t.TempDir()
	src := filepath.Join(dir, "main.go")
	if err := os.WriteFile(src, []byte("package main\n\nfunc main() { println(1) }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for ldflags, want := range map[string]bool{"": true, "-w": true, "-s -w": false} {
		out := filepath.Join(dir, "program"+strings.ReplaceAll(ldflags, " ", ""))
		cmd := exec.Command("go", "build", "-ldflags="+ldflags, "-o", out, src) // #nosec G204 -- the test's own source and flags
		cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH="+runtime.GOARCH, "CGO_ENABLED=0", "GOFLAGS=")
		if msg, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("build with %q: %v\n%s", ldflags, err, msg)
		}
		if got, err := listsGoFunctions(out); err != nil || got != want {
			t.Errorf("built with %q: %v, %v; want %v", ldflags, got, err, want)
		}
	}
	small := filepath.Join(dir, "program32")
	cmd := exec.Command("go", "build", "-o", small, src) // #nosec G204 -- the test's own source
	cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH=386", "CGO_ENABLED=0", "GOFLAGS=")
	if msg, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build for 32 bits: %v\n%s", err, msg)
	}
	if got, err := listsGoFunctions(small); err != nil || !got {
		t.Errorf("a 32-bit program: %v, %v; want its functions listed", got, err)
	}
	if _, err := listsGoFunctions(filepath.Join(dir, "gone")); err == nil {
		t.Error("a missing file was read")
	}
	if _, err := listsGoFunctions(src); err == nil {
		t.Error("a file that is no program was read as one")
	}
}
