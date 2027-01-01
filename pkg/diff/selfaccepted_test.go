package diff

import (
	"bytes"
	"strings"
	"testing"

	"github.com/draugr-dev/draugr/pkg/engine"
	"github.com/draugr-dev/draugr/pkg/saga"
	"github.com/draugr-dev/draugr/pkg/sarif"
)

// pkgAt is tool's finding of a flaw in lodash, locked in uri.
func pkgAt(tool, rule, uri, priority string) sarif.Result {
	r := res(tool, rule, sarif.LevelError, uri, 1, priority)
	r.Package = &sarif.Package{Name: "lodash", Version: "4.17.20"}
	return r
}

// counting is rs as a scan counts one flaw's copies: under the first.
func counting(rs ...sarif.Result) []sarif.Result {
	var others []sarif.Observation
	for i := range rs[1:] {
		others = append(others, sarif.Observation{Tool: rs[i+1].Reporter(), RuleID: rs[i+1].RuleID})
		rs[i+1].Correlation = &sarif.Correlation{CountedUnder: rs[0].Reporter()}
	}
	rs[0].Correlation = &sarif.Correlation{AlsoFoundBy: others}
	return rs
}

// A flaw the change adds and excuses itself is gated as new whichever copy of it the scan counted,
// and one that was counting at the base, or that an exclusion of the base's covers, is not.
func TestAChangeCannotAcceptACopyItAdds(t *testing.T) {
	const cve = "CVE-2026-1"
	root, example := "package-lock.json", "examples/package-lock.json"
	trivy := func(uri, band string) sarif.Result { return pkgAt("trivy", cve, uri, band) }
	grype := func(uri, band string) sarif.Result { return pkgAt("grype", cve+"-lodash", uri, band) }
	examples := saga.ExcludeRule{Paths: []string{"examples/"}}
	for _, tc := range []struct {
		name       string
		base, head []sarif.Result
		rules      []saga.ExcludeRule
		want       []string // the files gated, in the order listed
		unchanged  int
	}{
		{name: "counted under the copy the base accepted",
			base:  []sarif.Result{suppressed(trivy(example, "P2"))},
			head:  counting(suppressed(trivy(example, "P2")), suppressed(trivy(root, "P2"))),
			rules: []saga.ExcludeRule{examples}, want: []string{root}, unchanged: 1},
		{name: "standing in for the copy the base accepted",
			base:  []sarif.Result{suppressed(trivy(example, "P2"))},
			head:  counting(suppressed(trivy(root, "P2")), suppressed(trivy(example, "P2"))),
			rules: []saga.ExcludeRule{examples}, want: []string{root}, unchanged: 1},
		{name: "two scanners, gated once",
			base: counting(suppressed(trivy(example, "P2")), suppressed(grype(example, "P2"))),
			head: counting(suppressed(trivy(example, "P2")), suppressed(grype(example, "P2")),
				suppressed(grype(root, "P2")), suppressed(trivy(root, "P1"))),
			rules: []saga.ExcludeRule{examples}, want: []string{root}, unchanged: 1},
		{name: "added at a higher band than the base counted",
			base: []sarif.Result{trivy("tools/package-lock.json", "P3")},
			head: counting(suppressed(trivy(root, "P1")), suppressed(trivy("tools/package-lock.json", "P3"))),
			want: []string{root}},
		{name: "added at the band the base counted",
			base: []sarif.Result{trivy("tools/package-lock.json", "P3")},
			head: counting(suppressed(trivy(root, "P3")), suppressed(trivy("tools/package-lock.json", "P3")))},
		{name: "counting at the base and excused now",
			base: []sarif.Result{trivy(root, "P1")}, head: []sarif.Result{suppressed(trivy(root, "P1"))}},
		{name: "excused at the base by another scanner's id for the flaw",
			head:  counting(suppressed(grype(root, "P1")), suppressed(trivy(root, "P1"))),
			rules: []saga.ExcludeRule{{Rules: []string{cve}}}},
		{name: "excused at the base by another scanner's id, in another file",
			base:  counting(suppressed(grype(example, "P1")), suppressed(trivy(example, "P1"))),
			head:  counting(suppressed(grype(example, "P1")), suppressed(trivy(example, "P1")), suppressed(grype(root, "P1"))),
			rules: []saga.ExcludeRule{{Rules: []string{cve}, Paths: []string{"examples/"}}}, want: []string{root}, unchanged: 1},
		{name: "a copy whose counted finding is not in the report",
			head: counting(suppressed(trivy(example, "P2")), suppressed(grype(root, "P2")))[1:], want: []string{root}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := Compare(sarif.Report{Results: tc.base}, sarif.Report{Results: tc.head})
			held := r.HoldToBase(engine.Declarations{Exclusions: tc.rules}, engine.Declarations{}, true, matrixRank)
			var got []string
			for _, f := range held.GateNew("", "P3") {
				got = append(got, f.Location.URI)
				if !f.Suppressed() {
					t.Errorf("%s lost the reason it was excused", f.Location.URI)
				}
			}
			if strings.Join(got, " ") != strings.Join(tc.want, " ") {
				t.Errorf("gated %q, want %q", got, tc.want)
			}
			c := held.Counted()
			if len(tc.want) > 0 && len(c.Accepted) != len(tc.want) {
				t.Errorf("lists %d accepted, want the %d gated: %+v", len(c.Accepted), len(tc.want), c.Accepted)
			}
			if len(c.Unchanged) != tc.unchanged {
				t.Errorf("lists %d unchanged, want %d", len(c.Unchanged), tc.unchanged)
			}

			trusted := r.TrustChange(engine.Declarations{Exclusions: tc.rules}, engine.Declarations{}, true, matrixRank)
			if tripped := trusted.GateNew("", "P3"); len(tripped) != 0 {
				t.Errorf("a trusted change gates %+v", tripped)
			}
			if got := len(trusted.Counted().Held.SelfAccepted); got != len(tc.want) {
				t.Errorf("a trusted change says %d are excused, want %d", got, len(tc.want))
			}
		})
	}
}

// A check excused for the object the change adds to it is new: the object was not failing before.
func TestAnExclusionForAnObjectTheChangeAddsIsItsOwn(t *testing.T) {
	check := func(objects ...string) sarif.Result {
		r := res("kube-bench", "C-1", sarif.LevelError, "cluster", 0, "P1")
		r.Message, r.Objects = strings.Join(objects, ", "), objects
		return r
	}
	r := Compare(sarif.Report{Results: []sarif.Result{check("a")}}, sarif.Report{Results: []sarif.Result{suppressed(check("a", "b"))}})
	if got := r.HoldToBase(engine.Declarations{}, engine.Declarations{}, true, matrixRank).GateNew("", "P1"); len(got) != 1 {
		t.Errorf("gated %+v, want the check", got)
	}
}

// Two packages one advisory covers, and two versions of one, are told apart when a copy is matched
// to the finding it is counted under.
func TestACopyIsCountedUnderItsOwnPackage(t *testing.T) {
	at := func(tool, rule, name, version string) sarif.Result {
		r := res(tool, rule, sarif.LevelError, "package-lock.json", 1, "P2")
		r.Package = &sarif.Package{Name: name, Version: version}
		return r
	}
	var rs []sarif.Result
	for _, p := range [][2]string{{"a", "1"}, {"b", "1"}, {"b", "2"}} {
		rs = append(rs, counting(at("grype", "CVE-1-"+p[0], p[0], p[1]), at("trivy", "CVE-1", p[0], p[1]))...)
	}
	flaws, flawOf := flawsOf(rs)
	if len(flaws) != 3 {
		t.Fatalf("flaws = %v", flaws)
	}
	for i := 0; i < len(rs); i += 2 {
		if flawOf[i] != flawOf[i+1] {
			t.Errorf("trivy's %s@%s is not counted under grype's", rs[i].Package.Name, rs[i].Package.Version)
		}
	}
}

// The gated copy is in the listing, so a failing run names what failed it.
func TestAGatedCopyIsListed(t *testing.T) {
	base := []sarif.Result{suppressed(pkgAt("trivy", "CVE-1", "examples/package-lock.json", "P2"))}
	head := counting(suppressed(pkgAt("trivy", "CVE-1", "package-lock.json", "P2")), suppressed(pkgAt("trivy", "CVE-1", "examples/package-lock.json", "P2")))
	rules := engine.Declarations{Exclusions: []saga.ExcludeRule{{Paths: []string{"examples/"}}}}
	r := Compare(sarif.Report{Results: base}, sarif.Report{Results: head}).HoldToBase(rules, engine.Declarations{}, true, matrixRank)
	r.Gate = Gate{FailOnPriority: "P2"}
	r.Tripped = r.GateNew("", "P2")
	var buf bytes.Buffer
	if err := Render(&buf, "console", r, Options{}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"1 accepted", "1 unchanged", " package-lock.json:1", "1 new finding is excused by an exclusion this change adds"} {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("console does not say %q:\n%s", want, buf.String())
		}
	}
}
