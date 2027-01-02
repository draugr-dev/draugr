package engine

import (
	"testing"

	"github.com/draugr-dev/draugr/pkg/sarif"
)

// OSV-Scanner resolves requirements.txt and writes jinja2==2.10 as 2.10.0, and Trivy writes what the
// file says. PyPI orders the two as equal, so they are one flaw, whether each copy names its package
// by URL or by name.
func TestCorrelationJoinsAPythonVersionHoweverItIsSpelled(t *testing.T) {
	copyOf := func(tool, version string, purl bool) sarif.Result {
		res := found(tool, "CVE-2019-10906", "", sarif.LevelError, 8.6)
		res.Package = &sarif.Package{Name: "jinja2", Version: version, Ecosystem: "pip"}
		if purl {
			res.Package.PURL = "pkg:pypi/jinja2@" + version
		}
		return res
	}
	for name, tc := range map[string]struct {
		a, b string
		want int
	}{
		"2.10 and 2.10.0": {"2.10", "2.10.0", 1},
		"2.10 and 2.1":    {"2.10", "2.1", 2},
		"2.10 and 2.10.1": {"2.10", "2.10.1", 2},
	} {
		for _, urls := range [][2]bool{{true, true}, {true, false}, {false, true}, {false, false}} {
			ctrls := controlsWith(copyOf("trivy", tc.a, urls[0]), copyOf("osv-scanner", tc.b, urls[1]))
			applyCorrelation(ctrls)
			if got := ctrls["sca"].Report.Results[1].Package.Version; got != tc.b {
				t.Errorf("%s: the second copy's version became %q, want it as its scanner wrote it", name, got)
			}
			if n := ctrls["sca"].Report.Counts().Total(); n != tc.want {
				t.Errorf("%s, with package URLs %v: counted %d, want %d", name, urls, n, tc.want)
			}
		}
	}
}
