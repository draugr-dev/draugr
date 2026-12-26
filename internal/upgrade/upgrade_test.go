package upgrade

import (
	"testing"

	"github.com/draugr-dev/draugr/pkg/sarif"
)

// The release named is the lowest that clears the finding, and empty where the ecosystem's order is
// not known, so a reader never takes the first of several for a choice.
func TestTargetForOneFinding(t *testing.T) {
	for _, tc := range []struct {
		name string
		pkg  sarif.Package
		want string
	}{
		{"npm, on the line installed", sarif.Package{PURL: "pkg:npm/qs@6.7.0", Version: "6.7.0", FixedVersion: "6.10.3, 6.9.7, 6.8.3, 6.7.3, 6.6.1"}, "6.7.3"},
		{"pypi, the lowest listed second", sarif.Package{PURL: "pkg:pypi/flask@2.0.1", Version: "2.0.1", FixedVersion: "2.3.2, 2.2.5"}, "2.2.5"},
		{"Go, spelled as installed", sarif.Package{PURL: "pkg:golang/golang.org/x/net@v0.30.0", Version: "v0.30.0", FixedVersion: "0.38.0"}, "v0.38.0"},
		{"no order known", sarif.Package{Version: "1.0", FixedVersion: "2.0, 1.5"}, ""},
		{"no order needed for one", sarif.Package{Version: "1.0", FixedVersion: "1.5"}, "1.5"},
		{"no fix", sarif.Package{PURL: "pkg:npm/qs@6.7.0", Version: "6.7.0"}, ""},
		{"every fix is older", sarif.Package{PURL: "pkg:npm/qs@6.7.0", Version: "6.7.0", FixedVersion: "6.5.3, 6.4.1"}, ""},
	} {
		if got := Target([]*sarif.Package{&tc.pkg}); got != tc.want {
			t.Errorf("%s: Target = %q, want %q", tc.name, got, tc.want)
		}
	}
	if got := Target([]*sarif.Package{nil}); got != "" {
		t.Errorf("a finding with no package: Target = %q, want none", got)
	}
}

func TestLine(t *testing.T) {
	for v, want := range map[string]string{
		"2.2.5":            "2.2",
		"1.12.2":           "1.12",
		"3.0.22-1~deb12u1": "3.0",
		"1:2.3.4-1":        "2.3",
		"v0.3.8":           "0.3",
		"5":                "5",
		"6-r1":             "6",
	} {
		if got := Line(v); got != want {
			t.Errorf("Line(%q) = %q, want %q", v, got, want)
		}
	}
}

func TestClearsWithNoFixIsUndecided(t *testing.T) {
	if cleared, known := NewVersions("npm").Clears("1.0.0", "0.9.0", nil); cleared || known {
		t.Errorf("Clears with no fixes = %v, %v, want false, false", cleared, known)
	}
}

// Only an ecosystem Draugr orders, with every version read, can say no listed fix is newer.
func TestNoneNewer(t *testing.T) {
	for _, tc := range []struct {
		name string
		pkg  *sarif.Package
		want bool
	}{
		{"every fix older", &sarif.Package{PURL: "pkg:npm/qs@6.7.0", Version: "6.7.0", FixedVersion: "6.5.3, 6.4.1"}, true},
		{"a fix at the installed version", &sarif.Package{PURL: "pkg:npm/qs@6.7.0", Version: "6.7.0", FixedVersion: "6.7.0"}, true},
		{"one fix newer", &sarif.Package{PURL: "pkg:npm/qs@6.7.0", Version: "6.7.0", FixedVersion: "6.5.3, 6.7.3"}, false},
		{"no order known", &sarif.Package{Version: "1.0", FixedVersion: "0.5"}, false},
		{"a version that cannot be read", &sarif.Package{PURL: "pkg:npm/qs@x", Version: "x", FixedVersion: "6.5.3"}, false},
		{"no fix", &sarif.Package{PURL: "pkg:npm/qs@6.7.0", Version: "6.7.0"}, false},
		{"no installed version", &sarif.Package{PURL: "pkg:npm/qs", FixedVersion: "6.5.3"}, false},
		{"no package", nil, false},
	} {
		if got := NoneNewer(tc.pkg); got != tc.want {
			t.Errorf("%s: NoneNewer = %v, want %v", tc.name, got, tc.want)
		}
	}
}
