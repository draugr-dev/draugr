package versionorder

import "testing"

// One string for two versions exactly where PEP 440 orders them as equal: a pair folded together that
// is not one version would take a finding out of the count.
func TestPyPIVersionFoldsOnlyVersionsThatAreEqual(t *testing.T) {
	versions := []string{
		"2.10", "2.10.0", "2.10.0.0", "v2.10", "2.010", "2.1", "2.1.0", "2.100", "20.1", "0", "0.0", "0.1", "1", "1.0",
		"1!2.10", "1!2.10.0", "0!2.10",
		"2.10rc1", "2.10.0-RC.1", "2.10c1", "2.10pre1", "2.10rc", "2.10rc0", "2.10a1", "2.10alpha1", "2.10b1", "2.10.beta-1",
		"2.10.post1", "2.10-1", "2.10.0rev1", "2.10.post", "2.10.post0", "2.10.r1",
		"2.10.dev1", "2.10.0dev1", "2.10.dev", "2.10rc1.post2.dev3", "2.10.0c1-2_dev3",
		"2.10+ubuntu.1", "2.10.0+ubuntu-1", "2.10+ubuntu_01", "2.10+ubuntu.2",
	}
	for _, a := range versions {
		for _, b := range versions {
			order, ok := Compare("PyPI", a, b)
			if !ok {
				t.Fatalf("%q and %q have no order", a, b)
			}
			if folded := PyPIVersion(a) == PyPIVersion(b); folded != (order == 0) {
				t.Errorf("%q → %q, %q → %q: folded = %v, and PyPI orders them %d", a, PyPIVersion(a), b, PyPIVersion(b), folded, order)
			}
		}
	}
}

func TestPyPIVersionLeavesWhatIsNotAVersion(t *testing.T) {
	for _, v := range []string{"", "latest", "2.10.*", ">=2.10", "2004d-x", "2.10-foo"} {
		if got := PyPIVersion(v); got != v {
			t.Errorf("PyPIVersion(%q) = %q, want it as written", v, got)
		}
	}
}

func TestPyPIPURL(t *testing.T) {
	for purl, want := range map[string]string{
		"pkg:pypi/jinja2@2.10.0":               "pkg:pypi/jinja2@2.10",
		"pkg:pypi/jinja2@2.10":                 "pkg:pypi/jinja2@2.10",
		"pkg:pypi/jinja2@2.10.0?file_name=a@b": "pkg:pypi/jinja2@2.10?file_name=a@b",
		"pkg:pypi/torch@2.0.0%2Bcu118":         "pkg:pypi/torch@2+cu118",
		"pkg:pypi/torch@2.0.0+cu118":           "pkg:pypi/torch@2+cu118",
		"pkg:pypi/jinja2@%zz":                  "pkg:pypi/jinja2@%zz",
		"pkg:pypi/jinja2":                      "pkg:pypi/jinja2",
		"pkg:npm/minimist@1.0.0":               "pkg:npm/minimist@1.0.0",
	} {
		if got := PyPIPURL(purl); got != want {
			t.Errorf("PyPIPURL(%q) = %q, want %q", purl, got, want)
		}
	}
}
