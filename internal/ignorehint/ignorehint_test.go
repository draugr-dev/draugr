package ignorehint

import "testing"

func TestWithoutTakesOutEveryIgnoreClause(t *testing.T) {
	for in, want := range map[string]string{
		"over 1 MB, not scanned · split it if it is source" + Or: "over 1 MB, not scanned · split it if it is source",
		"archive extension, not read" + Accept:                   "archive extension, not read",
		"a" + Or + " · b" + Accept:                               "a · b",
		"1 rule timed out, not checked":                          "1 rule timed out, not checked",
	} {
		if got := Without(in); got != want {
			t.Errorf("Without(%q) = %q, want %q", in, got, want)
		}
	}
}
