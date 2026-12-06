package engine

import (
	"testing"

	"github.com/draugr-dev/draugr/pkg/sarif"
)

// Grype names a Dart package's registry in its package URL, pkg:pub/jose@0.3.4?hosted_url=pub.dev,
// and Trivy names the same package pkg:pub/jose@0.3.4. pub.dev is where a package comes from when
// nothing says otherwise, so the two are one package and one flaw to fix.
func TestCorrelationCountsADartFlawBothScannersFoundOnce(t *testing.T) {
	ctrls := controlsWith(
		found("trivy", "CVE-2026-34240", "pkg:pub/jose@0.3.4", sarif.LevelError, 8.7),
		found("grype", "CVE-2026-34240-jose", "pkg:pub/jose@0.3.4?hosted_url=pub.dev", sarif.LevelError, 8.7),
	)
	groups, _ := applyCorrelation(ctrls)
	if groups != 1 {
		t.Fatalf("groups = %d, want 1", groups)
	}
	if n := ctrls["sca"].Report.Counts().Total(); n != 1 {
		t.Errorf("counted %d, want 1, the flaw is one thing to fix", n)
	}
}

// A package hosted somewhere other than pub.dev is another package that happens to share the
// name, so it keeps its own count.
func TestCorrelationKeepsADartPackageFromAnotherRegistryApart(t *testing.T) {
	ctrls := controlsWith(
		found("trivy", "CVE-2026-34240", "pkg:pub/jose@0.3.4", sarif.LevelError, 8.7),
		found("grype", "CVE-2026-34240-jose", "pkg:pub/jose@0.3.4?hosted_url=pub.example.com", sarif.LevelError, 8.7),
	)
	if groups, _ := applyCorrelation(ctrls); groups != 0 {
		t.Fatalf("groups = %d, want 0", groups)
	}
	if n := ctrls["sca"].Report.Counts().Total(); n != 2 {
		t.Errorf("counted %d, want 2", n)
	}
}

func TestPubPURLDropsOnlyTheDefaultRegistry(t *testing.T) {
	for in, want := range map[string]string{
		"pkg:pub/jose@0.3.4":                                  "pkg:pub/jose@0.3.4",
		"pkg:pub/jose@0.3.4?hosted_url=pub.dev":               "pkg:pub/jose@0.3.4",
		"pkg:pub/jose@0.3.4?hosted_url=https%3A%2F%2Fpub.dev": "pkg:pub/jose@0.3.4",
		"pkg:pub/jose@0.3.4?hosted_url=pub.dartlang.org":      "pkg:pub/jose@0.3.4",
		"pkg:pub/jose@0.3.4?hosted_url=pub.dev&arch=any":      "pkg:pub/jose@0.3.4?arch=any",
		"pkg:pub/jose@0.3.4?hosted_url=pub.example.com":       "pkg:pub/jose@0.3.4?hosted_url=pub.example.com",
		"pkg:pub/jose@0.3.4?%zz":                              "pkg:pub/jose@0.3.4?%zz",
	} {
		if got := correlationPURL(in); got != want {
			t.Errorf("correlationPURL(%q) = %q, want %q", in, got, want)
		}
	}
}
