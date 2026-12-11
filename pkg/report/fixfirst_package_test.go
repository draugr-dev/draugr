package report

import (
	"strings"
	"testing"

	"github.com/draugr-dev/draugr/pkg/engine"
	"github.com/draugr-dev/draugr/pkg/plugin"
	"github.com/draugr-dev/draugr/pkg/sarif"
	"github.com/draugr-dev/draugr/pkg/skald"
)

// One CVE in two packages of one image is two findings with the same rule, severity and location.
// Every view names the package, so the two rows read as two things to do rather than a duplicate,
// and the one with no release to move to still says why.
func TestFixFirstNamesThePackageOnEveryRow(t *testing.T) {
	result := func(name, installed, fixed string) sarif.Result {
		return sarif.Result{RuleID: "CVE-2024-6119", Level: sarif.LevelError, Score: 7.5, HasScore: true,
			Priority: "P1", Tool: "trivy", Location: sarif.Location{URI: "registry.example.com/web:1.4"},
			Message: "openssl: Possible denial of service in X.509 name checks",
			Package: &sarif.Package{Name: name, Version: installed, FixedVersion: fixed}}
	}
	d := Data{Run: engine.Result{Controls: map[string]plugin.ControlResult{
		"images": {Report: sarif.Report{Results: []sarif.Result{
			result("libssl3", "3.0.14-1~deb12u2", "3.0.18-1~deb12u2"),
			result("openssl", "3.0.14-1~deb12u2", ""),
		}}},
	}}}

	full := renderWith(t, consoleReporter{}, d)
	for _, want := range []string{
		"scanner trivy · libssl3 3.0.14-1~deb12u2 → 3.0.18-1~deb12u2",
		"scanner trivy · openssl 3.0.14-1~deb12u2 · fix no upgrade published",
	} {
		if !strings.Contains(full, want) {
			t.Errorf("full view: missing %q:\n%s", want, full)
		}
	}

	d.View = ViewCompact
	compact := renderWith(t, consoleReporter{}, d)
	for _, want := range []string{"libssl3 → 3.0.18-1~deb12u2", "openssl · no upgrade published"} {
		if !strings.Contains(compact, want) {
			t.Errorf("compact view: missing %q:\n%s", want, compact)
		}
	}
}

// A finding about no package keeps the phrase alone in both views.
func TestCompactFixKeepsThePhraseWithoutAPackage(t *testing.T) {
	f := finding{control: "secrets"}
	if got := compactFix(f); got != "rotate the credential" {
		t.Errorf("compactFix = %q, want the phrase", got)
	}
	if name, fixed := packageFix(finding{pkg: &sarif.Package{Name: "flask"}}, true); name != "flask" || fixed != "" {
		t.Errorf("packageFix with no version or fix = %q, %q", name, fixed)
	}
}

// A license finding's package is named by its rule id, and a development dependency's license wears
// the dev mark beside it, in both views. Its fix is a decision about the license, never an upgrade.
// The finding is the one a lockfile development dependency gives with devDependencies: report.
//
// The same whether the scanner named the package or, as before it did, left it to the rule id: a
// named package is still a license's, never one to upgrade, in every report and in the SARIF written
// from the run.
func TestALicenseFindingNamesItsPackageAndItsKind(t *testing.T) {
	for name, pkg := range map[string]*sarif.Package{
		"named":   {Name: "pa11y", Version: "6.2.3", Dev: true},
		"unnamed": {Dev: true},
	} {
		t.Run(name, func(t *testing.T) {
			d := Data{Run: engine.Result{Controls: map[string]plugin.ControlResult{
				"licenses": {Report: sarif.Report{Results: []sarif.Result{{
					RuleID: "license/LGPL-3.0-only/pa11y", Level: sarif.LevelError, Priority: "P1", Tool: "trivy-license",
					Message:  "pa11y is LGPL-3.0-only. Denied by this project's license policy (config.controls.licenses.deny).",
					Location: sarif.Location{URI: "package-lock.json", StartLine: 23},
					Package:  pkg,
				}}}},
			}}}
			full := renderWith(t, consoleReporter{}, d)
			if want := "scanner trivy-license · dev dependency pa11y · fix replace the package, or accept its license"; !strings.Contains(full, want) {
				t.Errorf("full view: missing %q:\n%s", want, full)
			}
			for _, unwanted := range []string{"no fix available", "no upgrade published", "Upgrade "} {
				if strings.Contains(full, unwanted) {
					t.Errorf("full view reads the license as a package to upgrade, %q:\n%s", unwanted, full)
				}
			}
			d.View = ViewCompact
			compact := renderWith(t, consoleReporter{}, d)
			if want := "dev pa11y · replace the package, or accept its license"; !strings.Contains(compact, want) {
				t.Errorf("compact view: missing %q:\n%s", want, compact)
			}
			if pkg.Name == "" {
				return
			}
			var sb strings.Builder
			if err := skald.WriteSARIFWith(&sb, d.Run, d.SARIFOptions()); err != nil {
				t.Fatal(err)
			}
			if want := `"name": "pa11y"`; !strings.Contains(sb.String(), want) || !strings.Contains(sb.String(), `"version": "6.2.3"`) {
				t.Errorf("the SARIF should carry the package's name and version:\n%s", sb.String())
			}
		})
	}
}

// The fix phrase follows where the license was found: a package in the reader's own manifest, one
// in an image somebody else builds, or a file.
func TestALicenseFixIsADecision(t *testing.T) {
	for ruleID, want := range map[string]string{
		"license/MIT/@scope/left-pad": "replace the package, or accept its license",
		"license/GPL-3.0-only":        "review the file's license",
	} {
		if got := fixPhrase(finding{control: "licenses", ruleID: ruleID}); got != want {
			t.Errorf("%s: %q, want %q", ruleID, got, want)
		}
	}
	upstream := finding{control: "licenses", ruleID: "license/GPL-1.0-only/libaudit1", builtUpstream: true}
	if got := fixPhrase(upstream); got != "accept the license, or use another image" {
		t.Errorf("a package in an image = %q", got)
	}
	if name, _ := packageFix(finding{control: "licenses", ruleID: "license/MIT/@scope/left-pad"}, true); name != "@scope/left-pad" {
		t.Errorf("a scoped package's name = %q", name)
	}
	if name, _ := packageFix(finding{control: "sast", ruleID: "license/MIT/x"}, true); name != "" {
		t.Errorf("a rule id outside the licenses control named %q", name)
	}
}
