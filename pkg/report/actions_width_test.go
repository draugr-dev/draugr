package report

import (
	"bytes"
	"fmt"
	"regexp"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/draugr-dev/draugr/pkg/plugin"
	"github.com/draugr-dev/draugr/pkg/sarif"
	"github.com/draugr-dev/draugr/pkg/tui"
)

// demoActionsRun is a scan of draugr-demo in the shape --view actions lists it: two components, an
// upgrade past one component's fixes.upgrade, four findings in the storefront's lockfile, a shell
// command several rules flag, a PyPI finding named only by its advisory id under KEV and EPSS, and a
// scanner that disclosed what it checked to a third party.
func demoActionsRun() Data {
	dep := func(rule, prio, component, name, version, fixed, eco, uri string, line int) sarif.Result {
		return sarif.Result{Tool: "trivy", RuleID: rule, Level: sarif.LevelError, Score: 9.1, HasScore: true,
			Priority: prio, Component: component, Repository: demoRepository,
			Location: sarif.Location{URI: uri, StartLine: line},
			Message:  name + ": a flaw in " + name,
			Package:  &sarif.Package{Name: name, Version: version, FixedVersion: fixed, Ecosystem: eco}}
	}
	jquery := dep("CVE-2020-11023", "P1", "api", "jquery", "1.8.3", "3.5.0", "npm", "app/static/package-lock.json", 9)
	jquery.UpgradePolicy, jquery.UpgradePolicyFrom = "patch", `components["api"].fixes.upgrade`
	sca := []sarif.Result{
		jquery,
		dep("CVE-2019-10744", "P1", "storefront", "lodash", "4.17.4", "4.17.21", "npm", "web/package-lock.json", 12),
		dep("CVE-2020-8203", "P1", "storefront", "lodash", "4.17.4", "4.17.21", "npm", "web/package-lock.json", 12),
		dep("CVE-2021-23337", "P1", "storefront", "lodash", "4.17.4", "4.17.21", "npm", "web/package-lock.json", 12),
		dep("CVE-2018-16487", "P1", "storefront", "lodash", "4.17.4", "4.17.21", "npm", "web/package-lock.json", 12),
		dep("PYSEC-2023-62", "P2", "api", "requests", "2.19.0", "2.31.0", "pip", "app/requirements.txt", 3),
	}
	code := func(tool, rule, prio, msg string) sarif.Result {
		return sarif.Result{Tool: tool, RuleID: rule, Level: sarif.LevelError, Priority: prio, Component: "api",
			Repository: demoRepository, Location: sarif.Location{URI: "app/app.py", StartLine: 23}, Message: msg}
	}
	sast := []sarif.Result{
		code("Bandit", "B602", "P1", "subprocess call with shell=True identified, security issue."),
		code("Semgrep OSS", "python.flask.security.injection.subprocess-injection.subprocess-injection", "P1",
			"Detected user input entering a `subprocess` call unsafely. This could result in a command injection vulnerability."),
		code("Semgrep OSS", "python.lang.security.dangerous-subprocess-use.dangerous-subprocess-use", "P1",
			"Detected subprocess function 'check_output' with user controlled data."),
	}
	d := cachedKEV(sca)
	d.Project = "draugr-demo"
	d.View = ViewActions
	d.TopN = 10
	d.Run.Controls["sast"] = plugin.ControlResult{Control: "sast", Report: sarif.Report{Tool: "semgrep", Results: sast}}
	// One rule in two manifests: one action, whose ids are the rule and a count of the other finding.
	pod := func(uri string) sarif.Result {
		return sarif.Result{Tool: "trivy", RuleID: "KSV-0118", Level: sarif.LevelError, Priority: "P1", Component: "api",
			Repository: demoRepository, Location: sarif.Location{URI: uri, StartLine: 6},
			Message: "Default security context configured"}
	}
	d.Run.Controls["iac"] = plugin.ControlResult{Control: "iac", Report: sarif.Report{Tool: "trivy",
		Results: []sarif.Result{pod("deploy/pod.yaml"), pod("deploy/worker-pod.yaml")}}}
	d.Run.Effects = []plugin.Effect{{Kind: "disclosure", Detail: "the digest of each image checked, to the registry " +
		"holding it and, where a signature carries no inclusion proof, to the Sigstore transparency log"}}
	return d
}

// wider lists the lines of out wider than cols, each with its width.
func wider(out string, cols int) []string {
	var over []string
	for _, line := range strings.Split(out, "\n") {
		if n := utf8.RuneCountInString(line); n > cols {
			over = append(over, fmt.Sprintf("%d: %s", n, line))
		}
	}
	return over
}

func TestTheActionsViewFitsTheTerminal(t *testing.T) {
	for _, cols := range []int{80, 60} {
		t.Run(fmt.Sprint(cols), func(t *testing.T) {
			t.Setenv("COLUMNS", fmt.Sprint(cols))
			var b bytes.Buffer
			if err := (consoleReporter{}).Render(&b, demoActionsRun()); err != nil {
				t.Fatal(err)
			}
			t.Logf("\n%s", b.String())
			var a bytes.Buffer
			d := demoActionsRun()
			writeActions(&a, tui.Plain(), summarize(d), d, -1)
			t.Logf("actions:\n%s", a.String())
			if over := wider(b.String(), cols); len(over) > 0 {
				t.Errorf("wider than %d:\n%s", cols, strings.Join(over, "\n"))
			}
			// A row too narrow for its location and its ids moves them under its facts, and drops
			// neither: the count says how many more rules the action clears.
			if !strings.Contains(a.String(), "deploy/pod.yaml:6") || !regexp.MustCompile(`KSV-0118 \+1`).MatchString(a.String()) {
				t.Errorf("the manifest row lost its location or its rule ids at %d columns:\n%s", cols, a.String())
			}
		})
	}
}
