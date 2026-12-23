package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/draugr-dev/draugr/internal/scanpolicy"
	"github.com/draugr-dev/draugr/pkg/engine"
	"github.com/draugr-dev/draugr/pkg/plugin"
	"github.com/draugr-dev/draugr/pkg/sarif"
)

const kernelImage = "registry.example/app:1.0"

// kernelHeadersRun is one image scan with a kernel advisory on linux-libc-dev, on KEV and held at
// P4, and an advisory on libncursesw6 at P3, each with a release that fixes it.
func kernelHeadersRun() Data {
	kernel := sarif.Result{Tool: "trivy", Scanner: "trivy", RuleID: "CVE-2013-7445", Level: sarif.LevelError,
		Message: "linux-libc-dev 6.12.122-1 → 6.12.123-1: kernel: memory exhaustion", Control: "images",
		Priority: "P4", Aside: sarif.AsideKernelHeaders, PriorityCap: scanpolicy.KernelHeadersCap,
		Score: 7.8, HasScore: true, Image: kernelImage, Location: sarif.Location{URI: kernelImage},
		Escalation: &sarif.Escalation{From: sarif.SeverityHigh, To: sarif.SeverityCritical, Signal: "kev", Detail: "on KEV"},
		Exploited:  &sarif.Match{Signal: "kev", Detail: "on KEV"},
		Package: &sarif.Package{Name: "linux-libc-dev", Version: "6.12.122-1", FixedVersion: "6.12.123-1",
			Ecosystem: "debian", Upstream: "linux"}}
	ncurses := sarif.Result{Tool: "trivy", Scanner: "trivy", RuleID: "CVE-2025-69720", Level: sarif.LevelWarning,
		Message: "libncursesw6 6.5+20250216-2 → 6.5+20250216-3: ncurses: buffer overflow", Control: "images",
		Priority: "P3", Score: 5.0, HasScore: true, Image: kernelImage, Location: sarif.Location{URI: kernelImage},
		Package: &sarif.Package{Name: "libncursesw6", Version: "6.5+20250216-2", FixedVersion: "6.5+20250216-3",
			Ecosystem: "debian"}}
	return Data{Run: engine.Result{Controls: map[string]plugin.ControlResult{
		"images": {Report: sarif.Report{Tool: "trivy", Results: []sarif.Result{kernel, ncurses}}},
	}}}
}

// A kernel advisory on a kernel headers package says why it sits at P4: the console marks the row
// `↓ kernel headers` rather than the KEV raise the cap overrode, labels it beside the location, names
// the package and the kernel source under it, and counts it in Signals; the HTML report offers it
// under Movement and names the source; report.json keeps the mark and the cap.
func TestAKernelHeadersFindingSaysWhyItIsAtP4(t *testing.T) {
	d := kernelHeadersRun()
	var buf bytes.Buffer
	if err := (consoleReporter{}).Render(&buf, d); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{
		"↓ kernel headers",
		"kernel headers: no kernel code in this package",
		"linux-libc-dev matched through linux, the kernel source it is built from",
		"1 finding at P4",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the console does not say %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "↑ KEV") {
		t.Errorf("the console marks a raise the cap overrode:\n%s", out)
	}

	listed := d
	listed.MinPriority = "P4"
	buf.Reset()
	if err := (htmlReporter{}).Render(&buf, listed); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"held at P4, kernel headers with no kernel code",
		"linux-libc-dev matched through linux, the kernel source it is built from"} {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("the HTML report does not say %q", want)
		}
	}

	buf.Reset()
	if err := (jsonReporter{}).Render(&buf, listed); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Findings []struct {
			RuleID      string `json:"ruleId"`
			Aside       string `json:"aside"`
			PriorityCap string `json:"priorityCap"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range doc.Findings {
		if f.RuleID == "CVE-2013-7445" {
			found = f.Aside == sarif.AsideKernelHeaders && f.PriorityCap == scanpolicy.KernelHeadersCap
		}
	}
	if !found {
		t.Errorf("report.json findings = %+v", doc.Findings)
	}
}

// The upgrade that clears only kernel headers findings is P4 work, listed after the P3 upgrade, and
// the KEV listing on the kernel's flaw does not rank it: the exploited code is not in the package.
func TestAKernelHeadersUpgradeIsNotRankedByTheKernelsFlaw(t *testing.T) {
	s := summarize(kernelHeadersRun())
	actions, _ := groupActions(s.findings, nil)
	if len(actions) != 2 {
		t.Fatalf("%d actions, want the two upgrades: %+v", len(actions), actions)
	}
	first, last := actions[0], actions[1]
	if !strings.Contains(first.title, "libncursesw6") || !strings.Contains(last.title, "linux-libc-dev") {
		t.Errorf("order %q, %q; want the libncursesw6 upgrade first", first.title, last.title)
	}
	if last.priority != "P4" || last.rank.signal != 0 || last.rank.exploited != nil || last.rank.severity != sarif.SeverityHigh {
		t.Errorf("linux-libc-dev upgrade: band %s, signal %d, severity %s; want P4, no signal, the scanner's high",
			last.priority, last.rank.signal, last.rank.severity)
	}
	if s.kernelHeaders != 1 {
		t.Errorf("counted %d kernel headers findings, want 1", s.kernelHeaders)
	}
}
