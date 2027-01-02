package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/draugr-dev/draugr/internal/scanpolicy"
	"github.com/draugr-dev/draugr/pkg/engine"
	"github.com/draugr-dev/draugr/pkg/exploit"
	"github.com/draugr-dev/draugr/pkg/plugin"
	"github.com/draugr-dev/draugr/pkg/sarif"
)

const debianImage = "registry.example/sshd:1.0"

// openSSHRating is Debian's rating of CVE-2026-123158 in trixie's openssh.
var openSSHRating = &sarif.DistroStatement{Distro: "debian", Release: "trixie", Source: "openssh", CVE: "CVE-2026-123158",
	Urgency: "unimportant", URL: "https://security-tracker.debian.org/tracker/CVE-2026-123158", AsOf: "2026-12-24"}

// debianRun is one image scan with openssh-client's CVE-2026-123158, on KEV and held at P4 because
// Debian rates it unimportant for trixie, and an advisory on libncursesw6 at P3, each with a release
// that fixes it, and the tracker recorded as consulted.
func debianRun() Data {
	ssh := sarif.Result{Tool: "trivy", Scanner: "trivy", RuleID: "CVE-2026-123158", Level: sarif.LevelError,
		Message: "openssh-client 1:10.0p1-7+deb13u4 → 1:10.0p1-7+deb13u5: openssh: flaw", Control: "images",
		Priority: "P4", PriorityCap: scanpolicy.DebianUnimportantCap, DistroStatement: openSSHRating,
		Score: 9.8, HasScore: true, Image: debianImage, Location: sarif.Location{URI: debianImage},
		Escalation: &sarif.Escalation{From: sarif.SeverityHigh, To: sarif.SeverityCritical, Signal: "kev", Detail: "on KEV"},
		Exploited:  &sarif.Match{Signal: "kev", Detail: "on KEV"},
		Package: &sarif.Package{Name: "openssh-client", Version: "1:10.0p1-7+deb13u4", FixedVersion: "1:10.0p1-7+deb13u5",
			Ecosystem: "debian", Source: "openssh"}}
	ncurses := sarif.Result{Tool: "trivy", Scanner: "trivy", RuleID: "CVE-2025-69720", Level: sarif.LevelWarning,
		Message: "libncursesw6 6.5+20250216-2 → 6.5+20250216-3: ncurses: buffer overflow", Control: "images",
		Priority: "P3", Score: 5.0, HasScore: true, Image: debianImage, Location: sarif.Location{URI: debianImage},
		Package: &sarif.Package{Name: "libncursesw6", Version: "6.5+20250216-2", FixedVersion: "6.5+20250216-3",
			Ecosystem: "debian"}}
	return Data{Run: engine.Result{
		Controls: map[string]plugin.ControlResult{
			"images": {Report: sarif.Report{Tool: "trivy", Results: []sarif.Result{ssh, ncurses}}},
		},
		Consulted: []sarif.Consulted{{Signal: exploit.DatasetDebianTracker, AsOf: "2026-12-24", Entries: 35044}},
	}}
}

// A flaw Debian rates unimportant says why it sits at P4: the console marks the row
// `↓ unimportant to Debian` rather than the KEV raise the cap overrode, gives Debian's rating and the
// tracker's page under it, and counts it in Signals; the HTML report offers it under Movement and
// links the page; report.json keeps the cap and the rating.
func TestAFlawDebianRatesUnimportantSaysWhyItIsAtP4(t *testing.T) {
	d := debianRun()
	var buf bytes.Buffer
	if err := (consoleReporter{}).Render(&buf, d); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{
		"↓ unimportant to Debian",
		"Debian rates it unimportant for trixie",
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
	for _, want := range []string{"held at P4, rated unimportant by Debian",
		`<a href="https://security-tracker.debian.org/tracker/CVE-2026-123158" target="_blank" rel="noopener noreferrer">Debian rates it unimportant for trixie</a>`} {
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
			RuleID          string                 `json:"ruleId"`
			PriorityCap     string                 `json:"priorityCap"`
			DistroStatement *sarif.DistroStatement `json:"distroStatement"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range doc.Findings {
		if f.RuleID == "CVE-2026-123158" {
			found = f.PriorityCap == scanpolicy.DebianUnimportantCap && f.DistroStatement != nil && *f.DistroStatement == *openSSHRating
		}
	}
	if !found {
		t.Errorf("report.json findings = %+v", doc.Findings)
	}
}

// The upgrade that clears only the flaw Debian rates unimportant is P4 work, listed after the P3
// upgrade, and the KEV listing does not rank it: KEV describes builds that hold the flaw.
func TestAnUpgradeForAFlawDebianRatesUnimportantIsNotRankedByKEV(t *testing.T) {
	s := summarize(debianRun())
	actions, _ := groupActions(s.findings, nil)
	if len(actions) != 2 {
		t.Fatalf("%d actions, want the two upgrades: %+v", len(actions), actions)
	}
	first, last := actions[0], actions[1]
	if !strings.Contains(first.title, "libncursesw6") || !strings.Contains(last.title, "openssh-client") {
		t.Errorf("order %q, %q; want the libncursesw6 upgrade first", first.title, last.title)
	}
	if last.priority != "P4" || last.rank.signal != 0 || last.rank.exploited != nil {
		t.Errorf("openssh-client upgrade: band %s, signal %d; want P4 and no signal", last.priority, last.rank.signal)
	}
	if s.debianUnimportant != 1 {
		t.Errorf("counted %d findings Debian rates unimportant, want 1", s.debianUnimportant)
	}
}

// Signals has a row for the tracker only where the run was asked to read it: the count where it was
// read, and "not read" with the reason where it could not be, which is where a run says it lowered
// nothing on the tracker.
func TestSignalsSaysWhetherTheDebianTrackerWasRead(t *testing.T) {
	for name, c := range map[string]struct {
		consulted []sarif.Consulted
		want      string
		unread    bool
	}{
		"read":      {consulted: []sarif.Consulted{{Signal: exploit.DatasetDebianTracker, Entries: 3}}, want: "0 findings at P4"},
		"not read":  {consulted: []sarif.Consulted{{Signal: exploit.DatasetDebianTracker, Failed: "the cached copy is older than 24h"}}, want: "not read · the cached copy is older than 24h", unread: true},
		"not asked": {},
	} {
		t.Run(name, func(t *testing.T) {
			d := Data{Run: engine.Result{Consulted: c.consulted}}
			lines, _ := debianDid(d, summary{})
			if c.want == "" {
				if len(lines) != 0 {
					t.Errorf("a run not asked to read the tracker has a row: %+v", lines)
				}
				return
			}
			if len(lines) != 1 || lines[0].text != c.want || lines[0].unread != c.unread {
				t.Errorf("lines = %+v, want %q, unread %v", lines, c.want, c.unread)
			}
		})
	}
}

// Without a rating, a finding has no note, statement or link.
func TestAFindingWithoutARatingSaysNothingOfDebian(t *testing.T) {
	var f finding
	if distroStatement(f) != "" || distroURL(f) != "" {
		t.Error("a finding with no rating names one")
	}
	if got := distroName("ubuntu"); got != "ubuntu" {
		t.Errorf("distroName(ubuntu) = %q", got)
	}
}
