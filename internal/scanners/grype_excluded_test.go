package scanners

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/draugr-dev/draugr/internal/git"
	"github.com/draugr-dev/draugr/pkg/plugin"
	"github.com/draugr-dev/draugr/pkg/sarif"
)

// grypeIgnoredJinja2 is a match Grype's JSON report lists as ignored, trimmed from Grype 0.118.0's
// output for Jinja2 2.10 with `.grype.yaml` ignoring CVE-2020-28493.
const grypeIgnoredJinja2 = `{
  "vulnerability": {"id": "CVE-2020-28493", "dataSource": "https://github.com/advisories/GHSA-g3rq-g295-4j3m",
    "namespace": "github:language:python", "severity": "Medium",
    "description": "Regular Expression Denial of Service (ReDoS) in Jinja2",
    "cvss": [{"metrics": {"baseScore": 5.3}}, {"metrics": {"baseScore": 6.9}}],
    "fix": {"versions": ["2.11.3"]}},
  "relatedVulnerabilities": [{"id": "GHSA-g3rq-g295-4j3m"}],
  "matchDetails": [{"type": "exact-direct-match", "matcher": "python-matcher"}],
  "artifact": {"name": "jinja2", "version": "2.10", "type": "python", "purl": "pkg:pypi/jinja2@2.10",
    "locations": [{"path": "/requirements.txt"}]},
  "appliedIgnoreRules": [{"vulnerability": "CVE-2020-28493", "reason": "not reachable from the entry point", "namespace": ""}]
}`

// grypeActiveSARIF is Grype's SARIF for the same scan: the match it reported, and nothing of the
// one it ignored.
const grypeActiveSARIF = `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"grype","rules":[{
  "id":"CVE-2019-10906-jinja2",
  "help":{"text":"Vulnerability CVE-2019-10906\nSeverity: high\nPackage: jinja2\nVersion: 2.10\nFix Version: 2.10.1\nType: python\n"},
  "properties":{"purls":["pkg:pypi/jinja2@2.10"],"security-severity":"8.6"}}]}},
 "results":[{"ruleId":"CVE-2019-10906-jinja2","level":"error","message":{"text":"vuln"},
  "locations":[{"physicalLocation":{"artifactLocation":{"uri":"/requirements.txt"}}}]}]}]}`

func grypeJSON(matches ...string) string {
	return `{"matches": [], "ignoredMatches": [` + strings.Join(matches, ",") + `],
	  "source": {"type": "directory", "target": "/src"}}`
}

// fakeGrypeOutputs writes what Grype would write for each `-o <format>=<path>` in argv: the JSON
// report given, and an empty inventory for CycloneDX.
// grypeOutput is what a Grype run returns for the SARIF and JSON reports given.
func grypeOutput(sarifOut, jsonOut string) []byte {
	return grypeReports{SARIF: []byte(sarifOut), JSON: []byte(jsonOut)}.bytes()
}

func fakeGrypeOutputs(t *testing.T, argv []string, report string) {
	t.Helper()
	for i, a := range argv {
		if a != "-o" || i+1 == len(argv) {
			continue
		}
		format, path, ok := strings.Cut(argv[i+1], "=")
		if !ok {
			continue
		}
		body := report
		if format == "cyclonedx-json" {
			body = `{"components": []}`
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// A match a repository's `.grype.yaml` ignored reaches the report as a suppression by the scanner,
// naming the file and the reason, with the package and severity Grype gives a match it reports.
// Two repositories, each with its own file, so the file named is the one in the repository scanned.
func TestAGrypeExclusionArrivesSuppressed(t *testing.T) {
	prior := grypeRunInDir
	t.Cleanup(func() { grypeRunInDir = prior })
	var ranIn string
	grypeRunInDir = func(_ context.Context, dir string, argv []string) ([]byte, error) {
		ranIn = dir
		fakeGrypeOutputs(t, argv, grypeJSON(grypeIgnoredJinja2))
		return []byte(grypeActiveSARIF), nil
	}

	for _, repo := range []struct{ name, config string }{
		{"api", ".grype.yaml"},
		{"worker", ".grype/config.yaml"},
	} {
		dir := t.TempDir()
		path := filepath.Join(dir, filepath.FromSlash(repo.config))
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		rule := "ignore:\n  - vulnerability: CVE-2020-28493\n    reason: not reachable from the entry point\n"
		if err := os.WriteFile(path, []byte(rule), 0o600); err != nil {
			t.Fatal(err)
		}
		s := NewGrypeFS().(repoScanner)
		s.checkout = func(context.Context, string, string, git.Scope) (git.Tree, func(), error) {
			return git.Tree{Dir: dir}, func() {}, nil
		}
		rep, err := s.Scan(context.Background(), plugin.RepositoryTarget{URL: repo.name}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if ranIn != dir {
			t.Errorf("%s: Grype ran in %q, away from the repository's configuration", repo.name, ranIn)
		}
		if len(rep.Results) != 2 {
			t.Fatalf("%s: results = %d, want the reported match and the ignored one", repo.name, len(rep.Results))
		}
		var got *sarif.Result
		for i := range rep.Results {
			if rep.Results[i].RuleID == "CVE-2020-28493-jinja2" {
				got = &rep.Results[i]
			} else if rep.Results[i].Suppression != nil {
				t.Errorf("%s: %s was reported by Grype and arrived suppressed", repo.name, rep.Results[i].RuleID)
			}
		}
		if got == nil {
			t.Fatalf("%s: the ignored match is missing, so the exclusion leaves no record", repo.name)
		}
		sup := got.Suppression
		switch {
		case sup == nil:
			t.Fatalf("%s: no suppression, so the exclusion reads as an active finding", repo.name)
		case sup.Origin != sarif.OriginScanner || sup.Kind != "external":
			t.Errorf("%s: origin %q kind %q, want the scanner's own configuration", repo.name, sup.Origin, sup.Kind)
		case sup.Source != repo.config || sup.Justification != "not reachable from the entry point":
			t.Errorf("%s: source %q justification %q", repo.name, sup.Source, sup.Justification)
		}
		if got.Location.URI != "requirements.txt" {
			t.Errorf("%s: location %q, want the repository-relative path active findings get", repo.name, got.Location.URI)
		}
		if got.Level != sarif.LevelWarning || got.Score != 6.9 {
			t.Errorf("%s: level %q score %v, want Grype's own mapping of a medium at 6.9", repo.name, got.Level, got.Score)
		}
		if p := got.Package; p == nil || p.PURL != "pkg:pypi/jinja2@2.10" || p.FixedVersion != "2.11.3" {
			t.Errorf("%s: package %+v, want what Grype states for a match it reports", repo.name, got.Package)
		}
		if r, ok := rep.Rules[got.RuleID]; !ok || r.FullDescription == "" || r.Name != "PythonMatcherExactDirectMatch" {
			t.Errorf("%s: rule %+v", repo.name, r)
		}
	}
}

// The image scanner carries an exclusion across the same way, over two images, with the location
// replaced by the image reference as every image finding's is.
func TestAGrypeImageExclusionArrivesSuppressed(t *testing.T) {
	prior := grypeRun
	t.Cleanup(func() { grypeRun = prior })
	grypeRun = func(_ context.Context, argv []string) ([]byte, error) {
		ref := strings.TrimPrefix(argv[1], "registry:")
		fakeGrypeOutputs(t, argv, `{"ignoredMatches": [`+grypeIgnoredJinja2+`],
		  "source": {"type": "image", "target": {"userInput": "`+ref+`"}}}`)
		return []byte(grypeImageSARIF), nil
	}
	s := NewGrype()
	for _, ref := range []string{"registry.example/api:1.0", "registry.example/worker:1.0"} {
		rep, err := s.Scan(context.Background(), plugin.ImageTarget{Ref: ref}, nil)
		if err != nil {
			t.Fatal(err)
		}
		var got *sarif.Result
		for i := range rep.Results {
			if rep.Results[i].Suppression != nil {
				got = &rep.Results[i]
			}
		}
		if len(rep.Results) != 2 || got == nil {
			t.Fatalf("%s: results %+v, want the reported match and the ignored one", ref, rep.Results)
		}
		if got.Suppression.Origin != sarif.OriginScanner || got.Image != ref || got.Location.URI != ref {
			t.Errorf("%s: origin %q image %q location %q", ref, got.Suppression.Origin, got.Image, got.Location.URI)
		}
		if !strings.Contains(got.Message, "found in image "+ref) {
			t.Errorf("%s: message %q, want Grype's wording for an image", ref, got.Message)
		}
	}
}

// grypeIgnoredKernel is a kernel advisory Grype 0.121.0 matched to linux-libc-dev through its source
// package linux and ignored under its built-in rule, trimmed from its JSON report for golang's image.
// ignoredBy is the appliedIgnoreRules it carries.
func grypeIgnoredKernel(ignoredBy string) string {
	return `{
  "vulnerability": {"id": "CVE-2019-15213", "namespace": "debian:distro:debian:13", "severity": "Medium",
    "cvss": [{"metrics": {"baseScore": 4.6}}], "fix": {"versions": [], "state": "not-fixed"}},
  "matchDetails": [{"type": "exact-indirect-match", "matcher": "dpkg-matcher",
    "searchedBy": {"package": {"name": "linux", "version": "6.12.122-1"}}}],
  "artifact": {"name": "linux-libc-dev", "version": "6.12.122-1", "type": "deb",
    "purl": "pkg:deb/debian/linux-libc-dev@6.12.122-1?arch=all&distro=debian-13.8",
    "upstreams": [{"name": "linux"}], "locations": [{"path": "/var/lib/dpkg/status.d/linux-libc-dev"}]},
  "appliedIgnoreRules": ` + ignoredBy + `
}`
}

// grypeKernelRule is Grype's built-in rule for linux-libc-dev, as its JSON report writes it.
const grypeKernelRule = `{"namespace": "", "package": {"name": "linux-libc-dev", "language": "", "type": "deb", "upstream-name": "linux"}, "match-type": "exact-indirect-match"}`

// Grype applies its own rules for kernel headers with no configuration at all. A match only those
// ignored is Grype's matching policy rather than a decision anybody made, so it arrives counted, as
// Trivy's copy does, marked as a kernel headers match and naming the source it was matched through.
// The same match a configuration rule also ignored is that rule's suppression, and still marked.
func TestAMatchOnlyGrypesBuiltInRulesIgnoredIsCounted(t *testing.T) {
	user := `{"vulnerability": "CVE-2019-15213", "reason": "the host's kernel is patched", "namespace": ""}`
	for name, c := range map[string]struct {
		ignoredBy  string
		suppressed bool
	}{
		"built-in rule alone":      {ignoredBy: "[" + grypeKernelRule + "]"},
		"and a configuration rule": {ignoredBy: "[" + grypeKernelRule + "," + user + "]", suppressed: true},
	} {
		got, err := parseGrypeSARIF(grypeOutput(grypeActiveSARIF, grypeJSON(grypeIgnoredKernel(c.ignoredBy))), "")
		if err != nil {
			t.Fatal(err)
		}
		if len(got.Results) != 2 {
			t.Fatalf("%s: %d results, want the reported match and the kernel one", name, len(got.Results))
		}
		k := got.Results[1]
		if k.Suppressed() != c.suppressed || k.Aside != sarif.AsideKernelHeaders || k.Package == nil || k.Package.Upstream != "linux" {
			t.Errorf("%s: suppressed %v, aside %q, package %+v; want suppressed %v, kernel headers through linux",
				name, k.Suppressed(), k.Aside, k.Package, c.suppressed)
		}
		if c.suppressed && k.Suppression.Justification != "the host's kernel is patched" {
			t.Errorf("%s: justification %q, want the configuration rule's", name, k.Suppression.Justification)
		}
		if got.Results[0].Aside != "" {
			t.Errorf("%s: the reported jinja2 match is marked %q", name, got.Results[0].Aside)
		}
	}
}

// A kernel headers match Grype reports, as it does where its configuration matches kernel headers
// to the upstream kernel, is marked as the ignored ones are. One that also went through the
// package's own name, or a package that is not a kernel headers package, is not.
func TestGrypeKernelUpstream(t *testing.T) {
	match := func(kind, name string, details ...grypeMatchDetail) grypeMatch {
		var m grypeMatch
		m.Artifact.Type, m.Artifact.Name, m.MatchDetails = kind, name, details
		return m
	}
	through := func(kind, pkg string) grypeMatchDetail {
		d := grypeMatchDetail{Type: kind, Matcher: "dpkg-matcher"}
		d.SearchedBy.Package.Name = pkg
		return d
	}
	upstreamOnly := match("deb", "linux-libc-dev", grypeMatchDetail{Type: "exact-indirect-match"})
	upstreamOnly.Artifact.Upstreams = []struct {
		Name string `json:"name"`
	}{{Name: "linux"}}
	for name, c := range map[string]struct {
		m    grypeMatch
		want string
	}{
		"linux-libc-dev through linux":       {match("deb", "linux-libc-dev", through("exact-indirect-match", "linux")), "linux"},
		"linux-headers through linux-signed": {match("deb", "linux-headers-6.1.0-13-amd64", through("exact-indirect-match", "linux-signed-amd64")), "linux-signed-amd64"},
		"linux-kbuild through linux":         {match("deb", "linux-kbuild-6.1", through("exact-indirect-match", "linux")), "linux"},
		"kernel-headers through kernel":      {match("rpm", "kernel-headers", through("exact-indirect-match", "kernel")), "kernel"},
		"the upstream from the artifact":     {upstreamOnly, "linux"},
		"kernel-headers by its own name":     {match("rpm", "kernel-headers", through("exact-direct-match", "kernel-headers")), ""},
		"both its own name and the kernel": {match("rpm", "kernel-headers", through("exact-indirect-match", "kernel"),
			through("exact-direct-match", "kernel-headers")), ""},
		"two different sources": {match("deb", "linux-libc-dev", through("exact-indirect-match", "linux"),
			through("exact-indirect-match", "linux-signed")), ""},
		"ncurses through its source":  {match("deb", "libncursesw6", through("exact-indirect-match", "ncurses")), ""},
		"an rpm named like a deb one": {match("rpm", "linux-libc-dev", through("exact-indirect-match", "linux")), ""},
		"no details":                  {match("deb", "linux-libc-dev"), ""},
	} {
		if got := grypeKernelUpstream(c.m); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}

// A rule the configuration files here do not hold came from somewhere else Grype reads, such as
// the home directory. The suppression names no file rather than one that does not hold the rule;
// a rule with no reason gives none.
func TestAGrypeExclusionNamesOnlyTheFileHoldingIt(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, ".grype"), 0o750); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		".grype.yaml":                          "ignore:\n  - vulnerability: CVE-0000-0001\n",
		filepath.Join(".grype", "config.yaml"): "ignore:\n  - vulnerability: CVE-2020-28493\n    reason: not reachable from the entry point\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	unreasoned := strings.Replace(grypeIgnoredJinja2, `"reason": "not reachable from the entry point", `, "", 1)
	unreasoned = strings.ReplaceAll(unreasoned, "CVE-2020-28493", "CVE-2099-0001")
	rep, err := parseGrypeSARIF(grypeOutput(grypeActiveSARIF, grypeJSON(grypeIgnoredJinja2, unreasoned)), dir)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]*sarif.Suppression{}
	for _, r := range rep.Results {
		got[r.RuleID] = r.Suppression
	}
	if s := got["CVE-2020-28493-jinja2"]; s == nil || s.Source != ".grype/config.yaml" {
		t.Errorf("suppression %+v, want the file holding the rule", s)
	}
	if s := got["CVE-2099-0001-jinja2"]; s == nil || s.Source != "" || s.Justification != "" {
		t.Errorf("suppression %+v, want no file and no reason", s)
	}
}

// A run that wrote no JSON report fails rather than reporting that its configuration excluded
// nothing, which Draugr cannot know, and so does one whose JSON report cannot be read. A failed run
// is Grype's own error, unchanged.
func TestAGrypeRunWithNoRecordOfExclusionsFails(t *testing.T) {
	if _, err := runGrypeRecordingExclusions(func([]string) ([]byte, error) {
		return []byte(grypeActiveSARIF), nil
	}, []string{"grype"}); err == nil {
		t.Error("an empty JSON report was read as nothing excluded")
	}
	boom := errors.New("boom")
	if _, err := runGrypeRecordingExclusions(func([]string) ([]byte, error) { return nil, boom }, nil); !errors.Is(err, boom) {
		t.Errorf("err = %v, want Grype's own", err)
	}
	out, err := runGrypeRecordingExclusions(func(argv []string) ([]byte, error) {
		fakeGrypeOutputs(t, argv, "not json")
		return []byte(grypeActiveSARIF), nil
	}, []string{"grype"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parseGrypeRepoSARIF(out, "", nil); err == nil || !strings.Contains(err.Error(), "JSON report") {
		t.Errorf("err = %v, want an unreadable JSON report named", err)
	}
}

// With nothing excluded the SARIF is returned byte for byte; with something, it must still be a
// document the reader accepts, and unreadable SARIF is an error rather than an empty report.
func TestWithGrypeExclusionsKeepsTheDocument(t *testing.T) {
	plain, err := sarif.FromSARIF([]byte(grypeActiveSARIF))
	if err != nil {
		t.Fatal(err)
	}
	got, err := parseGrypeSARIF(grypeOutput(grypeActiveSARIF, grypeJSON()), "")
	if err != nil || len(got.Results) != len(plain.Results) || !reflect.DeepEqual(got.Rules, plain.Rules) {
		t.Errorf("results %d, rules %v, err %v; want the SARIF's own, with nothing excluded", len(got.Results), got.Rules, err)
	}

	// A document with no run still takes the ignored matches, under Grype's name, the rule once.
	rep, err := parseGrypeSARIF(grypeOutput(`{"version":"2.1.0","runs":[]}`, grypeJSON(grypeIgnoredJinja2, grypeIgnoredJinja2)), "")
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Results) != 2 || len(rep.Rules) != 1 || rep.Tool != "grype" {
		t.Fatalf("results %d, rules %d, tool %q; want both results, the rule once, under grype", len(rep.Results), len(rep.Rules), rep.Tool)
	}
	for _, r := range rep.Results {
		if r.Tool != "grype" || !r.Suppressed() || r.Package == nil {
			t.Errorf("%s: tool %q, suppressed %v, package %+v", r.RuleID, r.Tool, r.Suppressed(), r.Package)
		}
	}

	// A rule Grype's own SARIF holds is kept as Grype wrote it.
	report := sarif.Report{Rules: map[string]sarif.Rule{"CVE-2020-28493-jinja2": {ShortDescription: "Grype's own"}}}
	var doc grypeDoc
	if err := json.Unmarshal([]byte(grypeJSON(grypeIgnoredJinja2)), &doc); err != nil {
		t.Fatal(err)
	}
	if err := withGrypeExclusions(&report, doc, nil); err != nil {
		t.Fatal(err)
	}
	if got := report.Rules["CVE-2020-28493-jinja2"].ShortDescription; got != "Grype's own" || len(report.Results) != 1 {
		t.Errorf("rule %q, results %d; want Grype's rule kept and the result added", got, len(report.Results))
	}
}

func TestGrypeScoreAndLevel(t *testing.T) {
	for _, c := range []struct {
		m        grypeMatch
		severity string
		want     string
	}{
		{grypeMatch{}, "critical", "9.0"},
		{grypeMatch{}, "negligible", ""},
		{grypeMatch{RelatedVulnerabilities: []grypeVulnerability{{CVSS: []struct {
			Metrics struct {
				BaseScore float64 `json:"baseScore"`
			} `json:"metrics"`
		}{{}}}}}, "high", "7.0"},
	} {
		if got := grypeScore(c.m, c.severity); got != c.want {
			t.Errorf("grypeScore(%s) = %q, want %q", c.severity, got, c.want)
		}
	}
	for severity, want := range map[string]string{"critical": "error", "high": "error", "medium": "warning", "low": "note", "unknown": "note"} {
		if got := grypeLevel(severity); got != want {
			t.Errorf("grypeLevel(%s) = %q, want %q", severity, got, want)
		}
	}
	if grypeMatcherName(grypeMatch{}) != "" || grypeImageRef(grypeDoc{}) != "" {
		t.Error("an empty match named a matcher or an image")
	}
}
