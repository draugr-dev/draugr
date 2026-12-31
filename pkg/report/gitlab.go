package report

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/draugr-dev/draugr/pkg/sarif"
)

// GitLab reads its own schema, not SARIF. There is no upload endpoint either: a job declares
// `artifacts: reports: <type>: <file>` and the runner collects it, so what GitLab needs from
// Draugr is a report format rather than a publisher.
//
// gitlabSchemaVersion is the security report schema these documents declare. GitLab validates
// against it and rejects a document whose version it does not know, so this moves deliberately. See
// pkg/report/testdata/gitlab, which holds the schemas the tests check against.
const gitlabSchemaVersion = "15.2.4"

// gitlabSecurityReporter renders one of GitLab's typed security reports.
//
// Typed, because GitLab routes findings by the report they arrive in: its deduplication, its
// merge-request widget and its approval policies all key on the scan type. A dependency CVE filed
// as `sast` is a finding in the wrong drawer, and the drawer is what a policy looks in.
//
// Only the types Draugr can fill honestly are registered, and a finding that cannot fill a
// required field is left out rather than given a plausible one: a guess in a required field is a
// claim GitLab renders, attributes to Draugr, and acts on in a policy, where an omission is
// merely absent. `gitlab-codequality` carries every finding whatever its control, so nothing is
// lost from the reviewer's view by a typed report declining one.
type gitlabSecurityReporter struct {
	format   string
	scanType string
	// controls are the Draugr controls whose findings belong in this report.
	controls []string
	// needsCommit marks a report whose schema requires the scanned commit on every finding.
	needsCommit bool
	// needsPackage marks a report whose schema requires a structured package on every finding.
	needsPackage bool
	// needsImage marks a report whose schema requires the image and its operating system on every
	// finding, GitLab's container scanning, where both are `minLength: 1`.
	needsImage bool
}

func (r gitlabSecurityReporter) Format() string { return r.format }

type glReport struct {
	Version         string   `json:"version"`
	Scan            glScan   `json:"scan"`
	Vulnerabilities []glVuln `json:"vulnerabilities"`
}

type glScan struct {
	Analyzer  glScanner `json:"analyzer"`
	Scanner   glScanner `json:"scanner"`
	Type      string    `json:"type"`
	StartTime string    `json:"start_time"`
	EndTime   string    `json:"end_time"`
	Status    string    `json:"status"`
}

type glScanner struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	Version string   `json:"version"`
	Vendor  glVendor `json:"vendor"`
}

type glVendor struct {
	Name string `json:"name"`
}

type glVuln struct {
	ID          string         `json:"id"`
	Name        string         `json:"name,omitempty"`
	Description string         `json:"description,omitempty"`
	Severity    string         `json:"severity,omitempty"`
	Identifiers []glIdentifier `json:"identifiers"`
	Location    glLocation     `json:"location"`
	Links       []glLink       `json:"links,omitempty"`
}

type glIdentifier struct {
	Type  string `json:"type"`
	Name  string `json:"name"`
	Value string `json:"value"`
	URL   string `json:"url,omitempty"`
}

type glLocation struct {
	File       string        `json:"file,omitempty"`
	StartLine  int           `json:"start_line,omitempty"`
	Commit     *glCommit     `json:"commit,omitempty"`
	Dependency *glDependency `json:"dependency,omitempty"`
	// Image and OperatingSystem are what container scanning adds: which image the finding is in,
	// and which distribution's package set contains it.
	Image           string `json:"image,omitempty"`
	OperatingSystem string `json:"operating_system,omitempty"`
}

// glDependency is what GitLab's dependency_scanning schema requires of every finding: which
// package, at which version.
type glDependency struct {
	Package glDependencyPackage `json:"package"`
	Version string              `json:"version"`
}

type glDependencyPackage struct {
	Name string `json:"name"`
}

type glCommit struct {
	SHA string `json:"sha"`
}

type glLink struct {
	URL string `json:"url"`
}

func (r gitlabSecurityReporter) Render(w io.Writer, d Data) error {
	vulns, err := r.vulnerabilities(d)
	if err != nil {
		return err
	}
	end := d.Generated
	if end.IsZero() {
		end = time.Now()
	}
	who := gitlabScanner(d)
	doc := glReport{
		Version: gitlabSchemaVersion,
		Scan: glScan{
			Analyzer: who, Scanner: who, Type: r.scanType,
			StartTime: gitlabTime(end.Add(-d.Run.Stats.Duration)),
			EndTime:   gitlabTime(end),
			Status:    gitlabScanStatus(d),
		},
		Vulnerabilities: vulns,
	}
	return writeJSON(w, doc)
}

// vulnerabilities collects this report's controls, most-urgent first.
func (r gitlabSecurityReporter) vulnerabilities(d Data) ([]glVuln, error) {
	out := []glVuln{}
	for _, f := range gitlabFindings(d, r.controls) {
		v := glVuln{
			ID:          f.res.Fingerprint(),
			Name:        f.res.RuleID,
			Description: f.res.Message,
			Severity:    gitlabSeverity(f.res.RankedSeverity()),
			Identifiers: []glIdentifier{gitlabIdentifier(f.res, f.helpURI)},
			Location: glLocation{
				File:      f.res.Location.URI,
				StartLine: f.res.Location.StartLine,
			},
		}
		if r.needsPackage {
			// The schema requires the package, and a finding without one is not a dependency finding. A
			// control reporting both would otherwise contribute rows GitLab rejects the whole document over.
			if f.res.Package == nil || f.res.Package.Name == "" {
				continue
			}
			v.Location.Dependency = &glDependency{
				Package: glDependencyPackage{Name: f.res.Package.Name},
				Version: f.res.Package.Version,
			}
			// A line number means nothing for a package declared in a manifest, and GitLab renders
			// it as a position in a file where the package may sit on another line entirely.
			v.Location.StartLine = 0
		}
		if r.needsImage {
			// Both are required with a minimum length, and neither can be derived from anything else in the
			// finding. An image scanned from a distribution Trivy could not identify. Scratch, distroless.
			// Genuinely has no operating system, and that finding belongs in the Code Quality report rather
			// than in a fabricated row here.
			if f.res.Image == "" || f.res.OperatingSystem == "" {
				continue
			}
			v.Location.Image = f.res.Image
			v.Location.OperatingSystem = f.res.OperatingSystem
			// The location for a container finding is the image, not a path in a workspace.
			v.Location.File, v.Location.StartLine = "", 0
		}
		if f.helpURI != "" {
			v.Links = []glLink{{URL: f.helpURI}}
		}
		if r.needsCommit {
			// The schema requires it, so a document without it is not one GitLab will read. Saying
			// that beats writing a placeholder into an artifact somebody treats as a record.
			sha := gitlabCommitFor(d, f.res.Repository)
			if sha == "" {
				return nil, fmt.Errorf(
					"%s needs the commit each finding was found at, and this run recorded none "+
						"(git could not be asked); use --report gitlab-codequality instead", r.format)
			}
			v.Location.Commit = &glCommit{SHA: sha}
		}
		out = append(out, v)
	}
	return out, nil
}

// glFinding pairs a result with the rule documentation its own report carries.
type glFinding struct {
	res     sarif.Result
	helpURI string
}

// gitlabFindings returns the active findings of the named controls, most-urgent first.
//
// Suppressed findings are left out. GitLab has no notion of a finding somebody already decided to
// accept. It would show one as open and wait to be dismissed, which asks for the decision the Saga
// already records, with the reason and the person attached. They remain in Draugr's own report,
// marked, which is where that evidence belongs.
//
// So is a second scanner's copy of a flaw another finding is counted under. GitLab files a
// vulnerability per entry, and the copy would put one flaw on the list twice under two rule ids,
// where the gate counts it once. It stays in results.sarif, marked with the finding it is counted
// under.
func gitlabFindings(d Data, controls []string) []glFinding {
	want := map[string]bool{}
	for _, c := range controls {
		want[c] = true
	}
	names := make([]string, 0, len(d.Run.Controls))
	for name := range d.Run.Controls {
		if want[name] || len(controls) == 0 {
			names = append(names, name)
		}
	}
	sort.Strings(names)

	var out []glFinding
	for _, name := range names {
		rep := d.Run.Controls[name].Report
		for _, res := range rep.Results {
			if res.Suppressed() || res.Correlated() {
				continue
			}
			// A control's own report leaves the name off its findings, and what identifies one depends on it.
			res.Control = name
			out = append(out, glFinding{res: res, helpURI: rep.HelpURI(res.RuleID)})
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		return gitlabRank(out[i].res) > gitlabRank(out[j].res)
	})
	return out
}

// gitlabRank orders findings by priority first, then severity, the order Draugr ranks in, kept so a
// truncated read of either report starts at the same place the console does.
func gitlabRank(res sarif.Result) int {
	band := map[string]int{"P1": 4, "P2": 3, "P3": 2, "P4": 1}[res.Priority]
	return band*10 + res.RankedSeverity().Rank()
}

var cveID = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)

// gitlabIdentifier describes what was found in the vocabulary GitLab deduplicates on.
//
// A CVE is named as one, because GitLab correlates its own findings and everyone else's through
// that identifier and a rule reported under a private type is a second copy of the same
// vulnerability. Anything else is typed by the tool that raised it, which is true and does not
// claim a shared namespace the rule is not in.
func gitlabIdentifier(res sarif.Result, helpURI string) glIdentifier {
	id := glIdentifier{Type: strings.ToLower(res.Tool), Name: res.RuleID, Value: res.RuleID, URL: helpURI}
	switch {
	case cveID.MatchString(res.RuleID):
		id.Type = "cve"
	case strings.HasPrefix(res.RuleID, "GHSA-"):
		id.Type = "ghsa"
	case id.Type == "":
		id.Type = "draugr"
	}
	return id
}

// gitlabSeverity maps Draugr's severity ladder onto GitLab's.
//
// The flaw's severity, not its Draugr priority. GitLab's merge-request approval policies gate on
// this field, and a priority has already folded in the component's exposure and criticality.
// Feeding it here would have those policies apply that context a second time.
//
// The caller passes the ranked severity, the one Draugr's own severity gate judges. It folds in
// nothing about the component: the control's floor, exploitation and reachability are facts about
// the flaw. A policy set to Critical then blocks what `--fail-on critical` fails, where the
// scanner's rating would let a finding on KEV through, with no field in this schema to say why.
func gitlabSeverity(s sarif.Severity) string {
	switch s {
	case sarif.SeverityCritical:
		return "Critical"
	case sarif.SeverityHigh:
		return "High"
	case sarif.SeverityMedium:
		return "Medium"
	case sarif.SeverityLow:
		return "Low"
	default:
		return "Unknown"
	}
}

// gitlabScanStatus reports whether the run completed.
//
// A control whose scanner never ran found nothing because it looked at nothing, and a report that
// called that success would be a clean bill of health for a scan that did not happen.
func gitlabScanStatus(d Data) string {
	if len(d.Run.ScanErrors) > 0 || len(erroredControls(d)) > 0 {
		return "failure"
	}
	return "success"
}

func gitlabScanner(d Data) glScanner {
	version := d.Version
	if version == "" {
		version = "unknown"
	}
	return glScanner{
		ID: "draugr", Name: "Draugr", Version: version,
		Vendor: glVendor{Name: "Draugr"},
	}
}

// gitlabTime renders a timestamp the way GitLab's schema expects: local, without a zone.
func gitlabTime(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05") }

// gitlabCommitFor finds the commit a finding's repository was read at.
//
// Falls back to the only repository when the finding names none. With one repository there is no
// ambiguity, and with several a finding that names none did not come from a checkout.
func gitlabCommitFor(d Data, repository string) string {
	if repository == "" && len(d.Repositories) == 1 {
		return d.Repositories[0].Revision
	}
	for _, r := range d.Repositories {
		if sarif.SameRepository(r.URL, repository) {
			return r.Revision
		}
	}
	return ""
}

// gitlabCodeQualityReporter renders GitLab's Code Quality report.
//
// The one GitLab surface that works on every tier: the Vulnerability Report and the merge-request
// security widget are Ultimate, and Code Quality shows in the merge request's Reports tab whatever
// the plan. So this carries **every** finding regardless of control, including the ones no typed
// security report can hold. And is the reason nothing Draugr finds is invisible on a Free project.
type gitlabCodeQualityReporter struct{}

func (gitlabCodeQualityReporter) Format() string { return "gitlab-codequality" }

type glCodeQuality struct {
	Description string    `json:"description"`
	CheckName   string    `json:"check_name"`
	Fingerprint string    `json:"fingerprint"`
	Severity    string    `json:"severity"`
	Location    glCQPlace `json:"location"`
}

type glCQPlace struct {
	Path  string   `json:"path"`
	Lines glCQLine `json:"lines"`
}

type glCQLine struct {
	Begin int `json:"begin"`
}

func (gitlabCodeQualityReporter) Render(w io.Writer, d Data) error {
	out := []glCodeQuality{}
	findings := gitlabFindings(d, nil)
	ids := gitlabCodeQualityFingerprints(findings)
	for i, f := range findings {
		out = append(out, glCodeQuality{
			Description: gitlabCodeQualityDescription(f.res),
			CheckName:   f.res.RuleID,
			Fingerprint: ids[i],
			Severity:    gitlabCodeQualitySeverity(f.res.Priority),
			Location: glCQPlace{
				Path:  f.res.Location.URI,
				Lines: glCQLine{Begin: max(f.res.Location.StartLine, 1)},
			},
		})
	}
	return writeJSON(w, out)
}

// gitlabCodeQualityFingerprints is each finding's fingerprint, in the order of findings.
//
// GitLab pairs the merge request's findings with the target branch's by this value alone, and
// lists one that differs as fixed on one side and new on the other. So it follows the finding as
// `draugr diff` does, and leaves out what moves without the finding changing: its line, its
// severity and, where anything else identifies it, its message.
//
// GitLab also shows equal fingerprints as one entry, so findings alike in all of that are numbered
// in the order of their lines.
func gitlabCodeQualityFingerprints(findings []glFinding) []string {
	order := make([]int, len(findings))
	for i := range order {
		order[i] = i
	}
	sort.SliceStable(order, func(a, b int) bool {
		return findings[order[a]].res.Location.StartLine < findings[order[b]].res.Location.StartLine
	})
	out := make([]string, len(findings))
	seen := map[string]int{}
	for _, i := range order {
		key := sarif.StableKey(findings[i].res)
		seen[key]++
		if n := seen[key]; n > 1 {
			key += "\x00" + strconv.Itoa(n)
		}
		sum := sha256.Sum256([]byte(key))
		out[i] = hex.EncodeToString(sum[:])
	}
	return out
}

// gitlabCodeQualitySeverity maps Draugr's priority onto Code Quality's ladder.
//
// Priority here, not severity, the opposite of the security reports, and for the reason those use
// severity. Code Quality has no policy engine behind it; it is a list a reviewer reads in order,
// and the order worth reading is the one that already accounts for what the component is exposed to
// and how much it matters. The flaw's own severity is kept in the description, so nothing is lost.
func gitlabCodeQualitySeverity(priority string) string {
	switch priority {
	case "P1":
		return "blocker"
	case "P2":
		return "critical"
	case "P3":
		return "major"
	case "P4":
		return "minor"
	default:
		return "info"
	}
}

// gitlabCodeQualityDescription is the one line a reviewer reads in the widget, so it leads with
// what was found and keeps the severity the priority was computed from.
func gitlabCodeQualityDescription(res sarif.Result) string {
	parts := []string{}
	if sev := res.RankedSeverity(); sev != "" {
		parts = append(parts, strings.ToUpper(string(sev)))
	}
	if res.Message != "" {
		parts = append(parts, firstLine(res.Message))
	} else {
		parts = append(parts, res.RuleID)
	}
	return strings.Join(parts, ": ")
}

// firstLine keeps a description to one line. Several scanners relay a paragraph, and the widget
// renders it in a table cell.
func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return strings.TrimSpace(s[:i])
	}
	return strings.TrimSpace(s)
}

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(v)
}
