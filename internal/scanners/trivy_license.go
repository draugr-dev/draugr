package scanners

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/draugr-dev/draugr/internal/manifests"
	"github.com/draugr-dev/draugr/pkg/plugin"
	"github.com/draugr-dev/draugr/pkg/sarif"
	"github.com/draugr-dev/draugr/pkg/tooladapter"
)

// trivyLicenseScanner reports dependency licenses that carry an obligation. It serves the
// "licenses" control.
//
// This is the first scanner here that doesn't consume SARIF. Trivy only emits license findings in
// its JSON output. Its SARIF has none. So the conversion is ours.
const trivyLicenseScannerName = "trivy-license"

// trivyLicenseConfigSchema is the JSON Schema for the license scanner's Saga config
// (controllers.licenses.trivyLicense). additionalProperties:false rejects mistyped keys.
//
// The lists hold SPDX identifiers. They are policy rather than tuning: which licenses a release
// may carry is a decision about the release, so it belongs in the descriptor beside the
// component it applies to.
const trivyLicenseConfigSchema = `{
  "type": "object",
  "additionalProperties": false,
  "properties": {
    "full": {
      "type": "boolean",
      "default": false,
      "description": "Also read LICENSE files and source headers, not only package metadata. Finds licenses no manifest declares, and is markedly slower, it reads every file rather than the dependency list."
    },
    "deny": {
      "type": "array",
      "items": { "type": "string" },
      "description": "SPDX identifiers that fail the gate, e.g. [\"AGPL-3.0-only\", \"SSPL-1.0\"]. \"unknown\" matches any license the scanner could not identify. A GNU license the scanner names by its bare id, such as GPL-3.0, matches an entry for its -only or -or-later form."
    },
    "warn": {
      "type": "array",
      "items": { "type": "string" },
      "description": "SPDX identifiers reported as warnings rather than failures, e.g. [\"GPL-3.0-only\"]. \"unknown\" matches any license the scanner could not identify. A GNU license the scanner names by its bare id, such as GPL-3.0, matches an entry for its -only or -or-later form."
    },` + licensePolicySourceProperties + trivyLicenseReadOnlyProperties + `
  }
}`

// licensePolicySourceProperties declares the keys the licenses control writes beside the lists,
// for a finding to name the setting that listed its license. Read-only: the control resolves them
// from the descriptor, and a descriptor may not write them.
const licensePolicySourceProperties = `
    "denyFrom": {
      "type": "object",
      "readOnly": true,
      "description": "Set by the control: the settings that list each denied SPDX identifier."
    },
    "warnFrom": {
      "type": "object",
      "readOnly": true,
      "description": "Set by the control: the settings that list each flagged SPDX identifier."
    }`

// trivyLicenseReadOnlyProperties declares the key the licenses control copies from
// config.controls.sca.trivyFs.filePatterns, so one setting decides which requirements files Trivy
// reads for both controls.
const trivyLicenseReadOnlyProperties = `,
    "filePatterns": {
      "type": "array",
      "items": { "type": "string" },
      "readOnly": true,
      "description": "Set by the control from config.controls.sca.trivyFs.filePatterns: more files for an analyzer to read, each analyzer:regex."
    }`

// NewTrivyLicense returns a Scanner that reports licenses carrying an obligation, in a
// component's repositories and in its images.
//
// Both, because the reader's question, what am I obliged by. Has no target kind in it. A license
// obligation inside an image was invisible while this read repositories only, and silently so: the
// control ran, reported covered, and the surface it had not examined had no name in the output. A
// third-party image is exactly where the source repository is not declared, because the team does
// not build it, so the gap landed hardest where the question was least answerable by hand.
//
// One scanner over two kinds rather than two scanners, so a component's license policy cannot
// differ by where the code happens to live, and `doctor` lists one tool.
func NewTrivyLicense() plugin.Scanner {
	info := plugin.ScannerInfo{
		Name:     trivyLicenseScannerName,
		Origin:   "aquasecurity",
		Data:     trivyData,
		Binary:   "trivy",
		Controls: []string{"licenses"},
		TargetKinds: []plugin.TargetKind{
			plugin.TargetRepository, plugin.TargetImage,
		},
		ConfigSchema: json.RawMessage(trivyLicenseConfigSchema),
		// A Go dependency's license is read from the module cache, and each of these loads a
		// module's packages with `go`, which downloads every module it needs into that cache. Read
		// after both, a repository's licenses come from the same cache state on every run rather
		// than from whatever had landed by the time this job looked.
		ReadsAfter: []string{govulncheckScanner, gosecScannerName},
		// Every repository's, because the module cache is one for the whole run.
		ReadsAfterRun: true,
	}

	repo := newRepoScannerWithParser(info, trivyLicenseRepoArgs, parseTrivyLicenses)
	repo.cacheVersion = sharedTrivyVersion.cacheVersion
	repo.runLogged = trivyFSRun(trivyFSExec)
	repo.unlisted = toolUnlisted("trivy", "misconfiguration.", "vulnerability.")
	repo.accounts = true

	image := tooladapter.New(tooladapter.Config{
		Name:         info.Name,
		Origin:       info.Origin,
		Binary:       info.Binary,
		Controls:     info.Controls,
		TargetKinds:  []plugin.TargetKind{plugin.TargetImage},
		ConfigSchema: info.ConfigSchema,
		Argv:         trivyLicenseImageArgv,
		Run:          trivyScanRun(),
		Parse: func(out []byte, _ plugin.Target, cfg plugin.Config) (sarif.Report, error) {
			// No directory: an image has no checkout to resolve a line number against, and Trivy
			// reports an OS package's license without a file path at all.
			return parseTrivyLicenses(out, "", cfg)
		},
		CacheVersion: sharedTrivyVersion.cacheVersion,
		Prewarm:      sharedTrivyDB.warm,
		Refine:       imageRefLocations,
	})

	return licenseScanner{info: info, repo: repo, image: image}
}

// licenseScanner runs the right Trivy mode for the target it is handed.
//
// A dispatcher rather than a scanner that branches inside Scan, because the two modes genuinely
// differ in everything but the parser: one checks out a tree and runs `trivy fs` in it, the other
// names an image on the command line. Sharing the parser is the point. A license means the same
// thing wherever it was found, and two parsers would eventually disagree about that.
type licenseScanner struct {
	info  plugin.ScannerInfo
	repo  plugin.Scanner
	image plugin.Scanner
}

// Info describes the scanner.
func (s licenseScanner) Info() plugin.ScannerInfo { return s.info }

// Scan sends the target to whichever mode reads it.
func (s licenseScanner) Scan(ctx context.Context, target plugin.Target, cfg plugin.Config) (sarif.Report, error) {
	switch target.(type) {
	case plugin.ImageTarget:
		return s.image.Scan(ctx, target, cfg)
	case plugin.RepositoryTarget:
		return s.repo.Scan(ctx, target, cfg)
	default:
		return sarif.Report{}, fmt.Errorf("%s: unsupported target %T (want repository or image)",
			s.info.Name, target)
	}
}

// CacheVersion folds Trivy's version into the cache key, whichever mode ran.
func (s licenseScanner) CacheVersion(ctx context.Context) string {
	return sharedTrivyVersion.cacheVersion(ctx)
}

// Prewarm downloads Trivy's database once before the fan-out. Image mode needs it; repository mode
// is unharmed by it, and asking the question twice is what a thundering herd is made of.
func (s licenseScanner) Prewarm(ctx context.Context) error { return sharedTrivyDB.warm(ctx) }

// DataState reports the vulnerability database's state (implements plugin.DataStater).
func (s licenseScanner) DataState(ctx context.Context) []plugin.DataState {
	return sharedTrivyData.database(ctx)
}

// trivyLicenseArgs builds `trivy fs --debug --scanners license --format json --include-dev-deps <dir>`.
//
// JSON rather than SARIF because Trivy's SARIF output contains no license findings at all. They
// exist only under Results[].Licenses[] in the JSON. --debug for the reason trivyFSArgs gives.
//
// --include-dev-deps for the reason trivyFSOptions gives it: without it Trivy drops a development
// dependency inside the tool and reads a lockfile holding nothing else as one with no packages. With
// it each such package arrives marked `Dev`, the mark reaches its license finding (devLicenses), and
// config.controls.licenses.devDependencies decides whether the finding counts.
func trivyLicenseArgs(dir string, cfg plugin.Config) []string {
	argv := []string{"trivy", "fs", "--debug", "--scanners", "license", "--format", "json", "--include-dev-deps"}
	return trivyNetworkArgs(append(showSuppressedArgs(licenseFullArg(argv, cfg)), dir), false)
}

// trivyLicenseRepoArgs is trivyLicenseArgs with a --file-patterns for each pattern the control
// passed, the ones sca's trivy-fs reads the same repository with, so a requirements file under
// another name is read for its licenses as well as for its vulnerabilities.
func trivyLicenseRepoArgs(dir string, cfg plugin.Config) []string {
	argv := trivyLicenseArgs(dir, cfg)
	return slices.Insert(argv, len(argv)-1, filePatternArgs(nil, cfg)...)
}

// trivyLicenseImageArgv builds `trivy image --quiet --scanners license --format json <ref>`.
func trivyLicenseImageArgv(target plugin.Target, cfg plugin.Config) ([]string, error) {
	img, ok := target.(plugin.ImageTarget)
	if !ok {
		return nil, fmt.Errorf("%s: unsupported target %T (want image)", trivyLicenseScannerName, target)
	}
	ref := img.PinnedRef()
	if ref == "" {
		return nil, errors.New(trivyLicenseScannerName + ": image target has neither ref nor digest")
	}
	argv := []string{"trivy", "image", "--quiet", "--scanners", "license", "--format", "json"}
	return trivyNetworkArgs(append(showSuppressedArgs(licenseFullArg(argv, cfg)), ref), false), nil
}

// licenseFullArg adds --license-full when the descriptor asked for it.
//
// Opt-in because it changes what the scan reads rather than how it reports: package metadata is a
// dependency list, and full scanning walks every file for a LICENSE or a header. It finds licenses
// no manifest declares. Which is the point. At a cost proportional to the size of the tree.
func licenseFullArg(argv []string, cfg plugin.Config) []string {
	if full, _ := cfg["full"].(bool); full {
		return append(argv, "--license-full")
	}
	return argv
}

// Config keys carrying the Saga's license policy into the scanner.
const (
	denyKey     = "deny"
	warnKey     = "warn"
	denyFromKey = "denyFrom"
	warnFromKey = "warnFrom"
)

// trivyLicenseDoc is the slice of Trivy's JSON this scanner reads.
type trivyLicenseDoc struct {
	Results []struct {
		// Target, Class and Packages name the file a set of packages was read from, which Trivy
		// reports beside the licenses it found in them. A license found in a file rather than in
		// package metadata arrives in a set of its own, class license-file, with no package name.
		Target   string         `json:"Target"`
		Class    string         `json:"Class"`
		Type     string         `json:"Type"`
		Packages []trivyPackage `json:"Packages"`
		Licenses []trivyLicense `json:"Licenses"`
		// Modified is what Trivy set aside under a rule of its own, reported only when it runs with
		// --show-suppressed. Read the same way as for vulnerabilities (see trivyModified).
		Modified []trivyLicenseModified `json:"ExperimentalModifiedFindings"`
	} `json:"Results"`
}

// trivyLicenseModified is one entry of that section for a license. Its fields mean what they
// mean in trivyModified, whose finding is a vulnerability rather than a license.
type trivyLicenseModified struct {
	Type      string       `json:"Type"`
	Status    string       `json:"Status"`
	Statement string       `json:"Statement"`
	Source    string       `json:"Source"`
	Finding   trivyLicense `json:"Finding"`
}

type trivyLicense struct {
	Severity string `json:"Severity"`
	Category string `json:"Category"`
	PkgName  string `json:"PkgName"`
	FilePath string `json:"FilePath"`
	Name     string `json:"Name"`
	Link     string `json:"Link"`
}

// categoryLevel maps Trivy's license categories to a SARIF level, and to the sentence that
// explains why anyone should care.
//
// A category that isn't here is not reported at all. Permissive licenses are *inventory*, not
// findings. Every dependency has one, so listing them would bury the handful that carry an
// obligation under dozens that don't. The inventory question is what an SBOM answers, and
// `config.sbom` already produces one with a license per package.
//
// Restricted is a warning rather than an error because copyleft attaches to distribution, and a
// component run as a hosted service is usually not distributed. The message states that fact; the
// level is the decision taken from it.
var categoryLevel = map[string]struct {
	level sarif.Level
	why   string
}{
	"forbidden": {sarif.LevelError,
		"Trivy classifies this license as forbidden: it is generally incompatible with shipping " +
			"proprietary software."},
	"restricted": {sarif.LevelWarning,
		"Copyleft. Distributing software that includes this obliges you to offer your own source " +
			"under the same terms. Running it as a hosted service usually does not."},
	"reciprocal": {sarif.LevelNote,
		"File-level copyleft. Changes you make to the licensed files must be shared; your own " +
			"files are unaffected."},
	"unknown": {sarif.LevelNote,
		"Trivy could not identify this license. Read its terms before shipping it."},
}

// parseTrivyLicenses converts Trivy's license JSON into a report.
func parseTrivyLicenses(out []byte, dir string, cfg plugin.Config) (sarif.Report, error) {
	var doc trivyLicenseDoc
	if err := json.Unmarshal(out, &doc); err != nil {
		return sarif.Report{}, fmt.Errorf("decode trivy license json: %w", err)
	}
	policy := readLicensePolicy(cfg)

	report := sarif.Report{Tool: trivyLicenseScannerName, Rules: map[string]sarif.Rule{}}
	lineOf := doc.lineFinder(dir)
	withPackage := doc.licensePackages()

	for _, res := range doc.Results {
		if in, ok := trivyInput(dir, res.Class, res.Target, len(res.Packages)); ok {
			// Trivy's type, so the report can fold a component's files of one format into one row
			// whatever each is named: nuget covers a packages.lock.json and a packages.config.
			in.Kind = res.Type
			// Always under --offline-scan, so a dependency's license is read only where its pom is in
			// the local Maven repository, and its own dependencies with it.
			if reason, ok := pomUnread(res.Type, res.Packages, true); ok {
				in.Unread = reason
			} else if reason, ok := licenseUnread(res.Type, res.Packages); ok {
				in.Unread = reason
			}
			report.Inputs = append(report.Inputs, in)
		}
		for _, lic := range res.Licenses {
			level, why, ok := licenseLevel(lic, policy)
			if !ok {
				continue
			}
			report.Results = append(report.Results, withPackage(licenseResult(lic, level, why, lineOf), lic))
			report.Rules[licenseRuleID(licenseID(lic), lic.PkgName)] = licenseRule(lic)
		}
		for _, m := range res.Modified {
			if m.Status != "ignored" || m.Type != "license" || m.Finding.Name == "" {
				continue
			}
			// Held to the same policy as a license Trivy reported. An excluded permissive license is
			// one this scanner would never have raised, and marking it suppressed would record an
			// acceptance of something that was never a finding.
			level, why, ok := licenseLevel(m.Finding, policy)
			if !ok {
				continue
			}
			found := withPackage(licenseResult(m.Finding, level, why, lineOf), m.Finding)
			found.Suppression = &sarif.Suppression{
				Kind:          "external",
				Origin:        sarif.OriginScanner,
				Justification: m.Statement,
				Source:        m.Source,
			}
			report.Results = append(report.Results, found)
			report.Rules[found.RuleID] = licenseRule(m.Finding)
		}
	}
	return report, nil
}

// unlicensedRemedy is the act that fills the cache Trivy reads a dependency's license from, by
// Trivy's type for the file, for the types whose licenses come from outside the checkout.
//
// A lockfile that records no license, such as a Cargo.lock or a Gemfile.lock, has nothing to run,
// and Trivy reads no installed copy for it. The node_modules a pnpm-lock.yaml or a yarn.lock takes
// its licenses from is never in what Draugr scans: a clone holds none, and a working-tree copy
// leaves out what git ignores. A NuGet restore and a Go module download land in the home directory, where Trivy looks.
var unlicensedRemedy = map[string]string{
	"nuget": "dotnet restore",  // the .nuspec files in ~/.nuget/packages
	"gomod": "go mod download", // the module cache under $GOPATH/pkg/mod
}

// licenseUnread is why a result set Trivy read packages from had some of their licenses unchecked,
// naming how many, or false where every package carries a license.
//
// Trivy lists a lockfile's packages under the license scan whether or not it found a license for
// each, and a package with none is one whose license was not checked, though it was read. A file
// where some entries carry a license and others do not is reported too: npm leaves the field out
// of some package-lock.json entries, and a copyleft package among them would otherwise pass with
// the file counted as read. The project's own entries, root and workspace, are left out of both the
// count and the test: a workspace's package.json carries its own license beside a yarn.lock that
// records none for its dependencies.
func licenseUnread(typ string, pkgs []trivyPackage) (string, bool) {
	unlicensed := 0
	for _, p := range pkgs {
		if p.Relationship == "root" || p.Relationship == "workspace" {
			continue
		}
		if len(p.Licenses) == 0 {
			unlicensed++
		}
	}
	if unlicensed == 0 {
		return "", false
	}
	// With a command, the licenses are somewhere Trivy looks once it has run. Without one, the file
	// is all Trivy reads, and it records none for these: a Cargo.lock never does, a package-lock.json
	// at lockfileVersion 1 does not, and npm leaves some entries without one, while the node_modules
	// Trivy would fall back to is never scanned.
	return manifests.LicensesNotRead(unlicensed, unlicensedRemedy[typ]), true
}

// unknownLicense is the id a license takes when the scanner could not identify it, and the value a
// deny or warn list writes to select every such license.
const unknownLicense = "unknown"

// licenseID is the identifier a license finding is keyed on: the SPDX id Trivy reported, or
// `unknown` where Trivy could not identify the license. The text Trivy found for an unidentified
// one is whatever a file or a manifest said, which is not an identifier, and keyed on it a policy
// over unknown licenses could not select them.
func licenseID(lic trivyLicense) string {
	if strings.EqualFold(lic.Category, unknownLicense) {
		return unknownLicense
	}
	return lic.Name
}

// licenseNamed is how a finding's message names its license: the id, or for an unidentified one,
// the text Trivy found, quoted, so nothing reads it as an SPDX id.
func licenseNamed(lic trivyLicense) string {
	if licenseID(lic) != unknownLicense {
		return lic.Name
	}
	if lic.Name == "" {
		return "under a license Trivy could not identify"
	}
	return fmt.Sprintf("under a license Trivy could not identify (found %q)", lic.Name)
}

// licenseResult builds one license finding.
func licenseResult(lic trivyLicense, level sarif.Level, why string, lineOf func(trivyLicense) int) sarif.Result {
	return sarif.Result{
		Tool:     trivyLicenseScannerName,
		RuleID:   licenseRuleID(licenseID(lic), lic.PkgName),
		Level:    level,
		Message:  fmt.Sprintf("%s is %s. %s", licenseSubject(lic), licenseNamed(lic), why),
		Location: sarif.Location{URI: lic.FilePath, StartLine: lineOf(lic)},
	}
}

// licenseSubject is what a license finding is about: the package, or for a license Trivy found in
// a file (a LICENSE, a source header) rather than in package metadata, the file. Trivy reports
// those with no package name, and a message opening on a blank reads as a defect in the report.
func licenseSubject(lic trivyLicense) string {
	switch {
	case lic.PkgName != "":
		return lic.PkgName
	case lic.FilePath != "":
		return lic.FilePath
	}
	return "A file"
}

// licenseRule describes a license rule. A file-level rule, `license/<spdx>`, is shared by every
// file carrying that license, so its description names none of them; the finding's message does.
func licenseRule(lic trivyLicense) sarif.Rule {
	id := licenseID(lic)
	licensed := "licensed " + lic.Name
	if id == unknownLicense {
		licensed = "under a license Trivy could not identify"
	}
	short := fmt.Sprintf("%s is %s", lic.PkgName, licensed)
	if lic.PkgName == "" {
		short = "A file is " + licensed
	}
	return sarif.Rule{
		Name:             id,
		ShortDescription: short,
		FullDescription:  categoryLevel[strings.ToLower(lic.Category)].why,
		HelpURI:          licenseHelpURI(lic),
	}
}

// lineFinder returns the line a license finding's package is declared on.
//
// Trivy reports a license with its package's name and manifest and no line. The line comes from
// the package list Trivy reports for the same manifest, where its parser records each package's
// own entry: in a package-lock.json that is `node_modules/<name>`, where the first mention of the
// name is the root's dependency list. Where the parser records no line, the manifest is searched,
// with the package's version to tell its entry from a reference to it.
func (d trivyLicenseDoc) lineFinder(dir string) func(trivyLicense) int {
	type key struct{ file, name string }
	packages := map[key]trivyPackage{}
	for _, res := range d.Results {
		for _, p := range res.Packages {
			k := key{res.Target, p.Name}
			if _, seen := packages[k]; !seen {
				packages[k] = p
			}
		}
	}
	lines := newLineIndex(dir)
	return func(lic trivyLicense) int {
		if lic.PkgName == "" {
			return 0 // a license in a file belongs to the whole file
		}
		p := packages[key{lic.FilePath, lic.PkgName}]
		if n := p.line(); n > 0 {
			return n
		}
		return lines.find(lic.FilePath, lic.PkgName, p.Version)
	}
}

// licensePackages returns a function that gives a license finding the package Trivy tied it to: its
// name, its version where the manifest holds one version of it, and the development mark where
// every package of its name in the manifest is a development dependency.
//
// Trivy reports a license with its package's name and manifest, and the version and the mark only on
// the package list it reports for the same manifest. Every copy of the name, because a license
// carries no version: a lockfile can hold one version as a development dependency and another at
// runtime, and a license read from either is then one the shipped code may carry. For the same
// reason two versions of the name leave the version out, rather than naming one of them.
//
// The package travels in the SARIF a consumer reads. Draugr's own reports read it as a license's
// package, never as a dependency to upgrade: no version changes a license.
func (d trivyLicenseDoc) licensePackages() func(sarif.Result, trivyLicense) sarif.Result {
	type key struct{ file, name string }
	type seen struct {
		dev      bool
		versions []string
	}
	packages := map[key]*seen{}
	for _, res := range d.Results {
		for _, p := range res.Packages {
			k := key{res.Target, p.Name}
			s, ok := packages[k]
			if !ok {
				s = &seen{dev: true}
				packages[k] = s
			}
			s.dev = s.dev && p.Dev
			if p.Version != "" && !slices.Contains(s.versions, p.Version) {
				s.versions = append(s.versions, p.Version)
			}
		}
	}
	return func(r sarif.Result, lic trivyLicense) sarif.Result {
		if lic.PkgName == "" {
			return r
		}
		pkg := &sarif.Package{Name: lic.PkgName}
		if s, ok := packages[key{lic.FilePath, lic.PkgName}]; ok {
			pkg.Dev = s.dev
			if len(s.versions) == 1 {
				pkg.Version = s.versions[0]
			}
		}
		r.Package = pkg
		return r
	}
}

// licenseLevel decides how loudly to report a license, and why. The Saga's deny/warn lists name
// SPDX ids directly and beat Trivy's category, because whether a license is acceptable depends on
// what you do with your software. Something Trivy cannot know and the team always does.
func licenseLevel(lic trivyLicense, policy licensePolicy) (sarif.Level, string, bool) {
	if notALicense(lic) {
		return "", "", false
	}
	// The name first, then `unknown`. Trivy files a license under its `unknown` category whenever
	// its classifier does not know the name, which can still be a real id a policy lists, and a
	// deny that stopped matching because Trivy could not classify the license would fail silently.
	if level, why, ok := policy.match(lic.Name); ok {
		return level, why, true
	}
	if licenseID(lic) == unknownLicense {
		if level, why, ok := policy.match(unknownLicense); ok {
			return level, why, true
		}
	}
	meta, ok := categoryLevel[strings.ToLower(lic.Category)]
	if !ok {
		return "", "", false // permissive, notice, unencumbered: inventory, not a finding
	}
	return meta.level, meta.why, true
}

// trivyCopyrightName is the name Trivy gives a file it reads a copyright notice in. It is not an
// SPDX identifier, and its link names a page SPDX does not have.
const trivyCopyrightName = "Copyright"

// notALicense reports whether Trivy's result names no license at all: a file it read under
// --license-full and named `Copyright`, filed as unknown. Trivy names a file so on a © sign or a
// field called Copyright, with no license in it, and reported it would send a reader to read terms
// that do not exist. A package's license keeps whatever name its metadata gave, and any other name
// Trivy could not identify is still reported, since that one may be a license.
func notALicense(lic trivyLicense) bool {
	return lic.PkgName == "" && lic.Name == trivyCopyrightName
}

// licensePolicy is the deny/warn policy a job carries, and the settings each listed id came from.
type licensePolicy struct {
	deny, warn         []string
	denyFrom, warnFrom map[string]string
}

// readLicensePolicy reads the policy the licenses control wrote into a job's config.
func readLicensePolicy(cfg plugin.Config) licensePolicy {
	return licensePolicy{
		deny: stringList(cfg, denyKey), warn: stringList(cfg, warnKey),
		denyFrom: stringMap(cfg, denyFromKey), warnFrom: stringMap(cfg, warnFromKey),
	}
}

// match reports the level the policy gives an SPDX id, and a reason naming the setting that listed
// it.
//
// The setting rather than the policy in general, because the lists a job carries are the union of
// the project's, the component's and the scanner block's, and a reader sent to a key that does not
// mention the license has nowhere to go next. The rule stays policy-free: one rule id is shared by
// every component, and the components' lists differ.
func (p licensePolicy) match(id string) (sarif.Level, string, bool) {
	if entry, ok := listedAs(p.deny, id); ok {
		return sarif.LevelError, policyReason("Denied", denyKey, p.denyFrom[entry]), true
	}
	if entry, ok := listedAs(p.warn, id); ok {
		return sarif.LevelWarning, policyReason("Flagged", warnKey, p.warnFrom[entry]), true
	}
	return "", "", false
}

// listedAs returns the entry of list that names the license id, and whether one does.
//
// An entry names an id when the two are the same, or when they are one GNU license at one version
// and either is the bare identifier SPDX deprecated, such as `GPL-3.0`. Trivy names license files
// and source headers with the bare form, which says nothing of whether the grant is for that version
// only or that version or any later one, so it matches an entry for either: a list naming
// `GPL-3.0-only` has to deny a file Trivy calls `GPL-3.0`, or a denied license passes. An entry
// naming the bare form matches both suffixed forms for the same reason. `-only` and `-or-later`
// stay apart from each other, and every other identifier matches only itself.
func listedAs(list []string, id string) (string, bool) {
	for _, entry := range list {
		if entry == id || sameGNULicense(entry, id) {
			return entry, true
		}
	}
	return "", false
}

// gnuBareIDs are the GNU licenses whose bare SPDX identifier is deprecated in favor of an `-only`
// and an `-or-later` form.
var gnuBareIDs = map[string]bool{
	"GPL-1.0": true, "GPL-2.0": true, "GPL-3.0": true,
	"LGPL-2.0": true, "LGPL-2.1": true, "LGPL-3.0": true,
	"AGPL-1.0": true, "AGPL-3.0": true,
	"GFDL-1.1": true, "GFDL-1.2": true, "GFDL-1.3": true,
}

// gnuForm splits a GNU license identifier into its license and version, and the range of versions
// it grants: "only", "later", or "" for the bare form. ok is false for any other identifier.
func gnuForm(id string) (base, form string, ok bool) {
	switch {
	case strings.HasSuffix(id, "-only"):
		base, form = strings.TrimSuffix(id, "-only"), "only"
	case strings.HasSuffix(id, "-or-later"):
		base, form = strings.TrimSuffix(id, "-or-later"), "later"
	case strings.HasSuffix(id, "+"):
		base, form = strings.TrimSuffix(id, "+"), "later"
	default:
		base = id
	}
	return base, form, gnuBareIDs[base]
}

// sameGNULicense reports whether a and b are one GNU license at one version, with the same range or
// with either in the bare form, which may stand for either range.
func sameGNULicense(a, b string) bool {
	baseA, formA, okA := gnuForm(a)
	baseB, formB, okB := gnuForm(b)
	return okA && okB && baseA == baseB && (formA == formB || formA == "" || formB == "")
}

// policyReason is the sentence a policy finding ends with. A job the control did not plan carries
// no sources, and names the project's key.
//
// It says whose policy it is before the settings that list the license, because a console cut to
// the column keeps the first words: a license only a component denies is that component's
// decision, and calling it the project's sends a reviewer to a key that does not list it.
func policyReason(verb, key, from string) string {
	if from == "" {
		from = "config.controls.licenses." + key
	}
	return fmt.Sprintf("%s by %s license policy (%s).", verb, policyOwner(from), from)
}

// policyOwner is whose license policy the settings in from are: the project's where any of them is
// under config.controls, the component's, by the name its key carries, as `the "api" component's`,
// where all of them are one component's, and plain "the" where from says neither, so the sentence
// never names an owner it cannot read.
func policyOwner(from string) string {
	name := ""
	for _, where := range strings.Split(from, ", ") {
		if strings.HasPrefix(where, "config.") {
			return "this project's"
		}
	}
	for _, where := range strings.Split(from, ", ") {
		rest, ok := strings.CutPrefix(where, "components[")
		quoted, _, cut := strings.Cut(rest, "]")
		n, err := strconv.Unquote(quoted)
		if !ok || !cut || err != nil || (name != "" && n != name) {
			return "the"
		}
		name = n
	}
	return fmt.Sprintf("the %q component's", name)
}

// licenseRuleID names a finding as `license/<spdx>/<package>`.
//
// The order matters, and it is a user-facing decision rather than a cosmetic one: this string is
// what goes in a config.exclude rule. License first means "accept this license anywhere" is
// `license/MPL-2.0/*`, which is the common exemption; the full id stays available for "accept it
// in this one dependency". Package names contain slashes, which is why exclusion patterns match
// `*` across separators.
func licenseRuleID(spdx, pkg string) string {
	if pkg == "" {
		return "license/" + spdx
	}
	return "license/" + spdx + "/" + pkg
}

// licenseHelpURI points at the license's own text. Trivy sometimes supplies a link; SPDX is the
// stable fallback, and an id with a space or slash isn't an SPDX id (it may be an expression
// like "MIT OR Apache-2.0"), so no link is better than a broken one.
func licenseHelpURI(lic trivyLicense) string {
	if lic.Link != "" {
		return lic.Link
	}
	if lic.Name == "" || strings.ContainsAny(lic.Name, " /()") {
		return ""
	}
	return "https://spdx.org/licenses/" + lic.Name + ".html"
}

// stringList reads a []string out of a plugin.Config value, tolerating the []any that YAML
// decoding produces.
func stringList(cfg plugin.Config, key string) []string {
	if cfg == nil {
		return nil
	}
	switch v := cfg[key].(type) {
	case []string:
		return v
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// stringMap reads a map of strings from a job config, tolerating the map[string]any a decoded
// copy of it holds.
func stringMap(cfg plugin.Config, key string) map[string]string {
	switch v := cfg[key].(type) {
	case map[string]string:
		return v
	case map[string]any:
		out := make(map[string]string, len(v))
		for k, item := range v {
			if s, ok := item.(string); ok {
				out[k] = s
			}
		}
		return out
	}
	return nil
}

// lineIndex finds the line a dependency is declared on, lazily and once per manifest.
//
// Trivy reports licenses against a manifest with no line number, unlike its vulnerability
// findings which arrive with one. Without this every license in a project lands at the top of
// go.mod in a pile, which is the same failure as an image finding reported at "library/python:1":
// technically a location, useless in an editor.
type lineIndex struct {
	dir   string
	files map[string][]string
}

func newLineIndex(dir string) *lineIndex {
	return &lineIndex{dir: dir, files: map[string][]string{}}
}

// lines is the manifest's lines, read once, and nil where it cannot be read.
func (l *lineIndex) lines(relPath string) []string {
	lines, ok := l.files[relPath]
	if !ok {
		lines = readLines(filepath.Join(l.dir, relPath))
		l.files[relPath] = lines
	}
	return lines
}

// at is the text of the manifest's 1-based line n, and "" where there is no such line.
func (l *lineIndex) at(relPath string, n int) string {
	if relPath == "" || n < 1 {
		return ""
	}
	if lines := l.lines(relPath); n <= len(lines) {
		return lines[n-1]
	}
	return ""
}

// maxManifestBytes caps what will be read looking for a declaration. A lockfile can be large, and
// a line number is a nicety, never worth reading an unbounded file into memory for.
const maxManifestBytes = 4 << 20 // 4 MiB

// find returns the 1-based line that declares pkg in the manifest, or 0 if it can't be
// determined. Zero is honest: the finding still points at the file.
//
// A line counts only where the name stands as a whole name, and never in a comment: a lockfile
// names a package in the comments explaining why something else is there ("# via flask"), and in
// the dependency lists of the packages that need it, before the package's own entry. Where the
// version is known, candidates are ranked by how much the line looks like the entry itself:
//
//  1. the name followed directly by the version: `minimist@1.2.5:`, `flask==0.12.2`,
//     `rack (2.2.3)`;
//  2. the name with the version on one of the next two lines: `name = "flask"` above
//     `version = "0.12.2"` in uv.lock, poetry.lock, Cargo.lock and composer.lock;
//  3. the name anywhere.
//
// A reference that happens to carry the version, `requires-dist = [{ name = "flask", specifier =
// "==0.12.2" }]`, has words between the two and ranks with the third.
func (l *lineIndex) find(relPath, pkg, version string) int {
	if relPath == "" || pkg == "" {
		return 0
	}
	lines := l.lines(relPath)
	var best [3]int
	for i, line := range lines {
		if isCommentLine(line) || !containsName(line, pkg) {
			continue
		}
		rank := 2
		switch {
		case version == "":
			return i + 1
		case versionFollowsName(line, pkg, version):
			rank = 0
		case versionBelow(lines, i, version):
			rank = 1
		}
		if best[rank] == 0 {
			best[rank] = i + 1
		}
	}
	for _, n := range best {
		if n > 0 {
			return n
		}
	}
	return 0
}

// versionFollowsName reports whether version comes right after a whole-name occurrence of name in
// line, with only separators between them. A leading "v" counts as a separator on both sides, so Go's
// `golang.org/x/text v0.3.0` matches the version written either way.
func versionFollowsName(line, name, version string) bool {
	lower, want := strings.ToLower(line), strings.ToLower(name)
	version = strings.TrimPrefix(strings.ToLower(version), "v")
	for from := 0; ; {
		i := strings.Index(lower[from:], want)
		if i < 0 {
			return false
		}
		start, end := from+i, from+i+len(want)
		from = start + 1
		if (start > 0 && isNameByte(lower[start-1])) || (end < len(lower) && isNameByte(lower[end])) {
			continue
		}
		rest := strings.TrimLeft(lower[end:], "@=:~^<>!( \t\"'v")
		if strings.HasPrefix(rest, version) {
			return true
		}
	}
}

// versionBelow reports whether one of the two lines after lines[i] carries version, the shape of an
// entry written one field per line.
func versionBelow(lines []string, i int, version string) bool {
	for j := i + 1; j <= i+2 && j < len(lines); j++ {
		if strings.Contains(lines[j], version) {
			return true
		}
	}
	return false
}

// isCommentLine reports whether a manifest line is a comment in any of the syntaxes lockfiles use.
func isCommentLine(line string) bool {
	t := strings.TrimSpace(line)
	return strings.HasPrefix(t, "#") || strings.HasPrefix(t, "//")
}

// containsName reports whether name appears in line as a whole package name, case-insensitively:
// `rack` in `rack (2.2.3)` and not in `rack-test`, `Flask==0.12.2` for `flask`.
func containsName(line, name string) bool {
	lower, want := strings.ToLower(line), strings.ToLower(name)
	for from := 0; ; {
		i := strings.Index(lower[from:], want)
		if i < 0 {
			return false
		}
		start, end := from+i, from+i+len(want)
		if (start == 0 || !isNameByte(lower[start-1])) && (end == len(lower) || !isNameByte(lower[end])) {
			return true
		}
		from = start + 1
	}
}

// isNameByte reports whether b can continue a package name, so that a match ending beside one is a
// longer name rather than this one.
func isNameByte(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || b == '-' || b == '_' || b == '.'
}

// readLines reads a manifest, returning nil on any problem, a missing line number degrades the
// finding, it doesn't invalidate it.
func readLines(path string) []string {
	f, err := os.Open(path) // #nosec G304 -- a manifest inside the checkout Draugr just made
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()
	if fi, err := f.Stat(); err != nil || fi.Size() > maxManifestBytes {
		return nil
	}
	var lines []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		lines = append(lines, sc.Text())
	}
	if sc.Err() != nil {
		return nil
	}
	return lines
}
