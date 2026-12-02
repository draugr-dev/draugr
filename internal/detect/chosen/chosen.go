// Package chosen is what config.detect chose for a descriptor's files, and what becomes of a scanner
// it chose that this machine cannot run.
//
// `draugr scan`, `draugr doctor` and the MCP server's scan and check_tools all run a descriptor
// that sets config.detect. Each has to turn off the same scanners and mark the same tools optional,
// or an assistant and a terminal disagree about whether the same scan of the same tree passes. So
// the decision lives here, below all of them: the rows naming each kind of file and what it turned
// on, the scanners turned off with the files they would have read, and the tools only such a
// scanner needs.
package chosen

import (
	"path"
	"slices"
	"strings"
	"sync"

	"github.com/draugr-dev/draugr/internal/controllers"
	"github.com/draugr-dev/draugr/internal/detect"
	"github.com/draugr-dev/draugr/internal/inventory"
	"github.com/draugr-dev/draugr/internal/needs"
	"github.com/draugr-dev/draugr/internal/scaffold"
	"github.com/draugr-dev/draugr/internal/tools"
	"github.com/draugr-dev/draugr/pkg/engine"
	"github.com/draugr-dev/draugr/pkg/plugin"
	"github.com/draugr-dev/draugr/pkg/report"
	"github.com/draugr-dev/draugr/pkg/saga"
)

// Base is what a zero-config scan runs on a tree that holds nothing a scanner is chosen for: the
// controls `draugr init` turns on whatever the tree holds, each with its default scanners.
var Base = sync.OnceValues(func() (*saga.Model, error) {
	return scaffold.Model(inventory.Tree{}, "app")
})

// Row is one kind of file found, where, and what a descriptor for the tree does with it.
//
// One list for `draugr init`'s FOUND block, for the FOUND section of a scan whose controls were
// read off its repositories, and for the files a scanner turned off would have read, which say the
// same thing about the same tree in the places a reader meets it.
type Row struct {
	// Kind is the kind of file, as FOUND names it.
	Kind string
	// Paths are the files, every one of them. Where is the same list as a reader gets it.
	Paths []string
	// On are the controls and scanners the scaffold turns on for these files, by the names the
	// registry gives them.
	On []string
	// Commented is the block the scaffold writes commented out for these files, and Off the
	// control that block would turn on, which a scan with no descriptor leaves off.
	Commented, Off string
	// Ignored marks files the scaffold proposes an ignore line for, commented out, whose findings
	// the scan marks and lists after the shipped code's.
	Ignored bool
}

// OffImports is the Off of a row of SARIF files: the imports block, which reads them.
const OffImports = "imports"

// Where is the files as FOUND prints them, the first few and how many more.
func (r Row) Where() string { return scaffold.PathList(r.Paths) }

// Rows are the FOUND rows for what t holds.
func Rows(t inventory.Tree) []Row {
	var rows []Row
	byEco := map[string][]string{}
	var ecos []string
	for _, f := range t.Dependencies {
		if _, ok := byEco[f.Ecosystem]; !ok {
			ecos = append(ecos, f.Ecosystem)
		}
		byEco[f.Ecosystem] = append(byEco[f.Ecosystem], f.Path)
	}
	goScanners := []string{"gosec", "govulncheck"}
	for _, e := range ecos {
		if e == "go" {
			// Every go.mod, including one that requires nothing and so is not a dependency.
			rows = append(rows, Row{Kind: e, Paths: scaffold.GoModules(t),
				On: append([]string{"sca"}, goScanners...)})
			continue
		}
		on := []string{"sca"}
		if e == "rust" && len(scaffold.RustLockfiles(t)) > 0 {
			on = append(on, "osv-scanner")
		}
		rows = append(rows, Row{Kind: e, Paths: byEco[e], On: on})
	}
	if _, ok := byEco["go"]; !ok && len(t.Go) > 0 {
		// A go.mod with no requirements gives sca nothing to read, and the Go controls their code.
		rows = append(rows, Row{Kind: "go", Paths: scaffold.GoModules(t), On: goScanners})
	}
	if len(t.VendoredJS) > 0 {
		rows = append(rows, Row{Kind: "copied JavaScript", Paths: t.VendoredJS, On: []string{"retirejs"}})
	}
	if len(t.TrivyByPattern) > 0 {
		rows = append(rows, Row{Kind: "read by a file pattern",
			Paths: scaffold.FilePaths(t.TrivyByPattern), On: []string{"trivy-fs filePatterns"}})
	}
	if len(t.TrivyUnread) > 0 {
		rows = append(rows, Row{Kind: "read by Grype only",
			Paths: scaffold.FilePaths(t.TrivyUnread), On: []string{"grype-fs"}})
	}
	iac := []string{"iac"}
	if len(t.Terraform) > 0 {
		rows = append(rows, Row{Kind: "Terraform", Paths: t.Terraform, On: iac})
	}
	if len(t.Helm) > 0 {
		rows = append(rows, Row{Kind: "Helm", Paths: t.Helm, On: iac})
	}
	if len(t.Kubernetes) > 0 {
		rows = append(rows, Row{Kind: "Kubernetes", Paths: t.Kubernetes, On: iac})
	}
	if len(t.Dockerfiles) > 0 {
		rows = append(rows, Row{Kind: "Dockerfile", Paths: t.Dockerfiles, On: iac,
			Commented: "images", Off: "images"})
	}
	if len(t.CloudFormation) > 0 {
		rows = append(rows, Row{Kind: "CloudFormation", Paths: t.CloudFormation, On: iac})
	}
	if len(t.AzureARM) > 0 {
		rows = append(rows, Row{Kind: "Azure ARM", Paths: t.AzureARM, On: iac})
	}
	if len(t.TerraformPlans) > 0 {
		rows = append(rows, Row{Kind: "Terraform plan", Paths: t.TerraformPlans, On: iac})
	}
	if len(t.Ansible) > 0 {
		rows = append(rows, Row{Kind: "Ansible", Paths: t.Ansible, On: iac})
	}
	if len(t.OpenAPI) > 0 {
		// The scaffold comments out a host whose spec is this document, and dast is the control that
		// reads a host's spec.
		rows = append(rows, Row{Kind: "OpenAPI", Paths: t.OpenAPI,
			Commented: "hosts spec", Off: "dast"})
	}
	// The scaffold proposes an import for each SARIF file, commented out, and a scan with no
	// descriptor reads none of them.
	var inTree, workflows []string
	for _, s := range t.SARIF {
		switch {
		case s.InTree:
			inTree = append(inTree, s.Path)
		case !slices.Contains(workflows, s.Workflow):
			workflows = append(workflows, s.Workflow)
		}
	}
	if len(inTree) > 0 {
		rows = append(rows, Row{Kind: "SARIF", Paths: inTree, Commented: "imports", Off: OffImports})
	}
	if len(workflows) > 0 {
		rows = append(rows, Row{Kind: "SARIF from CI", Paths: workflows, Commented: "imports", Off: OffImports})
	}
	if len(t.NonShipping) > 0 {
		// Last, because it takes files out of what the rows above turn scanners on for.
		rows = append(rows, Row{Kind: "docs, examples, tests", Paths: t.NonShipping, Ignored: true})
	}
	return rows
}

// RepositoryRows are the FOUND rows of the i-th repository detect read. Where it read more than
// one, each path is the repository's url joined to it, so a row says which repository holds the
// file.
func RepositoryRows(res *detect.Result, i int) []Row {
	repo := res.Read[i]
	rows := Rows(repo.Tree)
	if len(res.Read) < 2 {
		return rows
	}
	for j := range rows {
		paths := make([]string, len(rows[j].Paths))
		for k, p := range rows[j].Paths {
			paths[k] = path.Join(repo.URL, p)
		}
		rows[j].Paths = paths
	}
	return rows
}

// Files are the files of every row that turned on a scanner, by any of its names, as one list.
func Files(rows []Row, names ...string) string {
	var where []string
	for _, r := range rows {
		if slices.ContainsFunc(names, func(n string) bool { return slices.Contains(r.On, n) }) {
			where = append(where, r.Where())
		}
	}
	return strings.Join(where, " · ")
}

// Paths are the same files as Files, every one of them by its own path.
func Paths(rows []Row, names ...string) []string {
	var paths []string
	for _, r := range rows {
		if slices.ContainsFunc(names, func(n string) bool { return slices.Contains(r.On, n) }) {
			paths = append(paths, r.Paths...)
		}
	}
	return paths
}

// TurnOffUnrunnable turns off in m each scanner detect chose that this machine cannot run, and
// returns the names a FOUND row may give for each one turned off and the files each one would have
// examined. res is what detect read for m, and nil, for a descriptor that does not set
// config.detect, turns nothing off.
//
// A scanner detect chose is one the model runs that neither the base nor the descriptor asked for
// by name: gosec and govulncheck for a go.mod, retire.js for copied JavaScript, Grype for a file
// only it reads. Nobody chose it, and a reader who never chose a scanner cannot be told their
// configuration is broken, so a missing tool or runtime is a gap in what the run covered rather
// than a control that failed, and the run says which files went unexamined and what would examine
// them. A scanner the base runs, sca, secrets and sast's own, and one the descriptor names, keep
// the behavior a descriptor's always had: missing, it fails its control.
//
// inScope says whether the run reaches a control. One it does not reach is left alone, since the
// run would not have reached its scanners. lookPath finds a binary as the run will.
func TurnOffUnrunnable(reg *engine.Registry, res *detect.Result, m *saga.Model, inScope func(control string) bool,
	lookPath func(string) (string, error)) (off []string, unexamined []report.Unexamined) {
	if res == nil {
		return nil, nil
	}
	base, err := Base()
	if err != nil {
		return nil, nil
	}
	named := map[string]bool{}
	for _, model := range []*saga.Model{base, res.AsWritten(m)} {
		for _, u := range needs.Uses(reg, model) {
			named[u.Info.Name] = true
		}
	}
	for _, u := range needs.Uses(reg, m) {
		if named[u.Info.Name] || !slices.ContainsFunc(u.Controls, inScope) {
			continue
		}
		why := cannotRun(u.Info, lookPath)
		if why == "" {
			continue
		}
		turnOff(m, u.Info)
		keys := foundKeys(u, base)
		off = append(off, keys...)
		unexamined = append(unexamined, caveats(res, keys, why)...)
	}
	return off, unexamined
}

// caveats are a caveat for each repository holding files a row turned one of keys on for, under the
// first component naming the repository, since the scanner is off for every component alike.
func caveats(res *detect.Result, keys []string, why string) []report.Unexamined {
	var out []report.Unexamined
	for i, repo := range res.Read {
		rows := RepositoryRows(res, i)
		paths := Paths(rows, keys...)
		if len(paths) == 0 {
			continue
		}
		out = append(out, report.Unexamined{Component: repo.Components[0], Files: Files(rows, keys...),
			Paths: paths, Why: why})
	}
	return out
}

// foundKeys are the names a FOUND row may give for what turned a scanner on: the scanner's own, and
// each of its controls the base leaves off, which only the tree can have turned on. A row names iac
// for an infrastructure file, and trivy-config is the scanner iac runs.
func foundKeys(u needs.Use, base *saga.Model) []string {
	keys := []string{u.Info.Name}
	for _, c := range u.Controls {
		if !base.Config.ControllerEnabled(c) {
			keys = append(keys, c)
		}
	}
	return keys
}

// cannotRun says what this machine lacks to run the scanner, or "" when it lacks nothing: the
// runtime one of its tools runs on, or a tool itself, with the command that installs it where
// `draugr tools install` can.
//
// The runtime first. A tool installed with nothing to run it on still cannot run, and govulncheck
// cannot even be installed without Go.
func cannotRun(info plugin.ScannerInfo, lookPath func(string) (string, error)) string {
	catalog := tools.Catalog()
	var binaries []string
	for _, b := range append([]string{info.Binary}, info.AlsoRequires...) {
		if b != "" {
			binaries = append(binaries, b)
		}
	}
	for _, b := range binaries {
		rt := catalog[b].Runtime
		if rt.Binary == "" {
			continue
		}
		if _, err := lookPath(rt.Binary); err != nil {
			return b + " needs " + rt.Name
		}
	}
	for _, b := range binaries {
		if _, err := lookPath(b); err == nil {
			continue
		}
		if tools.Provisionable(b) {
			return b + " not installed · draugr tools install " + b
		}
		return b + " not installed"
	}
	return ""
}

// turnOff stops the model running the scanner: a reachability analyzer leaves
// config.reachability, and any other scanner's block under each of its controls is set to
// enabled: false.
func turnOff(m *saga.Model, info plugin.ScannerInfo) {
	if info.Reachability {
		if r := m.Config.Reachability; r != nil {
			r.Analyzers = slices.DeleteFunc(r.Analyzers, func(a string) bool { return a == info.Name })
			if len(r.Analyzers) == 0 {
				m.Config.Reachability = nil
			}
		}
		return
	}
	key := controllers.ScannerConfigKey(info.Name)
	for _, control := range info.Controls {
		settings, ok := m.Config.Controls[control]
		if !ok {
			continue
		}
		block := saga.ControllerSettings{}
		switch b := settings[key].(type) {
		case saga.ControllerSettings:
			block = b
		case map[string]any:
			block = b
		}
		block["enabled"] = false
		settings[key] = block
	}
}

// OptionalTools marks optional each tool in required that only a scanner detect chose needs: one
// neither the base nor the descriptor names. A scan turns such a scanner off where it cannot run and
// names the files it would have read, so its tool missing is a gap in coverage and not a scan that
// fails, and a readiness check says the same. Required is returned as it is for a nil res, a
// descriptor without detect.
func OptionalTools(reg *engine.Registry, res *detect.Result, m *saga.Model, required []tools.Tool) []tools.Tool {
	if res == nil {
		return required
	}
	named := map[string]bool{}
	if base, err := Base(); err == nil {
		for _, t := range needs.Tools(reg, base) {
			named[t.Binary] = true
		}
	}
	for _, t := range needs.Tools(reg, res.AsWritten(m)) {
		named[t.Binary] = true
	}
	out := make([]tools.Tool, len(required))
	for i, t := range required {
		t.Optional = !named[t.Binary]
		out[i] = t
	}
	return out
}
