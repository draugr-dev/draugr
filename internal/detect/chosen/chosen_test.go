package chosen

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/draugr-dev/draugr/internal/builtins"
	"github.com/draugr-dev/draugr/internal/detect"
	"github.com/draugr-dev/draugr/internal/inventory"
	"github.com/draugr-dev/draugr/internal/manifests"
	"github.com/draugr-dev/draugr/internal/needs"
	"github.com/draugr-dev/draugr/internal/tools"
	"github.com/draugr-dev/draugr/pkg/plugin"
	"github.com/draugr-dev/draugr/pkg/saga"
)

// notInstalled is a lookup on a machine lacking each of missing, and holding everything else.
func notInstalled(missing ...string) func(string) (string, error) {
	return func(name string) (string, error) {
		if slices.Contains(missing, name) {
			return "", errors.New("not found")
		}
		return "/usr/bin/" + name, nil
	}
}

// everyControl is a run that reaches every control.
func everyControl(string) bool { return true }

// write lays files out under root.
func write(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for rel, content := range files {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// goModule is a Go module requiring one package: a tree that calls for gosec and govulncheck.
var goModule = map[string]string{
	"checkout/go.mod":  "module checkout\n\nrequire golang.org/x/text v0.3.0\n",
	"checkout/main.go": "package main\n",
}

// copiedJS is a web directory carrying copies of jQuery and Angular, which call for retire.js.
var copiedJS = map[string]string{
	"web/static/js/jquery-1.8.3.min.js":  "",
	"web/static/js/angular.1.2.0.min.js": "",
}

// descriptor loads yaml, a descriptor whose repositories are the directories it names under root,
// and applies config.detect to it.
func descriptor(t *testing.T, root, yaml string) (*detect.Result, *saga.Model) {
	t.Helper()
	m, err := saga.Load([]byte(strings.ReplaceAll(yaml, "ROOT", root)))
	if err != nil {
		t.Fatal(err)
	}
	res, err := detect.Apply(m)
	if err != nil {
		t.Fatal(err)
	}
	return res, m
}

// detectOne is a descriptor that sets config.detect over one repository, dir, and names controls,
// a YAML block under config.controls, or none.
func detectOne(dir, controls string) string {
	y := "project: shop\nconfig:\n  detect: true\n"
	if controls != "" {
		y += "  controls:\n" + controls
	}
	return y + "components:\n  - name: shop\n    repositories:\n      - url: " + dir + "\n"
}

// A scanner detect chose that cannot run here is turned off and named, with the files that called
// for it and what is missing; one the base runs is left to fail its control as a descriptor's would,
// and one the machine can run is left alone.
func TestTurnOffUnrunnableTurnsOffOnlyWhatDetectChose(t *testing.T) {
	reg := builtins.Registry()
	for name, tc := range map[string]struct {
		missing []string
		inScope func(string) bool
		want    []string
		off     []string
	}{
		"Go off PATH": {
			missing: []string{"go"},
			want:    []string{"checkout/go.mod: gosec needs Go", "checkout/go.mod: govulncheck needs Go"},
			off:     []string{"gosec", "govulncheck"},
		},
		"gosec missing, Go present": {
			missing: []string{"gosec"},
			want:    []string{"checkout/go.mod: gosec not installed · draugr tools install gosec"},
			off:     []string{"gosec"},
		},
		"Node off PATH": {
			missing: []string{"node"},
			want:    []string{"web/static/js/angular.1.2.0.min.js · web/static/js/jquery-1.8.3.min.js: retire needs Node"},
			off:     []string{"retirejs"},
		},
		"only sast in scope": {
			missing: []string{"go", "node"},
			inScope: func(c string) bool { return c == "sast" },
			want:    []string{"checkout/go.mod: gosec needs Go"},
			off:     []string{"gosec"},
		},
		"a base scanner missing": {missing: []string{"semgrep"}},
		"everything here":        {},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			write(t, dir, goModule)
			write(t, dir, copiedJS)
			res, m := descriptor(t, dir, detectOne(dir, ""))
			before := usesNames(needs.Uses(reg, m))
			inScope := tc.inScope
			if inScope == nil {
				inScope = everyControl
			}
			keys, caveats := TurnOffUnrunnable(reg, res, m, inScope, notInstalled(tc.missing...))
			var got []string
			for _, u := range caveats {
				if u.Component != "shop" {
					t.Errorf("caveat on component %q, want shop", u.Component)
				}
				got = append(got, u.Files+": "+u.Why)
			}
			slices.Sort(got)
			if !slices.Equal(got, tc.want) {
				t.Errorf("caveats = %q, want %q", got, tc.want)
			}
			after := usesNames(needs.Uses(reg, m))
			for _, s := range before {
				if off := !slices.Contains(after, s); off != slices.Contains(tc.off, s) {
					t.Errorf("%s: turned off = %v, want %v", s, off, !off)
				}
			}
			for _, s := range tc.off {
				if !slices.Contains(keys, s) {
					t.Errorf("turned off %v, and the names returned are %v", s, keys)
				}
			}
			if slices.Contains(tc.off, "govulncheck") && m.Config.Reachability != nil {
				t.Errorf("govulncheck is off and reachability still names %v", m.Config.Reachability.Analyzers)
			}
		})
	}
}

// A scanner the descriptor names is the descriptor's choice, not detect's, and missing it fails its
// control as it always has, even where detect would have chosen it too.
func TestTurnOffUnrunnableLeavesAScannerTheDescriptorNames(t *testing.T) {
	reg := builtins.Registry()
	dir := t.TempDir()
	write(t, dir, goModule)
	res, m := descriptor(t, dir, detectOne(dir, "    sast:\n      enabled: true\n      gosec:\n        enabled: true\n"))
	_, caveats := TurnOffUnrunnable(reg, res, m, everyControl, notInstalled("go"))
	var why []string
	for _, u := range caveats {
		why = append(why, u.Why)
	}
	if !slices.Equal(why, []string{"govulncheck needs Go"}) {
		t.Errorf("caveats = %q, want govulncheck's alone", why)
	}
	if !slices.Contains(usesNames(needs.Uses(reg, m)), "gosec") {
		t.Error("the descriptor names gosec, and it was turned off")
	}
}

// A descriptor without config.detect has no detect result, and nothing is turned off: everything
// it runs is something it asked for.
func TestTurnOffUnrunnableWithoutDetectTurnsNothingOff(t *testing.T) {
	m := &saga.Model{}
	if keys, caveats := TurnOffUnrunnable(builtins.Registry(), nil, m, everyControl, notInstalled("go")); keys != nil || caveats != nil {
		t.Errorf("turned off %v with caveats %v, want nothing", keys, caveats)
	}
}

// With two repositories, each caveat names the repository holding the files, under the first
// component naming it, and a repository holding none of them gets no caveat. Two, so a caveat that
// collapsed both into one, or named the second under the first, cannot pass.
func TestTurnOffUnrunnableNamesEachRepository(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "api"), goModule)
	write(t, filepath.Join(root, "worker"), map[string]string{"go.mod": "module worker\n\ngo 1.26\n", "main.go": "package main\n"})
	write(t, filepath.Join(root, "docs"), map[string]string{"README.md": "# docs\n"})
	res, m := descriptor(t, root, "project: shop\nconfig:\n  detect: true\ncomponents:\n"+
		"  - name: api\n    repositories:\n      - url: ROOT/api\n      - url: ROOT/docs\n"+
		"  - name: worker\n    repositories:\n      - url: ROOT/worker\n      - url: ROOT/api\n")
	_, caveats := TurnOffUnrunnable(builtins.Registry(), res, m, everyControl, notInstalled("go"))
	var got []string
	for _, u := range caveats {
		if u.Why == "gosec needs Go" {
			got = append(got, u.Component+" "+strings.Join(u.Paths, ","))
		}
	}
	want := []string{
		"api " + filepath.Join(root, "api") + "/checkout/go.mod",
		"worker " + filepath.Join(root, "worker") + "/go.mod",
	}
	if !slices.Equal(got, want) {
		t.Errorf("gosec's caveats = %q, want %q", got, want)
	}
}

// Every scanner the tree chooses is named on a FOUND row, which is where its caveat finds the files
// that called for it.
func TestEveryScannerTheTreeChoosesHasAFoundRow(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, goModule)
	write(t, dir, copiedJS)
	write(t, dir, map[string]string{
		"app/requirements.txt":     "flask==1.0\n",
		"app/requirements-dev.txt": "pytest==8.0.0\n",
		"lib/setup.py":             "setup(install_requires=['requests'])\n",
	})
	res, m := descriptor(t, dir, detectOne(dir, ""))
	base, err := Base()
	if err != nil {
		t.Fatal(err)
	}
	reg := builtins.Registry()
	inBase := usesNames(needs.Uses(reg, base))
	rows := Rows(res.Read[0].Tree)
	n := 0
	for _, u := range needs.Uses(reg, m) {
		if slices.Contains(inBase, u.Info.Name) {
			continue
		}
		n++
		if Files(rows, foundKeys(u, base)...) == "" {
			t.Errorf("%s runs because of the tree, and no FOUND row names it", u.Info.Name)
		}
	}
	if n < 4 {
		t.Errorf("the tree chose %d scanners, want gosec, govulncheck, retirejs and grype-fs", n)
	}
}

// A row for each kind of file, in the order FOUND prints them, saying what each turned on and the
// block left commented out.
func TestRowsNameEveryKindOfFile(t *testing.T) {
	tree := inventory.Tree{
		Dependencies: []manifests.File{
			{Path: "go.mod", Ecosystem: "go"},
			{Path: "web/package.json", Ecosystem: "npm"},
			{Path: "Cargo.lock", Ecosystem: "rust", Kind: manifests.Pinned},
		},
		Go:             []string{"."},
		VendoredJS:     []string{"web/jquery.js"},
		TrivyByPattern: []manifests.File{{Path: "requirements-dev.txt"}},
		TrivyUnread:    []manifests.File{{Path: "setup.py"}},
		Terraform:      []string{"deploy/main.tf"},
		Helm:           []string{"chart"},
		Kubernetes:     []string{"k8s/deploy.yaml"},
		Dockerfiles:    []string{"Dockerfile"},
		CloudFormation: []string{"cfn.yaml"},
		AzureARM:       []string{"arm.json"},
		TerraformPlans: []string{"plan.json"},
		Ansible:        []string{"site.yml"},
		OpenAPI:        []string{"openapi.yaml"},
		SARIF: []inventory.SARIF{
			{Path: "out.sarif", InTree: true},
			{Workflow: ".github/workflows/scan.yml"},
			{Workflow: ".github/workflows/scan.yml"},
		},
		NonShipping: []string{"docs"},
	}
	var got []string
	for _, r := range Rows(tree) {
		got = append(got, r.Kind+": "+r.Where()+": "+strings.Join(r.On, ",")+": "+r.Commented+"/"+r.Off)
		if r.Ignored != (r.Kind == "docs, examples, tests") {
			t.Errorf("%s: ignored = %v", r.Kind, r.Ignored)
		}
	}
	want := []string{
		"go: go.mod: sca,gosec,govulncheck: /",
		"npm: web/package.json: sca: /",
		"rust: Cargo.lock: sca,osv-scanner: /",
		"copied JavaScript: web/jquery.js: retirejs: /",
		"read by a file pattern: requirements-dev.txt: trivy-fs filePatterns: /",
		"read by Grype only: setup.py: grype-fs: /",
		"Terraform: deploy/main.tf: iac: /",
		"Helm: chart: iac: /",
		"Kubernetes: k8s/deploy.yaml: iac: /",
		"Dockerfile: Dockerfile: iac: images/images",
		"CloudFormation: cfn.yaml: iac: /",
		"Azure ARM: arm.json: iac: /",
		"Terraform plan: plan.json: iac: /",
		"Ansible: site.yml: iac: /",
		"OpenAPI: openapi.yaml: : hosts spec/dast",
		"SARIF: out.sarif: : imports/imports",
		"SARIF from CI: .github/workflows/scan.yml: : imports/imports",
		"docs, examples, tests: docs: : /",
	}
	if !slices.Equal(got, want) {
		t.Errorf("rows =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}

	// A go.mod requiring nothing is no dependency file, and still turns the Go scanners on.
	rows := Rows(inventory.Tree{Go: []string{"tools"}})
	if len(rows) != 1 || rows[0].Where() != "tools/go.mod" || !slices.Equal(rows[0].On, []string{"gosec", "govulncheck"}) {
		t.Errorf("a go.mod with no requirements gives %+v", rows)
	}
}

// A scanner turned off reports every file that called for it, past where FOUND stops naming them.
// The row's text is for a reader, and a location has to be a path.
func TestPathsAreEveryFile(t *testing.T) {
	tree := inventory.Tree{Terraform: []string{"a/main.tf", "b/main.tf", "c/main.tf", "d/main.tf", "e/main.tf", "f/main.tf", "g/main.tf"}}
	rows := Rows(tree)
	if paths := Paths(rows, "iac"); !slices.Equal(paths, tree.Terraform) {
		t.Errorf("Paths = %v, want every file in %v", paths, tree.Terraform)
	}
	if got := Paths(rows, "semgrep"); got != nil {
		t.Errorf("Paths for a scanner no row names = %v", got)
	}
	if got := Files(rows, "semgrep"); got != "" {
		t.Errorf("Files for a scanner no row names = %q", got)
	}
}

// A tool Draugr does not install is named without a command that would not find it.
func TestCannotRunNamesNoInstallForAToolDraugrDoesNotFetch(t *testing.T) {
	info := plugin.ScannerInfo{Name: "mend-sca", Binary: "mend"}
	if got := cannotRun(info, notInstalled("mend")); got != "mend not installed" {
		t.Errorf("cannotRun = %q", got)
	}
	info.AlsoRequires = []string{"git"}
	if got := cannotRun(info, notInstalled("git")); got != "git not installed · draugr tools install git" &&
		got != "git not installed" {
		t.Errorf("cannotRun = %q", got)
	}
	if got := cannotRun(plugin.ScannerInfo{Name: "builtin"}, notInstalled()); got != "" {
		t.Errorf("a scanner with no binary lacks %q", got)
	}
}

// turnOff on a block that is not there yet still writes enabled: false, so a control whose block
// the scaffold did not write cannot run the scanner either.
func TestTurnOffWritesABlockWhereThereIsNone(t *testing.T) {
	m := &saga.Model{Config: saga.Config{Controls: map[string]saga.ControllerSettings{"sast": {"enabled": true}}}}
	turnOff(m, plugin.ScannerInfo{Name: "gosec", Controls: []string{"sast", "absent"}})
	blk, ok := m.Config.Controls["sast"]["gosec"].(saga.ControllerSettings)
	if !ok || blk["enabled"] != false {
		t.Errorf("sast.gosec = %v, want enabled: false", m.Config.Controls["sast"]["gosec"])
	}
	m.Config.Controls["sca"] = saga.ControllerSettings{"grypeFs": map[string]any{"enabled": true}}
	turnOff(m, plugin.ScannerInfo{Name: "grype-fs", Controls: []string{"sca"}})
	if blk, _ := m.Config.Controls["sca"]["grypeFs"].(saga.ControllerSettings); blk["enabled"] != false {
		t.Errorf("sca.grypeFs = %v, want enabled: false", m.Config.Controls["sca"]["grypeFs"])
	}
	// An analyzer named twice and once leaves the block, and nil leaves nothing to do.
	m.Config.Reachability = &saga.ReachabilityConfig{Analyzers: []string{"govulncheck", "other"}}
	turnOff(m, plugin.ScannerInfo{Name: "govulncheck", Reachability: true})
	if got := m.Config.Reachability.Analyzers; !slices.Equal(got, []string{"other"}) {
		t.Errorf("analyzers = %v, want the other one kept", got)
	}
	m.Config.Reachability = nil
	turnOff(m, plugin.ScannerInfo{Name: "govulncheck", Reachability: true})
}

// A tool only a scanner detect chose needs is optional; one the base or the descriptor names is
// required. A descriptor without detect keeps every tool as it was.
func TestOptionalToolsMarksWhatOnlyDetectAsksFor(t *testing.T) {
	reg := builtins.Registry()
	for name, tc := range map[string]struct {
		controls string
		optional []string
		required []string
	}{
		"detect alone": {
			optional: []string{"gosec", "govulncheck"},
			required: []string{"gitleaks", "semgrep", "trivy"},
		},
		"the descriptor names gosec": {
			controls: "    sast:\n      enabled: true\n      gosec:\n        enabled: true\n",
			optional: []string{"govulncheck"},
			required: []string{"gitleaks", "gosec", "semgrep", "trivy"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			write(t, dir, goModule)
			res, m := descriptor(t, dir, detectOne(dir, tc.controls))
			got := OptionalTools(reg, res, m, needs.Tools(reg, m))
			optional := map[string]bool{}
			for _, tool := range got {
				optional[tool.Binary] = tool.Optional
			}
			for _, b := range tc.optional {
				if v, ok := optional[b]; !ok || !v {
					t.Errorf("%s: optional = %v, listed = %v; want listed and optional", b, v, ok)
				}
			}
			for _, b := range tc.required {
				if v, ok := optional[b]; !ok || v {
					t.Errorf("%s: optional = %v, listed = %v; want listed and required", b, v, ok)
				}
			}
		})
	}
	required := []tools.Tool{{Binary: "gosec"}}
	if got := OptionalTools(reg, nil, &saga.Model{}, required); !reflect.DeepEqual(got, required) {
		t.Errorf("without detect, tools = %+v, want %+v unchanged", got, required)
	}
}

// usesNames are the scanners in uses, by name.
func usesNames(uses []needs.Use) []string {
	out := make([]string, len(uses))
	for i, u := range uses {
		out[i] = u.Info.Name
	}
	return out
}
