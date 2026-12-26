// Package scaffold renders the starter Saga `draugr init` writes for a source tree.
//
// It holds the part of init that decides what a descriptor says, and none of what writes it or
// prints a summary, so every caller that proposes a descriptor for a directory proposes the same
// one: the CLI writes it to a file, and the MCP server returns it for an assistant to show.
package scaffold

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"gopkg.in/yaml.v3"

	"github.com/draugr-dev/draugr/internal/english"
	"github.com/draugr-dev/draugr/internal/inventory"
	"github.com/draugr-dev/draugr/internal/manifests"
	"github.com/draugr-dev/draugr/internal/version"
	"github.com/draugr-dev/draugr/pkg/saga"
)

// shownPaths caps a comment's list of paths; the rest are counted.
const shownPaths = 3

// PathList joins paths with a separator, the first shownPaths of them and a count of the rest.
func PathList(paths []string) string {
	shown := make([]string, 0, shownPaths)
	for _, p := range paths[:min(len(paths), shownPaths)] {
		shown = append(shown, OneLine(p))
	}
	if len(paths) > shownPaths {
		return strings.Join(shown, " · ") + fmt.Sprintf(" · +%d", len(paths)-shownPaths)
	}
	return strings.Join(shown, " · ")
}

// PathListWithin is PathList no wider than width cells: as many of its paths as fit whole, and the
// rest counted. Where not even the first fits beside the count, every path is counted and none is
// shown, since a shortened path cannot be copied. Zero or less leaves it whole.
func PathListWithin(paths []string, width int) string {
	full := PathList(paths)
	if width <= 0 || utf8.RuneCountInString(full) <= width {
		return full
	}
	shown := make([]string, 0, shownPaths)
	for _, p := range paths[:min(len(paths), shownPaths)] {
		shown = append(shown, OneLine(p))
	}
	for k := len(shown) - 1; k >= 1; k-- {
		s := strings.Join(shown[:k], " · ") + fmt.Sprintf(" · +%d", len(paths)-k)
		if utf8.RuneCountInString(s) <= width {
			return s
		}
	}
	more := ""
	if len(paths) > 1 {
		more = fmt.Sprintf(" · +%d", len(paths)-1)
	}
	if s := shown[0] + more; utf8.RuneCountInString(s) <= width {
		return s
	}
	return english.Count(len(paths), "file")
}

// OneLine is a path as a comment or a terminal can carry it: unchanged, or quoted with Go's escapes
// where it holds a control character or a line break.
//
// A file name may hold a newline, and a scaffold writes paths into YAML comments. Unquoted, the text
// after the newline would be read as part of the descriptor, and a scan with no descriptor reads
// this text as its own configuration. YAML also breaks a line at U+0085, U+2028 and U+2029.
func OneLine(path string) string {
	if strings.ContainsFunc(path, func(r rune) bool {
		return unicode.IsControl(r) || r == '\u2028' || r == '\u2029'
	}) {
		return strconv.Quote(path)
	}
	return path
}

// FilePaths are the paths of files, in order.
func FilePaths(files []manifests.File) []string {
	out := make([]string, len(files))
	for i, f := range files {
		out[i] = f.Path
	}
	return out
}

// GoModules names the go.mod files a tree's Go directories hold.
func GoModules(t inventory.Tree) []string {
	out := make([]string, len(t.Go))
	for i, d := range t.Go {
		out[i] = path.Join(d, "go.mod")
	}
	return out
}

// iacInputs are what the iac control reads in a tree: what Trivy's misconfiguration scanners read.
func iacInputs(t inventory.Tree) []string {
	var out []string
	out = append(out, t.Terraform...)
	out = append(out, t.Helm...)
	out = append(out, t.Kubernetes...)
	out = append(out, t.Dockerfiles...)
	out = append(out, t.CloudFormation...)
	out = append(out, t.AzureARM...)
	out = append(out, t.TerraformPlans...)
	out = append(out, t.Ansible...)
	return out
}

// servesInputs are the files that say a tree runs something reached over a network, which is what
// a hosts entry declares.
func servesInputs(t inventory.Tree) []string {
	return append(slices.Clone(t.OpenAPI), t.Serves...)
}

// trivyUnreadNames are the distinct file names in TrivyUnread, for the reason a comment gives.
func trivyUnreadNames(t inventory.Tree) string {
	var names []string
	for _, f := range t.TrivyUnread {
		if n := OneLine(path.Base(f.Path)); !slices.Contains(names, n) {
			names = append(names, n)
		}
	}
	return strings.Join(names, " or ")
}

// The trivyFs.filePatterns that point Trivy's pip analyzer at a requirements file it does not open
// by name. Trivy matches each regex against the path relative to the scan root.
const (
	// pipNamedPattern reaches a .txt whose name holds "requirements": requirements-dev.txt,
	// dev-requirements.txt.
	pipNamedPattern = `pip:requirements[^/]*\.txt$`
	// pipDirPattern reaches a .txt directly under a directory named requirements.
	pipDirPattern = `pip:(^|/)requirements/[^/]+\.txt$`
)

// pipFilePatterns are the patterns that reach the requirements files in TrivyByPattern, one for
// each way a requirements file is named.
func pipFilePatterns(t inventory.Tree) []string {
	var named, inDir bool
	for _, f := range t.TrivyByPattern {
		if strings.Contains(path.Base(f.Path), "requirements") {
			named = true
		} else {
			inDir = true
		}
	}
	var out []string
	if named {
		out = append(out, pipNamedPattern)
	}
	if inDir {
		out = append(out, pipDirPattern)
	}
	return out
}

// yamlStrings renders a flow sequence of single-quoted strings, which YAML reads without escapes,
// so a regex's backslashes are written once.
func yamlStrings(items []string) string {
	quoted := make([]string, len(items))
	for i, s := range items {
		quoted[i] = "'" + strings.ReplaceAll(s, "'", "''") + "'"
	}
	return "[" + strings.Join(quoted, ", ") + "]"
}

// Saga renders a starter Saga for what the tree holds, run from the directory it describes.
func Saga(t inventory.Tree, name string, perDirectory bool) string {
	return SagaAt(t, name, perDirectory, Here)
}

// SagaAt renders a starter Saga for what the tree holds, with url as the repository of every
// component: Here for a Saga run from the directory it describes, or the directory's path from
// where the Saga runs.
func SagaAt(t inventory.Tree, name string, perDirectory bool, url string) string {
	var b strings.Builder
	writeHead(&b, name)
	if perDirectory && len(t.Parts) > 0 {
		writePerDirectory(&b, t, name, url)
		return b.String()
	}
	fmt.Fprintf(&b, "  - name: %s\n    repositories:\n      - url: %s\n", Scalar(name), Scalar(url))
	writeIgnore(&b, nil, t.NonShipping)
	writeUnresolvedComment(&b, t.Unresolved)
	if len(t.Parts) > 0 {
		fmt.Fprintf(&b, "    # Directories with their own dependency files: %s\n", PathList(t.Parts))
		b.WriteString("    # `draugr init --per-directory` writes a component for each.\n")
	}
	writeImports(&b, t.SARIF, url)
	writeSurfaceStubs(&b, t, name, len(t.Dockerfiles) > 0)
	return b.String()
}

// writeHead writes what every scaffold opens with, up to the components: key: the schema modeline,
// the project, and config.detect.
func writeHead(b *strings.Builder, name string) {
	// The modeline gives editors schema-driven completion, hover docs and validation with no
	// setup: the YAML language server (VS Code, JetBrains, Neovim) fetches it on open.
	// Pin the schema to this build's version, so the scaffolded file is validated against the
	// same rules the binary that wrote it enforces.
	b.WriteString("# yaml-language-server: $schema=" + saga.SchemaURLFor(version.Version) + "\n")
	b.WriteString("# Generated by `draugr init`. Edit to taste, then: draugr scan draugr.saga.yaml\n")
	// The project at the top level, which is the only place it is named. A descriptor Draugr wrote
	// itself must be one Draugr's own next command accepts.
	fmt.Fprintf(b, "project: %s\n", Scalar(name))
	// detect rather than the controls it turns on. Which scanners a tree calls for is something
	// Draugr reads off the files every run, and a list written down once goes stale the day a
	// Dockerfile or a go.mod is added. What only the reader can decide, the components and their
	// repositories, is what the file holds.
	b.WriteString("config:\n  detect: true   # turns on the controls the files call for, which draugr doctor names\n")

	b.WriteString("components:\n")
}

// detectedConfig renders the config block `detect: true` turns on for the tree: sca, secrets and
// sast for any tree, and each scanner the tree's files call for, with a comment naming the files.
//
// The one list of what a tree calls for. A scan with no descriptor and a descriptor that sets
// detect both read it, through Detected, so a scanner added here is added to both.
func detectedConfig(t inventory.Tree) string {
	// note appends the paths behind a line to its comment, so the reason a control is on can be
	// checked against the tree.
	note := func(s string) string {
		if s == "" {
			return ""
		}
		return " · " + s
	}
	var b strings.Builder
	b.WriteString("config:\n")
	if len(t.Go) > 0 {
		fmt.Fprintf(&b, "  reachability:\n    analyzers: [govulncheck]   # ranks a Go finding down when no code calls it%s\n",
			note(PathList(GoModules(t))))
	}
	b.WriteString("  controls:\n")
	b.WriteString("    sca:\n      enabled: true       # dependency vulnerabilities (Trivy)\n")
	if patterns := pipFilePatterns(t); len(patterns) > 0 {
		fmt.Fprintf(&b, "      trivyFs:\n        filePatterns: %s   # requirements files under other names%s\n",
			yamlStrings(patterns), note(PathList(FilePaths(t.TrivyByPattern))))
	}
	if len(t.VendoredJS) > 0 {
		fmt.Fprintf(&b, "      retirejs:\n        enabled: true     # copied JavaScript, outside any lockfile%s\n",
			note(PathList(t.VendoredJS)))
	}
	if len(t.TrivyUnread) > 0 {
		fmt.Fprintf(&b, "      grypeFs:\n        enabled: true     # Trivy does not read %s%s\n",
			trivyUnreadNames(t), note(PathList(FilePaths(t.TrivyUnread))))
	}
	if locks := RustLockfiles(t); len(locks) > 0 {
		fmt.Fprintf(&b, "      osvScanner:\n        enabled: true     # RustSec advisories Trivy misses%s\n",
			note(PathList(locks)))
	}
	b.WriteString("    secrets:\n      enabled: true       # leaked credentials (Gitleaks)\n")
	b.WriteString("    sast:\n      enabled: true       # code security (Semgrep)\n")
	if len(t.Go) > 0 {
		fmt.Fprintf(&b, "      gosec:\n        enabled: true     # Go-specific checks%s\n", note(PathList(GoModules(t))))
	}
	// Turned on where Trivy has a file to read. Elsewhere the control runs and reads nothing, and a
	// run that enables it says something about the tree that is not so.
	if inputs := iacInputs(t); len(inputs) > 0 {
		fmt.Fprintf(&b, "    iac:\n      enabled: true       # IaC misconfiguration (Trivy config)%s\n", note(PathList(inputs)))
	}
	return b.String()
}

// Detected is the configuration `detect: true` turns on for the tree: its controls, and the
// reachability analysis a go.mod calls for.
//
// Read from detectedConfig's text rather than built beside it, so the settings are the ones the
// loader makes of a descriptor that wrote them out, and a scanner added to the list cannot reach
// one reader and not the other.
func Detected(t inventory.Tree) (saga.Config, error) {
	text := "project: detected\n" + detectedConfig(t) +
		"components:\n  - name: detected\n    repositories:\n      - url: " + Here + "\n"
	m, err := saga.Load([]byte(text))
	if err != nil {
		return saga.Config{}, fmt.Errorf("the controls detected for this tree do not load: %w", err)
	}
	return saga.Config{Controls: m.Config.Controls, Reachability: m.Config.Reachability}, nil
}

// RustLockfiles are the tree's Cargo.lock files, which OSV-Scanner reads beside Trivy.
//
// On for Rust alone, measured: on one real Rust project OSV-Scanner reported five flaws in pinned
// versions that Trivy did not, for about 0.3s more per scan and a first download of 4 MB for the
// ecosystem. On a Python project it reported nothing Trivy missed, so Python stays opt-in. Only a
// lockfile counts, because OSV-Scanner reads pinned versions and a Cargo.toml alone pins none.
func RustLockfiles(t inventory.Tree) []string {
	var locks []string
	for _, f := range t.Dependencies {
		if f.Ecosystem == "rust" && f.Kind == manifests.Pinned {
			locks = append(locks, f.Path)
		}
	}
	return locks
}

// Load is the descriptor Saga writes for the tree, read back as Draugr reads one: one component,
// config.detect set, and no control turned on yet.
func Load(t inventory.Tree, name string) (*saga.Model, error) {
	m, err := saga.Load([]byte(Saga(t, name, false)))
	if err != nil {
		return nil, fmt.Errorf("the scaffold for %s does not load: %w", name, err)
	}
	return m, nil
}

// Model is the descriptor Saga writes for the tree as a run of it applies it: one component, with
// the controls detect turns on for the tree (Detected) and nothing that Saga leaves commented out.
//
// Read from the text rather than built beside it, so a scan with no descriptor runs what `draugr
// init` would write for the same directory, and a scanner added to one is added to the other. A
// second construction would agree with the text until the day somebody changed only one of them.
func Model(t inventory.Tree, name string) (*saga.Model, error) {
	m, err := Load(t, name)
	if err != nil {
		return nil, err
	}
	detected, err := Detected(t)
	if err != nil {
		return nil, err
	}
	m.Config.Controls, m.Config.Reachability = detected.Controls, detected.Reachability
	return m, nil
}

// writeSurfaceStubs comments out the images and hosts a component may declare, pre-filled from a
// Dockerfile and an OpenAPI document where the tree holds one. images says whether the component
// holds a Dockerfile of its own. The hosts stub is written only where a file says the tree serves
// something, because a library has no address to put in it.
func writeSurfaceStubs(b *strings.Builder, t inventory.Tree, name string, images bool) {
	if images {
		writeImageStub(b, name)
	}
	writeHostsStub(b, servesInputs(t), t.OpenAPI)
}

// writeHostsStub comments out a hosts entry where serves names a file saying something is served,
// with the first OpenAPI document in openAPI as its spec. Nothing where serves is empty.
func writeHostsStub(b *strings.Builder, serves, openAPI []string) {
	if len(serves) == 0 {
		return
	}
	fmt.Fprintf(b, "    # hosts:            # for the headers/DAST controls · something is served, per %s\n", PathList(serves))
	b.WriteString("    #   - name: api\n    #     url: https://api.example.com\n    #     type: api\n")
	if len(openAPI) > 0 {
		fmt.Fprintf(b, "    #     spec:\n    #       path: ./%s\n", OneLine(openAPI[0]))
	}
}

// writeImageStub comments out the image a component builds, named after the component.
//
// The comment names the control because detect does not turn it on: a Dockerfile says an image is
// built, not where the built one is published, and the images control reads the published one.
func writeImageStub(b *strings.Builder, name string) {
	b.WriteString("    # images:           # container CVEs, with config.controls.images: {enabled: true}\n" +
		"    #   - image: myorg/" + name + ":latest\n")
}

// writeUnresolvedComment names the dependency files no scanner can take packages from.
func writeUnresolvedComment(b *strings.Builder, unresolved []manifests.Unread) {
	for _, u := range unresolved {
		fmt.Fprintf(b, "    # Unread · %s %s · its packages are not checked\n", OneLine(u.Path), u.Reason)
	}
}

// writePerDirectory writes the root component and one component per part, each scoped by paths:
// and each part carved out of the components above it by ignore:, beside a proposed line for each
// directory of docs, examples and tests the component holds.
func writePerDirectory(b *strings.Builder, t inventory.Tree, project, url string) {
	names := componentNames(t.Parts, project)
	fmt.Fprintf(b, "  - name: %s\n    repositories:\n      - url: %s\n", Scalar(project), Scalar(url))
	writeIgnore(b, topParts(t.Parts), ownedNonShipping(t.NonShipping, ".", t.Parts))
	writeUnresolvedFor(b, t.Unresolved, ".", t.Parts)
	writeImports(b, ownedSARIF(t.SARIF, ".", t.Parts), url)
	// Each image stub goes on the component whose directory holds the Dockerfile. An image is
	// ranked under the exposure and criticality of the component that declares it, so a stub for
	// a sub-app's Dockerfile left on the root component would, once uncommented, file that
	// image's findings under the wrong part of the application.
	built := map[string]bool{}
	for _, f := range t.Dockerfiles {
		built[owner(f, t.Parts)] = true
	}
	writeSurfaceStubs(b, t, project, built["."])
	for _, p := range t.Parts {
		fmt.Fprintf(b, "  - name: %s\n    repositories:\n      - url: %s\n        paths: [%s]\n", Scalar(names[p]), Scalar(url), Scalar(p))
		writeIgnore(b, beneath(p, t.Parts), ownedNonShipping(t.NonShipping, p, t.Parts))
		writeUnresolvedFor(b, t.Unresolved, p, t.Parts)
		writeImports(b, ownedSARIF(t.SARIF, p, t.Parts), url)
		if built[p] {
			writeImageStub(b, names[p])
		}
	}
}

// writeUnresolvedFor comments the unresolved files that belong to part dir: beneath it, and not
// beneath a part nested inside it.
func writeUnresolvedFor(b *strings.Builder, unresolved []manifests.Unread, dir string, parts []string) {
	var mine []manifests.Unread
	for _, u := range unresolved {
		if owner(u.Path, parts) == dir {
			mine = append(mine, u)
		}
	}
	writeUnresolvedComment(b, mine)
}

// owner is the deepest part holding rel, or "." for the root.
func owner(rel string, parts []string) string {
	best := "."
	for _, p := range parts {
		if strings.HasPrefix(rel, p+"/") && len(p) > len(best) {
			best = p
		}
	}
	return best
}

// topParts are the parts not beneath another part.
func topParts(parts []string) []string {
	var out []string
	for _, p := range parts {
		if owner(p, parts) == "." {
			out = append(out, p)
		}
	}
	return out
}

// beneath are the parts directly nested in dir.
func beneath(dir string, parts []string) []string {
	var out []string
	for _, p := range parts {
		if strings.HasPrefix(p, dir+"/") && owner(p, parts) == dir {
			out = append(out, p)
		}
	}
	return out
}

func dirList(dirs []string) string {
	out := make([]string, len(dirs))
	for i, d := range dirs {
		out[i] = Scalar(d + "/")
	}
	return strings.Join(out, ", ")
}

// componentNames names each part after its directory, and after its whole path where two parts
// share a directory name or one shares the project's.
func componentNames(parts []string, project string) map[string]string {
	count := map[string]int{project: 1}
	for _, p := range parts {
		count[ProjectName(path.Base(p))]++
	}
	out := map[string]string{}
	for _, p := range parts {
		n := ProjectName(path.Base(p))
		if count[n] > 1 {
			n = ProjectName(p)
		}
		out[p] = n
	}
	return out
}

// Scalar is s as a YAML scalar that reads back as the same string, in a block mapping or inside a
// flow sequence: bare where it would, double-quoted where YAML would read it as a number, a
// boolean or null (2024, 1e3, 0x10, true) or where it holds a character that means something in
// YAML. Names and paths come from directory names, which can be any of these.
//
// The YAML 1.1 booleans are quoted too, because an editor's parser may read yes and on as true,
// and the schema then rejects the value.
func Scalar(s string) string {
	switch s {
	case "y", "n", "yes", "no", "on", "off":
		return strconv.Quote(s)
	}
	var v []any
	if err := yaml.Unmarshal([]byte("["+s+"]"), &v); err == nil && len(v) == 1 {
		if got, ok := v[0].(string); ok && got == s {
			return s
		}
	}
	return strconv.Quote(s)
}

// Here is the url a scaffold gives the repository of the directory it describes. A relative
// repository url resolves against the directory Draugr runs in, and a scaffold is written to be
// run from the directory it describes.
const Here = "."

// NameFor is the name a scaffold gives the project and the component for dir: the last element of
// its absolute path, folded by ProjectName.
func NameFor(dir string) string {
	abs, err := filepath.Abs(dir)
	if err != nil {
		abs = dir
	}
	return ProjectName(filepath.Base(abs))
}

// RepositoryURL is the url a descriptor read from the working directory gives the repository in
// dir: Here for the working directory itself, the relative path for a directory beneath it, and
// the absolute path for any other.
//
// For the directory a scaffold describes, run from that directory, it is the Here the scaffold
// writes.
func RepositoryURL(dir string) string {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return dir
	}
	wd, err := os.Getwd()
	if err != nil {
		return abs
	}
	rel, err := filepath.Rel(wd, abs)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return abs
	}
	switch {
	case rel == ".":
		return Here
	case strings.Contains(rel, ":"):
		// git reads host:path as an scp-style remote, so a path holding a colon is anchored to
		// the working directory.
		return Here + string(filepath.Separator) + rel
	}
	return rel
}

// ProjectName turns a directory name into one a descriptor accepts.
//
// Lowercase letters, digits and dashes, starting and ending with a letter or digit, which is what
// `pkg/saga` enforces. Anything else becomes a dash, runs of dashes collapse, and the ends are
// trimmed. A name with nothing usable left in it, which a directory of punctuation or of
// non-Latin script produces, falls back to the same placeholder an unnamed directory gets: a
// scaffold somebody renames beats one that will not load.
func ProjectName(dir string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(dir) {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'):
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	name := strings.Trim(b.String(), "-")
	for strings.Contains(name, "--") {
		name = strings.ReplaceAll(name, "--", "-")
	}
	// The rule wants a letter or digit at each end, and the trim above leaves one there or leaves
	// nothing at all.
	if name == "" {
		return "app"
	}
	return name
}
