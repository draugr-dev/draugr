package scanners

import (
	"bytes"
	"cmp"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strings"

	"github.com/draugr-dev/draugr/internal/english"
	"github.com/draugr-dev/draugr/pkg/sarif"
)

// gosec runs its data-flow rules over a package's SSA form, which it can build only for a package
// that compiles. Over one that does not, it logs a line, runs its other rules, and exits 0 with a
// report that names neither the package nor the rules: a file a build step generates and nobody
// committed is enough. Two accounts of it are read here, because neither is whole. The log has a line
// for each package skipped, and names it by its bare name. The JSON report has the compiler's errors
// by file, and says nothing of a package skipped only because one it imports does not compile.

// gosecSkippedLine opens the line gosec logs for each package it ran no data-flow rule on
// (analyzer.go, checkAnalyzers).
const gosecSkippedLine = "Error building the SSA representation of the package"

// goListedPackage is a package `go list` printed: one of the module's own, or one it depends on.
type goListedPackage struct {
	Path    string
	Dir     string
	Imports []string
	// Analyzed says gosec is given the package: the module's own, with a non-test Go file.
	Analyzed bool
}

// gosecError is one entry of "Golang errors" in gosec's JSON report.
type gosecError struct {
	Line  int    `json:"line"`
	Error string `json:"error"`
}

// gosecSkip is a file or package directory gosec analyzed in part, or not at all, and why. It travels
// in the run's SARIF document under gosecSkippedKey, with the path relative to the module.
type gosecSkip struct {
	Path   string `json:"path"`
	Reason string `json:"reason"`
}

// gosecSkippedKey is the key onGosecPackages adds to a run's SARIF document. No SARIF document has it.
const gosecSkippedKey = "draugrSkipped"

// gosecSkips reads what gosec left out of one run over the module at mod, given pkgs: from its log,
// how many packages it skipped the data-flow rules for, and from errs, its JSON report's errors by
// file, which packages and why. all is every package of the module's build, which says which packages
// import one that does not compile.
//
// One entry for each package that does not compile, at its first error, counting it and the packages
// that import it. Packages the log counts and no error explains are an entry on the go.mod, so the entries
// never account for fewer packages than gosec skipped.
func gosecSkips(log []byte, errs map[string][]gosecError, all []goListedPackage, given []string, mod string) []gosecSkip {
	skipped := bytes.Count(log, []byte(gosecSkippedLine))
	first := map[string]gosecFirstError{}
	var out []gosecSkip
	for _, name := range slices.Sorted(maps.Keys(errs)) {
		if name == "" || len(errs[name]) == 0 {
			// The go command's own text for the package, which the entry for the file repeats.
			continue
		}
		file := name
		if !filepath.IsAbs(file) {
			file = filepath.Join(mod, file)
		}
		e := errs[name][0]
		if slices.Contains(given, file) {
			// Under a package's directory, gosec could not load the package, and no rule read it.
			out = append(out, gosecSkip{Path: gosecSkipPath(mod, file),
				Reason: "gosec: package not read: " + gosecErrorText(gosecLoadError(e.Error, file), mod)})
			continue
		}
		if _, ok := first[filepath.Dir(file)]; !ok {
			first[filepath.Dir(file)] = gosecFirstError{file: file, gosecError: e}
		}
	}
	if skipped == 0 {
		return out
	}

	broken, left := map[string]gosecFirstError{}, map[string]bool{}
	for _, p := range all {
		if e, ok := first[p.Dir]; ok {
			broken[p.Path] = e
		}
		if p.Analyzed && slices.Contains(given, p.Dir) {
			left[p.Path] = true
		}
	}
	accounted := 0
	importers := goImporters(all)
	paths := slices.Sorted(maps.Keys(broken))
	own := map[string]bool{}
	for _, path := range paths {
		if left[path] {
			own[path] = true
			delete(left, path)
			accounted++
		}
	}
	for _, path := range paths {
		n := 0
		for _, importer := range reachedFrom(path, importers) {
			if left[importer] {
				delete(left, importer)
				n++
			}
		}
		if !own[path] && n == 0 {
			continue
		}
		accounted += n
		e := broken[path]
		// The consequence first, then the cause.
		who := english.Count(n, "package") + " importing " + path
		if own[path] {
			who = english.Count(n+1, "package")
		}
		out = append(out, gosecSkip{Path: gosecSkipPath(mod, e.file),
			Reason: fmt.Sprintf("gosec: data-flow rules skipped for %s: line %d: %s", who, e.Line, gosecErrorText(e.Error, mod))})
	}
	if rest := skipped - accounted; rest > 0 {
		out = append(out, gosecSkip{Path: "go.mod",
			Reason: fmt.Sprintf("gosec: data-flow rules skipped for %s, with no cause given", english.Count(rest, "package"))})
	}
	return out
}

// gosecFirstError is a package's first error and the file it is in.
type gosecFirstError struct {
	file string
	gosecError
}

// gosecSkipPath is file relative to the module at mod, or the module's go.mod for a file outside it.
func gosecSkipPath(mod, file string) string {
	if rel, ok := relSlash(mod, file); ok {
		return rel
	}
	return "go.mod"
}

// gosecErrorText is the first line of an error of gosec's, with the module's directory taken out.
func gosecErrorText(msg, mod string) string {
	line, _, _ := strings.Cut(strings.TrimSpace(msg), "\n")
	line = strings.ReplaceAll(line, mod+string(filepath.Separator), "")
	return strings.TrimSpace(line)
}

// gosecLoadError is the error gosec gives for a package directory it could not load, without the
// directory, which the entry names: "found packages main (main.go) and other (o.go)".
func gosecLoadError(msg, dir string) string {
	return strings.TrimSuffix(strings.TrimPrefix(msg, fmt.Sprintf("importing dir %q: ", dir)), " in "+dir)
}

// goImporters is, for each package of all, the packages that import it.
func goImporters(all []goListedPackage) map[string][]string {
	out := map[string][]string{}
	for _, p := range all {
		for _, i := range p.Imports {
			out[i] = append(out[i], p.Path)
		}
	}
	return out
}

// reachedFrom lists every package that imports path, directly or through another, in a fixed order.
func reachedFrom(path string, importers map[string][]string) []string {
	seen := map[string]bool{path: true}
	var out []string
	for queue := []string{path}; len(queue) > 0; queue = queue[1:] {
		for _, i := range importers[queue[0]] {
			if !seen[i] {
				seen[i] = true
				out = append(out, i)
				queue = append(queue, i)
			}
		}
	}
	slices.Sort(out)
	return out
}

// gosecSkipInputs are the caveats for what gosec skipped in one run, each path put back under the
// module's directory. platform names a run for a platform beside the host's, and is "" for the
// host's.
func gosecSkipInputs(skips []gosecSkip, dir, mod, platform string) []sarif.Input {
	out := make([]sarif.Input, 0, len(skips))
	for _, s := range skips {
		path := s.Path
		if rel, ok := relSlash(dir, filepath.Join(mod, filepath.FromSlash(s.Path))); ok {
			path = rel
		}
		reason := s.Reason
		if platform != "" {
			reason = strings.Replace(reason, "gosec: ", "gosec for "+platform+": ", 1)
		}
		out = append(out, sarif.Input{Path: path, Unread: reason, Analysis: true})
	}
	return out
}

// firstPerPath keeps the first input for each path. A package that does not compile on any platform
// is skipped by the host's run and again by every other platform's, for the same reason, and the
// host's comes first.
func firstPerPath(in []sarif.Input) []sarif.Input {
	seen := map[string]bool{}
	return slices.DeleteFunc(in, func(i sarif.Input) bool {
		if seen[i.Path] {
			return true
		}
		seen[i.Path] = true
		return false
	})
}

// goListLine reads one line of gosecPackageLine's output: whether gosec analyzes the package, its
// import path, its directory, and its imports, separated by tabs.
func goListLine(line string) (goListedPackage, bool) {
	f := strings.Split(strings.TrimSuffix(line, "\r"), "\t")
	if len(f) != 4 {
		return goListedPackage{}, false
	}
	return goListedPackage{Analyzed: f[0] == "yes", Path: f[1], Dir: f[2], Imports: strings.Fields(f[3])}, true
}

// lastLogLine is the last line of gosec's log, for the error of a run that failed: gosec writes the
// reason there.
func lastLogLine(log []byte) string {
	lines := strings.Split(strings.TrimSpace(string(log)), "\n")
	return cmp.Or(strings.TrimSpace(lines[len(lines)-1]), "no log")
}
