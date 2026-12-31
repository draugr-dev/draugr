package scanners

import (
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/pelletier/go-toml/v2"

	"github.com/draugr-dev/draugr/internal/git"
	"github.com/draugr-dev/draugr/internal/toolconfig"
	"github.com/draugr-dev/draugr/pkg/plugin"
)

// A scanner's configuration file can name another file, whose content then decides what the scan
// reports. Each is recorded as the file that names it is, so editing it is held to the base too.

// namedFile is a file a scanner's configuration names, by its path from the root of the checkout or
// its absolute one.
type namedFile struct {
	name string
	// operators says the descriptor's own ruleset leads to it, through no file of the repository.
	operators bool
}

// retireIgnoreFiles are the files of rules Retire.js reads from the directory it runs in. It leaves what
// they match out of its report.
var retireIgnoreFiles = []string{".retireignore", ".retireignore.json"}

// retireUnlisted names the ignore files at the root of the checkout. They are read from there and not
// from git.RootConfig, which would also have a checkout scoped by `paths` keep them.
func retireUnlisted(dir string, _ plugin.Config) []string { return present(dir, retireIgnoreFiles...) }

// kicsConfigFile is the configuration KICS loads from the root of the tree it scans, where it is given
// no --config (internal/console/pre_scan.go, v2.2.3).
const kicsConfigFile = "kics.config"

func kicsUnlisted(dir string, _ plugin.Config) []string { return present(dir, kicsConfigFile) }

// present are the names that are files in dir.
func present(dir string, names ...string) []string {
	var out []string
	for _, name := range names {
		if info, err := os.Stat(filepath.Join(dir, name)); err == nil && !info.IsDir() {
			out = append(out, name)
		}
	}
	return out
}

// toolUnlisted names binary's configuration file at the root of the checkout where it holds a setting
// that can keep findings from the report with no record. except are the prefixes of the settings this
// scanner's kind of scan does not read.
func toolUnlisted(binary string, except ...string) func(string, plugin.Config) []string {
	return func(dir string, _ plugin.Config) []string {
		if file, keys := toolconfig.Hides(binary, dir, except...); len(keys) > 0 {
			return []string{file}
		}
		return nil
	}
}

// semgrepInclude is a line of a .semgrepignore that reads another file's patterns, as Semgrep reads it
// (libs/gitignore/Parse_gitignore.ml, v1.187.0).
var semgrepInclude = regexp.MustCompile(`^[ \t]*:include[ \t]*([^ \t]*)[ \t]*$`)

// semgrepIncluded names the files each .semgrepignore in the checkout includes, by their path from the
// root. Semgrep resolves one against the directory of the file that names it, and follows no
// `:include` in the file it reads.
func semgrepIncluded(dir string, _ plugin.Config) []namedFile {
	var out []namedFile
	for _, name := range semgrepUnlisted(dir, nil) {
		root, err := os.OpenRoot(dir)
		if err != nil {
			return nil
		}
		raw, err := root.ReadFile(filepath.FromSlash(name))
		_ = root.Close()
		if err != nil {
			continue
		}
		for line := range strings.Lines(string(raw)) {
			m := semgrepInclude.FindStringSubmatch(strings.TrimRight(line, "\r\n"))
			switch {
			case m == nil || m[1] == "":
			case path.IsAbs(m[1]):
				out = append(out, namedFile{name: path.Clean(m[1])})
			default:
				out = append(out, namedFile{name: path.Join(path.Dir(name), m[1])})
			}
		}
	}
	return out
}

// gitleaksExtended names the files the scan's ruleset extends, by their path from the root of the
// checkout, where Gitleaks resolves them. The ruleset is the one the descriptor names or the
// repository's own. A repository whose own ruleset is refused is scanned without it, so names none.
func gitleaksExtended(dir string, cfg plugin.Config) []namedFile {
	from := configPath(cfg, "config")
	operators := from != ""
	if from == "" {
		own, err := gitleaksRepoRuleset(dir)
		if err != nil || own == "" {
			return nil
		}
		from = own
	}
	var out []namedFile
	for range gitleaksMaxExtends {
		raw, err := os.ReadFile(from) // #nosec G304 -- the ruleset the scan runs with, and the files it extends
		if err != nil {
			break
		}
		var doc map[string]any
		if toml.Unmarshal(raw, &doc) != nil {
			break
		}
		target := ""
		for _, v := range settingsNamed(doc, "", "extend.path") {
			if s, ok := v.(string); ok && s != "" {
				target = s
			}
		}
		if target == "" {
			break
		}
		from = target
		if !filepath.IsAbs(target) {
			from = filepath.Join(dir, target)
			target = filepath.ToSlash(filepath.Clean(target))
		}
		// A file of the repository's is the repository's to write, and so is what it extends in turn.
		operators = operators && leadsOut(target)
		out = append(out, namedFile{name: target, operators: operators})
	}
	return out
}

// leadsOut reports whether a name leads out of the checkout as written.
func leadsOut(name string) bool {
	return path.IsAbs(name) || !filepath.IsLocal(filepath.FromSlash(name))
}

// namedDigest is the digest a file a scanner's configuration names is recorded by, and false where
// nothing is there and the scanner reads nothing.
//
// A file outside the checkout that the descriptor's ruleset leads to is recorded by its content, as the
// ruleset is. One the repository leads to is a file the scanner reads and Draugr does not: whoever wrote
// the repository chose it, and a digest of a short secret is enough to test guesses against. What that
// one holds may have changed, as may one that cannot be read, so its digest is one no other revision
// has, and every change is held.
func namedDigest(tree git.Tree, file namedFile) (string, bool) {
	name := file.name
	switch {
	case leadsOut(name) && file.operators:
		at := filepath.FromSlash(name)
		if !filepath.IsAbs(at) {
			at = filepath.Join(tree.Dir, at)
		}
		if info, err := os.Stat(at); err == nil && info.Mode().IsRegular() {
			if raw, err := os.ReadFile(at); err == nil { // #nosec G304 -- a file the descriptor's ruleset extends, read to digest it
				return git.ContentDigest(raw), true
			}
		}
	case !leadsOut(name):
		if _, err := os.Lstat(filepath.Join(tree.Dir, filepath.FromSlash(name))); err != nil {
			return "", false
		}
		root, err := os.OpenRoot(tree.Dir)
		if err != nil {
			return "", false
		}
		defer func() { _ = root.Close() }()
		if _, err := root.Stat(filepath.FromSlash(name)); err == nil {
			return git.TreeDigest(tree.Dir, name)
		}
	}
	return git.ContentDigest([]byte("outside the checkout\x00" + name + "\x00" + tree.Revision)), true
}
