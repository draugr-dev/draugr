package scanners

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/pelletier/go-toml/v2"

	"github.com/draugr-dev/draugr/internal/tools"
)

//go:embed gitleaks_rules.toml
var gitleaksRules string

// gitleaksExtendDefault tells Gitleaks to keep its own ruleset and add ours to it.
const gitleaksExtendDefault = "[extend]\nuseDefault = true"

// gitleaksRepoConfig is the file Gitleaks reads from the root of the tree it scans when it is given
// no --config.
const gitleaksRepoConfig = ".gitleaks.toml"

// gitleaksRepoRuleset returns the absolute path of the scanned tree's own .gitleaks.toml, or ""
// when the tree holds none.
//
// Gitleaks reads that file only when it is given no --config, and every scan gives it Draugr's, so
// the composed ruleset extends it by name or the repository's own rules and allowlist never apply.
//
// A link is followed only while it stays inside the tree. The file is the repository's to write,
// so a link out of it would have the scan read a file on the machine running it, and quote it back
// in a parse error to whoever can read the job's log. The same holds for the file it extends
// (gitleaksExtendsInside). An error says why the file was not used.
func gitleaksRepoRuleset(dir string) (string, error) {
	if dir == "" {
		return "", nil
	}
	root, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	path := filepath.Join(root, gitleaksRepoConfig)
	if _, err := os.Lstat(path); errors.Is(err, fs.ErrNotExist) {
		return "", nil
	} else if err != nil {
		return "", err
	}
	if root, err = filepath.EvalSymlinks(root); err != nil {
		return "", err
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", fmt.Errorf("%s is a link to nothing", gitleaksRepoConfig)
	}
	if rel, err := filepath.Rel(root, resolved); err != nil || !filepath.IsLocal(rel) {
		return "", fmt.Errorf("%s links outside the repository", gitleaksRepoConfig)
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("%s is not a file", gitleaksRepoConfig)
	}
	if err := gitleaksExtendsInside(root, resolved, gitleaksRepoConfig, gitleaksMaxExtends); err != nil {
		return "", err
	}
	return resolved, nil
}

// gitleaksMaxExtends is how many files deep Gitleaks follows `[extend] path` from the file it is
// given (config.go, maxExtendDepth).
const gitleaksMaxExtends = 2

// errNotTOML is a ruleset that is not valid TOML.
var errNotTOML = errors.New("is not valid TOML")

// gitleaksExtendsInside refuses a ruleset of the repository's, at path, that extends a file outside
// root, itself or through the file it extends, up to depth files on. name is how an error calls it.
//
// Gitleaks opens whatever `[extend] path` names, relative to its working directory, which is the
// checkout's root. That file is the repository's to choose, as a link is.
func gitleaksExtendsInside(root, path, name string, depth int) error {
	if depth == 0 {
		return nil
	}
	raw, err := os.ReadFile(path) // #nosec G304 -- resolved inside the checkout by the caller
	if err != nil {
		return err
	}
	var doc map[string]any
	if err := toml.Unmarshal(raw, &doc); err != nil {
		return fmt.Errorf("%s %w", name, errNotTOML)
	}
	for _, v := range settingsNamed(doc, "", "extend.path") {
		target, ok := v.(string)
		if !ok {
			return fmt.Errorf("%s extends something that is not a file name", name)
		}
		if target == "" {
			continue
		}
		if !filepath.IsAbs(target) {
			target = filepath.Join(root, target)
		}
		// The name as written stays out of the error, which reaches a log: a file there or not there is
		// an answer about the machine the scan runs on.
		resolved, err := filepath.EvalSymlinks(target)
		if err != nil {
			return fmt.Errorf("%s extends a file that is not in the repository", name)
		}
		if rel, err := filepath.Rel(root, resolved); err != nil || !filepath.IsLocal(rel) {
			return fmt.Errorf("%s extends a file that is not in the repository", name)
		}
		if info, err := os.Stat(resolved); err != nil || !info.Mode().IsRegular() {
			return fmt.Errorf("%s extends a file that is not in the repository", name)
		}
		// Gitleaks picks the parser by extension, so another one would be read here as something it is
		// not there.
		if filepath.Ext(resolved) != ".toml" || filepath.Ext(target) != ".toml" {
			return fmt.Errorf("%s extends a file that is not named .toml", name)
		}
		if err := gitleaksExtendsInside(root, resolved, "the file "+name+" extends", depth-1); err != nil {
			return err
		}
	}
	return nil
}

// settingsNamed is every value of doc under the dotted key want. Gitleaks reads its settings with
// viper, which takes keys in any case and splits one holding a dot, so `[extend] path`,
// `[Extend] PATH` and `"extend.path"` all set the same thing.
func settingsNamed(doc map[string]any, prefix, want string) []any {
	var out []any
	for k, v := range doc {
		key := prefix + strings.ToLower(k)
		if key == want {
			out = append(out, v)
			continue
		}
		if sub, ok := v.(map[string]any); ok && strings.HasPrefix(want, key+".") {
			out = append(out, settingsNamed(sub, key+".", want)...)
		}
	}
	return out
}

// gitleaksNoRuleset is a --config that Gitleaks cannot open, so the scan fails, with reason for its
// error (gitleaksRefusal). It is for a repository whose own ruleset must not be read where no other can stand in for
// it: given no --config, Gitleaks would read that file itself. Nothing exists under the null device,
// so nobody can put a file there.
func gitleaksNoRuleset(reason string) string {
	return filepath.Join(os.DevNull, reason+".toml")
}

// gitleaksRefusal is the reason argv carries in place of a ruleset (gitleaksNoRuleset), as the error of
// a run that does not start, and nil for any other argv. Left to run, Gitleaks says only that the
// path is not a directory.
func gitleaksRefusal(argv []string) error {
	i := slices.Index(argv, "--config")
	if i < 0 || i+1 >= len(argv) {
		return nil
	}
	reason, ok := strings.CutPrefix(argv[i+1], os.DevNull+string(filepath.Separator))
	if !ok {
		return nil
	}
	return errors.New(strings.TrimSuffix(reason, ".toml"))
}

// gitleaksConfigFor materializes the ruleset a scan should run with, and returns its path. base is
// the ruleset it extends: the file the descriptor named, the repository's own, or "" for Gitleaks'
// built-in rules.
//
// Draugr's own rule is added whatever base is. Replacing the user's ruleset would lose their rules;
// ignoring ours when they have one would mean the token this exists to catch is undetected in
// exactly the repositories somebody has configured most carefully. Gitleaks can extend from a
// file, so both are true at once.
//
// Written under the tools data directory rather than a temp file with a lifetime: it is a public
// ruleset, not a secret, and one stable path means a scan does not leave a file behind per run.
func gitleaksConfigFor(base string) (string, error) {
	extend := gitleaksExtendDefault
	if base != "" {
		abs, err := filepath.Abs(base)
		if err != nil {
			return "", fmt.Errorf("gitleaks config %q: %w", base, err)
		}
		// Named by absolute path, because Gitleaks resolves it relative to its own working directory
		// rather than to ours, and a relative path here silently extends nothing.
		extend = fmt.Sprintf("[extend]\npath = %q", abs)
	}
	// A placeholder that cannot occur in prose. The obvious spelling matched the word inside this
	// file's own header comment, which produced a configuration Gitleaks refused to parse.
	const placeholder = "@@EXTEND@@"
	if !strings.Contains(gitleaksRules, placeholder) {
		return "", fmt.Errorf("gitleaks ruleset has no %s placeholder", placeholder)
	}
	body := strings.Replace(gitleaksRules, placeholder, extend, 1)

	dir, err := gitleaksConfigDir()
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil { // #nosec G301 -- a public ruleset, read by the scanner
		return "", fmt.Errorf("gitleaks config dir: %w", err)
	}
	// One file per distinct configuration, so two projects or two repositories with different
	// rulesets in one process do not overwrite each other's between planning and running.
	name := "draugr.toml"
	if base != "" {
		name = fmt.Sprintf("draugr-%s.toml", configFingerprint(body))
	}
	path := filepath.Join(dir, name)

	// Rewritten only when it differs, so a scan does not touch the file on every run.
	if existing, err := os.ReadFile(path); err == nil && string(existing) == body { // #nosec G304 -- a path this function composed
		return path, nil
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil { // #nosec G306 -- a public ruleset, read by the scanner
		return "", fmt.Errorf("write gitleaks config: %w", err)
	}
	return path, nil
}

// gitleaksConfigDir is where the composed ruleset lives.
func gitleaksConfigDir() (string, error) {
	dir := tools.ScanDataDir("gitleaks")
	if dir == "" {
		return "", fmt.Errorf("gitleaks config dir: no home directory")
	}
	return dir, nil
}

// configFingerprint names a composed configuration by its content.
func configFingerprint(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:4])
}
