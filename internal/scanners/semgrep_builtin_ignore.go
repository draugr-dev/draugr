package scanners

import (
	"os"
	"path"
	"path/filepath"
	"strings"
)

// semgrepIgnoreAllFlag has Semgrep read no .semgrepignore, its built-in list included. Semgrep
// marks it internal, so the version Draugr pins is the one it was read against, and an integration
// test fails if a newer Semgrep refuses it: an unknown flag stops the scan, and nothing is
// dropped quietly.
const semgrepIgnoreAllFlag = "--x-ignore-semgrepignore-files"

// semgrepBuiltinExcludes is Semgrep's built-in .semgrepignore, which it applies where the project
// has no .semgrepignore at its root, without test/, tests/ and *_test.go.
//
// Those three are what the sast control's nonShippingPaths labels: it counts a finding in a test
// directory or a Go test file and labels it, or sets it aside, as the descriptor says. Semgrep
// skipping them reports them as a pattern match, the same reason a repository's own .semgrepignore
// gives, so nothing in the run said the files were never read. testsuite/ is no directory
// nonShippingPaths names, so it stays excluded. The rest of the list stays: generated, vendored and
// installed code (build/, vendor/, node_modules/) is not the project's source, and reading it would
// count somebody else's code as this project's and slow every scan.
//
// Copied from src/targeting/default.semgrepignore at v1.187.0, the version Draugr pins
// (https://github.com/semgrep/semgrep/blob/v1.187.0/src/targeting/default.semgrepignore).
// Passed as --exclude, which Semgrep parses with the same anchor as the built-in list
// (Semgrepignore.create), so each pattern matches what it matched there.
var semgrepBuiltinExcludes = []string{
	// Administrative folder or file used by popular version control systems.
	".git", ".svn", ".hg", "_darcs", "CVS",
	// Paths to files and folders that are typically large and ignorable.
	"build/", "vendor/", "dist/", "*.min.js", ".env/", ".tox/",
	// Package managers.
	"node_modules/", ".npm/", ".yarn/", ".venv/", "_opam/", "_build/", "_cargo/",
	// Common test paths, less test/, tests/ and *_test.go.
	"testsuite/",
}

// semgrepIgnoreArgs are the arguments that read test files where Semgrep's built-in list
// would skip them: nothing where a .semgrepignore applies to dir, since the built-in list is then
// not used, or the repository's own file says what to skip.
//
// Semgrep turns its built-in list on only where the project root has no .semgrepignore, but the
// flag that turns it off drops every .semgrepignore, so it is passed only where none applies: none
// in dir or below it, and none in a directory above it up to the repository's root, whose files
// cover dir too.
func semgrepIgnoreArgs(dir string) []string {
	if len(semgrepUnlisted(dir, nil)) > 0 || semgrepIgnoreAbove(dir) {
		return nil
	}
	args := []string{semgrepIgnoreAllFlag}
	for _, pattern := range semgrepBuiltinExcludes {
		args = append(args, "--exclude", pattern)
	}
	return args
}

// semgrepIgnoreAbove reports a .semgrepignore in a directory above dir, up to the first one that
// holds .git, which is where Semgrep takes the project's root to be.
func semgrepIgnoreAbove(dir string) bool {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return false
	}
	for here := abs; ; {
		if _, err := os.Stat(filepath.Join(here, ".git")); err == nil {
			return false
		}
		up := filepath.Dir(here)
		if up == here {
			return false
		}
		here = up
		if _, err := os.Stat(filepath.Join(here, semgrepIgnoreFile)); err == nil {
			return true
		}
	}
}

// semgrepBuiltinReason is the reason a test file Semgrep's built-in list left out is unread, where
// the list could not be passed in Semgrep's place: a .semgrepignore below the repository's root and
// none at it, which leaves the list on and the flag that turns it off would drop those files too.
// The fix is a .semgrepignore at the root, which replaces the list; an empty one would let in what
// the rest of the list leaves out, such as node_modules/, so the reason does not suggest that.
const semgrepBuiltinReason = "left out by Semgrep's built-in ignore list, which applies while the repository's root has no .semgrepignore · a .semgrepignore at the root replaces it"

// semgrepBuiltinSkipped reports whether Semgrep's built-in list, rather than a .semgrepignore,
// left p, a path from dir, out of a scan in which it was in force: a test file the sast control's
// nonShippingPaths labels, outside every folder a .semgrepignore below the root covers. Only the
// built-in list reaches such a file, since the scan passed no --exclude.
func semgrepBuiltinSkipped(p string, nested []string) bool {
	if !semgrepTestPath(p) {
		return false
	}
	for _, file := range nested {
		if dir := path.Dir(file); dir == "." || strings.HasPrefix(p, dir+"/") {
			return false
		}
	}
	return true
}

// semgrepTestPath matches what the built-in list's test/, tests/ and *_test.go match: a folder of
// either name at any depth, or a Go test file.
func semgrepTestPath(p string) bool {
	if strings.HasSuffix(p, "_test.go") {
		return true
	}
	parts := strings.Split(p, "/")
	for _, part := range parts[:len(parts)-1] {
		if part == "test" || part == "tests" {
			return true
		}
	}
	return false
}

// semgrepBuiltinInForce reports whether Semgrep applies its built-in list to a scan of dir that
// Draugr could not pass the list for: the repository's root, the first folder up from dir holding
// .git, has no .semgrepignore, and some .semgrepignore below it kept the flag from being passed.
func semgrepBuiltinInForce(dir string) bool {
	// One above dir covers everything in it, and may be the one that skipped a file.
	if semgrepIgnoreArgs(dir) != nil || semgrepIgnoreAbove(dir) {
		return false
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return false
	}
	for here := abs; ; {
		if _, err := os.Stat(filepath.Join(here, ".git")); err == nil {
			_, err := os.Stat(filepath.Join(here, semgrepIgnoreFile))
			return err != nil
		}
		up := filepath.Dir(here)
		if up == here {
			_, err := os.Stat(filepath.Join(abs, semgrepIgnoreFile))
			return err != nil
		}
		here = up
	}
}
