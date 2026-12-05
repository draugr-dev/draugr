package scanners

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// Where no .semgrepignore applies, Semgrep's built-in list is passed as it stands less test/,
// tests/ and *_test.go, so the sast control's nonShippingPaths decides what a test file's findings count for;
// where one applies, Semgrep reads it and is passed nothing, so the repository's own word holds.
func TestSemgrepReadsTestDirectoriesOnlyWhereNoIgnoreFileApplies(t *testing.T) {
	touch := func(t *testing.T, path string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	repo := func(t *testing.T) string {
		t.Helper()
		dir := filepath.Join(t.TempDir(), "repo")
		if err := os.MkdirAll(filepath.Join(dir, ".git"), 0o750); err != nil {
			t.Fatal(err)
		}
		return dir
	}

	t.Run("no ignore file", func(t *testing.T) {
		dir := repo(t)
		// One above the repository's root is outside the project Semgrep reads, and changes nothing.
		touch(t, filepath.Join(filepath.Dir(dir), ".semgrepignore"))
		args := semgrepIgnoreArgs(dir)
		if len(args) == 0 || args[0] != semgrepIgnoreAllFlag {
			t.Fatalf("args = %q, want %s first", args, semgrepIgnoreAllFlag)
		}
		var excluded []string
		for i := 1; i < len(args); i += 2 {
			if args[i] != "--exclude" {
				t.Fatalf("args[%d] = %q, want --exclude", i, args[i])
			}
			excluded = append(excluded, args[i+1])
		}
		for _, kept := range []string{"node_modules/", "vendor/", "build/", "*.min.js", "testsuite/"} {
			if !slices.Contains(excluded, kept) {
				t.Errorf("%s is no longer excluded: %q", kept, excluded)
			}
		}
		for _, read := range []string{"test/", "tests/", "*_test.go"} {
			if slices.Contains(excluded, read) {
				t.Errorf("%s is still excluded: %q", read, excluded)
			}
		}
	})
	for name, place := range map[string]string{
		"at the root":           ".semgrepignore",
		"below the root":        "app/.semgrepignore",
		"above dir in the repo": "../.semgrepignore",
	} {
		t.Run("an ignore file "+name, func(t *testing.T) {
			root := repo(t)
			dir := root
			if place == "../.semgrepignore" {
				dir = filepath.Join(root, "app")
			}
			touch(t, filepath.Join(dir, place))
			if args := semgrepIgnoreArgs(dir); args != nil {
				t.Errorf("args = %q, want none: the repository's .semgrepignore decides", args)
			}
		})
	}
}

// Where a .semgrepignore below the root keeps the built-in list from being passed in Semgrep's
// place, a test file the list left out is listed unread with the fix. A file a nested
// .semgrepignore covers is not, since that file may be what left it out, and with a .semgrepignore
// at the root the list is not in force at all.
func TestATestFileSemgrepsBuiltinListLeftOutIsListedUnread(t *testing.T) {
	skipped := func(paths ...string) semgrepJSON {
		var doc semgrepJSON
		for _, p := range paths {
			doc.Paths.Skipped = append(doc.Paths.Skipped, struct {
				Path   string `json:"path"`
				Reason string `json:"reason"`
			}{p, semgrepPatternReason})
		}
		return doc
	}
	mk := func(t *testing.T, files ...string) string {
		t.Helper()
		dir := t.TempDir()
		for _, f := range append([]string{".git/HEAD"}, files...) {
			p := filepath.Join(dir, f)
			if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return dir
	}
	doc := skipped("tests/a.py", "pkg/x_test.go", "app/tests/b.py", "node_modules/c.js", "src/d.py")

	dir := mk(t, "app/.semgrepignore")
	var got []string
	for _, in := range semgrepUnread(doc, dir, semgrepLanguages{all: true}, nil) {
		if in.Unread != semgrepBuiltinReason {
			t.Errorf("%s: reason %q", in.Path, in.Unread)
		}
		got = append(got, in.Path)
	}
	if want := []string{"pkg/x_test.go", "tests/a.py"}; !slices.Equal(got, want) {
		t.Errorf("unread = %q, want %q", got, want)
	}

	for name, files := range map[string][]string{
		"a .semgrepignore at the root":                          {".semgrepignore", "app/.semgrepignore"},
		"no .semgrepignore, so the list is passed in its place": nil,
	} {
		if in := semgrepUnread(doc, mk(t, files...), semgrepLanguages{all: true}, nil); len(in) != 0 {
			t.Errorf("%s: unread = %v, want none", name, in)
		}
	}
	// A .semgrepignore between the root and the scanned folder covers all of it.
	root := mk(t, "svc/.semgrepignore", "svc/app/main.py")
	if in := semgrepUnread(skipped("tests/a.py"), filepath.Join(root, "svc", "app"), semgrepLanguages{all: true}, nil); len(in) != 0 {
		t.Errorf("a .semgrepignore above the scanned folder: unread = %v, want none", in)
	}
}
