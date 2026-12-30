package scanners

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/draugr-dev/draugr/pkg/plugin"
)

// composedBody returns the ruleset an argv's --config names.
func composedBody(t *testing.T, argv []string) string {
	t.Helper()
	i := slices.Index(argv, "--config")
	if i < 0 || i+1 >= len(argv) {
		t.Fatalf("--config not passed: %v", argv)
	}
	return read(t, argv[i+1])
}

// repoWithRuleset makes a scanned tree holding its own .gitleaks.toml, and returns the tree and the
// file's resolved path, which is what the composed ruleset names.
func repoWithRuleset(t *testing.T) (string, string) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, ".gitleaks.toml")
	if err := os.WriteFile(path, []byte("title = \"theirs\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		t.Fatal(err)
	}
	return dir, resolved
}

// Gitleaks reads a tree's .gitleaks.toml only when it is given no --config, and every scan is given
// Draugr's. Two repositories in one run are the case worth checking: each has to be scanned with its
// own ruleset, and the one without a file with the built-in rules rather than its neighbor's.
func TestEachRepositorysOwnRulesetIsExtended(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	withFile, theirs := repoWithRuleset(t)
	without := t.TempDir()
	cfg := plugin.Config{"history": true}

	for pass, args := range map[string]func(string, plugin.Config) []string{
		"tree":    gitleaksArgs,
		"history": gitleaksHistoryArgs,
	} {
		t.Run(pass, func(t *testing.T) {
			own := composedBody(t, args(withFile, cfg))
			if !strings.Contains(own, "path = \""+theirs+"\"") {
				t.Errorf("the repository's .gitleaks.toml is not extended:\n%s", own)
			}
			if strings.Contains(own, "useDefault") {
				t.Error("the built-in rules were added over the repository's own choice about them")
			}
			if !strings.Contains(own, "draugr-ingest-token") {
				t.Error("Draugr's rule was dropped when the repository has its own ruleset")
			}

			plain := composedBody(t, args(without, cfg))
			if strings.Contains(plain, theirs) {
				t.Error("one repository's ruleset reached a repository that has none")
			}
			if !strings.Contains(plain, "useDefault = true") {
				t.Error("a repository with no ruleset must be scanned with Gitleaks' built-in rules")
			}
		})
	}
}

// A ruleset the descriptor names replaces the repository's, as --config does for Gitleaks run by
// hand. The schema says so, and this holds it to that.
func TestTheDescriptorsRulesetReplacesTheRepositorys(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	dir, theirs := repoWithRuleset(t)
	shared := filepath.Join(t.TempDir(), "shared.toml")
	if err := os.WriteFile(shared, []byte("title = \"shared\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	body := composedBody(t, gitleaksArgs(dir, plugin.Config{"config": shared}))
	if !strings.Contains(body, shared) {
		t.Errorf("the descriptor's ruleset is not extended:\n%s", body)
	}
	if strings.Contains(body, theirs) {
		t.Error("the repository's ruleset was read though the descriptor named one")
	}
}

// The file is the repository's to write, so a link in it could otherwise have the scan read a file
// on the machine running it and quote it back in a parse error.
func TestARepositoryRulesetIsReadOnlyInsideTheTree(t *testing.T) {
	outside := filepath.Join(t.TempDir(), "elsewhere.toml")
	if err := os.WriteFile(outside, []byte("title = \"elsewhere\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	for name, tc := range map[string]struct {
		make    func(t *testing.T, dir string)
		want    string // the file returned, relative to the tree; "" for none
		refused string // the reason, when the file is not used
	}{
		"no file": {
			make: func(*testing.T, string) {},
		},
		"a file": {
			make: func(t *testing.T, dir string) {
				write(t, filepath.Join(dir, ".gitleaks.toml"))
			},
			want: ".gitleaks.toml",
		},
		"a link to a file inside the tree": {
			make: func(t *testing.T, dir string) {
				write(t, filepath.Join(dir, "config", "gitleaks.toml"))
				link(t, filepath.Join("config", "gitleaks.toml"), filepath.Join(dir, ".gitleaks.toml"))
			},
			want: filepath.Join("config", "gitleaks.toml"),
		},
		"a link outside the tree": {
			make: func(t *testing.T, dir string) {
				link(t, outside, filepath.Join(dir, ".gitleaks.toml"))
			},
			refused: "links outside the repository",
		},
		"a link to nothing": {
			make: func(t *testing.T, dir string) {
				link(t, "missing.toml", filepath.Join(dir, ".gitleaks.toml"))
			},
			refused: "a link to nothing",
		},
		"a directory": {
			make: func(t *testing.T, dir string) {
				if err := os.Mkdir(filepath.Join(dir, ".gitleaks.toml"), 0o750); err != nil {
					t.Fatal(err)
				}
			},
			refused: "not a file",
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			tc.make(t, dir)
			got, err := gitleaksRepoRuleset(dir)
			if tc.refused != "" {
				if err == nil || !strings.Contains(err.Error(), tc.refused) {
					t.Fatalf("error = %v, want one saying %q", err, tc.refused)
				}
				if got != "" {
					t.Errorf("returned %q alongside the refusal", got)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			want := ""
			if tc.want != "" {
				root, err := filepath.EvalSymlinks(dir)
				if err != nil {
					t.Fatal(err)
				}
				want = filepath.Join(root, tc.want)
			}
			if got != want {
				t.Errorf("got %q, want %q", got, want)
			}
		})
	}

	if got, err := gitleaksRepoRuleset(""); got != "" || err != nil {
		t.Errorf("no tree gave %q, %v; want nothing", got, err)
	}
}

// A refused file is not a reason to skip the scan, and the composed ruleset is still passed, so
// Gitleaks does not go on to read the link itself.
func TestARefusedRepositoryRulesetScansWithTheBuiltInRules(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	outside := filepath.Join(t.TempDir(), "elsewhere.toml")
	write(t, outside)
	dir := t.TempDir()
	link(t, outside, filepath.Join(dir, ".gitleaks.toml"))

	var logged bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logged, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })

	cfg := plugin.Config{"history": true}
	for _, argv := range [][]string{gitleaksArgs(dir, cfg), gitleaksHistoryArgs(dir, cfg)} {
		body := composedBody(t, argv)
		if strings.Contains(body, outside) {
			t.Error("a ruleset outside the repository was extended")
		}
		if !strings.Contains(body, "useDefault = true") {
			t.Error("the scan should fall back to Gitleaks' built-in rules")
		}
	}

	if n := strings.Count(logged.String(), ".gitleaks.toml not read"); n != 1 {
		t.Errorf("warned %d times for one checkout, want once:\n%s", n, logged.String())
	}
	if !strings.Contains(logged.String(), "links outside the repository") {
		t.Errorf("the warning does not say why:\n%s", logged.String())
	}
}

// When the composed ruleset cannot be written, the scan still runs with the one it would have
// extended, which for a repository with its own file is that file.
func TestWithNoHomeTheRepositorysRulesetIsPassedDirectly(t *testing.T) {
	t.Setenv("HOME", "")
	dir, theirs := repoWithRuleset(t)
	argv := gitleaksArgs(dir, nil)
	i := slices.Index(argv, "--config")
	if i < 0 || i+1 >= len(argv) {
		t.Fatalf("--config not passed: %v", argv)
	}
	if argv[i+1] != theirs {
		t.Errorf("--config %s, want the repository's own %s", argv[i+1], theirs)
	}
}

func write(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("title = \"x\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func link(t *testing.T, target, at string) {
	t.Helper()
	if err := os.Symlink(target, at); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
}

// A repository's ruleset extends files of the repository only, in every spelling Gitleaks reads and
// through the file it extends.
func TestARepositoryRulesetExtendsOnlyFilesInsideTheTree(t *testing.T) {
	outsideDir := t.TempDir()
	outside := filepath.Join(outsideDir, "elsewhere.toml")
	write(t, outside)

	const notInside = "extends a file that is not in the repository"
	for name, tc := range map[string]struct {
		files   map[string]string
		refused string
	}{
		"nothing":                 {map[string]string{".gitleaks.toml": "title = \"t\"\n"}, ""},
		"the built-in rules":      {map[string]string{".gitleaks.toml": "[extend]\nuseDefault = true\n"}, ""},
		"an empty path":           {map[string]string{".gitleaks.toml": "[extend]\npath = \"\"\n"}, ""},
		"a file inside":           {map[string]string{".gitleaks.toml": "[extend]\npath = \"sec/base.toml\"\n", "sec/base.toml": "title = \"b\"\n"}, ""},
		"an absolute path":        {map[string]string{".gitleaks.toml": "[extend]\npath = '" + outside + "'\n"}, notInside},
		"a relative path":         {map[string]string{".gitleaks.toml": "[extend]\npath = \"../x.toml\"\n"}, notInside},
		"another case":            {map[string]string{".gitleaks.toml": "[Extend]\nPATH = '" + outside + "'\n"}, notInside},
		"both cases, one outside": {map[string]string{".gitleaks.toml": "[extend]\npath = \"a.toml\"\n[EXTEND]\npath = '" + outside + "'\n", "a.toml": ""}, notInside},
		"a dotted key":            {map[string]string{".gitleaks.toml": "extend.path = '" + outside + "'\n"}, notInside},
		"a quoted dotted key":     {map[string]string{".gitleaks.toml": "\"extend.path\" = '" + outside + "'\n"}, notInside},
		"an escaped key":          {map[string]string{".gitleaks.toml": "\"\\u0065xtend\".path = '" + outside + "'\n"}, notInside},
		"an inline table":         {map[string]string{".gitleaks.toml": "extend = {path = '" + outside + "'}\n"}, notInside},
		"through the file it extends": {map[string]string{".gitleaks.toml": "[extend]\npath = \"a.toml\"\n",
			"a.toml": "[extend]\npath = '" + outside + "'\n"}, "the file .gitleaks.toml extends " + notInside},
		"past where Gitleaks stops": {map[string]string{".gitleaks.toml": "[extend]\npath = \"a.toml\"\n",
			"a.toml": "[extend]\npath = \"b.toml\"\n", "b.toml": "[extend]\npath = '" + outside + "'\n"}, ""},
		"a directory":         {map[string]string{".gitleaks.toml": "[extend]\npath = \"d\"\n", "d/x": ""}, notInside},
		"a file in JSON":      {map[string]string{".gitleaks.toml": "[extend]\npath = \"a.json\"\n", "a.json": "{}"}, "extends a file that is not named .toml"},
		"not a file name":     {map[string]string{".gitleaks.toml": "[extend]\npath = [\"a.toml\"]\n"}, "extends something that is not a file name"},
		"not TOML":            {map[string]string{".gitleaks.toml": "this is not toml\n"}, ".gitleaks.toml is not valid TOML"},
		"extending not TOML":  {map[string]string{".gitleaks.toml": "[extend]\npath = \"a.toml\"\n", "a.toml": "neither is this\n"}, "the file .gitleaks.toml extends is not valid TOML"},
		"path in other table": {map[string]string{".gitleaks.toml": "[other]\npath = '" + outside + "'\n"}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := gitleaksRepoRuleset(writeTree(t, tc.files))
			if tc.refused == "" {
				if err != nil || got == "" {
					t.Errorf("got %q, %v; want the repository's file", got, err)
				}
				return
			}
			if got != "" || err == nil || !strings.Contains(err.Error(), tc.refused) {
				t.Fatalf("got %q, %v; want one saying %q", got, err, tc.refused)
			}
			if strings.Contains(err.Error(), outsideDir) {
				t.Errorf("the reason names the file outside: %v", err)
			}
		})
	}

	dir := writeTree(t, map[string]string{".gitleaks.toml": "[extend]\npath = \"in.toml\"\n"})
	link(t, outside, filepath.Join(dir, "in.toml"))
	if got, err := gitleaksRepoRuleset(dir); got != "" || err == nil || !strings.Contains(err.Error(), notInside) {
		t.Errorf("through a link: got %q, %v", got, err)
	}
}

// Where the repository's ruleset must not be read and nothing stands in for it, Gitleaks is given a
// --config it cannot open. Given none, it would read the repository's file itself.
func TestARulesetThatMustNotBeReadIsNeverLeftToGitleaks(t *testing.T) {
	outside := filepath.Join(t.TempDir(), "elsewhere.toml")
	write(t, outside)
	extends := writeTree(t, map[string]string{".gitleaks.toml": "[extend]\npath = '" + outside + "'\n"})
	broken := writeTree(t, map[string]string{".gitleaks.toml": "this is not toml\n"})
	config := func(argv []string) string {
		i := slices.Index(argv, "--config")
		if i < 0 || i+1 >= len(argv) {
			t.Fatalf("--config not passed: %v", argv)
		}
		return argv[i+1]
	}

	t.Setenv("HOME", t.TempDir())
	if body := composedBody(t, gitleaksArgs(extends, nil)); strings.Contains(body, outside) || !strings.Contains(body, "useDefault = true") {
		t.Errorf("the scan should run with the built-in rules:\n%s", body)
	}
	if got := config(gitleaksArgs(broken, nil)); !strings.HasPrefix(got, os.DevNull) || !strings.Contains(got, "not valid TOML") {
		t.Errorf("--config %q for a ruleset that is not TOML", got)
	}

	t.Setenv("HOME", "")
	got := config(gitleaksArgs(extends, nil))
	if !strings.HasPrefix(got, os.DevNull) || !strings.Contains(got, "could not be written") {
		t.Errorf("--config %q with no home, want one Gitleaks cannot open", got)
	}
	if _, err := os.ReadFile(got); err == nil {
		t.Error("the file it names can be read")
	}

	// Neither pass starts Gitleaks, and the reason is the error.
	argv := gitleaksArgs(broken, nil)
	ran := false
	version := func(context.Context) string { return "" }
	_, _, treeErr := gitleaksTree(func(context.Context, string, []string) ([]byte, []byte, error) { ran = true; return nil, nil, nil }, version)(context.Background(), broken, argv)
	_, runErr := gitleaksRun(func(context.Context, string, []string) ([]byte, error) { ran = true; return nil, nil }, version)(context.Background(), broken, argv)
	for _, err := range []error{treeErr, runErr} {
		if err == nil || err.Error() != ".gitleaks.toml is not valid TOML" {
			t.Errorf("err = %v, want the reason", err)
		}
	}
	if ran {
		t.Error("Gitleaks was started")
	}
	if err := gitleaksRefusal([]string{"gitleaks", "dir"}); err != nil {
		t.Errorf("an argv with no --config is refused: %v", err)
	}
}
