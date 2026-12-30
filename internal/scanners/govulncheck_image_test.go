package scanners

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/draugr-dev/draugr/internal/netpolicy"
	"github.com/draugr-dev/draugr/internal/registry"
	"github.com/draugr-dev/draugr/internal/toolexec"
	"github.com/draugr-dev/draugr/pkg/sarif"
)

// fakeLayers is an image whose layers hold programs by path. A program's content names what
// govulncheck says of it.
type fakeLayers struct {
	layers map[string]map[string]string
	asked  *[]string
}

func (f fakeLayers) Extract(_ context.Context, diffID string, paths []string, dir string, _ registry.Limits) (map[string]string, error) {
	*f.asked = append(*f.asked, diffID)
	layer, ok := f.layers[diffID]
	if !ok {
		return nil, errors.New("the image has no layer " + diffID)
	}
	out := map[string]string{}
	for _, p := range paths {
		if content, ok := layer[p]; ok {
			out[p] = filepath.Join(dir, strings.ReplaceAll(p, "/", "_"))
			if err := os.WriteFile(out[p], []byte(content), 0o600); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

// imagePrograms is the analyzer over layers, with govulncheck answered from each file's content:
// "with" and "without" the function, "stripped", "silent" about every advisory, or "broken".
func imagePrograms(t *testing.T, layers map[string]map[string]string) (*ImagePrograms, *[]string) {
	t.Helper()
	asked := &[]string{}
	content := func(file string) string {
		raw, err := os.ReadFile(file) // #nosec G304 -- a file the test wrote
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	return &ImagePrograms{
		open:    func(context.Context, string) (layerReader, error) { return fakeLayers{layers, asked}, nil },
		lists:   func(file string) (bool, error) { return content(file) != "stripped", nil },
		version: func(context.Context) string { return "v1" },
		run: func(_ context.Context, _ string, argv, _ []string) ([]byte, error) {
			switch content(argv[len(argv)-1]) {
			case "without":
				return []byte(programConfig + programAdvisories), nil
			case "silent":
				return []byte(programConfig), nil
			case "broken":
				return nil, errors.New("exit status 1")
			}
			return []byte(programConfig + programAdvisories + programFound), nil
		},
	}, asked
}

func stdlibProgram(path, layer string) sarif.Binary {
	return sarif.Binary{Path: path, Layer: layer, Packages: []string{"pkg:golang/stdlib@v1.24.6"}}
}

func stdlibFinding(rule string) sarif.Result {
	return sarif.Result{RuleID: rule, Package: &sarif.Package{Name: "stdlib", PURL: "pkg:golang/stdlib@v1.24.6"}}
}

func TestAnImagesProgramsDecideItsGoFindings(t *testing.T) {
	for name, c := range map[string]struct {
		programs map[string]string // path to what the program is
		rule     string
		state    sarif.ReachabilityState
		reason   string
		named    []string
	}{
		"no program has the function": {map[string]string{"bin/a": "without", "bin/b": "without"}, "CVE-1",
			sarif.ReachabilityUnreachable, "", []string{"bin/a", "bin/b"}},
		"one of two has it": {map[string]string{"bin/a": "without", "bin/b": "with"}, "CVE-1",
			sarif.ReachabilityUnknown, "bin/b contains the vulnerable function", []string{"bin/b"}},
		"one of two is stripped": {map[string]string{"bin/a": "without", "bin/b": "stripped"}, "CVE-1",
			sarif.ReachabilityUnknown, "bin/b is stripped of its symbol table, so its functions cannot be listed", []string{"bin/a", "bin/b"}},
		"both are stripped": {map[string]string{"bin/a": "stripped", "bin/b": "stripped"}, "CVE-1",
			sarif.ReachabilityUnknown, "bin/a and bin/b are stripped of their symbol table, so their functions cannot be listed", []string{"bin/a", "bin/b"}},
		"the advisory names no function": {map[string]string{"bin/a": "without"}, "CVE-3",
			sarif.ReachabilityUnknown, "the advisory names no function", []string{"bin/a"}},
		"govulncheck says nothing of it": {map[string]string{"bin/a": "silent"}, "CVE-1",
			sarif.ReachabilityUnknown, "govulncheck has no answer for this advisory", []string{"bin/a"}},
	} {
		t.Run(name, func(t *testing.T) {
			img := sarif.ImageContents{Image: "app:1"}
			for path := range c.programs {
				img.Binaries = append(img.Binaries, stdlibProgram(path, "sha256:one"))
			}
			a, _ := imagePrograms(t, map[string]map[string]string{"sha256:one": c.programs})
			got, unread := a.Verdicts(t.Context(), img, []sarif.Result{stdlibFinding(c.rule)})
			if unread != "" || got[0] == nil {
				t.Fatalf("verdict %v, unread %q", got[0], unread)
			}
			if v := got[0]; v.State != c.state || v.Reason != c.reason || !slices.Equal(v.Programs, c.named) || v.AsOf == "" || v.Method != sarif.MethodProgramSymbols {
				t.Errorf("verdict = %+v, want %s %q %v", v, c.state, c.reason, c.named)
			}
		})
	}
}

// A program nobody read could be the one that contains the function.
func TestAProgramThatCouldNotBeReadLowersNothing(t *testing.T) {
	for name, c := range map[string]struct {
		layers map[string]map[string]string
		other  sarif.Binary
		want   string
	}{
		"its layer is not in the registry": {map[string]map[string]string{"sha256:one": {"bin/a": "without"}}, stdlibProgram("bin/b", "sha256:two"), "no layer sha256:two"},
		"it is not in its layer":           {map[string]map[string]string{"sha256:one": {"bin/a": "without"}}, stdlibProgram("bin/b", "sha256:one"), "bin/b is not in the layer"},
		"govulncheck failed on it":         {map[string]map[string]string{"sha256:one": {"bin/a": "without", "bin/b": "broken"}}, stdlibProgram("bin/b", "sha256:one"), "bin/b: govulncheck exit status 1"},
		"nothing says which layer":         {map[string]map[string]string{"sha256:one": {"bin/a": "without"}}, stdlibProgram("bin/b", ""), "did not say which layer holds bin/b"},
	} {
		t.Run(name, func(t *testing.T) {
			a, _ := imagePrograms(t, c.layers)
			got, unread := a.Verdicts(t.Context(), sarif.ImageContents{Binaries: []sarif.Binary{stdlibProgram("bin/a", "sha256:one"), c.other}},
				[]sarif.Result{stdlibFinding("CVE-1")})
			if got[0] != nil {
				t.Errorf("verdict = %+v, want none", got[0])
			}
			if !strings.Contains(unread, c.want) {
				t.Errorf("unread = %q, want it to say %q", unread, c.want)
			}
		})
	}
}

func TestOnlyTheLayersHoldingAProgramWithAFindingAreFetched(t *testing.T) {
	a, asked := imagePrograms(t, map[string]map[string]string{"sha256:one": {"bin/a": "without"}})
	other := sarif.Binary{Path: "bin/b", Layer: "sha256:two", Packages: []string{"pkg:golang/stdlib@v1.27.4"}}
	img := sarif.ImageContents{Binaries: []sarif.Binary{stdlibProgram("bin/a", "sha256:one"), other}}
	npm := sarif.Result{RuleID: "CVE-1", Package: &sarif.Package{PURL: "pkg:npm/stdlib@v1.24.6"}}
	got, unread := a.Verdicts(t.Context(), img, []sarif.Result{stdlibFinding("CVE-1"), npm, {RuleID: "CVE-1"}})
	if unread != "" || !slices.Equal(*asked, []string{"sha256:one"}) {
		t.Errorf("fetched %v, unread %q; want the one layer", *asked, unread)
	}
	if got[0] == nil || got[1] != nil || got[2] != nil {
		t.Errorf("verdicts = %v, want one on the Go finding alone", got)
	}
}

func TestOfflineReadsNoImage(t *testing.T) {
	t.Setenv(netpolicy.EnvVar, "1")
	a, asked := imagePrograms(t, nil)
	got, unread := a.Verdicts(t.Context(), sarif.ImageContents{Binaries: []sarif.Binary{stdlibProgram("bin/a", "sha256:one")}},
		[]sarif.Result{stdlibFinding("CVE-1")})
	if got[0] != nil || len(*asked) != 0 || !strings.Contains(unread, "offline") {
		t.Errorf("verdict %v, fetched %v, unread %q", got[0], *asked, unread)
	}
}

func TestGoPackageReadsAModuleFromItsPackageURL(t *testing.T) {
	for purl, want := range map[string][2]string{
		"pkg:golang/golang.org/x/net@v0.58.0":            {"golang.org/x/net", "v0.58.0"},
		"pkg:golang/github.com/%21burnt/toml@v1%2Bx?a=b": {"github.com/!burnt/toml", "v1+x"},
		"pkg:golang/stdlib":                              {"stdlib", ""},
		"pkg:npm/lodash@4.17.15":                         {"", ""},
	} {
		if m, v := goPackage(purl); m != want[0] || v != want[1] {
			t.Errorf("%s = %q %q, want %q", purl, m, v, want)
		}
	}
}

func TestAFindingAboutAProgramsOwnModuleIsAskedOfThatProgram(t *testing.T) {
	own := stdlibProgram("bin/a", "sha256:one")
	own.Packages, own.Root = nil, "pkg:golang/stdlib@v1.24.6"
	for content, want := range map[string]sarif.ReachabilityState{
		"without": sarif.ReachabilityUnreachable,
		// govulncheck may not know which version the program itself is, and then says nothing of it.
		"silent": sarif.ReachabilityUnknown,
	} {
		a, _ := imagePrograms(t, map[string]map[string]string{"sha256:one": {"bin/a": content}})
		got, unread := a.Verdicts(t.Context(), sarif.ImageContents{Image: "app:1", Binaries: []sarif.Binary{own}},
			[]sarif.Result{stdlibFinding("CVE-1")})
		if unread != "" || got[0] == nil || got[0].State != want {
			t.Errorf("%s: verdict %+v, unread %q, want %s", content, got[0], unread, want)
		}
	}
}

// Whoever built the image chose the path, and these sentences go to a terminal and a comment.
func TestAProgramsPathIsPrintedWithoutWhatATerminalOrAPageWouldActOn(t *testing.T) {
	const path = "bin/\x1b[2J[here](http://x)`|\n# a @org http://y"
	a, _ := imagePrograms(t, map[string]map[string]string{"sha256:one": {path: "with", "bin/plain+1.2": "with"}, "sha256:two": {}})
	img := sarif.ImageContents{Image: "app:1", Binaries: []sarif.Binary{stdlibProgram(path, "sha256:one"), stdlibProgram("bin/plain+1.2", "sha256:one"),
		stdlibProgram(path, "sha256:two"), stdlibProgram(path, "")}}
	got, unread := a.Verdicts(t.Context(), img, []sarif.Result{stdlibFinding("CVE-1")})
	if got[0] == nil || !strings.Contains(got[0].Reason, "bin/plain+1.2") {
		t.Fatalf("verdict %+v, want the plain path named as it is", got[0])
	}
	for _, said := range []string{got[0].Reason, unread} {
		if said == "" || strings.ContainsAny(said, "\x1b[]`|\n#@") || strings.Contains(said, "://") {
			t.Errorf("%q is empty or carries the path's markup", said)
		}
	}
}

// A program chooses what govulncheck copies out of it, so each run is held to limits, and one that
// passes them is a program that was not read.
func TestGovulncheckIsHeldToLimitsOnEachProgram(t *testing.T) {
	smaller := toolexec.MemoryBound{Bytes: 512 << 20, Text: "512MiB"}
	for name, c := range map[string]struct {
		set   toolexec.MemoryBound
		fails error
		want  uint64
		said  string
	}{
		"none set":            {toolexec.MemoryBound{}, toolexec.ErrOverMemoryBound, programToolMemory, "stopped at 1GiB of memory"},
		"a larger one set":    {toolexec.MemoryBound{Bytes: 8 << 30, Text: "8GiB"}, toolexec.ErrOverMemoryBound, programToolMemory, "stopped at 1GiB of memory"},
		"a smaller one set":   {smaller, toolexec.ErrOverMemoryBound, smaller.Bytes, "govulncheck used more memory"},
		"too much is written": {smaller, toolexec.ErrOverOutputBound, smaller.Bytes, "govulncheck wrote more than the limit"},
	} {
		t.Run(name, func(t *testing.T) {
			a, _ := imagePrograms(t, map[string]map[string]string{"sha256:one": {"bin/a": "without"}})
			a.run = func(ctx context.Context, _ string, _, _ []string) ([]byte, error) {
				if got := toolexec.MemoryBoundOf(ctx).Bytes; got != c.want {
					t.Errorf("held to %d bytes, want %d", got, c.want)
				}
				return nil, c.fails
			}
			img := sarif.ImageContents{Image: "app:1", Binaries: []sarif.Binary{stdlibProgram("bin/a", "sha256:one")}}
			got, unread := a.Verdicts(toolexec.WithMemoryBound(t.Context(), c.set), img, []sarif.Result{stdlibFinding("CVE-1")})
			if got[0] != nil || !strings.Contains(unread, c.said) {
				t.Errorf("verdict %v, unread %q; want no verdict and %q", got[0], unread, c.said)
			}
		})
	}
}

func TestGovulncheckIsNotRunOnAStrippedProgram(t *testing.T) {
	a, _ := imagePrograms(t, map[string]map[string]string{"sha256:one": {"bin/a": "stripped"}})
	a.run = func(context.Context, string, []string, []string) ([]byte, error) {
		t.Error("govulncheck ran, though its answer about a stripped program is not used")
		return nil, nil
	}
	img := sarif.ImageContents{Image: "app:1", Binaries: []sarif.Binary{stdlibProgram("bin/a", "sha256:one")}}
	if got, _ := a.Verdicts(t.Context(), img, []sarif.Result{stdlibFinding("CVE-1")}); got[0] == nil || got[0].State != sarif.ReachabilityUnknown {
		t.Errorf("verdict = %+v, want unknown", got[0])
	}
}
