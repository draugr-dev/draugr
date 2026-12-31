package scanners

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/draugr-dev/draugr/pkg/plugin"
	"github.com/draugr-dev/draugr/pkg/sarif"
)

// skippedLog is gosec 2.31.0's log over packages it skipped its data-flow rules for, one line each.
func skippedLog(names ...string) string {
	var b strings.Builder
	b.WriteString("[gosec] 2026/12/30 15:41:28 Checking package: main\n")
	for _, n := range names {
		b.WriteString("[gosec] 2026/12/30 15:41:28 Error building the SSA representation of the package " + n +
			": package " + n + " has type errors, skipping SSA analysis, no ssa result\n")
	}
	return b.String()
}

// Every package gosec skipped its data-flow rules for is accounted for: at its own first error, as an
// importer of one that does not compile, or on the go.mod where nothing says why.
func TestGosecSkips(t *testing.T) {
	const mod = "/m"
	pkg := func(name string, imports ...string) goListedPackage {
		return goListedPackage{Path: "example.com/t/" + name, Dir: "/m/" + name, Imports: imports, Analyzed: true}
	}
	undefined := []gosecError{{Line: 3, Error: "undefined: routes"}, {Line: 9, Error: "undefined: other"}}
	outside := goListedPackage{Path: "example.com/lib", Dir: "/mod/lib"}

	for name, tc := range map[string]struct {
		log  string
		errs map[string][]gosecError
		all  []goListedPackage
		want []gosecSkip
	}{
		"nothing skipped": {skippedLog(), nil, []goListedPackage{pkg("a")}, nil},
		"a package that does not compile": {skippedLog("a"),
			map[string][]gosecError{"": {{Error: "# example.com/t/a"}}, "/m/a/routes.go": undefined, "/m/a/z.go": undefined},
			[]goListedPackage{pkg("a"), pkg("b")},
			[]gosecSkip{{"a/routes.go", "gosec: data-flow rules skipped for 1 package: line 3: undefined: routes"}}},
		"one that imports it": {skippedLog("a", "b"), map[string][]gosecError{"/m/a/routes.go": undefined},
			[]goListedPackage{pkg("a"), pkg("b", "fmt", "example.com/t/a"), pkg("c")},
			[]gosecSkip{{"a/routes.go", "gosec: data-flow rules skipped for 2 packages: line 3: undefined: routes"}}},
		"some that import it, one through another": {skippedLog("a", "b", "c"), map[string][]gosecError{"/m/a/routes.go": undefined},
			[]goListedPackage{pkg("a"), pkg("b", "example.com/t/a"), pkg("c", "example.com/t/b")},
			[]gosecSkip{{"a/routes.go", "gosec: data-flow rules skipped for 3 packages: line 3: undefined: routes"}}},
		"an import cycle, which go list reports as it stands": {skippedLog("a", "b"), map[string][]gosecError{"/m/a/x.go": undefined},
			[]goListedPackage{pkg("a", "example.com/t/b"), pkg("b", "example.com/t/a")},
			[]gosecSkip{{"a/x.go", "gosec: data-flow rules skipped for 2 packages: line 3: undefined: routes"}}},
		"two that do not compile, one importing the other": {skippedLog("a", "b"),
			map[string][]gosecError{"/m/a/x.go": undefined, "/m/b/x.go": {{Line: 1, Error: "syntax error\nsecond line"}}},
			[]goListedPackage{pkg("a"), pkg("b", "example.com/t/a")},
			[]gosecSkip{{"a/x.go", "gosec: data-flow rules skipped for 1 package: line 3: undefined: routes"},
				{"b/x.go", "gosec: data-flow rules skipped for 1 package: line 1: syntax error"}}},
		"a path relative to the module": {skippedLog("a"), map[string][]gosecError{"a/e.go": {{Line: 5, Error: "pattern dist: no matching files found"}}},
			[]goListedPackage{pkg("a")},
			[]gosecSkip{{"a/e.go", "gosec: data-flow rules skipped for 1 package: line 5: pattern dist: no matching files found"}}},
		"a dependency outside the module": {skippedLog("a"), map[string][]gosecError{"/mod/lib/x.go": undefined},
			[]goListedPackage{outside, pkg("a", outside.Path)},
			[]gosecSkip{{"go.mod", "gosec: data-flow rules skipped for 1 package importing example.com/lib: line 3: undefined: routes"}}},
		"an error in a package nothing analyzed imports": {skippedLog(), map[string][]gosecError{"/mod/lib/x.go": undefined},
			[]goListedPackage{outside, pkg("a")}, nil},
		"no error to explain it": {skippedLog("a", "b"), nil, []goListedPackage{pkg("a"), pkg("b")},
			[]gosecSkip{{"go.mod", "gosec: data-flow rules skipped for 2 packages, with no cause given"}}},
		"more skipped than the errors explain": {skippedLog("a", "b"), map[string][]gosecError{"/m/a/x.go": undefined, "/mod/lib/x.go": undefined},
			[]goListedPackage{outside, pkg("a"), pkg("b")},
			[]gosecSkip{{"a/x.go", "gosec: data-flow rules skipped for 1 package: line 3: undefined: routes"},
				{"go.mod", "gosec: data-flow rules skipped for 1 package, with no cause given"}}},
		"a package that could not be loaded": {skippedLog(),
			map[string][]gosecError{"/m/a": {{Error: `importing dir "/m/a": found packages main (main.go) and other (o.go) in /m/a`}}},
			[]goListedPackage{pkg("a")},
			[]gosecSkip{{"a", "gosec: package not read: found packages main (main.go) and other (o.go)"}}},
	} {
		t.Run(name, func(t *testing.T) {
			var given []string
			for _, p := range tc.all {
				if p.Analyzed {
					given = append(given, p.Dir)
				}
			}
			if got := gosecSkips([]byte(tc.log), tc.errs, tc.all, given, mod); !slices.Equal(got, tc.want) {
				t.Errorf("got  %q\nwant %q", got, tc.want)
			}
		})
	}
}

// The go command's own listing of a module says which package imports which, and which gosec analyzes.
func TestGoListPackagesNamesImports(t *testing.T) {
	goProxy(t)
	root := writeTree(t, map[string]string{
		"go.mod":         "module example.com/t\n\ngo 1.22\n",
		"main.go":        "package main\n\nimport (\n\t\"fmt\"\n\n\t\"example.com/t/dep\"\n)\n\nfunc main() { fmt.Println(dep.X) }\n",
		"dep/dep.go":     "package dep\n\nvar X = nope\n",
		"only/x_test.go": "package only\n",
	})
	pkgs, err := goListPackages(context.Background(), root, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, p := range pkgs {
		rel, _ := relSlash(root, p.Dir)
		got = append(got, p.Path+" "+rel+" "+strings.Join(p.Imports, ","))
		if p.Analyzed != (p.Path != "example.com/t/only") {
			t.Errorf("%s: analyzed %v", p.Path, p.Analyzed)
		}
	}
	slices.Sort(got)
	want := []string{"example.com/t . example.com/t/dep,fmt", "example.com/t/dep dep ", "example.com/t/only only "}
	if !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

// What a run skipped reaches the report as an input not read, under the module's directory, and is
// named once for a module every platform's run skipped the same way.
func TestParseGosecReportsWhatWasSkipped(t *testing.T) {
	root := writeTree(t, map[string]string{
		"svc/go.mod":            "module example.com/svc\n\ngo 1.22\n",
		"svc/main.go":           "package main\n\nfunc main() {}\n",
		"svc/win/w_windows.go":  "package win\n",
		"svc/win/x.go":          "package win\n",
		"tools/go.mod":          "module example.com/tools\n\ngo 1.22\n",
		"tools/cmd/gen/main.go": "package main\n\nfunc main() {}\n",
	})
	runs, _ := gosecPlan(root, plugin.Config{})
	if len(runs) != 3 {
		t.Fatalf("%d runs planned, want svc, svc for windows, and tools", len(runs))
	}
	doc := func(skips ...gosecSkip) string {
		raw, err := json.Marshal(map[string]any{"version": "2.1.0", gosecSkippedKey: skips,
			"runs": []any{map[string]any{"tool": map[string]any{"driver": map[string]any{"name": "gosec"}}, "results": []any{}}}})
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	both := gosecSkip{"main.go", "gosec: data-flow rules skipped for 1 package: line 1: undefined: x"}
	rep, err := parseGosec([]byte(doc(both)+doc(both, gosecSkip{"win/w_windows.go", "gosec: data-flow rules skipped for 1 package: line 2: undefined: y"})+doc()), root, plugin.Config{})
	if err != nil {
		t.Fatal(err)
	}
	want := []sarif.Input{
		{Path: "svc/main.go", Unread: "gosec: data-flow rules skipped for 1 package: line 1: undefined: x", Analysis: true},
		{Path: "svc/win/w_windows.go", Unread: "gosec for windows/amd64: data-flow rules skipped for 1 package: line 2: undefined: y", Analysis: true},
	}
	if !slices.Equal(rep.Inputs, want) {
		t.Errorf("inputs %+v\nwant   %+v", rep.Inputs, want)
	}

	if _, err := parseGosec([]byte(`{"version":"2.1.0","runs":[],"draugrSkipped":1}`+doc()+doc()), root, plugin.Config{}); err == nil || !strings.Contains(err.Error(), "read what gosec skipped") {
		t.Errorf("err %v, want the unreadable record named", err)
	}
}

// gosec's log is what says a package was skipped, so a run that leaves none is an error rather than a
// clean report, and a run that fails quotes the log, where gosec writes why.
func TestOnGosecPackagesReadsTheLog(t *testing.T) {
	loadsAnyModule(t)
	root := writeTree(t, map[string]string{"go.mod": "module example.com/t\n\ngo 1.22\n", "main.go": "package main\n"})
	argv := []string{"gosec", filepath.Join(root, "...")}
	over := func(answer func(argv []string) ([]byte, error)) ([]byte, error) {
		return onGosecPackages(func(_ context.Context, _ string, argv, _ []string) ([]byte, error) { return answer(argv) })(context.Background(), root, argv, nil)
	}

	out, err := over(func(argv []string) ([]byte, error) {
		if _, err := writeAsGosec(argv, nil); err != nil {
			return nil, err
		}
		return []byte(`{"Issues":[],"Golang errors":{"` + root + `/main.go":[{"line":1,"column":2,"error":"undefined: x"}]}}`),
			writeGosecLog(argv, skippedLog("main"))
	})
	if err != nil || !strings.Contains(string(out), `"draugrSkipped":[{"path":"main.go","reason":"gosec: data-flow rules skipped for 1 package: line 1: undefined: x"}]`) {
		t.Errorf("err %v, document %s", err, out)
	}

	_, err = over(func(argv []string) ([]byte, error) {
		out, err := writeAsGosec(argv, nil)
		return out, errors.Join(err, os.Remove(argv[slices.Index(argv, "-log")+1]))
	})
	if err == nil || !strings.Contains(err.Error(), "gosec wrote no log") {
		t.Errorf("err %v, want the missing log named", err)
	}

	failed := errors.New("exit status 1")
	_, err = over(func(argv []string) ([]byte, error) {
		return nil, errors.Join(failed, writeGosecLog(argv, "[gosec] Including rules: default\n[gosec] No packages found\n"))
	})
	if !errors.Is(err, failed) || !strings.HasSuffix(err.Error(), ": [gosec] No packages found") {
		t.Errorf("err %v, want gosec's failure and its last log line", err)
	}
}
