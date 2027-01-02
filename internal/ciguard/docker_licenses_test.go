package ciguard

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// fakeGo answers `go version -m <program>` from <program>.record and `go mod download -json` with a
// folder per module under $MODULES, so the collector runs here without a network.
const fakeGo = `#!/bin/sh
if [ "$1" = version ]; then cat "$3.record"; exit; fi
shift 3
for m in "$@"; do
  printf '{"Path":"%s","Version":"%s","Dir":"%s","Sum":"h1:good"}\n' "${m%@*}" "${m#*@}" "$MODULES/${m%@*}"
done
`

// TestTheImageCarriesEveryLicenseText runs the collector on programs and packages made for it. An image
// with a text missing builds, runs and scans like any other, so the collector has to be what stops.
func TestTheImageCarriesEveryLicenseText(t *testing.T) {
	t.Parallel()
	script, err := filepath.Abs("../../contrib/docker/collect-licenses.py")
	if err != nil {
		t.Fatal(err)
	}
	const record = "prog: go1.27.5\n\tpath\texample.com/prog\n\tmod\texample.com/prog\tv1.0.0\th1:good\n"
	for _, tc := range []struct {
		name, program, record string
		modules               map[string]string // a file under the modules folder, and its content
		packages              map[string]string // a file under site-packages, and its content
		want                  []string          // files under the output folder
		refuses               string            // what the collector says when it stops
	}{
		{
			name: "two programs' worth of modules, a nested text and a notice", program: "prog",
			record:  record + "\tdep\texample.com/a\tv1.2.3\th1:good\n",
			modules: map[string]string{"example.com/prog/LICENSE": "p", "example.com/a/COPYING": "a", "example.com/a/NOTICE": "n", "example.com/a/third/LICENSE.txt": "t", "example.com/a/license.go": "package a"},
			want:    []string{"go/example.com/prog@v1.0.0/LICENSE", "go/example.com/a@v1.2.3/COPYING", "go/example.com/a@v1.2.3/NOTICE", "go/example.com/a@v1.2.3/third/LICENSE.txt"},
		},
		{
			name: "a replaced module gives the replacement's text", program: "prog",
			record:  record + "\tdep\texample.com/a\tv1.2.3\n\t=>\texample.com/fork\tv1.2.4\th1:good\n",
			modules: map[string]string{"example.com/prog/LICENSE": "p", "example.com/fork/LICENSE": "f"},
			want:    []string{"go/example.com/fork@v1.2.4/LICENSE"},
		},
		{
			name: "gitleaks' own module is named by its pin", program: "gitleaks",
			record:  "gitleaks: go1.24.11\n\tpath\tcommand-line-arguments\n\tdep\tgithub.com/zricethezav/gitleaks/v8\t(devel)\t\n",
			modules: map[string]string{"github.com/zricethezav/gitleaks/v8/LICENSE": "g"},
			want:    []string{"go/github.com/zricethezav/gitleaks/v8@v8.30.1/LICENSE"},
		},
		{
			name: "a module with no license stops it", program: "prog",
			record:  record + "\tdep\texample.com/a\tv1.2.3\th1:good\n",
			modules: map[string]string{"example.com/prog/LICENSE": "p", "example.com/a/NOTICE": "n"},
			refuses: "example.com/a@v1.2.3",
		},
		{
			name: "a module that differs from the one built in stops it", program: "prog",
			record:  strings.Replace(record, "h1:good", "h1:other", 1),
			modules: map[string]string{"example.com/prog/LICENSE": "p"},
			refuses: "built from other code",
		},
		{
			name: "a module with no release stops it", program: "prog",
			record:  record + "\tdep\texample.com/a\t(devel)\t\n",
			modules: map[string]string{"example.com/prog/LICENSE": "p"},
			refuses: "names no release",
		},
		{
			name: "a package that installs its text passes, and one that does not stops it", program: "prog",
			record:   record,
			modules:  map[string]string{"example.com/prog/LICENSE": "p"},
			packages: map[string]string{"ok-1.dist-info/METADATA": "Name: ok\n", "ok-1.dist-info/licenses/LICENSE": "o", "bare-1.dist-info/METADATA": "Name: bare\nLicense-Expression: MIT\n\nbody\n"},
			refuses:  "bare (declares MIT)",
		},
		{
			name: "a named package whose license changed stops it", program: "prog",
			record:   record,
			modules:  map[string]string{"example.com/prog/LICENSE": "p"},
			packages: map[string]string{"semgrep-2.dist-info/METADATA": "Name: semgrep\nLicense-Expression: BUSL-1.1\n\n"},
			refuses:  "semgrep (declares BUSL-1.1)",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			write := func(path, content string, mode os.FileMode) {
				t.Helper()
				path = filepath.Join(dir, path)
				if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(content), mode); err != nil {
					t.Fatal(err)
				}
			}
			write("path/go", fakeGo, 0o700)
			write("bin/.draugr-tools.json", `{"gitleaks":{"version":"8.30.1"}}`, 0o600)
			write("bin/"+tc.program+".record", tc.record, 0o600)
			write("site/README", "", 0o600)
			for f, c := range tc.modules {
				write("modules/"+f, c, 0o600)
			}
			for f, c := range tc.packages {
				write("site/"+f, c, 0o600)
			}
			cmd := exec.Command("python3", script, filepath.Join(dir, "out"), filepath.Join(dir, "bin"), filepath.Join(dir, "site"), filepath.Join(dir, "bin", tc.program)) // #nosec G204 -- this repository's script on paths under t.TempDir()
			cmd.Env = append(os.Environ(), "PATH="+filepath.Join(dir, "path")+":"+os.Getenv("PATH"), "MODULES="+filepath.Join(dir, "modules"))
			out, err := cmd.CombinedOutput()
			if tc.refuses != "" {
				if err == nil || !strings.Contains(string(out), tc.refuses) {
					t.Fatalf("error %v, want it to stop and say %q:\n%s", err, tc.refuses, out)
				}
				return
			}
			if err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			for _, f := range tc.want {
				if _, err := os.Stat(filepath.Join(dir, "out", f)); err != nil {
					t.Error(err)
				}
			}
			if _, err := os.Stat(filepath.Join(dir, "out/go/example.com/a@v1.2.3/license.go")); err == nil {
				t.Error("a source file named license.go was taken for a license text")
			}
		})
	}
}

// TestTheDistributedImageReadsEveryGoProgram holds the licenses step to the tools the recipe installs.
// A scanner added to the recipe alone would put its modules in the image and leave their texts out.
func TestTheDistributedImageReadsEveryGoProgram(t *testing.T) {
	t.Parallel()
	b, err := os.ReadFile("../../contrib/docker/Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	image, licenses, ok := strings.Cut(string(b), " AS licenses\n")
	if !ok {
		t.Fatal("the recipe has no licenses stage")
	}
	installed := 0
	for _, f := range strings.Split(image, "draugr tools install -y ")[1:] {
		name := strings.FieldsFunc(f, func(r rune) bool { return r == ' ' || r == '\n' })[0]
		if name == "semgrep" || name == "retire" || strings.HasPrefix(name, "$") {
			continue // a Python and a Node tool, whose packages install their own texts, and the build argument
		}
		installed++
		if !strings.Contains(licenses, "/opt/draugr/bin/"+name+" ") && !strings.Contains(licenses, "/opt/draugr/bin/"+name+"\n") {
			t.Errorf("the recipe installs %s, and the licenses step does not read it", name)
		}
	}
	if installed == 0 {
		t.Error("found no tool the recipe installs")
	}
}
