package ciguard

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/draugr-dev/draugr/internal/tools"
)

// TestEverySemgrepLibraryHasItsSource holds the table to Draugr's Semgrep pin. A table left on the
// version before builds the recipe as usual, and only the image somebody publishes stops.
func TestEverySemgrepLibraryHasItsSource(t *testing.T) {
	t.Parallel()
	b, err := os.ReadFile("../../contrib/docker/semgrep-libraries.txt")
	if err != nil {
		t.Fatal(err)
	}
	sources, libraries := map[string]bool{}, map[string]map[string]bool{"amd64": {}, "arm64": {}}
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		switch {
		case len(f) == 2 && f[0] == "semgrep":
			if f[1] != tools.SemgrepVersion() {
				t.Errorf("semgrep-libraries.txt is for Semgrep %s and Draugr pins %s: run contrib/docker/find-semgrep-libraries.py", f[1], tools.SemgrepVersion())
			}
		case len(f) == 3 && f[0] == "source":
			sources[filepath.Base(f[2])] = true
		case len(f) == 5 && f[0] == "library":
			if libraries[f[1]] == nil || !sources[f[4]] {
				t.Errorf("%q names an architecture or a source the table does not have", line)
				continue
			}
			libraries[f[1]][f[2]] = true
		case line != "" && !strings.HasPrefix(line, "#"):
			t.Errorf("unread line %q", line)
		}
	}
	if len(libraries["amd64"]) == 0 || len(libraries["arm64"]) == 0 {
		t.Errorf("the table lists %d libraries for amd64 and %d for arm64", len(libraries["amd64"]), len(libraries["arm64"]))
	}
}

// sourcesHarness loads the collector and runs one case with files from its folder as the downloads.
const sourcesHarness = `
import importlib, os, sys
sys.path.insert(0, sys.argv[1])
m = importlib.import_module("collect-sources")
os.chdir(sys.argv[2])
here = "file://" + os.getcwd() + "/"
note = m.BUILD_ID + bytes.fromhex("ab" * 20)
def write(path, data):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    open(path, "wb").write(data)
def archive(path, files):
    import io, tarfile
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with tarfile.open(path, "w:gz") as t:
        for name, text in files.items():
            info = tarfile.TarInfo(name); info.size = len(text)
            t.addfile(info, io.BytesIO(text.encode()))
def sha(path):
    import hashlib
    return hashlib.sha256(open(path, "rb").read()).hexdigest()
def library(digest=None, version="1.2.3", files={"zz-1.0/COPYING": "text"}, recorded="ab" * 20):
    write("site/semgrep/bin/libs/libzz.so.1", b"\x7fELF...." + note)
    archive("up/zz-1.0.tar.gz", files)
    write("table", f"semgrep {version}\nsource {digest or sha('up/zz-1.0.tar.gz')} {here}up/zz-1.0.tar.gz\n"
          f"library amd64 libzz.so.1 {recorded} zz-1.0.tar.gz\n".encode())
    return m.libraries("out", "licenses", "site", "table", "1.2.3")
`

// TestTheSourcesAreThoseOfTheImage runs the collector on parts made for it: what it accepts has to be
// the file recorded for the version in the image, and what it cannot place has to stop it.
func TestTheSourcesAreThoseOfTheImage(t *testing.T) {
	t.Parallel()
	docker, err := filepath.Abs("../../contrib/docker")
	if err != nil {
		t.Fatal(err)
	}
	tar, err := exec.LookPath("tar")
	if err != nil {
		t.Skip("tar stands in for bsdtar here, and is not installed")
	}
	for _, tc := range []struct{ name, code, refuses string }{
		{name: "a library gets its source and its text", code: `
assert library() == []
assert open("licenses/semgrep/libraries/zz/COPYING").read() == "text"
assert os.path.isfile("out/semgrep/libraries/zz-1.0.tar.gz")`},
		{name: "a source with no license text is named", code: `
assert library(files={"zz-1.0/README": "text"}) == ["zz"]`},
		{name: "a source that states its license elsewhere passes", code: `
m.STATED_IN["zz"] = "README"
assert library(files={"zz-1.0/README": "text"}) == []`},
		{name: "a changed archive stops it", code: `library(digest="0" * 64)`, refuses: "is not the file recorded for it"},
		{name: "a table for another Semgrep stops it", code: `library(version="1.2.4")`, refuses: "run find-semgrep-libraries.py"},
		{name: "a library of another build stops it", code: `library(recorded="cd" * 20)`, refuses: "records no source for the libzz.so.1"},
		{name: "the lock names each package and where a pinned one comes from", code: `
packages, pins = m.parse_lock('''depends: [
  "a" {= "1.0"}
  "b" {= "dev"}
  "c" {= "dev"}
]
pin-depends: [
  [
    "b.dev"
    "git+https://github.com/o/b.git#` + strings.Repeat("a1", 20) + `"
  ]
  ["c.dev" "file://./libs/c"]
]''')
assert packages == ["a.1.0", "b.dev"], packages
assert m.github_archive(pins["b.dev"])[0] == "https://github.com/o/b/archive/` + strings.Repeat("a1", 20) + `.tar.gz"`},
		{name: "a pin to a branch stops it", code: `m.github_archive("git+https://github.com/o/b.git#main")`, refuses: "names no commit"},
		{name: "a package's archives and patches are read with their hashes", code: `
found = m.parse_opam('''url {
  src:
    "https://x/a.tbz"
  checksum: [
    "sha256=0a"
    "sha512=0b"
  ]
}
extra-source "fix.patch" {
  src: "https://x/fix.patch"
  checksum: "md5=0c"
}''')
assert found == [("https://x/a.tbz", {"sha256": "0a", "sha512": "0b"}), ("https://x/fix.patch", {"md5": "0c"})], found`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			if err := os.Symlink(tar, filepath.Join(dir, "bsdtar")); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command("python3", "-B", "-c", sourcesHarness+tc.code, docker, dir) // #nosec G204 -- this test's own code on paths under t.TempDir()
			cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"))
			out, err := cmd.CombinedOutput()
			if tc.refuses == "" && err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			if tc.refuses != "" && (err == nil || !strings.Contains(string(out), tc.refuses)) {
				t.Fatalf("error %v, want it to stop and say %q:\n%s", err, tc.refuses, out)
			}
		})
	}
}
