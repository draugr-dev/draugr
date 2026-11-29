package scanners

import (
	"testing"

	"github.com/draugr-dev/draugr/pkg/plugin"
)

// imageWithBinaries is `trivy image --list-all-pkgs` JSON for an Alpine image holding two Go
// binaries, one whose build information names its module and one that names none.
const imageWithBinaries = `{
  "Metadata": {"OS": {"Family": "alpine", "Name": "3.24.3"}},
  "Results": [
    {"Target": "app:1 (alpine 3.24.3)", "Class": "os-pkgs", "Type": "alpine",
     "Packages": [{"Name": "musl", "Version": "1.2.5-r10", "Identifier": {"PURL": "pkg:apk/alpine/musl@1.2.5-r10"}}]},
    {"Target": "usr/local/bin/app", "Class": "lang-pkgs", "Type": "gobinary",
     "Packages": [
       {"Name": "example.com/api", "Version": "v1.2.0", "Relationship": "root", "Identifier": {"PURL": "pkg:golang/example.com/api@v1.2.0"}},
       {"Name": "stdlib", "Version": "v1.27.3", "Relationship": "direct", "Identifier": {"PURL": "pkg:golang/stdlib@v1.27.3"}},
       {"Name": "golang.org/x/text", "Version": "v0.9.0", "Identifier": {"PURL": "pkg:golang/golang.org/x/text@v0.9.0"}},
       {"Name": "nameless", "Version": "v0.1.0", "Identifier": {}}
     ]},
    {"Target": "usr/local/bin/docker", "Class": "lang-pkgs", "Type": "gobinary",
     "Packages": [{"Name": "stdlib", "Version": "v1.26.0", "Identifier": {"PURL": "pkg:golang/stdlib@v1.26.0"}}]}
  ]
}`

func TestTrivyImageListsEachGoBinaryAndItsRoot(t *testing.T) {
	target := plugin.ImageTarget{Ref: "app:1", Digest: "sha256:abc"}
	rep, err := parseTrivyImage([]byte(imageWithBinaries), target, nil)
	if err != nil {
		t.Fatal(err)
	}
	rep = imageRefLocations(target, rep)
	if len(rep.Images) != 1 {
		t.Fatalf("images = %+v, want one", rep.Images)
	}
	got := rep.Images[0]
	if got.Image != "app:1@sha256:abc" || got.Scanner != "trivy" {
		t.Errorf("image %q scanner %q", got.Image, got.Scanner)
	}
	if len(got.Binaries) != 2 {
		t.Fatalf("binaries = %+v, want the two Go binaries and not the OS packages", got.Binaries)
	}
	app := got.Binaries[0]
	if app.Path != "usr/local/bin/app" || app.Root != "pkg:golang/example.com/api@v1.2.0" {
		t.Errorf("app = %+v", app)
	}
	if len(app.Packages) != 2 {
		t.Errorf("packages = %v, want stdlib and x/text, the root and a package with no URL left out", app.Packages)
	}
	if docker := got.Binaries[1]; docker.Root != "" {
		t.Errorf("docker root = %q, want none: its build information names no module", docker.Root)
	}
	if len(rep.Inventory) != 0 {
		t.Errorf("inventory = %v; an image's packages are not a repository's", rep.Inventory)
	}
}

func TestAnImageScanOfOSPackagesOnlyListsNoBinaries(t *testing.T) {
	// Trivy lists no binaries when asked for OS packages only, and an empty list would read as an
	// image read and found to hold none.
	cfg := plugin.Config{"pkgTypes": []any{"os"}}
	rep, err := parseTrivyImage([]byte(imageWithBinaries), plugin.ImageTarget{Ref: "app:1"}, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Images) != 0 {
		t.Errorf("images = %+v, want none", rep.Images)
	}
	empty, err := parseTrivyImage([]byte(`{"Results": []}`), plugin.ImageTarget{Ref: "app:1"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(empty.Images) != 1 || len(empty.Images[0].Binaries) != 0 {
		t.Errorf("images = %+v, want the image read with no binaries in it", empty.Images)
	}
}

func TestTrivyFSMarksTheModuleAGoModDeclares(t *testing.T) {
	doc := `{"Results": [{"Target": "go.mod", "Class": "lang-pkgs", "Type": "gomod", "Packages": [
	  {"Name": "example.com/api", "Relationship": "root", "Identifier": {"PURL": "pkg:golang/example.com/api"}},
	  {"Name": "golang.org/x/text", "Version": "v0.3.0", "Relationship": "direct", "Identifier": {"PURL": "pkg:golang/golang.org/x/text@v0.3.0"}}
	]}]}`
	rep, err := parseTrivyVulns([]byte(doc), t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	roots := map[string]bool{}
	for _, p := range rep.Inventory {
		roots[p.PURL] = p.Root
	}
	if !roots["pkg:golang/example.com/api"] || roots["pkg:golang/golang.org/x/text@v0.3.0"] {
		t.Errorf("roots = %v, want only the module the go.mod declares", roots)
	}
}
