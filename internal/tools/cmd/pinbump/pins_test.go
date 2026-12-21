package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/draugr-dev/draugr/internal/tools"
)

// repoCopy copies the named files of this checkout into a scratch root, keeping their paths, so a
// bump is tested against the text the files hold now: an anchor a doc edit removed fails here.
func repoCopy(t *testing.T, paths ...string) string {
	t.Helper()
	root := t.TempDir()
	for _, p := range paths {
		raw, err := os.ReadFile(filepath.Join("..", "..", "..", "..", p)) // #nosec G304 -- a checked-in file
		if err != nil {
			t.Fatal(err)
		}
		dst := filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dst, raw, 0o600); err != nil { // #nosec G703 -- under the test's temp dir
			t.Fatal(err)
		}
	}
	return root
}

// newDigest stands for the digest a registry names for a new KICS tag. It is made up, so it never
// equals a digest the manifest pins.
const newDigest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func fakeKICS(digest string, queries int, counted *int) kicsBump {
	return kicsBump{
		digest: func(context.Context, string) (string, error) { return digest, nil },
		queries: func(context.Context, string) (int, error) {
			*counted++
			return queries, nil
		},
	}
}

// A KICS bump moves the two constants and every line of kics.md that states the pin, the query
// count among them, and leaves the lines that report what the old release did.
func TestBumpKICSMovesThePinAndItsCopies(t *testing.T) {
	root := repoCopy(t, "internal/tools/tools.go", "internal/scanners/kics.md")
	before := readFile(t, filepath.Join(root, "internal/scanners/kics.md"))
	counted := 0
	image, err := bumpKICS(context.Background(), root, tools.KICSVersion, "9.9.9", fakeKICS(newDigest, 1902, &counted))
	if err != nil {
		t.Fatal(err)
	}
	want := "checkmarx/kics:v9.9.9@" + newDigest
	if image != want || counted != 1 {
		t.Fatalf("pinned %s after %d counts, want %s after one", image, counted, want)
	}
	src := readFile(t, filepath.Join(root, "internal/tools/tools.go"))
	for _, w := range []string{`KICSVersion = "9.9.9"`, `KICSImage   = "` + want + `"`} {
		if !strings.Contains(src, w) {
			t.Errorf("tools.go does not hold %s", w)
		}
	}
	doc := readFile(t, filepath.Join(root, "internal/scanners/kics.md"))
	for _, w := range []string{
		"**KICS** 9.9.9,", "`" + want + "`", "at the v9.9.9 tag", "checkmarx/kics:v9.9.9@sha256:0123… ",
		"of which the v9.9.9 image holds 1,902. It reads", "published for v9.9.9,", "$ docker pull " + want,
	} {
		if !strings.Contains(doc, w) {
			t.Errorf("kics.md does not say %q", w)
		}
	}
	if strings.Contains(doc, tools.KICSImage) || strings.Contains(doc, "KICS** "+tools.KICSVersion) {
		t.Error("kics.md still names the old pin as the pin")
	}
	// What the old release was seen to do stays attributed to it.
	old := "KICS v" + tools.KICSVersion + " counts every ordinary comment line"
	if strings.Contains(before, old) && !strings.Contains(doc, old) {
		t.Errorf("the note on what KICS %s did was rewritten", tools.KICSVersion)
	}
}

// A tag that still names the pinned digest is no bump, and nothing is counted or written.
func TestBumpKICSToThePinChangesNothing(t *testing.T) {
	root := repoCopy(t, "internal/tools/tools.go", "internal/scanners/kics.md")
	pinned := tools.KICSImage[strings.LastIndex(tools.KICSImage, "@")+1:]
	counted := 0
	image, err := bumpKICS(context.Background(), root, tools.KICSVersion, tools.KICSVersion, fakeKICS(pinned, 1, &counted))
	if err != nil || image != tools.KICSImage || counted != 0 {
		t.Fatalf("image %s, err %v, %d counts", image, err, counted)
	}
}

// A copy whose anchor is gone fails the bump, and no file is written, the ones whose anchors were
// found included.
func TestABumpWithAMissingAnchorWritesNothing(t *testing.T) {
	root := repoCopy(t, "internal/tools/tools.go", "internal/scanners/kics.md")
	doc := filepath.Join(root, "internal/scanners/kics.md")
	if err := os.WriteFile(doc, []byte("# kics\n"), 0o600); err != nil { // #nosec G703 -- under the test's temp dir
		t.Fatal(err)
	}
	src := readFile(t, filepath.Join(root, "internal/tools/tools.go"))
	counted := 0
	if _, err := bumpKICS(context.Background(), root, tools.KICSVersion, "9.9.9", fakeKICS(newDigest, 1, &counted)); err == nil {
		t.Fatal("a doc with none of the pin's copies was bumped")
	}
	if readFile(t, filepath.Join(root, "internal/tools/tools.go")) != src {
		t.Error("tools.go was written though kics.md could not be")
	}
}

// Neither a digest the registry could not give nor a count the image could not give is written.
func TestBumpKICSStopsWhenTheRegistryOrTheImageCannotAnswer(t *testing.T) {
	root := repoCopy(t, "internal/tools/tools.go", "internal/scanners/kics.md")
	src := readFile(t, filepath.Join(root, "internal/tools/tools.go"))
	for name, b := range map[string]kicsBump{
		"digest": {digest: func(context.Context, string) (string, error) { return "", errors.New("no tag") }},
		"count": {
			digest:  func(context.Context, string) (string, error) { return newDigest, nil },
			queries: func(context.Context, string) (int, error) { return 0, errors.New("no queries") },
		},
	} {
		if _, err := bumpKICS(context.Background(), root, tools.KICSVersion, "9.9.9", b); err == nil {
			t.Errorf("%s: bumped without an answer", name)
		}
	}
	if readFile(t, filepath.Join(root, "internal/tools/tools.go")) != src {
		t.Error("tools.go was written without an answer")
	}
}

func TestThousands(t *testing.T) {
	for n, want := range map[int]string{7: "7", 813: "813", 1813: "1,813", 1234567: "1,234,567"} {
		if got := thousands(n); got != want {
			t.Errorf("thousands(%d) = %q, want %q", n, got, want)
		}
	}
}

// buildGoFiles are every file the build Go is copied into.
func buildGoFiles(t *testing.T) []string {
	t.Helper()
	workflows, err := filepath.Glob(filepath.Join("..", "..", "..", "..", ".github", "workflows", "*.yml"))
	if err != nil || len(workflows) == 0 {
		t.Fatalf("no workflows: %v", err)
	}
	files := []string{"contrib/docker/Dockerfile", "internal/tools/buildgo.go"}
	for _, w := range workflows {
		files = append(files, ".github/workflows/"+filepath.Base(w))
	}
	return files
}

// A Go bump moves GO_VERSION in every workflow that declares it, the Docker recipe's golang image
// and tools.BuildGo, after checking the recipe's image exists at the new Go.
func TestBumpBuildGoMovesEveryCopy(t *testing.T) {
	root := repoCopy(t, buildGoFiles(t)...)
	var asked string
	prior := goImageExists
	goImageExists = func(_ context.Context, tag string) error { asked = tag; return nil }
	t.Cleanup(func() { goImageExists = prior })

	was := strings.TrimPrefix(tools.BuildGo, "go")
	if err := bumpBuildGo(context.Background(), root, was, "1.99.1"); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(asked, "1.99.1") {
		t.Errorf("asked Docker Hub about golang:%s", asked)
	}
	moved := 0
	for _, f := range buildGoFiles(t) {
		body := readFile(t, filepath.Join(root, f))
		if strings.Contains(body, was) {
			t.Errorf("%s still names Go %s", f, was)
		}
		if strings.Contains(body, "1.99.1") {
			moved++
		}
	}
	// Every workflow that declares GO_VERSION, which TestEveryWorkflowBuildsOnThePinnedGo requires
	// of each that runs setup-go, plus the recipe and the constant.
	if moved < 3 {
		t.Errorf("Go moved in %d files", moved)
	}
	if body := readFile(t, filepath.Join(root, "internal/tools/buildgo.go")); !strings.Contains(body, `BuildGo = "go1.99.1"`) {
		t.Error("tools.BuildGo did not move")
	}
}

// A Go whose golang image Docker Hub does not serve is not written anywhere, since the recipe could
// not be built on it.
func TestBumpBuildGoRefusesAGoTheRecipeCannotBuildOn(t *testing.T) {
	root := repoCopy(t, buildGoFiles(t)...)
	prior := goImageExists
	goImageExists = func(context.Context, string) error { return errors.New("404 Not Found") }
	t.Cleanup(func() { goImageExists = prior })
	if err := bumpBuildGo(context.Background(), root, strings.TrimPrefix(tools.BuildGo, "go"), "1.99.1"); err == nil {
		t.Fatal("bumped to a Go with no golang image")
	}
	if strings.Contains(readFile(t, filepath.Join(root, "internal/tools/buildgo.go")), "1.99.1") {
		t.Error("buildgo.go was written")
	}
}

// bumpPin reads the upstream when no version is named, says when the pin is already there, and
// refuses a version that is not one.
func TestBumpPinForTheBuildGo(t *testing.T) {
	root := repoCopy(t, buildGoFiles(t)...)
	prior := goImageExists
	goImageExists = func(context.Context, string) error { return nil }
	t.Cleanup(func() { goImageExists = prior })
	was := strings.TrimPrefix(tools.BuildGo, "go")

	same := func(context.Context, string) (string, error) { return was, nil }
	if said, err := bumpPin(context.Background(), root, tools.GoRow, "", "", same); err != nil || !strings.Contains(said, "already") {
		t.Errorf("at the pin: %q, %v", said, err)
	}
	if _, err := bumpPin(context.Background(), root, tools.GoRow, "1.99;rm", "", same); err == nil {
		t.Error("a version that is not one was taken")
	}
	failing := func(context.Context, string) (string, error) { return "", errors.New("go.dev is down") }
	if _, err := bumpPin(context.Background(), root, tools.GoRow, "", "", failing); err == nil {
		t.Error("an upstream that could not answer bumped anyway")
	}
	said, err := bumpPin(context.Background(), root, tools.GoRow, "go1.99.1", "", failing)
	if err != nil || said != "go: "+was+" to 1.99.1" {
		t.Errorf("named go1.99.1: %q, %v", said, err)
	}
}

// The release notes say what moved for each of the two pins, never that `tools install` fetches one.
func TestTheEntryForTheTwoPinsOutsideTheManifest(t *testing.T) {
	for _, tc := range []struct{ tool, from, to, want string }{
		{"kics", "2.2.1", "2.2.3", "- **The `kics` scanner runs KICS 2.2.3**, which was pinned at 2.2.1."},
		{"kics", "2.2.1", "2.2.1", "- **The `kics` scanner runs KICS 2.2.1 from the image its tag names now**, " +
			"which Checkmarx published again under the same tag."},
		{"go", "1.27.5", "1.27.6", "- **Draugr is built with Go 1.27.6**, which was built with 1.27.5."},
	} {
		if got := changelogEntry(tc.tool, tc.from, "", tc.to, ""); got != tc.want {
			t.Errorf("%s %s→%s:\n got %s\nwant %s", tc.tool, tc.from, tc.to, got, tc.want)
		}
	}
}

// bumpPin for KICS moves to the release its upstream names, and says when the tag still names the
// pinned digest.
func TestBumpPinForKICS(t *testing.T) {
	root := repoCopy(t, "internal/tools/tools.go", "internal/scanners/kics.md")
	prior := liveKICS
	t.Cleanup(func() { liveKICS = prior })
	counted := 0

	pinned := tools.KICSImage[strings.LastIndex(tools.KICSImage, "@")+1:]
	liveKICS = fakeKICS(pinned, 1, &counted)
	same := func(context.Context, string) (string, error) { return tools.KICSVersion, nil }
	if said, err := bumpPin(context.Background(), root, tools.KICSRow, "", "", same); err != nil || !strings.Contains(said, "already") {
		t.Errorf("at the pin: %q, %v", said, err)
	}

	liveKICS = fakeKICS(newDigest, 1902, &counted)
	newer := func(context.Context, string) (string, error) { return "9.9.9", nil }
	said, err := bumpPin(context.Background(), root, tools.KICSRow, "", "", newer)
	if err != nil || !strings.HasSuffix(said, "to checkmarx/kics:v9.9.9@"+newDigest) {
		t.Errorf("to the upstream's release: %q, %v", said, err)
	}

	liveKICS = kicsBump{digest: func(context.Context, string) (string, error) { return "", errors.New("no tag") }}
	if _, err := bumpPin(context.Background(), root, tools.KICSRow, "v9.9.10", "", newer); err == nil {
		t.Error("bumped to a tag the registry does not serve")
	}
}

// A recipe with no golang image, and a checkout with no workflow declaring GO_VERSION, are not
// moved: each is a layout this no longer understands, and moving the rest would leave the copies
// disagreeing.
func TestBumpBuildGoRefusesALayoutItDoesNotKnow(t *testing.T) {
	prior := goImageExists
	goImageExists = func(context.Context, string) error { return nil }
	t.Cleanup(func() { goImageExists = prior })
	was := strings.TrimPrefix(tools.BuildGo, "go")

	root := repoCopy(t, buildGoFiles(t)...)
	recipe := filepath.Join(root, "contrib/docker/Dockerfile")
	if err := os.WriteFile(recipe, []byte("FROM debian:trixie\n"), 0o600); err != nil { // #nosec G703 -- under the test's temp dir
		t.Fatal(err)
	}
	if err := bumpBuildGo(context.Background(), root, was, "1.99.1"); err == nil {
		t.Error("moved Go in a checkout whose recipe builds from no golang image")
	}

	root = repoCopy(t, "contrib/docker/Dockerfile", "internal/tools/buildgo.go")
	if err := bumpBuildGo(context.Background(), root, was, "1.99.1"); err == nil {
		t.Error("moved Go in a checkout with no workflow declaring GO_VERSION")
	}

	// A workflow declaring another Go than the one being moved is named rather than skipped.
	root = repoCopy(t, buildGoFiles(t)...)
	ci := filepath.Join(root, ".github/workflows/ci.yml")
	body := strings.Replace(readFile(t, ci), `GO_VERSION: "`+was+`"`, `GO_VERSION: "1.20.0"`, 1)
	if err := os.WriteFile(ci, []byte(body), 0o600); err != nil { // #nosec G703 -- under the test's temp dir
		t.Fatal(err)
	}
	if err := bumpBuildGo(context.Background(), root, was, "1.99.1"); err == nil || !strings.Contains(err.Error(), "ci.yml") {
		t.Errorf("a workflow on another Go: %v", err)
	}
}

// A digest named for KICS is the one pinned, whatever the registry serves for the tag by then, and
// one that is not a digest, or one named for the Go, is refused.
func TestBumpPinPinsTheDigestItIsGiven(t *testing.T) {
	root := repoCopy(t, "internal/tools/tools.go", "internal/scanners/kics.md")
	prior := liveKICS
	t.Cleanup(func() { liveKICS = prior })
	counted := 0
	moved := "sha256:" + strings.Repeat("e", 64)
	liveKICS = fakeKICS(moved, 1902, &counted) // what the tag names by the time the pull request opens
	never := func(context.Context, string) (string, error) { return "", errors.New("not asked") }

	said, err := bumpPin(context.Background(), root, tools.KICSRow, "9.9.9", newDigest, never)
	if err != nil || !strings.HasSuffix(said, "@"+newDigest) {
		t.Errorf("named digest: %q, %v", said, err)
	}
	if _, err := bumpPin(context.Background(), root, tools.KICSRow, "9.9.9", "sha256:../x", never); err == nil {
		t.Error("took a digest that is not one")
	}
	if _, err := bumpPin(context.Background(), root, tools.GoRow, "1.99.1", newDigest, never); err == nil {
		t.Error("took a digest for the Go")
	}
}
