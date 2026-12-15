package main

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/draugr-dev/draugr/internal/tools"
)

// Two pins `tools install` does not fetch, and so neither has a manifest block: the KICS image the
// kics scanner runs, and the Go that builds Draugr. Each is copied into files a reader reads as the
// current pin, and a bump that moved the constant and left a copy would have the docs name an image
// or a Go nothing runs. So each copy is rewritten here from an anchor that has to be found, and a
// copy that is missing fails the bump before anything is written.

// kicsBump is what moving the KICS pin needs from outside the checkout, as functions so a test can
// supply them without a registry or Docker.
type kicsBump struct {
	// digest is the digest the registry serves for a release's tag.
	digest func(ctx context.Context, version string) (string, error)
	// queries counts the queries an image holds, which kics.md states.
	queries func(ctx context.Context, image string) (int, error)
}

// liveKICS asks Docker Hub for the digest and counts the queries in the pulled image.
var liveKICS = kicsBump{
	digest: func(ctx context.Context, version string) (string, error) {
		return tools.ImageDigest(ctx, nil, tools.KICSRegistry, "v"+version)
	},
	queries: countKICSQueries,
}

// kicsImage is the reference KICSImage holds for a version and digest.
func kicsImage(version, digest string) string {
	return tools.KICSRegistry + ":v" + version + "@" + digest
}

// bumpKICS moves the KICS image to version, by the digest its tag resolves to now, in tools.go and
// in every line of kics.md that states the pin. It returns the image it pinned.
//
// The lines of kics.md that say what KICS 2.2.1 did, such as how it counts comment lines, stay as
// they are: they were read from that release, and a bump that rewrote them would state a check
// nobody made on the new one.
func bumpKICS(ctx context.Context, root, was, version string, b kicsBump) (string, error) {
	wasImage := tools.KICSImage
	digest, err := b.digest(ctx, version)
	if err != nil {
		return "", fmt.Errorf("the digest of %s:v%s: %w", tools.KICSRegistry, version, err)
	}
	image := kicsImage(version, digest)
	if image == wasImage {
		return image, nil
	}
	count, err := b.queries(ctx, image)
	if err != nil {
		return "", fmt.Errorf("counting the queries in %s: %w", image, err)
	}
	wasDigest := wasImage[strings.LastIndex(wasImage, "@")+1:]
	short := func(d string) string { return d[:len("sha256:")+4] + "…" }

	// The count is anchored by its sentence and replaced whatever number it held, since the pinned
	// image's count is what was measured last and need not be checked again here. The number is
	// matched as digits in groups of three and nothing after it, so the sentence's own punctuation
	// stays where it was.
	counted := regexp.MustCompile(`the v` + regexp.QuoteMeta(was) + ` image holds [0-9]{1,3}(,[0-9]{3})*\b`)
	edits := []fileEdit{
		{path: "internal/tools/tools.go", swaps: []swap{
			{fmt.Sprintf("KICSVersion = %q", was), fmt.Sprintf("KICSVersion = %q", version)},
			{fmt.Sprintf("KICSImage   = %q", wasImage), fmt.Sprintf("KICSImage   = %q", image)},
		}},
		{path: "internal/scanners/kics.md", swaps: []swap{
			{"**KICS** " + was + ",", "**KICS** " + version + ","},
			{"`" + wasImage + "`", "`" + image + "`"},
			{"at the v" + was + " tag", "at the v" + version + " tag"},
			// The command kics.md shows in full abbreviates the digest, so its anchor does too.
			{tools.KICSRegistry + ":v" + was + "@" + short(wasDigest) + " ",
				tools.KICSRegistry + ":v" + version + "@" + short(digest) + " "},
			{"published for v" + was + ",", "published for v" + version + ","},
			{"$ docker pull " + wasImage, "$ docker pull " + image},
		}, patterns: []patternSwap{
			{counted, "the v" + version + " image holds " + thousands(count)},
		}},
	}
	return image, applyEdits(root, edits)
}

// countKICSQueries pulls image and counts the queries it holds: one metadata.json for each, under
// the assets KICS reads its queries from. Run with the network cut, as a scan runs it.
func countKICSQueries(ctx context.Context, image string) (int, error) {
	// docker, and an image reference built from a version held to digits and dots and a digest held
	// to sha256:<hex>, by the registry reader or by bumpPin.
	pull := exec.CommandContext(ctx, "docker", "pull", "--quiet", image) // #nosec G204 G702 -- see above
	pull.Stderr = os.Stderr
	if err := pull.Run(); err != nil {
		return 0, fmt.Errorf("docker pull: %w", err)
	}
	// As above, and the script is a constant.
	count := exec.CommandContext(ctx, "docker", "run", "--rm", "--pull", "never", "--network", "none", // #nosec G204 G702 -- see above
		"--entrypoint", "sh", image, "-c",
		`find /app/bin/assets/queries -name metadata.json | wc -l`)
	var stderr bytes.Buffer
	count.Stderr = &stderr
	out, err := count.Output()
	if err != nil {
		return 0, fmt.Errorf("counting: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(out)))
	if err != nil || n == 0 {
		// None found is a layout that moved, not an image with no queries, and writing 0 into the
		// docs would state it as one.
		return 0, fmt.Errorf("found %q queries under /app/bin/assets/queries; KICS may keep them "+
			"elsewhere in this release", strings.TrimSpace(string(out)))
	}
	return n, nil
}

// thousands writes n with a comma between each group of three digits, as the docs write counts.
func thousands(n int) string {
	s := strconv.Itoa(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

// goImageExists reports whether Docker Hub serves the golang image tag contrib/docker/Dockerfile
// builds from, so a bump never names a Go the recipe cannot be built on. Replaced in tests.
var goImageExists = func(ctx context.Context, tag string) error {
	_, err := tools.ImageDigest(ctx, nil, "library/golang", tag)
	return err
}

// dockerGo is the golang image line in contrib/docker/Dockerfile, with its tag's suffix.
var dockerGo = regexp.MustCompile(`(?m)^FROM golang:([0-9.]+)(-[a-z]+)? `)

// bumpBuildGo moves the Go that builds Draugr, from was to version (both as 1.27.5), in every
// workflow that declares GO_VERSION, in the Docker recipe and in tools.BuildGo. internal/ciguard
// holds each copy to ci.yml's, so they move together or the gate fails.
func bumpBuildGo(ctx context.Context, root, was, version string) error {
	recipe, err := os.ReadFile(filepath.Join(root, "contrib/docker/Dockerfile")) // #nosec G304 -- a fixed path under the checkout root
	if err != nil {
		return err
	}
	m := dockerGo.FindSubmatch(recipe)
	if m == nil {
		return fmt.Errorf("contrib/docker/Dockerfile builds from no golang image this can move")
	}
	suffix := string(m[2])
	if err := goImageExists(ctx, version+suffix); err != nil {
		return fmt.Errorf("golang:%s%s, which contrib/docker/Dockerfile would build from: %w", version, suffix, err)
	}

	workflows, err := filepath.Glob(filepath.Join(root, ".github/workflows/*.yml"))
	if err != nil {
		return err
	}
	pin := `GO_VERSION: "` + was + `"`
	var edits []fileEdit
	for _, path := range workflows {
		body, err := os.ReadFile(path) // #nosec G304 -- a checked-in workflow
		if err != nil {
			return err
		}
		if !bytes.Contains(body, []byte("GO_VERSION:")) {
			continue
		}
		rel, _ := filepath.Rel(root, path)
		// A workflow declaring another Go is not one to move silently; the swap's anchor misses
		// and says which file.
		edits = append(edits, fileEdit{path: rel, swaps: []swap{{pin, `GO_VERSION: "` + version + `"`}}})
	}
	if len(edits) == 0 {
		return fmt.Errorf("no workflow declares GO_VERSION")
	}
	edits = append(edits,
		fileEdit{path: "contrib/docker/Dockerfile", swaps: []swap{
			{"FROM golang:" + was + suffix + " ", "FROM golang:" + version + suffix + " "},
		}},
		fileEdit{path: "internal/tools/buildgo.go", swaps: []swap{
			{fmt.Sprintf("BuildGo = %q", "go"+was), fmt.Sprintf("BuildGo = %q", "go"+version)},
		}},
	)
	return applyEdits(root, edits)
}

// swap is one exact replacement, whose old text has to occur exactly once.
type swap struct{ old, new string }

// patternSwap is one replacement anchored by a pattern, which has to match exactly once.
type patternSwap struct {
	re  *regexp.Regexp
	new string
}

// fileEdit is every replacement in one file under the checkout.
type fileEdit struct {
	path     string
	swaps    []swap
	patterns []patternSwap
}

// applyEdits makes every edit in memory first and writes only once all of them applied, so an
// anchor that is missing leaves every file as it was.
func applyEdits(root string, edits []fileEdit) error {
	next := map[string][]byte{}
	for _, e := range edits {
		path := filepath.Join(root, e.path)
		body, err := os.ReadFile(path) // #nosec G304 -- a fixed path under the checkout root
		if err != nil {
			return err
		}
		text := string(body)
		for _, s := range e.swaps {
			if n := strings.Count(text, s.old); n != 1 {
				return fmt.Errorf("%s: %q occurs %d times, want once; nothing was written", e.path, s.old, n)
			}
			text = strings.Replace(text, s.old, s.new, 1)
		}
		for _, p := range e.patterns {
			if n := len(p.re.FindAllStringIndex(text, -1)); n != 1 {
				return fmt.Errorf("%s: %s matches %d times, want once; nothing was written", e.path, p.re, n)
			}
			text = p.re.ReplaceAllLiteralString(text, p.new)
		}
		next[path] = []byte(text)
	}
	for path, body := range next {
		// #nosec G703 -- every path is root joined with a constant or a workflow found under it
		if err := os.WriteFile(path, body, 0o600); err != nil {
			return err
		}
	}
	return nil
}
