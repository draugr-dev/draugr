// Command pinbump moves one pinned scanner to a new version and records what that version hashes
// to.
//
//	go run ./internal/tools/cmd/pinbump trivy            # to whatever its upstream publishes now
//	go run ./internal/tools/cmd/pinbump trivy 0.74.0     # to a version you name
//	go run ./internal/tools/cmd/pinbump govulncheck 1.9.0 go1.27.4   # and the Go that builds it
//
// Two pins `tools install` does not fetch move the same way, each with every copy of it a reader
// reads as current:
//
//	go run ./internal/tools/cmd/pinbump kics [2.2.3 [sha256:…]]   # the KICS image, by the digest named or its tag's
//	go run ./internal/tools/cmd/pinbump go [1.27.6]               # the Go that builds Draugr
//
// Two more forms print what the bump workflow writes about a bump, and change nothing:
//
//	go run ./internal/tools/cmd/pinbump entry <tool> <from> <fromGo> <to> <toGo>     # its changelog line
//	go run ./internal/tools/cmd/pinbump heading <tool> <from> <fromGo> <to> <toGo>   # its proof's heading
//
// Only the manifest. Whether the new version still works is a different question, answered by
// installing it and scanning with it, which is what the workflow around this does and what a
// hash can never tell you.
//
// **Every hash is of the bytes.** Where an upstream also publishes a checksums file it is read and
// compared, because a checksums file is a claim and the bytes are the fact, and nothing is written
// unless every platform agreed.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/draugr-dev/draugr/internal/tools"
)

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintf(os.Stderr, "pinbump: %v\n", err)
		os.Exit(1)
	}
}

// run is the command, with its arguments after the program's name.
func run(args []string, out io.Writer) error {
	if text, ok := describe(args); ok {
		_, err := fmt.Fprintln(out, text)
		return err
	}
	if len(args) < 1 || len(args) > 3 {
		return errors.New("usage: pinbump <tool> [version [go]]")
	}
	// Both arguments reach a file path, a URL and a subprocess, so both are checked against what
	// they are allowed to be before anything uses them. A tool has to be one this build pins,
	// which is a closed set, and a version has to look like one. Cheaper than reasoning about
	// where each value ends up, and it turns a confusing failure deep in a rewrite into one
	// sentence here.
	tool := args[0]
	if tool == tools.KICSRow || tool == tools.GoRow {
		// The workflow passes a third argument for every tool, the Go a Go-built tool is built
		// with, which for these two is the KICS image's digest or nothing.
		if len(args) > 3 {
			return fmt.Errorf("usage: pinbump %s [version [digest]]", tool)
		}
		named, extra := "", ""
		if len(args) >= 2 {
			named = args[1]
		}
		if len(args) == 3 {
			extra = args[2]
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
		defer cancel()
		root, err := repoRoot()
		if err != nil {
			return err
		}
		said, err := bumpPin(ctx, root, tool, named, extra, upstreamLatest)
		if err != nil {
			return fmt.Errorf("%s: %w", tool, err)
		}
		_, err = fmt.Fprintln(out, said)
		return err
	}
	if !known(tool) {
		return fmt.Errorf("%q is not a tool this build pins; one of %s", tool, strings.Join(tools.Installable(), " "))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()

	version := ""
	if len(args) >= 2 {
		version = strings.TrimPrefix(args[1], "v")
		if !versionLike.MatchString(version) {
			return fmt.Errorf("%q is not a version; expected digits and dots, as 1.2.3", version)
		}
	} else {
		latest, err := latestOf(ctx, nil, tool)
		if err != nil {
			return fmt.Errorf("%s: %w", tool, err)
		}
		// Held to the same shape as one typed by hand. It arrived over the network from a service
		// naming its own tags, and a tag is a string somebody upstream chose.
		if !versionLike.MatchString(latest) {
			return fmt.Errorf("%s publishes %q as its newest version, which is not a shape this writes into a "+
				"manifest", tool, latest)
		}
		version = latest
	}

	was := tools.PinnedVersion(tool)
	if was == "" {
		return fmt.Errorf("%s: not a tool this build pins", tool)
	}
	// A Go-built tool has a second pin, the Go it is built with. A new Go minor release is a bump
	// whether or not the tool's own release has moved, because it decides which modules the tool can
	// load, and a bump that held it back would leave every module on a newer Go unanalyzed. Whatever
	// the reason for a bump, the Go moves with it. The test for whether there is a bump is the one
	// `tools outdated` applies, so the two agree.
	namedGo := ""
	if len(args) == 3 {
		namedGo = args[2]
	}
	goWas := ""
	if isGo(tool) {
		goWas = tools.GoToolchain(tool)
	}
	goNext, err := nextGo(ctx, isGo(tool), namedGo, latestGo)
	if err != nil {
		return fmt.Errorf("%s: %w", tool, err)
	}
	if !(tools.Drift{Pinned: was, Latest: version, PinnedGo: goWas, LatestGo: goNext}).Behind() {
		_, err := fmt.Fprintf(out, "%s is already at %s\n", tool, withGo(was, goWas))
		return err
	}

	root, err := repoRoot()
	if err != nil {
		return err
	}

	switch {
	case isBinary(tool):
		err = bumpBinary(ctx, root, tool, was, version)
	case isGo(tool):
		err = bumpGo(filepath.Join(root, "internal/tools/gotool.go"), was, version, goWas, goNext)
	case isPython(tool):
		err = bumpPython(root, tool, was, version)
	case isNode(tool):
		err = bumpNode(root, tool, was, version)
	default:
		err = fmt.Errorf("%s: nothing here knows how it is packaged", tool)
	}
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(out, "%s: %s to %s\n", tool, withGo(was, goWas), withGo(version, goNext))
	return err
}

// upstreamLatest is what each of the two pins outside the manifest is published at now, replaced in
// tests.
var upstreamLatest = func(ctx context.Context, pin string) (string, error) {
	if pin == tools.KICSRow {
		return tools.LatestKICS(ctx, nil)
	}
	g, err := latestGo(ctx, nil)
	return strings.TrimPrefix(g, "go"), err
}

// bumpPin moves the KICS image or the build Go to named, or to what its upstream publishes now, and
// says what it did. For KICS, digest names the image the proof ran; without it, the digest is the
// one the registry serves for the tag now. The Go takes none.
func bumpPin(ctx context.Context, root, pin, named, digest string,
	latest func(context.Context, string) (string, error)) (string, error) {
	was := tools.KICSVersion
	if pin == tools.GoRow {
		was = strings.TrimPrefix(tools.BuildGo, "go")
	}
	version := strings.TrimPrefix(strings.TrimPrefix(named, "go"), "v")
	if named == "" {
		v, err := latest(ctx, pin)
		if err != nil {
			return "", err
		}
		version = v
	}
	// Held to the shape of a version whether typed or read off the network, because it is written
	// into files and an image reference.
	if !versionLike.MatchString(version) {
		return "", fmt.Errorf("%q is not a version; expected digits and dots, as 1.2.3", version)
	}
	if pin == tools.GoRow {
		if digest != "" {
			return "", fmt.Errorf("the Go is a release, not an image, so %q cannot be its digest", digest)
		}
		if version == was {
			return fmt.Sprintf("go is already at %s", was), nil
		}
		if err := bumpBuildGo(ctx, root, was, version); err != nil {
			return "", err
		}
		return fmt.Sprintf("go: %s to %s", was, version), nil
	}
	b := liveKICS
	if digest != "" {
		// Named because a tag can be pushed again, and the proof ran one build: the image the pull
		// request pins is that build, whatever the tag names by the time it is opened.
		if !digestLike.MatchString(digest) {
			return "", fmt.Errorf("%q is not an image digest; expected sha256:<64 hex>", digest)
		}
		b.digest = func(context.Context, string) (string, error) { return digest, nil }
	}
	image, err := bumpKICS(ctx, root, was, version, b)
	if err != nil {
		return "", err
	}
	if image == tools.KICSImage {
		return fmt.Sprintf("kics is already at %s", image), nil
	}
	return fmt.Sprintf("kics: %s to %s", tools.KICSImage, image), nil
}

// nextGo is the Go a bump moves a tool to: the one named, which is the one a proof ran, and otherwise
// the newest stable patch. Empty for a tool Draugr does not build with Go, which cannot be given one. An empty
// name is no name, because the workflow passes each tool's Go whether it has one or not.
func nextGo(ctx context.Context, goBuilt bool, named string,
	latest func(context.Context, *http.Client) (string, error)) (string, error) {
	if !goBuilt {
		if named != "" {
			return "", fmt.Errorf("draugr does not build this tool with Go, so %q cannot be its Go", named)
		}
		return "", nil
	}
	if named != "" {
		if !goLike.MatchString(named) {
			return "", fmt.Errorf("%q is not a Go release; expected the shape go1.27.4", named)
		}
		return named, nil
	}
	newest, err := latest(ctx, nil)
	if err != nil {
		return "", fmt.Errorf("the newest Go: %w", err)
	}
	return newest, nil
}

// describe is the text of the `entry` and `heading` forms, and false for any other arguments.
func describe(args []string) (string, bool) {
	if len(args) != 6 {
		return "", false
	}
	tool, from, fromGo, to, toGo := args[1], args[2], args[3], args[4], args[5]
	switch args[0] {
	case "entry":
		return changelogEntry(tool, from, fromGo, to, toGo), true
	case "heading":
		return proofHeading(tool, from, fromGo, to, toGo), true
	}
	return "", false
}

// changelogEntry is a bump's line in the release notes. It names the Go only where the Go moved, so a
// bump of the Go alone does not read as a version that moved to itself.
func changelogEntry(tool, from, fromGo, to, toGo string) string {
	switch {
	case tool == tools.KICSRow && from == to:
		return fmt.Sprintf("- **The `kics` scanner runs KICS %s from the image its tag names now**, "+
			"which Checkmarx published again under the same tag.", to)
	case tool == tools.KICSRow:
		return fmt.Sprintf("- **The `kics` scanner runs KICS %s**, which was pinned at %s.", to, from)
	case tool == tools.GoRow:
		return fmt.Sprintf("- **Draugr is built with Go %s**, which was built with %s.", to, from)
	case fromGo == toGo:
		return fmt.Sprintf("- **`draugr tools install` fetches %s %s**, which was pinned at %s.", tool, to, from)
	case from == to:
		return fmt.Sprintf("- **`draugr tools install` builds %s %s with %s**, which was built with %s.", tool, to, toGo, fromGo)
	}
	return fmt.Sprintf("- **`draugr tools install` builds %s %s with %s**, which was pinned at %s and built with %s.",
		tool, to, toGo, from, fromGo)
}

// proofHeading is the heading over a bump's proof in the pull request, naming the Go where it moved.
func proofHeading(tool, from, fromGo, to, toGo string) string {
	if fromGo == toGo {
		return fmt.Sprintf("### `%s` %s → %s", tool, from, to)
	}
	return fmt.Sprintf("### `%s` %s → %s", tool, withGo(from, fromGo), withGo(to, toGo))
}

// withGo is a version and, for a Go-built tool, the Go it is built with.
func withGo(v, goRelease string) string {
	if goRelease == "" {
		return v
	}
	return v + " built with " + goRelease
}

// bumpGo moves a Go-built tool's two pins in gotool.go, each only where it moved: the tool's
// release and the Go it is built with.
func bumpGo(path, was, version, goWas, goNext string) error {
	if was != version {
		if err := bumpConst(path, "govulncheckVersion", was, version); err != nil {
			return err
		}
	}
	if goWas != goNext {
		return bumpConst(path, "govulncheckToolchain", goWas, goNext)
	}
	return nil
}

// versionLike is what a pinned version may look like. Every upstream here publishes dotted
// numbers, and anything else is either a mistake or an attempt to reach somewhere else.
var versionLike = regexp.MustCompile(`^[0-9]+(\.[0-9]+)*$`)

// digestLike is what a named image digest may look like.
var digestLike = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)

// goLike is what a named Go release may look like, as go.dev names one.
var goLike = regexp.MustCompile(`^go[0-9]+(\.[0-9]+)*$`)

// known reports whether this is a tool the manifest pins.
func known(name string) bool {
	for _, n := range tools.Installable() {
		if n == name {
			return true
		}
	}
	return false
}

func isBinary(name string) bool { _, ok := tools.Spec(name); return ok }
func isGo(name string) bool     { _, ok := tools.GoTool(name); return ok }
func isPython(name string) bool { _, ok := tools.PythonTool(name); return ok }
func isNode(name string) bool   { _, ok := tools.NodeTool(name); return ok }

// command and commandContext start the tools pinbump runs, replaced in tests. latestOf and latestGo
// ask the upstreams, as `tools outdated` does.
var (
	command        = exec.Command
	commandContext = exec.CommandContext
	latestOf       = tools.Latest
	latestGo       = tools.LatestGo
)

// repoRoot is the checkout this is running inside.
func repoRoot() (string, error) {
	out, err := command("git", "rev-parse", "--show-toplevel").Output()
	if err != nil {
		return "", fmt.Errorf("finding the repository root: %w", err)
	}
	return strings.TrimSpace(string(out)), nil
}

var (
	// blockStart finds where each tool's spec begins in the manifest.
	blockStart = regexp.MustCompile(`(?m)^\t"([a-z-]+)": \{\n\t\tBinary:\s+"`)
	// templateAt finds an asset's URL template, which is what every rewrite is anchored to.
	templateAt = regexp.MustCompile(`URLTemplate:(\s+)"([^"]+)"`)
	// digestAt finds a recorded hash.
	digestAt = regexp.MustCompile(`SHA256:(\s+)"([a-f0-9]{64})"`)
	// versionAt finds the pinned version. gofmt aligns the key under a longer one beside it, so the
	// spacing after the colon varies from block to block, and the rewrite keeps whatever it found.
	versionAt = regexp.MustCompile(`(?m)^(\t\tVersion:\s+)"([^"]+)"`)
)

// bumpBinary rewrites one tool's block in the manifest.
func bumpBinary(ctx context.Context, root, tool, was, version string) error {
	path := filepath.Join(root, "internal/tools/install.go")
	source, err := os.ReadFile(path) // #nosec G304 G703 -- a fixed path under the checkout root
	if err != nil {
		return err
	}
	text := string(source)
	start, end, err := blockOf(text, tool)
	if err != nil {
		return err
	}
	body := text[start:end]

	// Hash every platform before rewriting anything, so a release missing one asset leaves the
	// manifest on the version that is known to be whole.
	fresh := map[string]string{}
	claimed, err := publishedSums(ctx, body, version)
	if err != nil {
		return err
	}
	for _, m := range templateAt.FindAllStringSubmatch(body, -1) {
		url := strings.ReplaceAll(m[2], "{version}", version)
		sum, err := hashOf(ctx, url)
		if err != nil {
			return fmt.Errorf("%s\nthe asset names may have changed at %s; the manifest is "+
				"untouched: %w", url, version, err)
		}
		name := url[strings.LastIndex(url, "/")+1:]
		if want, ok := claimed[name]; ok && want != sum {
			return fmt.Errorf("%s: the checksums file says %s and the bytes hash to %s; the "+
				"manifest is untouched", name, want, sum)
		}
		fresh[url] = sum
		fmt.Printf("  %s %s\n", name, sum)
	}

	body = versionAt.ReplaceAllString(body, `${1}"`+version+`"`)
	// URLs are rebuilt from the template rather than string-replaced on the old version, which
	// would also rewrite a version that happens to appear inside a path.
	for _, m := range templateAt.FindAllStringSubmatch(body, -1) {
		body = strings.ReplaceAll(body,
			`"`+strings.ReplaceAll(m[2], "{version}", was)+`"`,
			`"`+strings.ReplaceAll(m[2], "{version}", version)+`"`)
	}
	body = rewriteDigests(body, version, fresh)

	// #nosec G703 -- path is filepath.Join(root, <constant>); the tool name selects a block
	// inside the file, never the file
	return os.WriteFile(path, []byte(text[:start]+body+text[end:]), 0o600)
}

// rewriteDigests puts each hash under the template it belongs to.
//
// Anchored to the template above it, never paired by position in a flat list. A signing block
// declares a checksums file and its bundle and carries no hash of its own, so a flat pairing walks
// out of step at the first one and writes the hash of a checksums file into a platform's binary,
// which pins a value the bytes never had.
func rewriteDigests(body, version string, fresh map[string]string) string {
	for {
		templates := templateAt.FindAllStringSubmatchIndex(body, -1)
		changed := false
		for i, t := range templates {
			stop := len(body)
			if i+1 < len(templates) {
				stop = templates[i+1][0]
			}
			d := digestAt.FindStringSubmatchIndex(body[t[1]:stop])
			if d == nil {
				continue // a signing URL, which has no hash of its own
			}
			url := strings.ReplaceAll(body[t[4]:t[5]], "{version}", version)
			want, ok := fresh[url]
			if !ok {
				continue
			}
			at, to := t[1]+d[0], t[1]+d[1]
			if body[t[1]+d[4]:t[1]+d[5]] == want {
				continue // already right
			}
			body = body[:at] + "SHA256:" + body[t[1]+d[2]:t[1]+d[3]] + `"` + want + `"` + body[to:]
			changed = true
			break // offsets moved; find them again
		}
		if !changed {
			return body
		}
	}
}

// blockOf is where a tool's spec starts and ends, so an edit cannot reach into its neighbor.
func blockOf(text, tool string) (int, int, error) {
	starts := blockStart.FindAllStringSubmatchIndex(text, -1)
	for i, s := range starts {
		if text[s[2]:s[3]] != tool {
			continue
		}
		end := len(text)
		if i+1 < len(starts) {
			end = starts[i+1][0]
		}
		return s[0], end, nil
	}
	return 0, 0, fmt.Errorf("%s: no spec for it in the manifest", tool)
}

// publishedSums is the upstream's own checksums file, keyed by asset filename. Empty where none is
// published, which is most of them.
func publishedSums(ctx context.Context, body, version string) (map[string]string, error) {
	m := regexp.MustCompile(`ChecksumsURLTemplate:\s+"([^"]+)"`).FindStringSubmatch(body)
	if m == nil {
		return nil, nil
	}
	url := strings.ReplaceAll(m[1], "{version}", version)
	text, err := fetch(ctx, url)
	if err != nil {
		return nil, fmt.Errorf("the checksums file for %s is not there: %w", version, err)
	}
	out := map[string]string{}
	for _, line := range strings.Split(string(text), "\n") {
		if fields := strings.Fields(line); len(fields) == 2 {
			out[strings.TrimPrefix(fields[1], "*")] = fields[0]
		}
	}
	return out, nil
}

func hashOf(ctx context.Context, url string) (string, error) {
	body, err := fetch(ctx, url)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:]), nil
}

// maxAsset caps a download. Scanner archives are tens of megabytes.
const maxAsset = 512 << 20

func fetch(ctx context.Context, url string) ([]byte, error) {
	// #nosec G704 -- every URL is a template already in the manifest with a validated version
	// substituted, so the host and path are Draugr's own and only the version varies
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "draugr-pinbump")
	resp, err := http.DefaultClient.Do(req) // #nosec G704 -- as above
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s answered %s", url, resp.Status)
	}
	return io.ReadAll(io.LimitReader(resp.Body, maxAsset))
}

// bumpConst moves a pinned version held as a Go constant.
func bumpConst(path, name, was, version string) error {
	source, err := os.ReadFile(path) // #nosec G304 G703 -- a fixed path under the checkout root
	if err != nil {
		return err
	}
	old := fmt.Sprintf("const %s = %q", name, was)
	if !strings.Contains(string(source), old) {
		return fmt.Errorf("%s: %s is not %q in %s", name, name, was, path)
	}
	next := strings.Replace(string(source), old, fmt.Sprintf("const %s = %q", name, version), 1)
	// #nosec G703 -- path is a constant chosen by the caller, not built from an argument
	return os.WriteFile(path, []byte(next), 0o600)
}

// bumpPython moves Semgrep and regenerates the hash-pinned requirements its install reads.
//
// The generator already exists and resolves on this machine, which is the documented limit of that
// pin. Regenerated rather than edited, because sixty-six hashes edited by hand are sixty-six
// nobody can check.
func bumpPython(root, tool, was, version string) error {
	if err := bumpConst(filepath.Join(root, "internal/tools/install.go"),
		"semgrepVersion", was, version); err != nil {
		return err
	}
	gen := filepath.Join(root, "internal/tools/pythonpins/generate.py")
	cmd := command("python3", gen, tool, version) // #nosec G204 G702 -- the generator is this checkout's, and both arguments are validated above
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("regenerating the %s pins: %w", tool, err)
	}
	// The table of what Semgrep's wheels carry, which an image holding Semgrep reads its source from.
	find := filepath.Join(root, "contrib/docker/find-semgrep-libraries.py")
	cmd = command("python3", find, version) // #nosec G204 G702 -- the script is this checkout's, and the version is validated above
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("finding the source of the libraries in %s %s: %w", tool, version, err)
	}
	return nil
}

// bumpNode moves retire.js and regenerates the lockfile its install reads.
//
// npm resolves against a manifest named `package.json` and nothing else, so the pair is copied
// into a scratch directory under their working names and copied back. Writing the lockfile in
// place would leave npm reporting "up to date" over a manifest it never read.
func bumpNode(root, tool, was, version string) error {
	if err := bumpConst(filepath.Join(root, "internal/tools/node.go"),
		"retireVersion", was, version); err != nil {
		return err
	}
	pins := filepath.Join(root, "internal/tools/nodepins")
	manifest := filepath.Join(pins, tool+".package.json")
	source, err := os.ReadFile(manifest) // #nosec G304 G703 -- a fixed path under the checkout root
	if err != nil {
		return err
	}
	next := strings.Replace(string(source), fmt.Sprintf("%q: %q", tool, was),
		fmt.Sprintf("%q: %q", tool, version), 1)
	if next == string(source) {
		return fmt.Errorf("%s: %s is not %q in %s", tool, tool, was, manifest)
	}

	dir, err := os.MkdirTemp("", "draugr-nodepins-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	// #nosec G703 -- dir came from os.MkdirTemp and the name is a constant
	if err := os.WriteFile(filepath.Join(dir, "package.json"), []byte(next), 0o600); err != nil {
		return err
	}
	cmd := command("npm", "install", "--package-lock-only", "--ignore-scripts")
	cmd.Dir, cmd.Stdout, cmd.Stderr = dir, os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("resolving %s@%s: %w", tool, version, err)
	}

	lock, err := os.ReadFile(filepath.Join(dir, "package-lock.json")) // #nosec G304 G703 -- a file this function just wrote
	if err != nil {
		return fmt.Errorf("npm wrote no lockfile: %w", err)
	}
	// #nosec G703 -- manifest is built from a tool name the manifest already pins
	if err := os.WriteFile(manifest, []byte(next), 0o600); err != nil {
		return err
	}
	// #nosec G703 -- tool is one of the names the manifest pins, checked before anything ran
	return os.WriteFile(filepath.Join(pins, tool+".package-lock.json"), lock, 0o600)
}
