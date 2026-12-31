package scanners

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/draugr-dev/draugr/internal/english"
	"github.com/draugr-dev/draugr/internal/netpolicy"
	"github.com/draugr-dev/draugr/internal/registry"
	"github.com/draugr-dev/draugr/internal/toolexec"
	"github.com/draugr-dev/draugr/pkg/sarif"
)

// imageProgramTime is how long the programs of one image may take, downloads included. A slow
// registry then costs the scan a verdict and not an hour.
const imageProgramTime = 5 * time.Minute

// imageProgramLimits bound what is read of a layer. Published images carry layers of a few hundred
// megabytes and Go programs under a hundred, so these stop an archive built to fill the disk.
var imageProgramLimits = registry.Limits{Download: 1 << 30, Unpacked: 4 << 30, File: 512 << 20, Files: 1 << 30}

// What govulncheck may use for one program. It copies a program's function names out of a table whose
// offsets the program chooses, so a small file can ask for any amount. On a real program of 108 MB it
// used 138 MB, and it wrote 7 MB about one with a year of advisories.
const (
	programToolMemory = 1 << 30
	programToolOutput = 64 << 20
)

// programAt is a program by the layer that holds it, since two layers can hold different files at one
// path.
type programAt struct{ layer, path string }

// layerReader writes named files out of one of an image's layers (registry.Image.Extract).
type layerReader interface {
	Extract(ctx context.Context, diffID string, paths []string, dir string, limits registry.Limits) (map[string]string, error)
}

// ImagePrograms decides, for the Go findings of an image, whether the programs in the image contain
// the vulnerable function. It fetches only the layers that hold a program with a finding.
type ImagePrograms struct {
	open    func(ctx context.Context, image string) (layerReader, error)
	lists   func(file string) (bool, error)
	run     func(ctx context.Context, dir string, argv, env []string) ([]byte, error)
	version func(ctx context.Context) string
}

// NewImagePrograms reads images from their registries, with the credentials the image scanners use.
func NewImagePrograms() *ImagePrograms {
	return &ImagePrograms{
		open: func(ctx context.Context, image string) (layerReader, error) {
			return (&registry.Client{}).Open(ctx, image, registry.Platform{OS: "linux", Architecture: runtime.GOARCH})
		},
		lists:   listsGoFunctions,
		run:     execArgvInDirWithEnv,
		version: govulncheckCacheVersion,
	}
}

// Analyzer is the reachability analyzer a descriptor names to turn this on.
func (*ImagePrograms) Analyzer() string { return govulncheckScanner }

// Version is the version of govulncheck and its database, or "" where neither can be told.
func (a *ImagePrograms) Version(ctx context.Context) string { return a.version(ctx) }

// Verdicts gives a verdict for each finding, nil where there is nothing to say, and why some
// programs were not read, or "" where every one was.
//
// A program that was not read is said once for the image and gives its findings no verdict. A
// reason repeated on every finding of the image would tell a reader nothing about any of them.
func (a *ImagePrograms) Verdicts(ctx context.Context, image sarif.ImageContents, findings []sarif.Result) ([]*sarif.Reachability, string) {
	ctx, cancel := context.WithTimeout(ctx, imageProgramTime)
	defer cancel()

	linked := make([][]sarif.Binary, len(findings))
	wanted := map[string][]string{} // layer to the paths of its programs
	for i, f := range findings {
		linked[i] = programsWith(image.Binaries, f.Package)
		for _, b := range linked[i] {
			if !slices.Contains(wanted[b.Layer], b.Path) {
				wanted[b.Layer] = append(wanted[b.Layer], b.Path)
			}
		}
	}
	out := make([]*sarif.Reachability, len(findings))
	if len(wanted) == 0 {
		return out, ""
	}
	read, err := a.read(ctx, image.Image, wanted)
	asOf := time.Now().UTC().Format(time.DateOnly)
	for i, f := range findings {
		out[i] = programVerdict(linked[i], read, f)
		if out[i] != nil {
			out[i].AsOf = asOf
		}
	}
	if err != nil {
		return out, firstLine(err.Error())
	}
	return out, ""
}

// read runs govulncheck over each wanted program and returns what it said, by the program's path. A
// layer or a program that could not be read is left out, and is in the error.
func (a *ImagePrograms) read(ctx context.Context, image string, wanted map[string][]string) (map[programAt]goProgram, error) {
	if netpolicy.Offline() {
		return nil, errors.New("not read, because " + netpolicy.Because())
	}
	db := resolveGovulnDB()
	if db.err != nil {
		return nil, db.err
	}
	img, err := a.open(ctx, image)
	if err != nil {
		return nil, err
	}
	out := map[programAt]goProgram{}
	var errs []error
	for layer, paths := range wanted {
		if err := a.readLayer(ctx, img, db.url, layer, paths, out); err != nil {
			errs = append(errs, err)
		}
	}
	// In one order, because the layers were read in the map's.
	slices.SortFunc(errs, func(x, y error) int { return strings.Compare(x.Error(), y.Error()) })
	return out, errors.Join(errs...)
}

func (a *ImagePrograms) readLayer(ctx context.Context, img layerReader, db, layer string, paths []string, out map[programAt]goProgram) error {
	if layer == "" {
		return fmt.Errorf("the image scan did not say which layer holds %s", sarif.ProgramList(paths))
	}
	// Removed after each layer, so the disk holds one layer's programs at a time.
	dir, err := os.MkdirTemp("", "draugr-programs-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	files, err := img.Extract(ctx, layer, paths, dir, imageProgramLimits)
	if err != nil {
		return err
	}
	var errs []error
	for _, path := range paths {
		file, ok := files[path]
		if !ok {
			errs = append(errs, fmt.Errorf("%s is not in the layer the image scan named", sarif.ProgramName(path)))
			continue
		}
		p, err := a.readProgram(ctx, db, path, dir, file)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", sarif.ProgramName(path), err))
			continue
		}
		out[programAt{layer, path}] = p
	}
	return errors.Join(errs...)
}

func (a *ImagePrograms) readProgram(ctx context.Context, db, path, dir, file string) (goProgram, error) {
	listed, err := a.lists(file)
	if err != nil {
		return goProgram{}, err
	}
	if !listed {
		return goProgram{Path: path, Unread: strippedProgram}, nil
	}
	argv := []string{"govulncheck", "-mode", "binary"}
	if db != "" {
		argv = append(argv, "-db", db)
	}
	own := toolexec.MemoryBound{Bytes: programToolMemory, Text: "1GiB"}
	ctx = toolexec.WithOutputBound(ctx, programToolOutput)
	if b := toolexec.MemoryBoundOf(ctx); b.Bytes == 0 || b.Bytes > own.Bytes {
		ctx = toolexec.WithMemoryBound(ctx, own)
	}
	msgs, err := a.run(ctx, dir, append(argv, "-format", "json", file), nil)
	switch {
	case errors.Is(err, toolexec.ErrOverMemoryBound) && toolexec.MemoryBoundOf(ctx) == own:
		return goProgram{}, fmt.Errorf("govulncheck was stopped at %s of memory", own.Text)
	case err != nil:
		return goProgram{}, fmt.Errorf("govulncheck %w", err)
	}
	return parseGovulncheckProgram(path, msgs)
}

// programVerdict is what the programs linked with a finding's package say about it, or nil where one
// of them was not read and none of the others settles it.
func programVerdict(linked []sarif.Binary, read map[programAt]goProgram, f sarif.Result) *sarif.Reachability {
	if len(linked) == 0 {
		return nil
	}
	flaws := programFlaws(f)
	var programs []goProgram
	verdict := &sarif.Reachability{Analyzer: govulncheckScanner, Method: sarif.MethodProgramSymbols}
	missing := false
	for _, b := range linked {
		p, ok := read[programAt{b.Layer, b.Path}]
		missing = missing || !ok
		if !ok {
			p = goProgram{Path: b.Path}
		}
		programs = append(programs, p)
		verdict.Programs = append(verdict.Programs, b.Path)
	}
	slices.Sort(verdict.Programs)
	switch joinProgramStates(programs, flaws) {
	case programAbsent:
		verdict.State = sarif.ReachabilityUnreachable
	case programPresent:
		verdict.State = sarif.ReachabilityUnknown
		verdict.Programs = nil
		for _, p := range programs {
			if joinProgramStates([]goProgram{p}, flaws) == programPresent {
				verdict.Programs = append(verdict.Programs, p.Path)
			}
		}
		slices.Sort(verdict.Programs)
		verdict.Reason = sarif.ProgramList(verdict.Programs) + english.Choose(len(verdict.Programs), " contains", " contain") + " the vulnerable function"
	default:
		if missing {
			return nil
		}
		verdict.State = sarif.ReachabilityUnknown
		verdict.Reason = undecidedProgram(programs, flaws)
	}
	return verdict
}

// undecidedProgram is why programs that were all read do not settle a flaw.
func undecidedProgram(programs []goProgram, flaws []programFlaw) string {
	var unlisted []string
	reason := ""
	answered := true
	for _, p := range programs {
		if p.Unread != "" {
			unlisted = append(unlisted, p.Path)
			reason = p.Unread
			continue
		}
		answered = answered && slices.ContainsFunc(flaws, func(f programFlaw) bool { return p.States[f] != "" })
	}
	switch {
	case len(unlisted) > 0:
		slices.Sort(unlisted)
		if len(unlisted) > 1 {
			return sarif.ProgramList(unlisted) + " are " + strings.ReplaceAll(reason, "its ", "their ")
		}
		return sarif.ProgramList(unlisted) + " is " + reason
	case !answered:
		return "govulncheck has no answer for this advisory"
	}
	return "the advisory names no function"
}

// programFlaws are a finding's flaw under each identifier its scanner gave.
func programFlaws(f sarif.Result) []programFlaw {
	module, version := goPackage(f.Package.PURL)
	if version == "" {
		version = f.Package.Version
	}
	ids := append([]string{f.RuleID, f.VulnerabilityID()}, f.AliasVulnerabilityIDs()...)
	var out []programFlaw
	for _, id := range ids {
		if flaw := newProgramFlaw(module, version, id); id != "" && !slices.Contains(out, flaw) {
			out = append(out, flaw)
		}
	}
	return out
}

// programsWith are the programs linked with pkg at its version.
func programsWith(binaries []sarif.Binary, pkg *sarif.Package) []sarif.Binary {
	if pkg == nil {
		return nil
	}
	module, version := goPackage(pkg.PURL)
	if version == "" {
		version = pkg.Version
	}
	if module == "" || version == "" {
		return nil
	}
	var out []sarif.Binary
	for _, b := range binaries {
		if slices.ContainsFunc(append(slices.Clip(b.Packages), b.Root), func(purl string) bool {
			m, v := goPackage(purl)
			return strings.EqualFold(m, module) && bareGoVersion(v) == bareGoVersion(version)
		}) {
			out = append(out, b)
		}
	}
	return out
}

// goPackage is the module and version a Go package URL names, or "" for one of another kind.
func goPackage(purl string) (module, version string) {
	rest, ok := strings.CutPrefix(purl, "pkg:golang/")
	if !ok {
		return "", ""
	}
	rest, _, _ = strings.Cut(rest, "#")
	rest, _, _ = strings.Cut(rest, "?")
	if i := strings.LastIndex(rest, "@"); i > 0 {
		rest, version = rest[:i], rest[i+1:]
	}
	if d, err := url.PathUnescape(rest); err == nil {
		rest = d
	}
	if d, err := url.PathUnescape(version); err == nil {
		version = d
	}
	return rest, version
}
