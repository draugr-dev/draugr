package engine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/draugr-dev/draugr/pkg/plugin"
	"github.com/draugr-dev/draugr/pkg/saga"
	"github.com/draugr-dev/draugr/pkg/sarif"
)

// imagesAtOnce is how many images have their programs read at a time. Each one is mostly a
// download, and more at once competes for the same connection.
const imagesAtOnce = 4

// ImagePrograms decides whether the built programs in an image contain the code its findings are
// about.
//
// An interface rather than the implementation, so pkg/engine holds no opinion about registries or
// tools, as DependencyHealthResolver keeps it from one about services.
type ImagePrograms interface {
	// Analyzer is the name config.reachability.analyzers turns it on by.
	Analyzer() string
	// Version identifies the tool and the data behind a verdict, for the cache. Empty means its
	// verdicts cannot be reused.
	Version(ctx context.Context) string
	// Verdicts returns a verdict for each finding, nil where there is none, and why some programs
	// were not read, or "" where every one was. The findings are all in image.
	Verdicts(ctx context.Context, image sarif.ImageContents, findings []sarif.Result) ([]*sarif.Reachability, string)
}

// WithImagePrograms supplies the analyzer that reads the programs in images. It runs only where the
// descriptor names it among config.reachability.analyzers.
func WithImagePrograms(a ImagePrograms) Option {
	return func(e *Engine) { e.imagePrograms = a }
}

// findingAt is where a finding is held, so a verdict can be put on it.
type findingAt struct {
	control string
	index   int
}

// imageWork is one image, and the findings that are about a Go package in it.
type imageWork struct {
	// contents are the programs every scanner of the image named. Each names some the other leaves out,
	// and a finding is settled only by reading all that hold its package.
	contents sarif.ImageContents
	// scanners are the ones that named programs. A finding from any other may be about a program
	// nobody listed.
	scanners map[string]bool
	at       []findingAt
	findings []sarif.Result
	verdicts []*sarif.Reachability
	unread   string
}

// applyImagePrograms puts a verdict on each finding about a Go package an image holds, and ranks
// again the ones it moved. It returns whether it ran, and the images with a program it could not read.
//
// After applyReachability, which takes a finding carrying a verdict for the analyzer's own copy of
// it and folds the two. These verdicts are put on the scanners' findings and there is no such copy.
//
// Keyed on the image rather than the component, because the programs in an image are the same
// whichever component declares it: two components sharing one cost one reading.
func (e *Engine) applyImagePrograms(ctx context.Context, controls map[string]plugin.ControlResult, model saga.Model) (bool, []sarif.Input) {
	if e.imagePrograms == nil || model.Config.Reachability == nil ||
		!slices.Contains(model.Config.Reachability.Analyzers, e.imagePrograms.Analyzer()) {
		return false, nil
	}
	images := map[string]*imageWork{}
	for _, name := range slices.Sorted(maps.Keys(controls)) {
		for _, c := range controls[name].Report.Images {
			if len(c.Binaries) == 0 {
				continue
			}
			w := images[c.Image]
			if w == nil {
				w = &imageWork{contents: sarif.ImageContents{Image: c.Image}, scanners: map[string]bool{}}
				images[c.Image] = w
			}
			w.scanners[c.Scanner] = true
			w.contents.Binaries = addPrograms(w.contents.Binaries, c.Binaries)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(controls)) {
		for i, res := range controls[name].Report.Results {
			w := images[res.Image]
			if w == nil || !w.scanners[res.Scanner] || res.Reachability != nil || res.Package == nil || purlType(res.Package.PURL) != golangPURLType {
				continue
			}
			w.at = append(w.at, findingAt{name, i})
			w.findings = append(w.findings, res)
		}
	}
	maps.DeleteFunc(images, func(_ string, w *imageWork) bool { return len(w.at) == 0 })
	if len(images) == 0 {
		return false, nil
	}

	version := e.imagePrograms.Version(ctx)
	var wg sync.WaitGroup
	turn := make(chan struct{}, imagesAtOnce)
	for _, w := range images {
		wg.Go(func() {
			turn <- struct{}{}
			defer func() { <-turn }()
			w.verdicts, w.unread = e.programVerdicts(ctx, version, w)
		})
	}
	wg.Wait()

	var unread []sarif.Input
	ranked := map[string]bool{} // the controls with a finding given a verdict
	for _, image := range slices.Sorted(maps.Keys(images)) {
		w := images[image]
		components := map[string]bool{}
		for i, at := range w.at {
			res := &controls[at.control].Report.Results[at.index]
			components[res.Component] = true
			if w.verdicts[i] == nil {
				continue
			}
			// Each finding its own, because RankedAs is a fact about that finding's severity.
			verdict := *w.verdicts[i]
			res.Reachability = &verdict
			ranked[at.control] = true
			e.reband(res, at.control, model)
		}
		if w.unread == "" {
			continue
		}
		for _, c := range slices.Sorted(maps.Keys(components)) {
			unread = append(unread, sarif.Input{Scanner: e.imagePrograms.Analyzer(), Component: c, Path: image,
				Unread: "Go programs not checked: " + w.unread, Analysis: true})
		}
	}
	// No job ran the analyzer here, so nothing else says which version of it and of its data these
	// verdicts came from.
	for name := range ranked {
		cr := controls[name]
		cr.Report.Provenance = slices.Clone(cr.Report.Provenance)
		recordProvenance(&cr.Report, e.imagePrograms.Analyzer(), version)
		controls[name] = cr
	}
	return true, unread
}

// addPrograms adds to programs those of more, joining what two scanners say of one program.
func addPrograms(programs, more []sarif.Binary) []sarif.Binary {
	for _, b := range more {
		i := slices.IndexFunc(programs, func(p sarif.Binary) bool { return p.Path == b.Path && p.Layer == b.Layer })
		if i < 0 {
			b.Packages = slices.Clone(b.Packages)
			programs = append(programs, b)
			continue
		}
		if programs[i].Root == "" {
			programs[i].Root = b.Root
		}
		for _, p := range b.Packages {
			if !slices.Contains(programs[i].Packages, p) {
				programs[i].Packages = append(programs[i].Packages, p)
			}
		}
	}
	return programs
}

// programVerdicts are the verdicts on one image's findings, from the cache where an earlier run read
// the same programs for the same findings with the same data. Only a complete reading is kept.
func (e *Engine) programVerdicts(ctx context.Context, version string, w *imageWork) ([]*sarif.Reachability, string) {
	key := programsKey(e.build, version, w)
	if e.cache != nil && key != "" {
		if rep, _, ok := cacheGet(e.cache, key); ok && len(rep.Results) == len(w.findings) {
			out := make([]*sarif.Reachability, len(rep.Results))
			for i := range rep.Results {
				out[i] = rep.Results[i].Reachability
			}
			return out, ""
		}
	}
	start := time.Now()
	verdicts, unread := e.imagePrograms.Verdicts(ctx, w.contents, w.findings)
	slog.DebugContext(ctx, "image programs read", "image", w.contents.Image, "findings", len(w.findings),
		"unread", unread, "took", time.Since(start).Round(time.Millisecond))
	if e.cache != nil && key != "" && unread == "" {
		rep := sarif.Report{}
		for i, v := range verdicts {
			rep.Results = append(rep.Results, sarif.Result{RuleID: w.findings[i].RuleID, Reachability: v})
		}
		if err := e.cache.Put(key, rep); err != nil {
			slog.WarnContext(ctx, "cache write failed; the next run reads this image's programs again",
				"image", w.contents.Image, "error", err.Error())
		}
	}
	return verdicts, unread
}

// programsKey identifies a reading by what it depends on: this Draugr, the tool and its data, the programs with
// the digest of the layer each is in, and the findings asked about. Not by the image's name, whose
// tag can move. "" where one of those is not known, and then nothing is kept.
func programsKey(build, version string, w *imageWork) string {
	if version == "" {
		return ""
	}
	type asked struct {
		Rule    string
		Aliases []string
		PURL    string
		Version string
	}
	in := struct {
		Build, Version string
		Binaries       []sarif.Binary
		Asked          []asked
	}{Build: build, Version: version, Binaries: w.contents.Binaries}
	for _, b := range w.contents.Binaries {
		if b.Layer == "" {
			return ""
		}
	}
	for _, f := range w.findings {
		in.Asked = append(in.Asked, asked{f.RuleID, f.AliasVulnerabilityIDs(), f.Package.PURL, f.Package.Version})
	}
	raw, err := json.Marshal(in)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return "image-programs-" + hex.EncodeToString(sum[:])
}
