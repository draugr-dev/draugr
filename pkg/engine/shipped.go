package engine

import (
	"log/slog"
	"slices"
	"strings"

	"github.com/draugr-dev/draugr/pkg/plugin"
	"github.com/draugr-dev/draugr/pkg/saga"
	"github.com/draugr-dev/draugr/pkg/sarif"
)

// golangPURLType is the package URL type of a Go module.
const golangPURLType = "golang"

// moduleFile identifies one dependency file: whose component it is, which repository, and where
// in it.
type moduleFile struct{ component, repository, path string }

// applyShipped compares each Go dependency finding with the binaries the component's images ship
// that were built from the finding's go.mod, records what they install of its package, and ranks it
// again where that moved it.
//
// The comparison is recorded for every component that declares images, and lowers a finding only
// where the component declares `ships: images`, that its images are everything it ships. An image
// scan cannot see a program shipped another way, and a finding on a package only that program uses
// would otherwise be lowered although it ships.
//
// A go.mod is paired with a binary only where the go.mod's `module` line names the module the
// binary was built from, as the binary's own build information records it. The comparison is per
// binary rather than per image: an image commonly holds programs built from other projects, which
// install many of the same modules, and a go.mod in the same repository that only declares a
// library, such as a client package other programs import, is the root of no binary at all. Both
// would pair on an overlap of packages, and neither is built from the file.
//
// Nothing is paired where the reading is in doubt, so nothing is lowered on doubt:
//
//   - A binary whose build information names no module pairs with nothing.
//   - A go.mod no binary was built from carries no verdict: it may be a library, or a program built
//     into an image nobody declared.
//   - Where a paired binary does not install the version and an image the component declares was
//     not read, the verdict is unknown and names the image, since a binary that does could be in it.
//
// Dependency files of other ecosystems are left as they were. Their packages carry no record of
// which file an image was built from, so the comparison would rest on which packages the two share,
// which does not tell two lockfiles of one project apart.
func (e *Engine) applyShipped(controls map[string]plugin.ControlResult, model saga.Model) {
	images := map[string][]sarif.ImageContents{}
	modules := map[moduleFile]string{}
	for _, cr := range controls {
		for _, c := range cr.Report.Images {
			if c.Matched {
				continue
			}
			images[c.Component] = append(images[c.Component], c)
		}
		for _, p := range cr.Report.Inventory {
			if !p.Root || purlType(p.PURL) != golangPURLType {
				continue
			}
			name, _ := purlNameVersion(p.PURL)
			modules[moduleFile{p.Component, p.Repository, p.Path}] = strings.ToLower(name)
		}
	}
	slog.Debug("shipped: pairing go.mod findings with image binaries", "components with images read", len(images), "go modules", len(modules))
	if len(images) == 0 || len(modules) == 0 {
		return
	}
	for name, cr := range controls {
		moved := false
		for i := range cr.Report.Results {
			res := &cr.Report.Results[i]
			if res.Package == nil || purlType(res.Package.PURL) != golangPURLType {
				continue
			}
			module := modules[moduleFile{res.Component, res.Repository, res.Location.URI}]
			if module == "" {
				continue
			}
			comp := componentNamed(model, res.Component)
			if comp == nil {
				continue
			}
			shipped := shippedOf(*comp, images[res.Component], module, *res.Package)
			if shipped == nil {
				continue
			}
			res.Shipped = shipped
			e.reband(res, name, model)
			moved = true
		}
		if moved {
			controls[name] = cr
		}
	}
}

// componentNamed is the descriptor's component of that name, or nil.
func componentNamed(model saga.Model, name string) *saga.Component {
	for i := range model.Components {
		if model.Components[i].Name == name {
			return &model.Components[i]
		}
	}
	return nil
}

// shippedOf is what the binaries built from module install of pkg, across the contents read of the
// component's images, or nil where no binary was built from module.
func shippedOf(comp saga.Component, read []sarif.ImageContents, module string, pkg sarif.Package) *sarif.Shipped {
	name, version := purlNameVersion(pkg.PURL)
	if version == "" {
		version = pkg.Version
	}
	if version == "" {
		return nil // a finding with no version cannot be compared with one installed
	}
	name = strings.ToLower(name)
	out := &sarif.Shipped{State: sarif.ShippedAbsent, Complete: comp.Ships == saga.ShipsImages}
	readRefs := map[string]bool{}
	for _, c := range read {
		readRefs[c.Image] = true
		for _, bin := range c.Binaries {
			root, _ := purlNameVersion(bin.Root)
			if bin.Root == "" || strings.ToLower(root) != module {
				continue
			}
			installed := installedVersion(bin, name)
			out.Binaries = append(out.Binaries, sarif.ShippedBinary{Image: c.Image, Path: bin.Path, Version: installed})
			if installed != "" && sameGoVersion(installed, version) {
				out.State = sarif.ShippedInstalled
			}
		}
	}
	if len(out.Binaries) == 0 {
		return nil
	}
	slices.SortFunc(out.Binaries, func(a, b sarif.ShippedBinary) int {
		return strings.Compare(a.Image+"\x00"+a.Path, b.Image+"\x00"+b.Path)
	})
	if out.State == sarif.ShippedInstalled {
		return out
	}
	for _, img := range comp.Images {
		ref := plugin.ImageTarget{Ref: img.Image, Digest: img.Digest}.PinnedRef()
		if !readRefs[ref] {
			out.Unread = append(out.Unread, ref)
		}
	}
	if len(out.Unread) > 0 {
		out.State = sarif.ShippedUnknown
	}
	return out
}

// installedVersion is the version of the module name a binary was linked with, or empty where it
// was linked with none. Compared without case, because Trivy lowercases a Go module's path in the
// package URL and Grype keeps its case.
func installedVersion(bin sarif.Binary, name string) string {
	for _, p := range bin.Packages {
		n, v := purlNameVersion(p)
		if strings.EqualFold(n, name) {
			return v
		}
	}
	return ""
}

// sameGoVersion reports whether two Go module versions are one, with or without the leading v a
// scanner may drop.
func sameGoVersion(a, b string) bool {
	return strings.TrimPrefix(a, "v") == strings.TrimPrefix(b, "v")
}
