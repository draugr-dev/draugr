package sarif

// ImageContents is what an image scan read of the programs in one image: each Go binary, the module
// it was built from and the modules it installs.
//
// Kept apart from Inventory, which lists the packages of a repository's dependency files, because
// the two answer different questions. Inventory is what a repository declares, and what the
// dependency-health lookups ask about; this is what one image ships, and is read only to decide
// whether a dependency file's finding is about a package that ships.
type ImageContents struct {
	// Image is the image as the scan pulled it, its reference and digest where both are known.
	Image string `json:"image"`
	// Component is whose image it is, stamped after the scan as an Input's component is.
	Component string `json:"component,omitempty"`
	// Scanner is the scanner that read it.
	Scanner string `json:"scanner,omitempty"`
	// Binaries are the Go binaries the scanner found in the image. Empty for an image it read and
	// found none in.
	Binaries []Binary `json:"binaries,omitempty"`
	// Matched is set where Binaries are only the programs the scanner's findings are about, and not
	// every one in the image. That a module is in none of them then says nothing.
	Matched bool `json:"matched,omitempty"`
}

// Binary is one program found in an image.
type Binary struct {
	// Path is where the binary is in the image, `usr/local/bin/dockerd`.
	Path string `json:"path"`
	// Layer is the digest, before compression, of the image layer that holds the binary, and empty
	// where the scanner does not say.
	Layer string `json:"layer,omitempty"`
	// Root is the package URL of the module the binary was built from, as the binary's own build
	// information records it, and empty where the scanner read none.
	Root string `json:"root,omitempty"`
	// Packages are the package URLs of the modules the binary was linked with, each with its
	// version.
	Packages []string `json:"packages,omitempty"`
}

// ShippedState says whether the images built from a dependency file install the package a finding
// is about, at the version the file names.
type ShippedState string

const (
	// ShippedInstalled means at least one binary built from the dependency file installs the
	// finding's version, so the finding is about code that ships.
	ShippedInstalled ShippedState = "installed"
	// ShippedAbsent means every image the component declares was read, and no binary built from the
	// dependency file installs the finding's version: each installs another version, or none.
	ShippedAbsent ShippedState = "not-installed"
	// ShippedUnknown means a binary built from the dependency file was found and does not install
	// the version, and an image the component declares was not read, so a binary that does could be
	// in it. Unread names those images.
	ShippedUnknown ShippedState = "unknown"
)

// Shipped records what the images a component declares install of a dependency finding's package,
// read from the binaries built from the finding's dependency file.
//
// A sibling of Reachability, and it inherits its rules: it feeds the priority band and never rewrites
// the severity the scanner reported, it never excuses a finding, and it is not part of Fingerprint.
// Unlike Reachability it reads no code. It compares what a binary records about its own build with
// what the dependency file names.
type Shipped struct {
	// State is the verdict: installed, not-installed or unknown.
	State ShippedState `json:"state"`
	// Binaries are the binaries built from the dependency file, each with what it installs of the
	// package.
	Binaries []ShippedBinary `json:"binaries"`
	// Unread are the images the component declares that no scan read, where State is unknown.
	Unread []string `json:"unread,omitempty"`
	// Complete is set where the component declares, with `ships: images`, that its images are
	// everything it ships. A not-installed verdict lowers the band only then: a program the component
	// ships some other way, such as a release archive, is in no image, and may install the version.
	Complete bool `json:"complete,omitempty"`
	// RankedAs is the severity the priority band was computed from, set only when the verdict moved
	// it, as Reachability.RankedAs is.
	RankedAs Severity `json:"rankedAs,omitempty"`
}

// ShippedBinary is one binary built from a dependency file, and the version of a package it installs.
type ShippedBinary struct {
	// Image is the image the binary is in, and Path where in the image.
	Image string `json:"image"`
	Path  string `json:"path"`
	// Version is the version of the finding's package the binary installs, and empty where it
	// installs none.
	Version string `json:"version,omitempty"`
}

// RankAt is the severity a finding rated base is ranked at under this verdict: one step lower where no
// binary built from its dependency file installs its version and the component declares its images
// complete, and base otherwise. Safe on nil.
func (s *Shipped) RankAt(base Severity) Severity {
	if s == nil || s.State != ShippedAbsent || !s.Complete {
		return base
	}
	return base.Deescalate()
}

// addImages appends image contents that are not already present. One scanner's reading of one image
// for one component is one entry, so merging a report with itself does not double it.
func (r *Report) addImages(images []ImageContents) {
	type key struct{ image, component, scanner string }
	seen := make(map[key]bool, len(r.Images)+len(images))
	for _, c := range r.Images {
		seen[key{c.Image, c.Component, c.Scanner}] = true
	}
	for _, c := range images {
		k := key{c.Image, c.Component, c.Scanner}
		if seen[k] {
			continue
		}
		seen[k] = true
		r.Images = append(r.Images, c)
	}
}
