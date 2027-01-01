package report

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/draugr-dev/draugr/pkg/saga"
	"github.com/draugr-dev/draugr/pkg/sbom"
)

// gitlabSBOMSpecVersion is the CycloneDX version this document declares.
//
// GitLab reads 1.4, 1.5 and 1.6 and rejects anything else outright, a 1.7 document is not partially
// understood, it is "could not be parsed", and the surfaces built on it stay empty while the scan
// that produced it reports success.
const gitlabSBOMSpecVersion = "1.6"

// gitlabInputFileProperty is the manifest a package was declared in, as GitLab names it.
const gitlabInputFileProperty = "gitlab:dependency_scanning:input_file:path"

// gitlabSchemaVersionProperty tells GitLab how to read the properties below it, and is required.
//
// Not optional metadata: without it GitLab ignores every `gitlab:` property in the document, and
// does so quietly. The packages still appear, their names, versions and licenses are plain
// CycloneDX, and the package manager can be inferred from a purl, so the report looks almost right.
// What goes missing is everything only these properties carry: the manifest each package was
// declared in, and with it GitLab's own dependency scanning.
const (
	gitlabSchemaVersionProperty = "gitlab:meta:schema_version"
	gitlabSchemaVersionValue    = "1"
)

// ErrNothingToWrite marks a report with nothing to put in it, where an empty file would read as a
// clean result. The run is unaffected: a caller writing several reports names the one it left out and
// writes the rest.
var ErrNothingToWrite = errors.New("nothing to write")

// nothingToWrite is why a report has nothing in it. It matches ErrNothingToWrite.
type nothingToWrite string

func (n nothingToWrite) Error() string        { return string(n) }
func (n nothingToWrite) Is(target error) bool { return target == ErrNothingToWrite }

// NothingToWrite is why a format has nothing to write for this run, and nil where it has something.
func NothingToWrite(format string, d Data) error {
	if format != (gitlabSBOMReporter{}).Format() {
		return nil
	}
	if err := (gitlabSBOMReporter{}).Render(io.Discard, d); errors.Is(err, ErrNothingToWrite) {
		return err
	}
	return nil
}

// gitlabSBOMReporter renders the SBOM in the dialect GitLab reads.
//
// A separate document rather than a change to the SBOM Draugr already writes. That one is correct
// CycloneDX which other consumers read; pinning its spec version to whatever GitLab currently
// supports, and filling its components with one vendor's property namespace, would make every other
// consumer pay for this one. So the canonical SBOM stays as it is and this is rendered beside it.
//
// Two facts GitLab needs are already present under different names, the manifest a package came
// from, which Syft records as `syft:location:N:path`, and the package manager, which is the type in
// every component's purl. Neither is inferred; both are translated.
type gitlabSBOMReporter struct{}

func (gitlabSBOMReporter) Format() string { return "gitlab-cyclonedx" }

func (gitlabSBOMReporter) Render(w io.Writer, d Data) error {
	if len(d.Run.SBOMs) == 0 && len(d.Run.SBOMFailures) > 0 {
		return nothingToWrite("gitlab-cyclonedx needs a CycloneDX JSON SBOM and this run could not produce one: " +
			d.Run.SBOMFailures[0].Reason)
	}
	doc, err := gitlabSBOMSource(d.Run.SBOMs)
	if err != nil {
		return err
	}
	doc["specVersion"] = gitlabSBOMSpecVersion

	comps, _ := doc["components"].([]any)
	kept := make([]any, 0, len(comps))
	for _, raw := range comps {
		c, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		purl, _ := c["purl"].(string)
		// Only packages. An SBOM also describes the tree it was taken from, the component, the checkout,
		// the manifest itself, and those carry no purl, no version and nothing GitLab's dependency list
		// can show. Passing them on produces rows that name a file as a dependency.
		if purl == "" {
			continue
		}
		gitlabStampComponent(c, purl)
		kept = append(kept, c)
	}
	if len(kept) == 0 {
		return nothingToWrite("gitlab-cyclonedx: the SBOM contains no packages, so there is nothing " +
			"for GitLab's dependency list to show")
	}
	doc["components"] = kept
	gitlabStampMetadata(doc, kept)

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(doc)
}

// gitlabStampMetadata names the manifest at document level when there is only one.
//
// GitLab's own analyzers emit one SBOM per manifest and put its path here; Draugr emits one
// covering everything it scanned. Where every package came from the same file the two shapes agree
// and the path is stated, which is what fills the dependency list's Location column. The
// per-component properties are what GitLab's dependency scanning matches on, and it reads this one.
//
// With several manifests there is no single answer, and inventing one would attribute a package to
// a file that does not declare it. The per-component paths still stand.
func gitlabStampMetadata(doc map[string]any, comps []any) {
	gitlabSetMetadataProperty(doc, gitlabSchemaVersionProperty, gitlabSchemaVersionValue)

	files := map[string]bool{}
	for _, raw := range comps {
		c, _ := raw.(map[string]any)
		props, _ := c["properties"].([]any)
		if f := gitlabPropertyValue(props, gitlabInputFileProperty); f != "" {
			files[f] = true
		}
	}
	if len(files) != 1 {
		return
	}
	var only string
	for f := range files {
		only = f
	}
	gitlabSetMetadataProperty(doc, gitlabInputFileProperty, only)
}

// gitlabSetMetadataProperty adds a document-level property, creating the metadata block if the SBOM
// has none.
func gitlabSetMetadataProperty(doc map[string]any, name, value string) {
	meta, ok := doc["metadata"].(map[string]any)
	if !ok {
		meta = map[string]any{}
		doc["metadata"] = meta
	}
	props, _ := meta["properties"].([]any)
	meta["properties"] = append(props, map[string]any{"name": name, "value": value})
}

// gitlabPropertyValue reads one property by name, or "" when it is absent.
func gitlabPropertyValue(props []any, name string) string {
	for _, raw := range props {
		p, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		if n, _ := p["name"].(string); n == name {
			v, _ := p["value"].(string)
			return v
		}
	}
	return ""
}

// gitlabSBOMSource picks the document to translate, preferring the assembled one.
//
// The project document covers every component in one file, which is what GitLab's dependency list
// is a view of. Per-target documents are the fallback for a run scoped to one of them.
func gitlabSBOMSource(docs []sbom.Document) (map[string]any, error) {
	var chosen *sbom.Document
	for i, doc := range docs {
		if doc.Format != saga.SBOMCycloneDXJSON {
			continue
		}
		if doc.Project {
			chosen = &docs[i]
			break
		}
		if chosen == nil {
			chosen = &docs[i]
		}
	}
	if chosen == nil {
		return nil, nothingToWrite("gitlab-cyclonedx needs a CycloneDX JSON SBOM and this run produced " +
			"none · enable `config.sbom` with `format: cyclonedx-json`")
	}
	var out map[string]any
	if err := json.Unmarshal(chosen.Bytes, &out); err != nil {
		return nil, fmt.Errorf("gitlab-cyclonedx: reading the SBOM: %w", err)
	}
	return out, nil
}

// gitlabStampComponent adds the two properties GitLab reads, keeping everything already there.
//
// Decoded into a map rather than a typed model on purpose: an SBOM carries fields Draugr has no
// opinion about, and round-tripping through a struct would quietly drop whatever it did not know.
func gitlabStampComponent(c map[string]any, purl string) {
	props, _ := c["properties"].([]any)
	add := func(name, value string) {
		if value == "" {
			return
		}
		props = append(props, map[string]any{"name": name, "value": value})
	}
	add("gitlab:dependency_scanning:package_manager:name", gitlabPackageManager(purl))
	add(gitlabInputFileProperty, gitlabInputFile(props))
	c["properties"] = props
}

// gitlabInputFile is the manifest a package was found in, repository-relative.
//
// Syft records absolute paths within the scanned tree ("/requirements.txt"); GitLab wants them
// relative to the repository root, and reads the first one, a package found in several manifests is
// still declared by one of them.
func gitlabInputFile(props []any) string {
	for _, raw := range props {
		p, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		name, _ := p["name"].(string)
		if !strings.HasPrefix(name, "syft:location:") || !strings.HasSuffix(name, ":path") {
			continue
		}
		if v, _ := p["value"].(string); v != "" {
			return strings.TrimPrefix(v, "/")
		}
	}
	return ""
}

// gitlabPackageManagers maps a purl type to the package manager GitLab names.
//
// Only where the two vocabularies genuinely differ. An unmapped type is passed through rather than
// dropped: purl types are already ecosystem names, so "cargo" is a true answer to "which package
// manager", and a blank column is worse than one naming the ecosystem.
var gitlabPackageManagers = map[string]string{
	"pypi":   "pip",
	"gem":    "bundler",
	"golang": "go",
}

// gitlabPackageManager reads the ecosystem out of a purl: pkg:pypi/flask@0.12.2 -> pip.
func gitlabPackageManager(purl string) string {
	rest, ok := strings.CutPrefix(purl, "pkg:")
	if !ok {
		return ""
	}
	typ, _, _ := strings.Cut(rest, "/")
	if typ == "" {
		return ""
	}
	if mapped, ok := gitlabPackageManagers[typ]; ok {
		return mapped
	}
	return typ
}
