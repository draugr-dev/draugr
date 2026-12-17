package scanners

import (
	"os"
	"path"
	"path/filepath"

	"github.com/draugr-dev/draugr/internal/manifests"
	"github.com/draugr-dev/draugr/internal/versionorder"
	"github.com/draugr-dev/draugr/pkg/sarif"
)

// locatePomLines points a finding a scanner reported at the top of a pom.xml at the line where the
// pom declares that dependency.
//
// Syft, and so Grype, names a pom as the location of a package and reports the whole file rather
// than a line in it, so every finding about a pom comes back at line 1. Trivy reads the pom itself
// and cites the declaration. On a pom with dozens of dependencies the reader of a Grype finding has
// to search the file for the version it names, and a provided or system dependency, which only
// Grype reports, always shows up that way.
//
// Only a finding with no line, or the first line, is moved: a scanner that already cited a line in
// the file said something about that line, and this must not overwrite it. A dependency the pom does
// not declare in its own <dependencies> loses the line rather than keeping line 1, which names the
// top of the file and not the dependency. A pom that cannot be read or parsed, a path outside the
// checkout, and a location that is not a pom are left exactly as the scanner reported them.
//
// Before stampLineHashes, so the line hash a fingerprint carries is the hash of the line the finding
// now names.
func locatePomLines(results []sarif.Result, dir string) {
	lines := map[string]map[string]int{}
	for i := range results {
		res := &results[i]
		if res.Package == nil || path.Base(res.Location.URI) != "pom.xml" || res.Location.StartLine > 1 {
			continue
		}
		coord, ok := versionorder.MavenCoordinate(res.Package.PURL)
		if !ok {
			continue
		}
		at, read := lines[res.Location.URI]
		if !read {
			at = readPomLines(dir, res.Location.URI)
			lines[res.Location.URI] = at
		}
		switch line, found := at[coord]; {
		case found:
			res.Location.StartLine = line
		case at != nil:
			// The pom parses and does not declare this dependency: it comes from a parent POM or
			// a BOM. Line 1 is the top of the file, not the dependency, so the finding keeps the
			// file and loses the line, as a package-level finding does (gh2702).
			res.Location.StartLine = 0
		}
	}
}

// readPomLines reads the declared line of each dependency of the pom at a repository-relative path
// in the checkout, or none where the path leaves the checkout or the file cannot be read or parsed.
func readPomLines(dir, rel string) map[string]int {
	if !filepath.IsLocal(filepath.FromSlash(rel)) {
		return nil
	}
	data, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(rel))) // #nosec G304 -- a local path inside the checkout
	if err != nil {
		return nil
	}
	lines, err := manifests.PomLines(data)
	if err != nil {
		return nil
	}
	return lines
}
