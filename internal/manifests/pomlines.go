package manifests

import (
	"bytes"
	"encoding/xml"
	"io"
	"strings"
)

// PomLines is the line each dependency of the pom is declared at, by groupId:artifactId, so a
// finding a scanner reports at the top of the file can point at the declaration instead.
//
// The line is the one the dependency's own <dependency> element starts on, which is where a reader
// looks for the version to change. Only dependencies of the project's own <dependencies> count: an
// entry under <dependencyManagement> sets a default and declares nothing, and an exclusion inside a
// dependency is not a dependency.
//
// A dependency whose coordinates name a property this pom does not define has no key here, the same
// way PomScopes leaves it unread.
func PomLines(data []byte) (map[string]int, error) {
	_, props, err := parsePom(data)
	if err != nil {
		return nil, err
	}
	dec := xml.NewDecoder(bytes.NewReader(data))
	lines := map[string]int{}
	var (
		depth     int
		inDeps    bool
		inManaged bool
		inDep     bool
		depDepth  int
		depStart  int64
		dep       pomDependency
		field     string
	)
	for {
		offset := dec.InputOffset()
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			depth++
			switch t.Name.Local {
			case "dependencyManagement":
				inManaged = true
			case "dependencies":
				if !inManaged {
					inDeps = true
				}
			case "dependency":
				if inDeps && !inManaged {
					inDep, depDepth, depStart, dep, field = true, depth, offset, pomDependency{}, ""
				}
			default:
				if inDep && depth == depDepth+1 {
					field = t.Name.Local
				}
			}
		case xml.EndElement:
			depth--
			switch t.Name.Local {
			case "dependencyManagement":
				inManaged = false
			case "dependencies":
				if !inManaged {
					inDeps = false
				}
			case "dependency":
				if inDep {
					inDep, field = false, ""
					if key, ok := pomKey(dep, props); ok {
						if _, seen := lines[key]; !seen {
							lines[key] = 1 + bytes.Count(data[:depStart], []byte("\n"))
						}
					}
				}
			default:
				if inDep && depth == depDepth {
					field = ""
				}
			}
		case xml.CharData:
			if inDep && field != "" {
				value := strings.TrimSpace(string(t))
				switch field {
				case "groupId":
					dep.GroupID = value
				case "artifactId":
					dep.ArtifactID = value
				case "version":
					dep.Version = value
				case "scope":
					dep.Scope = value
				}
			}
		}
	}
	return lines, nil
}
