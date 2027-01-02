package surveyors

import "strings"

// ComponentNames names a component for each repository path: the repository's own name, and where two
// share it, as many of the folders above as tell them apart. `acme/one/api` and `acme/two/api` become
// `one/api` and `two/api`.
//
// Two repositories under one name would be one component, with one exposure and one criticality for
// both, and where one is public and the other internal either answer is wrong for one of them.
func ComponentNames(paths []string) []string {
	segments := make([][]string, len(paths))
	names := make([]string, len(paths))
	for i, p := range paths {
		segments[i] = strings.Split(strings.Trim(p, "/"), "/")
		names[i] = segments[i][len(segments[i])-1]
	}
	for depth := 2; ; depth++ {
		holders := map[string]int{}
		for _, n := range names {
			holders[n]++
		}
		longer := false
		for i, s := range segments {
			if holders[names[i]] > 1 && len(s) >= depth {
				names[i] = strings.Join(s[len(s)-depth:], "/")
				longer = true
			}
		}
		if !longer {
			return names
		}
	}
}
