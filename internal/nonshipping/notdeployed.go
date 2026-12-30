package nonshipping

import (
	"path"
	"slices"
	"strings"
)

// devContainer is the directory a development container is declared in, by the Development
// Containers specification.
const devContainer = ".devcontainer"

// notDeployedWords are the words in a Dockerfile's or Compose file's name that say what it builds is
// run by CI, tests or evaluations, as a directory of tests says of what is in it.
var notDeployedWords = []string{"ci", "test", "tests", "e2e", "eval", "evals"}

// NameWords are the words of a file name, split at dots, dashes and underscores, in lower case.
func NameWords(name string) []string {
	return strings.FieldsFunc(strings.ToLower(name), func(r rune) bool {
		return r == '.' || r == '-' || r == '_'
	})
}

// NotDeployed says why the Dockerfile or Compose file at rel declares nothing deployed, or "" where
// it may: a file under .devcontainer declares a development container, and one named for CI, tests
// or evaluations builds what they run.
//
// Ask only about those two kinds of file. The words say what an image is for, and in the name of a
// source file they can say what the shipped code does.
func NotDeployed(rel string) string {
	if slices.Contains(strings.Split(path.Dir(rel), "/"), devContainer) {
		return "a development container is not deployed"
	}
	for _, word := range NameWords(path.Base(rel)) {
		if slices.Contains(notDeployedWords, word) {
			return "files named for CI, tests or evaluations are not deployed"
		}
	}
	return ""
}
