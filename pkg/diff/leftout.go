package diff

import (
	"github.com/draugr-dev/draugr/internal/english"
	"github.com/draugr-dev/draugr/pkg/sarif"
)

// LeftOutOf are the local repositories the head scan read at a commit while their checkouts held
// uncommitted files, which the scan therefore did not read. A repository scanned with --working-tree
// read them, and is not listed.
//
// Read from the provenance the head report records, the same fields the scan's uncommitted-files
// caveat comes from, so the diff says what the scan said.
func LeftOutOf(head sarif.Report) []sarif.RepositoryRef {
	var out []sarif.RepositoryRef
	for _, r := range sarif.RepositoriesIn([]sarif.Report{head}) {
		if !r.WorkingTree && r.Uncommitted > 0 {
			out = append(out, r)
		}
	}
	return out
}

// leftOutFiles is how many uncommitted files the head scan left out, across its repositories.
func (r Result) leftOutFiles() int {
	n := 0
	for _, repo := range r.LeftOut {
		n += repo.Uncommitted
	}
	return n
}

// LeftOutFails reports whether the files the head scan left out fail the diff: they do where the
// gate is stated and the head's config.gate.failOnCaveats lists uncommitted-files.
func (r Result) LeftOutFails() bool {
	return r.Gate.Stated() && r.Gate.FailOnUncommitted && len(r.LeftOut) > 0
}

// WithoutLeftOut is the result with no repository left out, for the rest of the verdict on its own.
func (r Result) WithoutLeftOut() Result {
	r.LeftOut = nil
	return r
}

// leftOutCount is the headline's part for the files the head scan left out, empty where it left none.
func (r Result) leftOutCount() string {
	n := r.leftOutFiles()
	if n == 0 {
		return ""
	}
	return english.Count(n, "uncommitted file") + " not compared"
}

// rescan is what to run so the uncommitted files are compared.
const rescan = "run draugr scan --working-tree, then draugr diff again"

// LeftOutNotes are a sentence for each repository whose uncommitted files the head scan left out,
// naming the commit it read, then what to run so they are compared. Empty where it left none out.
func (r Result) LeftOutNotes() []string {
	if len(r.LeftOut) == 0 {
		return nil
	}
	out := make([]string, 0, len(r.LeftOut)+1)
	for _, repo := range r.LeftOut {
		read := "its commit"
		if s := repo.Short(); s != "" {
			read = "commit " + s
		}
		out = append(out, "Uncommitted changes were not compared: the head scan read "+read+" of "+repo.URL+
			" and left out "+english.Count(repo.Uncommitted, "uncommitted file"))
	}
	return append(out, "To compare them, "+rescan)
}

// LeftOutSentence is why the files the head scan left out failed the diff, for the exit message.
func (r Result) LeftOutSentence() string {
	return "the head scan left out " + english.Count(r.leftOutFiles(), "uncommitted file") +
		" (config.gate.failOnCaveats lists uncommitted-files); " + rescan
}
