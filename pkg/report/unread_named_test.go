package report

import (
	"fmt"
	"strings"
	"testing"

	"github.com/draugr-dev/draugr/internal/ignorehint"
	"github.com/draugr-dev/draugr/pkg/engine"
)

// oversizeReason is Semgrep's reason for a file over its size limit, as a run with a descriptor
// gives it.
const oversizeReason = "over 1 MB, not scanned · split it if it is source" + ignorehint.Or

// oversizeRun is a run whose sast scan left n files of one reason unread, under one component.
func oversizeRun(n int) Data {
	var unread []engine.UnreadInput
	for i := range n {
		unread = append(unread, engine.UnreadInput{Repository: "api", Path: fmt.Sprintf("fuzz/corpus/seed-%02d.bin", i),
			Reason: oversizeReason})
	}
	return Data{Run: engine.Result{Inputs: []engine.InputCoverage{{Component: "api", Control: "sast",
		Scanners: []string{"semgrep"}, Unread: unread}}}}
}

// caveatsBlock is the console's CAVEATS block, its heading line to the blank line that ends it.
func caveatsBlock(t *testing.T, out string) string {
	t.Helper()
	i := strings.Index(out, "CAVEATS  ")
	if i < 0 {
		t.Fatalf("no CAVEATS block:\n%s", out)
	}
	block, _, _ := strings.Cut(out[i:], "\n\n")
	return block
}

// A row standing for several files of one reason names them under it, so a reader deciding between
// the reason's fixes knows which files they are without a second run. Its reason speaks of every
// file, and nothing offers --top 0, which would name no file the block has not.
func TestAFoldedRowNamesItsFiles(t *testing.T) {
	t.Setenv("COLUMNS", "")
	block := caveatsBlock(t, renderWith(t, consoleReporter{}, oversizeRun(2)))
	want := `CAVEATS  do not fail the run · config.gate.failOnCaveats lists the kinds that do
  unread-files · sast · api
    2 files  over 1 MB, not scanned · split them if they are source, or add to ignore
             fuzz/corpus/seed-00.bin
             fuzz/corpus/seed-01.bin`
	if block != want {
		t.Errorf("caveats:\n%s\nwant\n%s", block, want)
	}
}

// Past the cap, the row names the first files and counts the rest, and --top 0 is offered for
// those. With --top 0 every file has its own row and its reason as the scanner wrote it.
func TestAFoldedRowPastTheCapCountsTheRestAndOffersTopZero(t *testing.T) {
	t.Setenv("COLUMNS", "")
	out := renderWith(t, consoleReporter{}, oversizeRun(namesShown+2))
	block := caveatsBlock(t, out)
	for _, want := range []string{
		"    5 files  over 1 MB, not scanned · split them if they are source, or add to ignore\n",
		"             fuzz/corpus/seed-02.bin\n             … and 2 more\n  --top 0 lists every file",
	} {
		if !strings.Contains(block, want) {
			t.Errorf("no %q in:\n%s", want, block)
		}
	}
	if strings.Contains(block, "seed-03") {
		t.Errorf("a file past the cap is named:\n%s", block)
	}
	d := oversizeRun(namesShown + 2)
	d.TopN = -1
	all := caveatsBlock(t, renderWith(t, consoleReporter{}, d))
	if n := strings.Count(all, "split it if it is source"); n != namesShown+2 || strings.Contains(all, "--top 0") {
		t.Errorf("--top 0 gives %d rows of their own reason:\n%s", n, all)
	}
}

// On a terminal too narrow for the table, the reason is said once and the folded row's files are
// listed under it in place of the count, each whole.
func TestAFoldedRowOnANarrowTerminalListsItsFilesUnderTheReason(t *testing.T) {
	t.Setenv("COLUMNS", "60")
	block := caveatsBlock(t, renderWith(t, consoleReporter{}, oversizeRun(namesShown+1)))
	want := "    over 1 MB, not scanned · split them if they are source,\n    or add to ignore\n" +
		"      fuzz/corpus/seed-00.bin\n      fuzz/corpus/seed-01.bin\n      fuzz/corpus/seed-02.bin\n" +
		"      … and 1 more\n  --top 0 lists every file"
	if !strings.HasSuffix(block, want) {
		t.Errorf("caveats at 60 columns:\n%s\nwant it to end\n%s", block, want)
	}
	if strings.Contains(block, "4 files") {
		t.Errorf("the count is drawn beside the names:\n%s", block)
	}
}

// Every unread reason a scanner gives that speaks of its one file reads for several once said over
// them, and words that only contain "it" are left alone.
func TestAReasonForSeveralFilesSpeaksOfThemAll(t *testing.T) {
	for in, want := range map[string]string{
		oversizeReason: "over 1 MB, not scanned · split them if they are source, or add to ignore",
		"archive extension, not read" + ignorehint.Accept: "archive extension, not read · add to ignore to accept them unread",
		"its packages not read, edit it":                  "their packages not read, edit them",
		"1 rule timed out, not checked: \"git-commit\"":   "1 rule timed out, not checked: \"git-commit\"",
	} {
		if got := forSeveral(in); got != want {
			t.Errorf("forSeveral(%q) = %q, want %q", in, got, want)
		}
	}
}
