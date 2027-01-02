package diff

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/draugr-dev/draugr/pkg/sarif"
)

func repositoryProvenance(url, revision string, fields ...sarif.Field) sarif.Provenance {
	return sarif.Provenance{Tool: "trivy-fs", Fields: append([]sarif.Field{
		{Key: "repository", Value: url}, {Key: "revision", Value: revision},
	}, fields...)}
}

// Each repository the head read at a commit while it held uncommitted files is left out, and only
// those: two repositories each name their own count, and one read from disk or clean is not listed.
func TestLeftOutListsEachRepositoryWithUncommittedFiles(t *testing.T) {
	head := sarif.Report{Provenance: []sarif.Provenance{
		repositoryProvenance("https://example.com/api", "aaaaaaaa11", sarif.Field{Key: "uncommitted", Value: "2"}),
		repositoryProvenance("https://example.com/web", "bbbbbbbb22", sarif.Field{Key: "uncommitted", Value: "1"}),
		repositoryProvenance("https://example.com/disk", "cccccccc33", sarif.Field{Key: "uncommitted", Value: "4"},
			sarif.Field{Key: "workingTree", Value: "true"}),
		repositoryProvenance("https://example.com/clean", "dddddddd44"),
		{Tool: "kubescape", Fields: []sarif.Field{{Key: "cluster", Value: "prod"}}},
	}}
	got := LeftOutOf(head)
	if len(got) != 2 || got[0].URL != "https://example.com/api" || got[1].URL != "https://example.com/web" {
		t.Fatalf("left out: %+v", got)
	}
	r := Result{LeftOut: got}
	if n := r.leftOutFiles(); n != 3 {
		t.Errorf("files left out: %d, want 3", n)
	}
	notes := r.LeftOutNotes()
	if len(notes) != 3 || !strings.Contains(notes[0], "commit aaaaaaaa of https://example.com/api and left out 2 uncommitted files") ||
		!strings.HasSuffix(notes[1], "commit bbbbbbbb of https://example.com/web and left out 1 uncommitted file") ||
		notes[2] != "To compare them, run draugr scan --working-tree, then draugr diff again" {
		t.Errorf("notes: %q", notes)
	}
}

// A repository whose revision git could not give still says it read a commit.
func TestALeftOutNoteWithNoRevisionSaysItsCommit(t *testing.T) {
	r := Result{LeftOut: []sarif.RepositoryRef{{URL: "https://example.com/api", Uncommitted: 1}}}
	if notes := r.LeftOutNotes(); len(notes) != 2 || !strings.Contains(notes[0], "read its commit of https://example.com/api") {
		t.Errorf("notes: %q", notes)
	}
}

// The comment leads with the files left out, names the repository, and closes without vouching for
// the change; the JSON lists the repositories.
func TestTheCommentAndJSONSayWhatTheHeadLeftOut(t *testing.T) {
	r := Result{
		Unchanged: []sarif.Result{{RuleID: "CVE-1"}},
		Gate:      Gate{FailOnPriority: "P1"},
		LeftOut:   []sarif.RepositoryRef{{URL: "https://example.com/api", Revision: "aaaaaaaa11", Uncommitted: 1}},
	}
	for _, view := range []View{ViewFindings, ViewActions} {
		var b strings.Builder
		if err := Render(&b, "markdown", r, Options{View: view}); err != nil {
			t.Fatal(err)
		}
		got := b.String()
		if !strings.Contains(got, "✅ **pass** · ⚠️ 1 uncommitted file not compared · 1 unchanged") {
			t.Errorf("%s: the verdict line should lead with what was left out:\n%s", view, got)
		}
		if !strings.Contains(got, "_Uncommitted changes were not compared: the head scan read commit aaaaaaaa of https://example.com/api and left out 1 uncommitted file._") ||
			!strings.Contains(got, "_To compare them, run draugr scan --working-tree, then draugr diff again._") {
			t.Errorf("%s: no note naming the repository:\n%s", view, got)
		}
		if strings.Contains(got, "Every finding was already there") {
			t.Errorf("%s: vouches for a change nobody scanned:\n%s", view, got)
		}
	}

	var b strings.Builder
	if err := Render(&b, "json", r, Options{}); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		LeftOut []sarif.RepositoryRef `json:"leftOut"`
	}
	if err := json.Unmarshal([]byte(b.String()), &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.LeftOut) != 1 || doc.LeftOut[0].Uncommitted != 1 || doc.LeftOut[0].URL != "https://example.com/api" {
		t.Errorf("json leftOut: %+v", doc.LeftOut)
	}
}

// The files left out fail the verdict only where the gate is stated and asks for it.
func TestLeftOutFilesFailOnlyWhereTheGateAsks(t *testing.T) {
	left := []sarif.RepositoryRef{{URL: "u", Uncommitted: 1}}
	cases := []struct {
		name string
		r    Result
		want bool
	}{
		{"asked", Result{LeftOut: left, Gate: Gate{FailOnPriority: "P1", FailOnUncommitted: true}}, true},
		{"not asked", Result{LeftOut: left, Gate: Gate{FailOnPriority: "P1"}}, false},
		{"no gate", Result{LeftOut: left, Gate: Gate{FailOnUncommitted: true}}, false},
		{"nothing left out", Result{Gate: Gate{FailOnPriority: "P1", FailOnUncommitted: true}}, false},
	}
	for _, c := range cases {
		if got := c.r.LeftOutFails(); got != c.want {
			t.Errorf("%s: LeftOutFails = %v, want %v", c.name, got, c.want)
		}
		if _, failed := verdict(c.r); failed != c.want {
			t.Errorf("%s: verdict failed = %v, want %v", c.name, failed, c.want)
		}
		if c.r.WithoutLeftOut().LeftOutFails() {
			t.Errorf("%s: WithoutLeftOut still fails", c.name)
		}
	}
}

// A head whose uncommitted files git would not count may hold a change nobody compared, so the diff
// says so, with the reason, and fails where the gate asks.
func TestADiffSaysWhenTheHeadCouldNotCountUncommittedFiles(t *testing.T) {
	why := "another user owns the checkout"
	got := LeftOutOf(sarif.Report{Provenance: []sarif.Provenance{
		repositoryProvenance("https://example.com/api", "aaaaaaaa11", sarif.Field{Key: "uncommittedUnread", Value: why}),
	}})
	r := Result{LeftOut: got, Unchanged: []sarif.Result{{RuleID: "CVE-1"}}, Gate: Gate{FailOnPriority: "P1", FailOnUncommitted: true}}
	if !r.LeftOutFails() || !strings.Contains(r.LeftOutSentence(), "could not count uncommitted files") || !strings.HasSuffix(r.LeftOutSentence(), why) {
		t.Errorf("fails = %v, sentence = %q", r.LeftOutFails(), r.LeftOutSentence())
	}
	if notes := r.LeftOutNotes(); len(notes) != 1 || notes[0] != "Uncommitted files in https://example.com/api were not counted: "+why {
		t.Errorf("notes: %q", notes)
	}
	var b strings.Builder
	if err := Render(&b, "markdown", r, Options{}); err != nil {
		t.Fatal(err)
	}
	if out := b.String(); !strings.Contains(out, "uncommitted files not counted") || !strings.Contains(out, "any uncommitted changes were not compared") {
		t.Errorf("the comment vouches for a change nobody compared:\n%s", out)
	}
	// Beside a repository whose files were counted, the count leads and each has its own note.
	r.LeftOut = append(r.LeftOut, sarif.RepositoryRef{URL: "https://example.com/web", Revision: "bbbbbbbb22", Uncommitted: 2})
	if notes := r.LeftOutNotes(); len(notes) != 3 || r.leftOutCount() != "2 uncommitted files not compared" {
		t.Errorf("notes: %q, count %q", notes, r.leftOutCount())
	}
}
