package scanners

import (
	"testing"

	"github.com/draugr-dev/draugr/internal/git"
)

// What the checkout says about uncommitted files reaches the report, the reason there is no count
// included: without it a report of an uncounted checkout is the report of a clean one.
func TestRepositoryProvenanceCarriesTheUncommittedFiles(t *testing.T) {
	counted, _ := repoProvenance("trivy-fs", ".", git.Tree{Revision: "abc", Dirty: 2}).Repository()
	if counted.Uncommitted != 2 || counted.UncommittedUnread != "" {
		t.Errorf("counted: %+v", counted)
	}
	refused, _ := repoProvenance("trivy-fs", ".", git.Tree{Revision: "abc", DirtyUnread: "refused"}).Repository()
	if refused.Uncommitted != 0 || refused.UncommittedUnread != "refused" {
		t.Errorf("refused: %+v", refused)
	}
}
