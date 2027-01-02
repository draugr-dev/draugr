package diff

import (
	"fmt"
	"testing"

	"github.com/draugr-dev/draugr/pkg/sarif"
)

// Each name is looked up once, however many files hold it: a lookup for every copy takes the square of
// the number of files. Copies that differ in anything the lookup reads keep a lookup of their own.
func TestAFlawInManyFilesIsLookedUpOncePerName(t *testing.T) {
	var rs []sarif.Result
	var copies []int
	for i := range 200 {
		r := sarif.Result{RuleID: "CVE-1", Tool: "trivy", Component: "api", Repository: "repo",
			Location: sarif.Location{URI: fmt.Sprintf("team-%d/package-lock.json", i)}}
		switch {
		case i == 199:
			r.RuleID = "GHSA-1"
		case i == 198:
			r.Package = &sarif.Package{Name: "lodash"}
		case i != 197:
			r.Package = &sarif.Package{Name: "jquery"}
		}
		rs = append(rs, r)
		copies = append(copies, i)
	}
	if got := fmt.Sprint(oneOfEachName(rs, copies)); got != "[0 197 198 199]" {
		t.Errorf("looked up %s, want one copy of each of the four names", got)
	}
}
