package scanners

import (
	"testing"

	"github.com/draugr-dev/draugr/pkg/sarif"
)

const pomLinesShop = `<project>
  <properties><tomcat.version>10.1.30</tomcat.version></properties>
  <dependencies>
    <dependency><groupId>org.apache.tomcat.embed</groupId><artifactId>tomcat-embed-core</artifactId><version>${tomcat.version}</version><scope>provided</scope></dependency>
    <dependency>
      <groupId>org.apache.commons</groupId>
      <artifactId>commons-lang3</artifactId>
      <version>3.17.0</version>
    </dependency>
  </dependencies>
</project>`

// A finding reported at the top of a pom is moved to the line the pom declares that dependency on,
// and a package the pom does not declare loses the line instead of keeping line 1. A line a scanner
// did report, a file that is not a pom and a pom that cannot be read keep what the scanner said.
func TestLocatePomLines(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"pom.xml":        pomLinesShop,
		"broken/pom.xml": "<project><dependencies>",
	})
	at := func(uri string, line int, purl string) sarif.Result {
		r := sarif.Result{RuleID: "r", Package: &sarif.Package{Name: "x", PURL: purl}}
		r.Location.URI, r.Location.StartLine = uri, line
		return r
	}
	const (
		tomcat  = "pkg:maven/org.apache.tomcat.embed/tomcat-embed-core@10.1.30"
		lang3   = "pkg:maven/org.apache.commons/commons-lang3@3.17.0"
		unknown = "pkg:maven/org.other/other@1.0.0"
	)
	results := []sarif.Result{
		at("pom.xml", 1, tomcat),
		at("pom.xml", 0, lang3),
		at("pom.xml", 5, tomcat),
		at("pom.xml", 1, unknown),
		at("pom.xml", 1, "pkg:npm/left-pad@1.0.0"),
		at("other.xml", 1, tomcat),
		at("broken/pom.xml", 1, tomcat),
		at("missing/pom.xml", 1, tomcat),
		at("../pom.xml", 1, tomcat),
	}
	locatePomLines(results, dir)
	// The unknown package loses line 1: the pom parses and does not declare it.
	want := []int{4, 5, 5, 0, 1, 1, 1, 1, 1}
	for i, w := range want {
		if got := results[i].Location.StartLine; got != w {
			t.Errorf("result %d (%s): line %d, want %d", i, results[i].Location.URI, got, w)
		}
	}
	if p := results[0].Package; p == nil || p.Name != "x" || p.PURL != tomcat {
		t.Errorf("locatePomLines rewrote the package: %+v", p)
	}
}
