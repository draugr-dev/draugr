package manifests

import (
	"maps"
	"strings"
	"testing"
)

// pomWith is a pom.xml with the given body inside <project>.
func pomWith(body string) []byte {
	return []byte(`<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
` + body + `
</project>
`)
}

func TestPomScopes(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
		want map[string]Scope
	}{
		{"each scope", `
  <dependencies>
    <dependency><groupId>g</groupId><artifactId>none</artifactId><version>1</version></dependency>
    <dependency><groupId>g</groupId><artifactId>compile</artifactId><scope>compile</scope></dependency>
    <dependency><groupId>g</groupId><artifactId>runtime</artifactId><scope>runtime</scope></dependency>
    <dependency><groupId>g</groupId><artifactId>provided</artifactId><scope> provided </scope></dependency>
    <dependency><groupId>g</groupId><artifactId>system</artifactId><scope>system</scope><systemPath>/x.jar</systemPath></dependency>
    <dependency><groupId>g</groupId><artifactId>test</artifactId><scope>test</scope></dependency>
    <dependency><groupId>g</groupId><artifactId>optional</artifactId><optional>true</optional></dependency>
    <dependency><groupId>g</groupId><artifactId>unknown</artifactId><scope>bundled</scope></dependency>
  </dependencies>`, map[string]Scope{
			"g:none": ScopeRuntime, "g:compile": ScopeRuntime, "g:runtime": ScopeRuntime,
			"g:provided": ScopeProvided, "g:system": ScopeProvided, "g:test": ScopeTest,
			"g:optional": ScopeRuntime, "g:unknown": ScopeRuntime,
		}},
		{"a scope from dependencyManagement, and one written over it", `
  <dependencyManagement>
    <dependencies>
      <dependency><groupId>g</groupId><artifactId>a</artifactId><scope>test</scope></dependency>
      <dependency><groupId>g</groupId><artifactId>b</artifactId><scope>provided</scope></dependency>
      <dependency><groupId>g</groupId><artifactId>unused</artifactId><scope>test</scope></dependency>
    </dependencies>
  </dependencyManagement>
  <dependencies>
    <dependency><groupId>g</groupId><artifactId>a</artifactId></dependency>
    <dependency><groupId>g</groupId><artifactId>b</artifactId><scope>compile</scope></dependency>
  </dependencies>`, map[string]Scope{"g:a": ScopeTest, "g:b": ScopeRuntime}},
		{"properties and the project's coordinates", `
  <parent><groupId>org.parent</groupId><artifactId>p</artifactId><version>1</version></parent>
  <artifactId>self</artifactId>
  <properties>
    <lib.group>org.lib</lib.group>
    <lib.scope>provided</lib.scope>
    <nested>${lib.group}</nested>
  </properties>
  <dependencies>
    <dependency><groupId>${lib.group}</groupId><artifactId>lib</artifactId><scope>${lib.scope}</scope></dependency>
    <dependency><groupId>${project.groupId}</groupId><artifactId>${project.artifactId}-tests</artifactId><scope>test</scope></dependency>
    <dependency><groupId>${project.parent.groupId}</groupId><artifactId>sibling</artifactId><scope>provided</scope></dependency>
    <dependency><groupId>${undefined}</groupId><artifactId>gone</artifactId><scope>provided</scope></dependency>
    <dependency><groupId>${nested}</groupId><artifactId>gone</artifactId><scope>provided</scope></dependency>
    <dependency><groupId></groupId><artifactId>gone</artifactId><scope>provided</scope></dependency>
  </dependencies>`, map[string]Scope{
			"org.lib:lib": ScopeProvided, "org.parent:self-tests": ScopeTest, "org.parent:sibling": ScopeProvided,
		}},
		{"a dependency declared twice takes the scope that ships", `
  <dependencies>
    <dependency><groupId>g</groupId><artifactId>a</artifactId><type>test-jar</type><scope>test</scope></dependency>
    <dependency><groupId>g</groupId><artifactId>a</artifactId></dependency>
    <dependency><groupId>g</groupId><artifactId>b</artifactId><scope>provided</scope></dependency>
    <dependency><groupId>g</groupId><artifactId>b</artifactId><classifier>tests</classifier><scope>test</scope></dependency>
  </dependencies>`, map[string]Scope{"g:a": ScopeRuntime, "g:b": ScopeProvided}},
		{"profiles and plugins are not the project's dependencies", `
  <profiles><profile><dependencies>
    <dependency><groupId>g</groupId><artifactId>profiled</artifactId><scope>provided</scope></dependency>
  </dependencies></profile></profiles>
  <build><plugins><plugin><dependencies>
    <dependency><groupId>g</groupId><artifactId>plugin</artifactId><scope>provided</scope></dependency>
  </dependencies></plugin></plugins></build>`, map[string]Scope{}},
	} {
		got, err := PomScopes(pomWith(tc.body))
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if !maps.Equal(got, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestPomScopesRefusesWhatIsNotXML(t *testing.T) {
	if _, err := PomScopes([]byte("<project><dependencies>")); err == nil {
		t.Error("a truncated pom parsed")
	}
}

// A property resolves in a value of ordinary length, and one that would make a value long is left as
// written, so a pom.xml cannot expand to many times its own size.
func TestAPomPropertyExpandsOnlyToAnOrdinaryLength(t *testing.T) {
	limit := strings.Repeat("a", maxPomValue)
	props := map[string]string{"v": "1.2.3", "limit": limit, "long": limit + "a", "half": limit[:maxPomValue/2]}
	for name, tc := range map[string]struct{ in, want string }{
		"ordinary":                   {" ${v}-jre ", "1.2.3-jre"},
		"at the limit":               {"${limit}", limit},
		"a property over it":         {"${long}", "${long}"},
		"two that are over together": {"${half}.${half}", "${half}.${half}"},
		"a value over it as written": {limit + "${v}", limit + "${v}"},
	} {
		if got := expandPom(tc.in, props); got != tc.want {
			t.Errorf("%s: %d bytes, want %d", name, len(got), len(tc.want))
		}
	}

	pom := "<project><properties><p>" + strings.Repeat("x", 1<<20) + "</p></properties><dependencies><dependency><groupId>g</groupId><artifactId>a</artifactId><version>" +
		strings.Repeat("${p}", 1<<18) + "</version></dependency></dependencies></project>"
	versions, err := PomVersions([]byte(pom))
	if err != nil || len(versions) != 0 {
		t.Errorf("got %d versions, %v; want the version left out", len(versions), err)
	}
}
