package manifests

import (
	"strings"
	"testing"
)

// The line of a dependency is the line its own <dependency> starts on, and only a dependency of the
// project's own <dependencies> has one: a managed entry declares nothing.
func TestPomLines(t *testing.T) {
	body := strings.Join([]string{
		`<project>`,
		`  <properties><tomcat.version>10.1.30</tomcat.version></properties>`,
		`  <dependencyManagement>`,
		`    <dependencies>`,
		`      <dependency><groupId>org.managed</groupId><artifactId>managed</artifactId><version>1</version></dependency>`,
		`    </dependencies>`,
		`  </dependencyManagement>`,
		`  <dependencies>`,
		`    <dependency><groupId>org.apache.tomcat.embed</groupId><artifactId>tomcat-embed-core</artifactId><version>${tomcat.version}</version><scope>provided</scope></dependency>`,
		`    <dependency>`,
		`      <groupId>org.apache.commons</groupId>`,
		`      <artifactId>commons-lang3</artifactId>`,
		`      <version>3.17.0</version>`,
		`      <exclusions>`,
		`        <exclusion><groupId>not.a</groupId><artifactId>dependency</artifactId></exclusion>`,
		`      </exclusions>`,
		`    </dependency>`,
		`  </dependencies>`,
		`</project>`,
	}, "\n")
	lines, err := PomLines([]byte(body))
	if err != nil {
		t.Fatalf("PomLines: %v", err)
	}
	for coord, want := range map[string]int{
		"org.apache.tomcat.embed:tomcat-embed-core": 9,
		"org.apache.commons:commons-lang3":          10,
	} {
		if got := lines[coord]; got != want {
			t.Errorf("%s: line %d, want %d", coord, got, want)
		}
	}
	for _, coord := range []string{"org.managed:managed", "not.a:dependency"} {
		if line, ok := lines[coord]; ok {
			t.Errorf("%s: line %d, want no entry", coord, line)
		}
	}
}

// Only the <dependencies> directly under <project> declares the project's dependencies: a plugin's
// list and a profile's list are something else, and PomScopes reads neither.
func TestPomLinesIgnoresAPluginsAndAProfilesDependencies(t *testing.T) {
	body := strings.Join([]string{
		`<project>`,
		`  <build><plugins><plugin>`,
		`    <dependencies>`,
		`      <dependency><groupId>g</groupId><artifactId>a</artifactId><version>1</version></dependency>`,
		`    </dependencies>`,
		`  </plugin></plugins></build>`,
		`  <profiles><profile><dependencies>`,
		`    <dependency><groupId>p</groupId><artifactId>only-profile</artifactId><version>1</version></dependency>`,
		`  </dependencies></profile></profiles>`,
		`  <dependencies>`,
		`    <dependency><groupId>g</groupId><artifactId>a</artifactId><version>1</version></dependency>`,
		`  </dependencies>`,
		`</project>`,
	}, "\n")
	lines, err := PomLines([]byte(body))
	if err != nil {
		t.Fatalf("PomLines: %v", err)
	}
	if got := lines["g:a"]; got != 11 {
		t.Errorf("g:a: line %d, want 11", got)
	}
	if line, ok := lines["p:only-profile"]; ok {
		t.Errorf("p:only-profile: line %d, want no entry", line)
	}
}

// A pom that is not XML has no lines, as it has no scopes.
func TestPomLinesRefusesWhatIsNotXML(t *testing.T) {
	if _, err := PomLines([]byte("<project><dependencies>")); err == nil {
		t.Error("a truncated pom parsed")
	}
}
