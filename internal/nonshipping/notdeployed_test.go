package nonshipping

import "testing"

func TestNotDeployedReadsWhatADockerfileIsNamedFor(t *testing.T) {
	for rel, deployed := range map[string]bool{
		"Dockerfile":                  true,
		"Dockerfile.prod":             true,
		"build/latest.Dockerfile":     true, // "test" is part of a word
		"Dockerfile.e2e":              false,
		"ci.Dockerfile":               false,
		"docker-compose.test.yml":     false,
		".devcontainer/Dockerfile":    false,
		"web/.devcontainer/x/Compose": false,
	} {
		if got := NotDeployed(rel) == ""; got != deployed {
			t.Errorf("%s may be deployed = %v, want %v", rel, got, deployed)
		}
	}
}
