package ciguard

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const renderFormula = "../../contrib/homebrew/render-formula.sh"

// A checksum on the wrong platform installs nowhere, and a release missing an archive has to stop the
// formula rather than publish one with a hole in it.
func TestTheHomebrewFormulaCarriesEachArchivesOwnChecksum(t *testing.T) {
	platforms := map[string]string{"darwin_amd64": "a", "darwin_arm64": "b", "linux_amd64": "c", "linux_arm64": "d"}
	var sums strings.Builder
	for platform, digit := range platforms {
		asset := "draugr_1.2.3_" + platform + ".tar.gz"
		sums.WriteString(strings.Repeat(digit, 64) + "  " + asset + "\n")
		sums.WriteString(strings.Repeat("e", 64) + "  " + asset + ".cdx.json\n")
	}
	render := func(version, checksums string) (string, error) {
		file := filepath.Join(t.TempDir(), "checksums.txt")
		if err := os.WriteFile(file, []byte(checksums), 0o600); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command(renderFormula, version, file).CombinedOutput() // #nosec G204 -- arguments are this test's
		return string(out), err
	}

	got, err := render("v1.2.3", sums.String())
	if err != nil {
		t.Fatalf("render: %v\n%s", err, got)
	}
	for platform, digit := range platforms {
		want := "/v1.2.3/draugr_1.2.3_" + platform + ".tar.gz\"\n      sha256 \"" + strings.Repeat(digit, 64) + "\""
		if !strings.Contains(got, want) {
			t.Errorf("no %s archive with its own checksum in:\n%s", platform, got)
		}
	}

	for name, tc := range map[string]struct{ version, checksums string }{
		"another release's checksums": {"1.2.4", sums.String()},
		"a missing archive":           {"1.2.3", strings.ReplaceAll(sums.String(), "linux_arm64.tar.gz\n", "other\n")},
		"a listed-twice archive":      {"1.2.3", sums.String() + sums.String()},
		"no version":                  {"latest", sums.String()},
	} {
		if out, err := render(tc.version, tc.checksums); err == nil {
			t.Errorf("%s: rendered anyway:\n%s", name, out)
		}
	}
}
