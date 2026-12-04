package cli

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/draugr-dev/draugr/pkg/sarif"
)

// TestAnMCPScanReachesTheCLIsVerdict: the MCP scan tool's verdict is documented as the one the CI
// gate gives, and an assistant reports it as such. So each descriptor is scanned both ways, the
// tool through a real MCP session rather than a policy built beside it, and the two must agree.
//
// The cases are the ones a fixed severity threshold got wrong: a band gate below high, where a
// low finding fails the run, and a severity gate above high, where a high finding passes it. The
// rest hold the default and the per-control thresholds to the same answer.
func TestAnMCPScanReachesTheCLIsVerdict(t *testing.T) {
	cases := []struct {
		name  string
		gate  string
		level sarif.Level
		want  string
	}{
		// A note on an unclassified component is a low finding below P1.
		{"a band gate below high fails a low finding", "    failOn: P4\n", sarif.LevelNote, "fail"},
		{"a severity gate above high passes a high finding", "    failOn: critical\n", sarif.LevelError, "pass"},
		{"the default band passes a P2", "", sarif.LevelWarning, "pass"},
		{"the default band fails a P1", "", sarif.LevelError, "fail"},
		{"a severity gate fails at its threshold", "    failOn: low\n", sarif.LevelNote, "fail"},
		{"a per-control severity decides its control", "    failOn: low\n    controls:\n      images: critical\n",
			sarif.LevelError, "pass"},
		{"a per-control band decides its control", "    controls:\n      images: P4\n", sarif.LevelNote, "fail"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body := sagaWithImage
			if tc.gate != "" {
				body = strings.Replace(sagaWithImage, "components:", "  gate:\n"+tc.gate+"components:", 1)
			}
			path := writeSaga(t, body)
			reg := fakeRegistry(tc.level)

			var out bytes.Buffer
			err := runScan(context.Background(), path, scanOptions{}, reg, &out)
			cli := "pass"
			if strings.Contains(out.String(), "DRAUGR  FAIL") {
				cli = "fail"
			}
			if (err != nil) != (cli == "fail") {
				t.Fatalf("draugr scan printed %s and returned %v:\n%s", cli, err, out.String())
			}
			if cli != tc.want {
				t.Errorf("draugr scan: %s, want %s:\n%s", cli, tc.want, out.String())
			}
			if got := mcpScan(t, reg, path).Verdict; got != cli {
				t.Errorf("the MCP scan tool said %s where draugr scan said %s", got, cli)
			}
		})
	}
}
