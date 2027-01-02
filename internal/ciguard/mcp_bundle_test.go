package ciguard

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/draugr-dev/draugr/internal/standin"
)

// TestARerunKeepsTheAttachedMCPBundle. The post-publish workflow runs again for a release that is
// already out. The MCP Registry keeps the checksum it was first given for a version, and a rebuilt
// zip has another one, so replacing the bundle leaves a listing whose download no client can verify.
// A release holding only one of the two files was interrupted halfway and gets both again.
func TestARerunKeepsTheAttachedMCPBundle(t *testing.T) {
	t.Parallel()
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash is not installed")
	}
	script := ""
	for _, job := range readWorkflow(t, postPublish).Jobs {
		for _, s := range job.Steps {
			if strings.Contains(s.Run, "contrib/mcpb/build.sh") {
				script = s.Run
			}
		}
	}
	if script == "" {
		t.Fatalf("no step of %s builds the MCP Bundle", postPublish)
	}

	const rebuilt = "build upload "
	for name, tc := range map[string]struct {
		assets string
		ran    string
		fails  bool
	}{
		"both attached":             {assets: "checksums.txt\ndraugr-1.2.3.mcpb\ndraugr-1.2.3.mcpb.sha256"},
		"nothing attached":          {assets: "checksums.txt", ran: rebuilt},
		"only the checksum":         {assets: "draugr-1.2.3.mcpb.sha256", ran: rebuilt},
		"only the bundle":           {assets: "draugr-1.2.3.mcpb", ran: rebuilt},
		"another version's":         {assets: "draugr-1.2.30.mcpb\ndraugr-1.2.30.mcpb.sha256", ran: rebuilt},
		"the release is unreadable": {assets: "unreadable", fails: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			log := filepath.Join(dir, "log")
			if err := os.MkdirAll(filepath.Join(dir, "contrib", "mcpb"), 0o750); err != nil {
				t.Fatal(err)
			}
			standin.Write(t, filepath.Join(dir, "contrib", "mcpb", "build.sh"),
				[]byte("#!/usr/bin/env bash\nprintf 'build ' >> \"$LOG\"\n"), 0o700)
			standin.Write(t, filepath.Join(dir, "gh"), []byte(`#!/usr/bin/env bash
if [ "$2" = view ]; then
  [ "$ASSETS" = unreadable ] && exit 1
  printf '%s\n' "$ASSETS"
else
  printf '%s ' "$2" >> "$LOG"
fi
`), 0o700)
			cmd := exec.Command("bash", "-c", script) // #nosec G204 -- this repository's own workflow step
			cmd.Dir = dir
			cmd.Env = append(os.Environ(), "PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"),
				"TAG=v1.2.3", "GITHUB_REPOSITORY=draugr-dev/draugr", "RUNNER_TEMP="+dir,
				"ASSETS="+tc.assets, "LOG="+log)
			out, err := cmd.CombinedOutput()
			if (err != nil) != tc.fails {
				t.Fatalf("the step ended with %v, want failure %t:\n%s", err, tc.fails, out)
			}
			ran, _ := os.ReadFile(log) // #nosec G304 -- a file in this test's own folder
			if string(ran) != tc.ran {
				t.Errorf("the step ran %q, want %q", ran, tc.ran)
			}
		})
	}
}
