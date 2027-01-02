package ciguard

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/draugr-dev/draugr/internal/standin"
)

// fakeDraugr records the commands it is run with, but for doctor, which answers what the test gives it.
const fakeDraugr = `#!/bin/sh
if [ "$1" = doctor ]; then
  echo "$DRAUGR_OFFLINE $*" >> "$LOG.doctor"
  printf '%s' "$DOCTOR"
  exit 1
fi
echo "$*" >> "$LOG"
`

// TestTheDockerEntrypointFetchesTheFeedsTheScanReads runs the recipe's entrypoint against a draugr
// that records what it is asked. A feed the scan does not read must not be able to stop it, and one
// it does read must be there, so anything unclear fetches KEV, EPSS and the Go database.
func TestTheDockerEntrypointFetchesTheFeedsTheScanReads(t *testing.T) {
	t.Parallel()
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 is not installed")
	}
	recipe, err := filepath.Abs("../../contrib/docker")
	if err != nil {
		t.Fatal(err)
	}
	doctor := func(version, feeds string) string {
		return `{"draugr":{"version":"` + version + `"},"descriptor":{"valid":true}` + feeds + `}`
	}
	const (
		asks  = `,"feeds":[{"name":"kev"},{"name":"osv-npm"},{"name":"govulndb"}]`
		every = "kev epss govulndb"
		saga  = "draugr.saga.yaml"
	)
	reads := doctor("0.212.0", asks)
	none := doctor("v0.211.1", "")

	for _, tc := range []struct {
		name   string
		files  []string
		doctor string
		env    string
		args   string
		// want is the feeds fetched, empty for no fetch at all.
		want string
	}{
		{name: "the descriptor asks", files: []string{saga}, doctor: reads, args: "scan", want: "kev osv-npm govulndb"},
		{name: "the descriptor asks for none", files: []string{saga}, doctor: none, args: "scan", want: ""},
		{name: "a named descriptor", files: []string{"web.saga.yml", saga}, doctor: reads, args: "scan --controls sca web.saga.yml", want: "kev osv-npm govulndb"},
		{name: "a descriptor after a flag with no value", files: []string{saga}, doctor: none, args: "scan --no-gate draugr.saga.yaml", want: ""},
		{name: "a folder", files: []string{"app/" + saga}, doctor: none, args: "scan app", want: ""},
		{name: "a flag asks", files: []string{saga}, doctor: none, args: "scan --epss cache", want: "epss govulndb"},
		{name: "a flag asks with =", files: []string{saga}, doctor: none, args: "scan --kev=auto draugr.saga.yaml", want: "kev govulndb"},
		{name: "a flag turns off what the descriptor asks for", files: []string{saga}, doctor: reads, args: "scan --kev=", want: "osv-npm govulndb"},
		{name: "a flag names a file", files: []string{saga, "kev.json"}, doctor: reads, args: "scan --kev kev.json", want: "osv-npm govulndb"},
		{name: "no descriptor", args: "scan", want: "govulndb"},
		{name: "no descriptor, and the flags ask", args: "scan --kev cache --epss cache", want: "govulndb kev epss"},
		{name: "a flag's value is not a folder", args: "scan --fail-on P2", want: "govulndb"},
		{name: "a settings file", files: []string{saga}, doctor: none, args: "scan --config ci.yaml", want: ""},
		{name: "offline", files: []string{saga}, doctor: reads, args: "scan --offline", want: ""},
		{name: "offline by the environment", files: []string{saga}, doctor: reads, env: "DRAUGR_OFFLINE=1", args: "scan", want: ""},
		{name: "not a scan", files: []string{saga}, doctor: reads, args: "validate draugr.saga.yaml", want: ""},

		{name: "a doctor that lists no feeds", files: []string{saga}, doctor: doctor("0.211.0", ""), args: "scan", want: every},
		{name: "a doctor of an unknown version", files: []string{saga}, doctor: doctor("dev", ""), args: "scan", want: every},
		{name: "a descriptor doctor refuses", files: []string{saga}, doctor: `{"draugr":{"version":"0.212.0"},"descriptor":{"valid":false}}`, args: "scan", want: every},
		{name: "a doctor that prints nothing", files: []string{saga}, args: "scan", want: every},
		{name: "two descriptors", files: []string{saga, "web.saga.yaml"}, doctor: none, args: "scan", want: every},
		{name: "a descriptor that is not there", args: "scan gone.saga.yaml", want: every},
		{name: "a value that may be the folder to scan", files: []string{"app/" + saga}, doctor: none, args: "scan --no-gate app", want: every},
		{name: "a flag with no value", args: "scan --kev", want: every},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			bin, work := t.TempDir(), t.TempDir()
			standin.Write(t, filepath.Join(bin, "draugr"), []byte(fakeDraugr), 0o700)
			if err := os.Symlink(filepath.Join(recipe, "feeds-for-scan.py"), filepath.Join(bin, "draugr-feeds-for-scan")); err != nil {
				t.Fatal(err)
			}
			for _, f := range tc.files {
				p := filepath.Join(work, f)
				if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, nil, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			log := filepath.Join(bin, "log")
			cmd := exec.Command(filepath.Join(recipe, "entrypoint.sh"), strings.Fields(tc.args)...) // #nosec G204 -- the recipe's own entrypoint, with arguments written above
			cmd.Dir = work
			cmd.Env = []string{"PATH=" + bin + string(os.PathListSeparator) + os.Getenv("PATH"), "LOG=" + log, "DOCTOR=" + tc.doctor}
			if tc.env != "" {
				cmd.Env = append(cmd.Env, tc.env)
			}
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			want := tc.args + "\n"
			if tc.want != "" {
				want = "feeds update " + tc.want + "\n" + want
			}
			got, err := os.ReadFile(log) // #nosec G304 -- a path under t.TempDir()
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != want {
				t.Errorf("ran:\n%swant:\n%s", got, want)
			}
			if said := strings.Contains(string(out), "this scan's feeds are not known: "); said != (tc.want == every) {
				t.Errorf("says the feeds are not known: %v, output:\n%s", said, out)
			}
			if asked, err := os.ReadFile(log + ".doctor"); err == nil && !strings.HasPrefix(string(asked), "1 doctor --json ") { // #nosec G304 -- a path under t.TempDir()
				t.Errorf("doctor was asked with %q, want it offline", asked)
			} else if err == nil && strings.Contains(tc.args, "--config") && !strings.Contains(string(asked), "--config ci.yaml") {
				t.Errorf("doctor was asked with %q, want the scan's settings file", asked)
			}
		})
	}
}

// TestTheDockerRecipeHoldsTheFeedHelper holds the recipe to the name the entrypoint runs the helper
// by. Without it every scan falls back to fetching all three.
func TestTheDockerRecipeHoldsTheFeedHelper(t *testing.T) {
	t.Parallel()
	b, err := os.ReadFile("../../contrib/docker/Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "COPY feeds-for-scan.py /usr/local/bin/draugr-feeds-for-scan\n") {
		t.Error("the recipe does not copy feeds-for-scan.py to the name entrypoint.sh runs it by")
	}
}

// TestTheDockerRecipeLeavesNpmOut holds npm to the step that installs retire.js. A layer that adds it
// keeps Debian's several hundred node packages in the image even where a later one removes them, and
// every one is a package to patch that no scan runs.
func TestTheDockerRecipeLeavesNpmOut(t *testing.T) {
	t.Parallel()
	b, err := os.ReadFile("../../contrib/docker/Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	steps := strings.ReplaceAll(string(b), "\\\n", " ")
	installs := 0
	for _, step := range strings.Split(steps, "\n") {
		if strings.HasPrefix(step, "RUN ") && strings.Contains(step, "apt-get install") && strings.Contains(step, " npm ") {
			installs++
			if !strings.Contains(step, "apt-get purge -y --auto-remove npm ") {
				t.Errorf("a step installs npm and leaves it in the image:\n%s", step)
			}
		}
	}
	if installs != 1 {
		t.Errorf("%d steps install npm, want the one that installs retire.js", installs)
	}
}
