package scanners

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"testing"

	"github.com/draugr-dev/draugr/internal/toolexec"
	"github.com/draugr-dev/draugr/pkg/plugin"
)

func TestSemgrepInfo(t *testing.T) {
	info := NewSemgrep().Info()
	if info.Name != "semgrep" {
		t.Errorf("name = %q", info.Name)
	}
	if len(info.Controls) != 1 || info.Controls[0] != "sast" {
		t.Errorf("controls = %v", info.Controls)
	}
	if len(info.TargetKinds) != 1 || info.TargetKinds[0] != plugin.TargetRepository {
		t.Errorf("target kinds = %v", info.TargetKinds)
	}
}

func TestSemgrepArgs(t *testing.T) {
	// A repository with its own .semgrepignore, so Semgrep reads that and is passed no list.
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".semgrepignore"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	argv := semgrepArgs(dir, nil)
	want := []string{
		"semgrep", "scan",
		"--sarif",
		"--json-output", semgrepJSONPath,
		"--verbose",
		"--time",
		"--disable-nosem",
		"--max-target-bytes", "1000000",
		"--timeout-threshold", "3",
		"--no-error",
		"--metrics=off",
		"--config", "p/default",
		dir,
	}
	if len(argv) != len(want) {
		t.Fatalf("argv = %v", argv)
	}
	for i := range want {
		if argv[i] != want[i] {
			t.Fatalf("argv[%d] = %q, want %q", i, argv[i], want[i])
		}
	}
}

func TestSemgrepArgsCustomRuleset(t *testing.T) {
	// A "config" option overrides the default ruleset.
	argv := semgrepArgs("/work/repo", plugin.Config{"config": "p/owasp-top-ten"})
	found := false
	for i := range argv {
		if argv[i] == "--config" {
			if i+1 >= len(argv) || argv[i+1] != "p/owasp-top-ten" {
				t.Fatalf("--config not set to custom ruleset: %v", argv)
			}
			found = true
		}
	}
	if !found {
		t.Fatalf("--config flag missing: %v", argv)
	}
}

func TestSemgrepArgsEmptyConfigFallsBack(t *testing.T) {
	// An empty config string falls back to the default ruleset.
	argv := semgrepArgs("/work/repo", plugin.Config{"config": ""})
	for i := range argv {
		if argv[i] == "--config" && argv[i+1] != "p/default" {
			t.Fatalf("empty config should fall back to p/default, got %q", argv[i+1])
		}
	}
}

func TestSemgrepConfigSchemaValid(t *testing.T) {
	// The declared schema accepts a config ruleset and rejects unknown keys.
	schema := NewSemgrep().Info().ConfigSchema
	if len(schema) == 0 {
		t.Fatal("semgrep should declare a ConfigSchema")
	}
	if err := plugin.ValidateConfig(schema, plugin.Config{"config": "p/ci"}); err != nil {
		t.Errorf("valid config rejected: %v", err)
	}
	if err := plugin.ValidateConfig(schema, plugin.Config{"rules": "x"}); err == nil {
		t.Error("unknown key should be rejected by schema")
	}
}

// A relative config resolves against Draugr's working directory, whichever directory Semgrep scans:
// the root of one clone, or a component's directory inside another.
func TestSemgrepArgsResolvesARelativeConfig(t *testing.T) {
	wd := t.TempDir()
	t.Chdir(wd)
	want := filepath.Join(wd, ".draugr", "semgrep.yaml")
	for _, dir := range []string{"/tmp/clone-a", "/tmp/clone-b/services/api"} {
		if got := semgrepConfigArg(t, semgrepArgs(dir, plugin.Config{"config": ".draugr/semgrep.yaml"})); got != want {
			t.Errorf("scanning %s: --config %s, want %s", dir, got, want)
		}
	}
	for _, config := range []string{"p/owasp-top-ten", "r/python.lang", "s/team", "auto", "https://example.com/r.yaml", want} {
		if got := semgrepConfigArg(t, semgrepArgs("/tmp/clone-a", plugin.Config{"config": config})); got != config {
			t.Errorf("--config %s, want %s unchanged", got, config)
		}
	}
}

func semgrepConfigArg(t *testing.T, argv []string) string {
	t.Helper()
	i := slices.Index(argv, "--config")
	if i < 0 || i+1 >= len(argv) {
		t.Fatalf("no --config in %v", argv)
	}
	return argv[i+1]
}

// Semgrep's own default is round(0.85 × min(16, CPUs)), at least one.
func TestSemgrepDefaultJobs(t *testing.T) {
	for cpus, want := range map[int]int{1: 1, 2: 2, 4: 3, 16: 14, 32: 14} {
		if got := semgrepDefaultJobs(cpus); got != want {
			t.Errorf("semgrepDefaultJobs(%d) = %d, want %d", cpus, got, want)
		}
	}
}

// One of several Semgrep runs gets the CPUs divided among them, at least one and never more than
// Semgrep's own default, round(0.85 × min(16, CPUs)).
func TestSemgrepShare(t *testing.T) {
	for _, tc := range []struct{ cpus, sharers, want int }{
		{16, 1, 14}, {16, 4, 4}, {16, 5, 3}, {32, 1, 14}, {32, 2, 14}, {32, 4, 8}, {2, 4, 1}, {1, 1, 1},
	} {
		if got := semgrepShare(tc.cpus, tc.sharers); got != tc.want {
			t.Errorf("semgrepShare(%d, %d) = %d, want %d", tc.cpus, tc.sharers, got, tc.want)
		}
	}
}

// A run alone gets half the CPUs on the counts that were measured, and Semgrep's own default on
// every other, however many jobs of other scanners run beside it.
func TestSemgrepJobsOfARunAlone(t *testing.T) {
	measured := map[int]int{2: 1, 8: 4, 16: 8}
	ctx := toolexec.WithJobs(context.Background(), 1000)
	for cpus := 1; cpus <= 64; cpus++ {
		want, set := measured[cpus]
		got, ok := semgrepJobs(ctx, cpus)
		if ok != set || got != want {
			t.Errorf("semgrepJobs on %d CPUs = %d, %t, want %d, %t", cpus, got, ok, want, set)
		}
		if ok && got > semgrepDefaultJobs(cpus) {
			t.Errorf("%d CPUs: %d jobs, above Semgrep's default of %d", cpus, got, semgrepDefaultJobs(cpus))
		}
	}
}

// A run that shares the machine with other Semgrep runs divides the CPUs with them, on a measured
// count too.
func TestSemgrepJobsOfASharedRunOnAMeasuredCount(t *testing.T) {
	if got, ok := semgrepJobs(plugin.WithSharers(context.Background(), 4), 16); !ok || got != 4 {
		t.Errorf("one of four runs on 16 CPUs = %d, %t, want 4, true", got, ok)
	}
}

// --jobs goes after `semgrep scan`, and only where semgrepJobs chooses a number.
func TestSemgrepJobsInTheArguments(t *testing.T) {
	var got []string
	run := withSemgrepJobs(func(_ context.Context, _ string, argv []string) ([]byte, error) {
		got = argv
		return nil, nil
	})
	argv := semgrepArgs("/work/repo", nil)
	if _, err := run(toolexec.WithJobs(context.Background(), 1000), "/work/repo", argv); err != nil {
		t.Fatal(err)
	}
	_, chosen := semgrepJobs(context.Background(), runtime.GOMAXPROCS(0))
	if slices.Contains(got, "--jobs") != chosen {
		t.Errorf("a run alone on %d CPUs: argv = %v, want --jobs there: %t", runtime.GOMAXPROCS(0), got, chosen)
	}
	if _, err := run(plugin.WithSharers(context.Background(), 4), "/work/repo", argv); err != nil {
		t.Fatal(err)
	}
	want := strconv.Itoa(semgrepShare(runtime.GOMAXPROCS(0), 4))
	if len(got) < 4 || got[0] != "semgrep" || got[1] != "scan" || got[2] != "--jobs" || got[3] != want {
		t.Errorf("a shared run's argv = %v, want --jobs %s after `semgrep scan`", got, want)
	}
	if slices.Contains(argv, "--jobs") {
		t.Error("the caller's argv was changed")
	}
}

// Where the operator asked to share worker pools, every run carries --jobs at its job's share of
// the bound, which the jobs running at once of every scanner divide among them, never above
// Semgrep's default, and in place of the share among Semgrep runs alone.
func TestSemgrepJobsAreTheJobsShareWhenAsked(t *testing.T) {
	var got []string
	run := withSemgrepJobs(func(_ context.Context, _ string, argv []string) ([]byte, error) {
		got = argv
		return nil, nil
	})
	argv := semgrepArgs("/work/repo", nil)
	def := semgrepDefaultJobs(runtime.GOMAXPROCS(0))
	asked := toolexec.WithSharedWorkers(plugin.WithSharers(context.Background(), 2))
	for _, beside := range []int{1, 4, 1000} {
		ctx := toolexec.WithJobs(asked, beside)
		if _, err := run(ctx, "/work/repo", argv); err != nil {
			t.Fatal(err)
		}
		want := strconv.Itoa(max(1, min(def, toolexec.Bound(ctx))))
		if len(got) < 4 || got[0] != "semgrep" || got[1] != "scan" || got[2] != "--jobs" || got[3] != want {
			t.Errorf("%d jobs at once: argv = %v, want --jobs %s after `semgrep scan`", beside, got, want)
		}
	}
	if got[3] != "1" {
		t.Errorf("among a thousand jobs, --jobs %s, want 1", got[3])
	}
	if slices.Contains(argv, "--jobs") {
		t.Error("the caller's argv was changed")
	}
}
