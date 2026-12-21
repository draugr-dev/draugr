package cli

import (
	"io"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/draugr-dev/draugr/internal/netpolicy"
)

// TestEveryCommandRunsTheRootHook runs every command that does something, with its own work
// replaced, and asks what the root's hook recorded. The root's persistent hook is where --offline
// and the configuration's offline setting are decided; a command whose own persistent hook stood in
// for it would run with the flag ignored and reach the network after being told not to.
//
// Two runs each, because one cannot tell the hook ran from the environment answering for it:
//   - `--offline` must read as offline;
//   - `--offline=false` with DRAUGR_OFFLINE=1 must read as online, which only the flag as recorded by
//     the root's hook can make true.
func TestEveryCommandRunsTheRootHook(t *testing.T) {
	t.Cleanup(func() { netpolicy.Decide(nil, "") })

	var paths [][]string
	var walk func(c *cobra.Command, path []string)
	walk = func(c *cobra.Command, path []string) {
		for _, sub := range c.Commands() {
			if sub.Name() == "help" || sub.Name() == "completion" {
				continue
			}
			p := append(append([]string(nil), path...), sub.Name())
			if sub.Runnable() {
				paths = append(paths, p)
			}
			walk(sub, p)
		}
	}
	walk(newRootCommand(), nil)
	if len(paths) == 0 {
		t.Fatal("found no command to run")
	}
	sawSurvey := false

	for _, path := range paths {
		name := strings.Join(path, " ")
		if path[0] == "survey" {
			sawSurvey = true
		}
		for _, tc := range []struct {
			flag, env string
			want      bool
		}{
			{flag: "--offline", env: "", want: true},
			{flag: "--offline=false", env: "1", want: false},
		} {
			t.Run(name+" "+tc.flag, func(t *testing.T) {
				t.Setenv(netpolicy.EnvVar, tc.env)
				netpolicy.Decide(nil, "")
				got, ran := runInstead(t, path, tc.flag)
				if !ran {
					t.Fatalf("draugr %s %s did not reach its own work", name, tc.flag)
				}
				if got != tc.want {
					t.Errorf("draugr %s %s (DRAUGR_OFFLINE=%q): offline is %v, want %v: the root's hook did not decide it",
						name, tc.flag, tc.env, got, tc.want)
				}
			})
		}
	}
	if !sawSurvey {
		t.Error("no survey subcommand was run, and survey is the command that sets a hook of its own")
	}
}

// runInstead runs `draugr <path> <flag>` with the command's work replaced by a probe, and returns
// what netpolicy said when the work would have started. Arguments and required flags are relaxed,
// so the run reaches the hooks and the work whatever the command normally asks for.
func runInstead(t *testing.T, path []string, flag string) (offline, ran bool) {
	t.Helper()
	root := newRootCommand()
	root.SetOut(io.Discard)
	root.SetErr(io.Discard)
	c, _, err := root.Find(path)
	if err != nil {
		t.Fatalf("finding %v: %v", path, err)
	}
	c.Args = cobra.ArbitraryArgs
	c.Run = nil
	c.RunE = func(*cobra.Command, []string) error {
		offline, ran = netpolicy.Offline(), true
		return nil
	}
	c.Flags().VisitAll(func(f *pflag.Flag) { delete(f.Annotations, cobra.BashCompOneRequiredFlag) })
	root.SetArgs(append(append([]string(nil), path...), flag))
	if err := root.Execute(); err != nil {
		t.Fatalf("draugr %s %s: %v", strings.Join(path, " "), flag, err)
	}
	return offline, ran
}
