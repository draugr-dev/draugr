package cli

import (
	"bytes"
	"strings"
	"testing"
)

// A group given a name it does not have fails, lists the ones it does, and writes nothing to stdout,
// where a script may be saving the output. Given no name it prints its help.
func TestAGroupRefusesANameItDoesNotHave(t *testing.T) {
	run := func(args ...string) (string, error) {
		cmd := newRootCommand()
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(&bytes.Buffer{})
		cmd.SetArgs(args)
		err := cmd.Execute()
		return out.String(), err
	}
	for group, has := range map[string]string{"completion": "bash, fish, powershell, zsh", "tools": "install", "feeds": "update", "config": "show"} {
		out, err := run(group, "nope")
		if err == nil || !strings.Contains(err.Error(), `unknown command "nope" for "draugr `+group+`"; use one of: `) || !strings.Contains(err.Error(), has) {
			t.Errorf("%s nope: %v", group, err)
		}
		if out != "" {
			t.Errorf("%s nope printed %q", group, out)
		}
		if out, err := run(group); err != nil || !strings.Contains(out, "Available Commands") {
			t.Errorf("%s: %v, %q", group, err, out)
		}
	}
	if _, err := run("completion", "bash"); err != nil {
		t.Errorf("completion bash: %v", err)
	}
}
