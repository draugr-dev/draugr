package toolexec

import (
	"context"
	"testing"

	"github.com/draugr-dev/draugr/internal/netpolicy"
)

// Offline, a tool that loads Go modules must not download one, whatever proxy the operator's
// environment or the scanner's own variables name. Online, their choice stands.
func TestOfflineToolsRunWithTheModuleProxyOff(t *testing.T) {
	t.Setenv("GOPROXY", "https://proxy.example.com")
	printProxy := []string{"sh", "-c", `printf %s "$GOPROXY"`}
	run := func() string {
		t.Helper()
		out, err := RunWithEnv(context.Background(), t.TempDir(), printProxy, []string{"GOPROXY=https://scanner.example.com,direct"})
		if err != nil {
			t.Fatal(err)
		}
		return string(out)
	}

	if got := run(); got != "https://scanner.example.com,direct" {
		t.Errorf("online, GOPROXY = %q, want the scanner's own", got)
	}
	netpolicy.SetOffline(true)
	t.Cleanup(func() { netpolicy.SetOffline(false) })
	if got := run(); got != "off" {
		t.Errorf("offline, GOPROXY = %q, want off", got)
	}
	out, err := Run(context.Background(), t.TempDir(), printProxy)
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != "off" {
		t.Errorf("offline, a tool run with no environment of its own saw GOPROXY = %q, want off", out)
	}
}
