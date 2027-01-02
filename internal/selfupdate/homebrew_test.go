package selfupdate

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestUpdateCommand(t *testing.T) {
	install := func(t *testing.T, dir string, receipt bool) string {
		t.Helper()
		root := t.TempDir()
		exe := filepath.Join(root, filepath.FromSlash(dir), "draugr")
		if err := os.MkdirAll(filepath.Dir(exe), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(exe, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if receipt {
			if err := os.WriteFile(filepath.Join(filepath.Dir(filepath.Dir(exe)), "INSTALL_RECEIPT.json"), []byte("{}"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		// The path somebody runs is the link Homebrew puts on PATH.
		link := filepath.Join(root, "draugr-link")
		if err := os.Symlink(exe, link); err != nil {
			t.Skip("no symlinks here:", err)
		}
		return link
	}
	for name, tc := range map[string]struct {
		dir      string
		receipt  bool
		want     string
		homebrew bool
	}{
		"homebrew":               {"Cellar/draugr/1.2.3/bin", true, "brew upgrade draugr", true},
		"another formula's name": {"Cellar/draugr-next/1.2.3/bin", true, "brew upgrade draugr-next", true},
		"no receipt":             {"Cellar/draugr/1.2.3/bin", false, "draugr self-update", false},
		"not a cellar":           {"opt/draugr/1.2.3/bin", true, "draugr self-update", false},
		"a folder on PATH":       {"bin", false, "draugr self-update", false},
	} {
		t.Run(name, func(t *testing.T) {
			exe := install(t, tc.dir, tc.receipt)
			orig := resolveExe
			resolveExe = func() (string, error) { return exe, nil }
			t.Cleanup(func() { resolveExe = orig })
			if got, homebrew := UpdateCommand(); got != tc.want || homebrew != tc.homebrew {
				t.Errorf("UpdateCommand() = %q, %v, want %q, %v", got, homebrew, tc.want, tc.homebrew)
			}
		})
	}

	orig := resolveExe
	resolveExe = func() (string, error) { return "", errors.New("unknown") }
	t.Cleanup(func() { resolveExe = orig })
	if got, homebrew := UpdateCommand(); got != "draugr self-update" || homebrew {
		t.Errorf("with no path to read, UpdateCommand() = %q, %v", got, homebrew)
	}
}
