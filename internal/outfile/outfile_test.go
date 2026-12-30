package outfile

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path) // #nosec G304 -- a file the test made
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// A repository can hold a link where a report goes.
func TestAReportReplacesALinkAndNotWhatItPointsAt(t *testing.T) {
	dir, outside := t.TempDir(), filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(outside, []byte("theirs"), 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "report.json")
	if err := os.Symlink(outside, path); err != nil {
		t.Fatal(err)
	}
	if err := Write(path, 0o600, []byte("report")); err != nil {
		t.Fatal(err)
	}
	if read(t, outside) != "theirs" || read(t, path) != "report" {
		t.Errorf("outside %q, report %q", read(t, outside), read(t, path))
	}
}

func TestAFailedReportLeavesTheLastOne(t *testing.T) {
	path := filepath.Join(t.TempDir(), "report.json")
	if err := Write(path, 0o600, []byte("last")); err != nil {
		t.Fatal(err)
	}
	broken := errors.New("broken")
	err := Render(path, 0o600, func(w io.Writer) error { _, _ = w.Write([]byte("half")); return broken })
	if !errors.Is(err, broken) || read(t, path) != "last" {
		t.Errorf("%v, and the report holds %q", err, read(t, path))
	}
	if left, _ := os.ReadDir(filepath.Dir(path)); len(left) != 1 {
		t.Errorf("%d files left, want the report alone", len(left))
	}
	if err := Write(filepath.Join(path, "below-a-file"), 0o600, nil); err == nil {
		t.Error("no error for a folder that is not there")
	}
}
