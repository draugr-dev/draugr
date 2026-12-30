// Package outfile writes the files a scan leaves behind.
//
// A report's folder is often inside the repository that was scanned, so what is already at a report's
// path may be the repository's. Each file is written beside its place and moved onto it, which
// replaces a link rather than writing through it to a file elsewhere, and leaves no half-written
// report where a run was stopped.
package outfile

import (
	"crypto/rand"
	"io"
	"os"
	"path/filepath"
)

// Render puts at path what render writes, with the permissions mode asks for, less the umask. On an
// error, what was at path stays.
func Render(path string, mode os.FileMode, render func(io.Writer) error) (err error) {
	name := filepath.Join(filepath.Dir(path), ".draugr-out-"+rand.Text())
	f, err := os.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode) // #nosec G304 -- a new file in the folder the operator named
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = os.Remove(f.Name())
		}
	}()
	if err := render(f); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

// Write puts b at path.
func Write(path string, mode os.FileMode, b []byte) error {
	return Render(path, mode, func(w io.Writer) error {
		_, err := w.Write(b)
		return err
	})
}
