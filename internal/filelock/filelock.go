// Package filelock holds a lock on a file across processes, for work on a directory that several
// Draugr runs share.
package filelock

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// errHeld is tryLock's answer while another holder has the file.
var errHeld = errors.New("the lock is held")

// retryEvery is how often Acquire asks again for a lock somebody else holds.
const retryEvery = 100 * time.Millisecond

// Acquire takes the lock on path, making the file and its directory when they are missing, and
// waits while another holder has it, until ctx ends. The operating system lets the lock go when its
// holder exits, however it exits, so a killed run never leaves one behind.
//
// The file stays after release. Removing it would let one process lock the removed file while
// another locks a new one of the same name, and both would hold "the" lock.
func Acquire(ctx context.Context, path string) (release func(), err error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil { // #nosec G703 -- the caller names the lock file
		return nil, fmt.Errorf("lock %s: %w", path, err)
	}
	tick := time.NewTicker(retryEvery)
	defer tick.Stop()
	for {
		release, err := tryLock(path)
		if err == nil {
			return release, nil
		}
		if !errors.Is(err, errHeld) {
			return nil, fmt.Errorf("lock %s: %w", path, err)
		}
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("lock %s: %w", path, ctx.Err())
		case <-tick.C:
		}
	}
}
