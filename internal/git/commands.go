package git

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

// MakeOutputDir makes the folder dir for a scan's reports. It refuses one reached through a link that
// the repository in the current directory has committed, since whoever wrote the repository chose where
// that leads. A link the operator made is not in a commit, and is followed.
func MakeOutputDir(ctx context.Context, dir string) error {
	at, err := os.Getwd()
	if err != nil {
		return err
	}
	rel := dir
	if filepath.IsAbs(dir) {
		if rel, err = filepath.Rel(at, dir); err != nil {
			rel = ".." // on another volume, so not in this directory
		}
	}
	if filepath.IsLocal(rel) {
		for _, part := range strings.Split(filepath.Clean(rel), string(filepath.Separator)) {
			at = filepath.Join(at, part)
			if info, err := os.Lstat(at); err != nil || info.Mode()&os.ModeSymlink == 0 {
				continue
			}
			cmd := exec.CommandContext(ctx, "git", "-C", filepath.Dir(at), "ls-files", "--error-unmatch", "--", filepath.Base(at)) // #nosec G204 -- a path the operator named
			if cmd.Run() == nil {
				return fmt.Errorf("%s is a link this repository commits, so reports are not written through it: name another folder", at)
			}
		}
	}
	return os.MkdirAll(dir, 0o750)
}

// RefuseCommitted refuses a folder that holds files a repository commits, for a folder whose contents
// a run trusts, such as a cache. A cached result stands in for a scan, and whoever can commit one
// decides what that scan is taken to have found. A folder a pipeline restored holds only untracked
// files, and one that does not exist yet holds none.
//
// The folder is judged where its links lead, so a link to a committed folder is that folder.
func RefuseCommitted(ctx context.Context, dir string) error {
	at, err := filepath.EvalSymlinks(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, "git", "-C", at, "ls-files", "-z", "--", ".") // #nosec G204 -- a path the operator named
	out, err := cmd.Output()
	if err != nil {
		if insideRepository(ctx, at) {
			return fmt.Errorf("whether the repository commits files in %s could not be read: %w", dir, err)
		}
		return nil
	}
	if first, _, found := strings.Cut(string(out), "\x00"); found {
		return fmt.Errorf("%s holds files this repository commits, such as %s, so its results are not used: name a folder the repository does not commit", dir, first)
	}
	return nil
}

// insideRepository reports whether git, or a folder named .git above dir, says dir is in a repository.
func insideRepository(ctx context.Context, dir string) bool {
	if exec.CommandContext(ctx, "git", "-C", dir, "rev-parse", "--git-dir").Run() == nil { // #nosec G204 -- a path the operator named
		return true
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return true
	}
	for {
		if _, err := os.Lstat(filepath.Join(abs, ".git")); err == nil {
			return true
		}
		up := filepath.Dir(abs)
		if up == abs {
			return false
		}
		abs = up
	}
}

// IgnoreRepositoryCommands has every git this process starts, and every git a tool it starts runs,
// ignore the commands a repository's own .git/config names for a status or a hook. A clone never
// brings that file, and a repository unpacked from an archive does.
//
// Through the environment, which git reads after the repository's configuration, and added to what
// the operator already sets there.
func IgnoreRepositoryCommands() {
	n, err := strconv.Atoi(os.Getenv("GIT_CONFIG_COUNT"))
	if err != nil || n < 0 {
		n = 0
	}
	for _, kv := range [][2]string{{"core.fsmonitor", "false"}, {"core.hooksPath", os.DevNull}} {
		_ = os.Setenv("GIT_CONFIG_KEY_"+strconv.Itoa(n), kv[0])
		_ = os.Setenv("GIT_CONFIG_VALUE_"+strconv.Itoa(n), kv[1])
		n++
	}
	_ = os.Setenv("GIT_CONFIG_COUNT", strconv.Itoa(n))
}
