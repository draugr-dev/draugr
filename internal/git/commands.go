package git

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strconv"
	"strings"
)

// MakeOutputDir makes the folder dir for a scan's reports. It refuses one reached through a link that
// a repository commits, since whoever wrote the repository chose where that leads. A link the operator
// made is not in a commit, and is followed.
//
// Each folder of the whole path is asked about, in the repository that holds it, and a link is followed
// only where git lists it as untracked. Looking for it among the committed files would miss one
// committed under another spelling, which a disk that ignores case opens. Where git cannot answer for a
// link inside a repository, the link is refused.
func MakeOutputDir(ctx context.Context, dir string) error {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	at := filepath.VolumeName(abs) + string(filepath.Separator)
	for _, part := range strings.Split(strings.TrimPrefix(abs, at), string(filepath.Separator)) {
		parent := at
		at = filepath.Join(at, part)
		if info, err := os.Lstat(at); err != nil || info.Mode()&os.ModeSymlink == 0 {
			continue
		}
		if err := RefuseCommittedRepository(ctx, parent); err != nil {
			return fmt.Errorf("%s is a link, so reports are not written through it: %w", at, err)
		}
		out, err := exec.CommandContext(ctx, "git", "-C", parent, "ls-files", "--others", "--", ":(literal)"+part).Output() // #nosec G204 -- a path the operator named
		if (err == nil && len(out) == 0) || (err != nil && insideRepository(ctx, parent)) {
			return fmt.Errorf("%s is a link this repository commits, or git could not say that it does not, so reports are not written through it: name another folder", at)
		}
	}
	return os.MkdirAll(dir, 0o750)
}

// RefuseCommitted refuses a folder that holds files a repository commits, for a folder whose contents
// a run trusts, such as a cache. A cached result stands in for a scan, and whoever can commit one
// decides what that scan is taken to have found. A folder a pipeline restored holds only untracked
// files, and one that does not exist yet holds none.
//
// The folder is judged where its links lead, so a link to a committed folder is that folder, and
// without regard to case, since a disk may open it under another spelling. The files that only keep an
// empty folder in a repository are no result, and are let through.
func RefuseCommitted(ctx context.Context, dir string) error {
	at, err := filepath.EvalSymlinks(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := RefuseCommittedRepository(ctx, at); err != nil {
		return err
	}
	prefix, err := exec.CommandContext(ctx, "git", "-C", at, "rev-parse", "--show-prefix").Output() // #nosec G204 -- a path the operator named
	var out []byte
	if err == nil {
		out, err = exec.CommandContext(ctx, "git", "-C", at, "ls-files", "-z", "--", // #nosec G204 -- a path the operator named
			":(top,icase,literal)"+strings.TrimSuffix(string(prefix), "\n")).Output()
	}
	if err != nil {
		if insideRepository(ctx, at) {
			return fmt.Errorf("whether the repository commits files in %s could not be read: %w", dir, err)
		}
		return nil
	}
	for _, file := range strings.Split(strings.TrimSuffix(string(out), "\x00"), "\x00") {
		if name := path.Base(file); file == "" || name == ".gitkeep" || name == ".gitignore" {
			continue
		}
		return fmt.Errorf("%s holds files this repository commits, such as %s, so its results are not used: name a folder the repository does not commit", dir, file)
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
