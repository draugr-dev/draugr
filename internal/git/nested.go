package git

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
)

// RefuseCommittedRepository refuses a path for which git would answer from a folder of files that a
// repository commits, rather than from that repository.
//
// Git takes any folder holding HEAD, objects and refs for a bare repository, and looks for one in each
// folder on its way up to a .git. Nothing stops a repository from committing such files, and git asked
// from there reads the history, the index and the configuration they hold: whoever wrote them decides
// which commit is scanned and which files read as untracked. A bare repository the operator has on disk
// is in no commit, and is accepted.
func RefuseCommittedRepository(ctx context.Context, dir string) error {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	// Git looks upward from where the links lead. A folder that does not exist has no answer to give.
	at, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return nil //nolint:nilerr // git's own error about the folder is the one to report
	}
	var found []string
	for {
		if _, err := os.Lstat(filepath.Join(at, ".git")); err == nil {
			break
		}
		if looksLikeRepository(at) {
			found = append(found, at)
		}
		up := filepath.Dir(at)
		if up == at {
			return nil // in no checkout, so nothing committed it
		}
		at = up
	}
	for _, folder := range found {
		rel, err := filepath.Rel(at, filepath.Join(folder, "HEAD"))
		if err != nil {
			return err
		}
		untracked, err := exec.CommandContext(ctx, "git", "-C", at, "ls-files", "--others", "--", ":(literal)"+filepath.ToSlash(rel)).Output() // #nosec G204 -- a folder above a path the operator named
		if err != nil || len(untracked) == 0 {
			return fmt.Errorf("%s holds files that make git read it as a repository of its own, and the repository at %s commits them: rename its HEAD file", folder, at)
		}
	}
	return nil
}

// looksLikeRepository reports whether git could take dir itself, not a .git in it, for a repository. A
// commondir file names another folder to read objects and refs from, so those need not be here. Looser
// than git, which also reads what HEAD says: a folder git would pass over is refused, never the reverse.
func looksLikeRepository(dir string) bool {
	holds := func(name string) bool {
		_, err := os.Lstat(filepath.Join(dir, name))
		return err == nil
	}
	return holds("HEAD") && (holds("commondir") || holds("objects") && holds("refs"))
}

// refuseLocal is RefuseCommittedRepository for a repository's url, which may be a remote.
func refuseLocal(ctx context.Context, url string) error {
	if !IsLocalPath(url) {
		return nil
	}
	return RefuseCommittedRepository(ctx, url)
}
