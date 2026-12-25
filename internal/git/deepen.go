package git

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// deepenTimeout bounds the fetch that deepens a shallow clone from a source on this machine. A local
// fetch moves objects through a pipe rather than over a network, and most histories arrive in
// seconds; past this, the clone stays shallow rather than holding up the scan.
const deepenTimeout = 2 * time.Minute

// deepening holds one lock per clone. A run shares one checkout between its jobs, and two jobs on it,
// such as those of two components naming one repository, could otherwise run two fetches into one
// object store at once.
var deepening sync.Map

// DeepenFromLocalSource fetches the whole history into clone, a shallow clone Draugr made, from the
// repository on this machine it was cloned from, and reports whether it fetched.
//
// It fetches only where clone's origin is a directory on this machine, named by an absolute path or
// a file:// URL, clone is shallow, and clone is neither a partial nor a sparse clone. Otherwise it
// returns false and no error without running a fetch. A remote is never deepened, because its whole
// history would come over the network for a question about a few lines, and a partial clone holds
// history whose blobs it chose not to fetch.
//
// Every git command runs in clone, whose configuration Draugr wrote, and none in the source. The
// source is the repository being scanned, and a git command run inside it runs the commands its
// configuration and hooks name. The history reaches clone through git-upload-pack, which avoids the
// served repository's dangerous configuration and hooks; it is the exposure `clone --no-local`
// already takes. Only the file transport is allowed, so nothing in clone's configuration can send
// the fetch over a network.
//
// A checkout a Pool has made read-only has its .git made writable for the fetch and read-only again
// after it. The working tree is not touched.
func DeepenFromLocalSource(ctx context.Context, clone string) (bool, error) {
	gitDir := filepath.Join(clone, ".git")
	if info, err := os.Lstat(gitDir); err != nil || !info.IsDir() {
		return false, nil
	}
	lock, _ := deepening.LoadOrStore(gitDir, &sync.Mutex{})
	mu, _ := lock.(*sync.Mutex)
	mu.Lock()
	defer mu.Unlock()

	ctx, cancel := context.WithTimeout(ctx, deepenTimeout)
	defer cancel()
	// --git-dir, so git reads this clone's repository and never one it finds above it.
	inClone := func(args ...string) ([]byte, error) {
		return historyGit(ctx, clone, append([]string{"--git-dir=" + gitDir}, args...)...)
	}
	// Every scope, as git applies them in this clone: a sparse checkout records itself in the
	// clone's per-worktree configuration rather than its own.
	listed, err := inClone("config", "--list", "-z")
	switch {
	case err != nil && strings.Contains(err.Error(), "not a git repository"):
		return false, nil
	case err != nil:
		return false, deepenFailure(ctx, "git config", err)
	}
	settings := configList(listed)
	if _, ok := settings["remote.origin.url"]; !ok || partialOrSparse(settings) {
		return false, nil
	}
	// The URL a fetch would use, after any rewrite the user's configuration makes.
	url, err := inClone("remote", "get-url", "origin")
	if err != nil {
		return false, deepenFailure(ctx, "git remote", err)
	}
	source := localSource(strings.TrimSpace(string(url)))
	if source == "" {
		return false, nil
	}
	shallow, err := inClone("rev-parse", "--is-shallow-repository")
	if err != nil {
		return false, deepenFailure(ctx, "git rev-parse", err)
	}
	if strings.TrimSpace(string(shallow)) != "true" {
		return false, nil
	}

	if info, err := os.Lstat(gitDir); err == nil && info.Mode().Perm()&0o200 == 0 {
		chmodTree(gitDir, 0o755, 0o644)
		defer chmodTree(gitDir, 0o555, 0o444)
	}
	// No submodule is fetched, and no maintenance runs afterwards: git starts that in the background,
	// where it would still be writing to the clone after the scan had moved on.
	if _, err := historyGit(ctx, clone, "-c", "protocol.file.allow=always", "--git-dir="+gitDir,
		"fetch", "--quiet", "--unshallow", "--no-recurse-submodules", "--no-auto-maintenance", "origin"); err != nil {
		return false, deepenFailure(ctx, "git fetch from "+source, err)
	}
	return true, nil
}

// localSource is the directory on this machine that url names, or "" where it names none: a remote,
// a relative path, or a path that is not a directory.
func localSource(url string) string {
	path := strings.TrimPrefix(url, "file://")
	if !filepath.IsAbs(path) {
		return ""
	}
	if info, err := os.Stat(path); err != nil || !info.IsDir() {
		return ""
	}
	return path
}

// partialOrSparse reports whether a clone's configuration says it is a partial clone, with objects
// left on its promisor remote, or a sparse checkout.
func partialOrSparse(settings map[string]string) bool {
	for _, key := range []string{"extensions.partialclone", "remote.origin.promisor", "remote.origin.partialclonefilter", "core.sparsecheckout"} {
		v, ok := settings[key]
		switch strings.ToLower(v) {
		case "false", "no", "off", "0":
			continue
		}
		if ok {
			return true
		}
	}
	return false
}

// configList reads `git config --list -z`: each entry a key, then a newline and its value where it
// has one. Where a key appears twice the last is kept, as git keeps it for a setting of one value.
func configList(out []byte) map[string]string {
	settings := map[string]string{}
	for entry := range strings.SplitSeq(string(out), "\x00") {
		if entry == "" {
			continue
		}
		key, value, _ := strings.Cut(entry, "\n")
		settings[key] = value
	}
	return settings
}

// deepenFailure words a git call that failed while deepening a clone.
func deepenFailure(ctx context.Context, what string, err error) error {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return fmt.Errorf("%s did not answer within %s", what, deepenTimeout)
	}
	return fmt.Errorf("%s: %w", what, err)
}
