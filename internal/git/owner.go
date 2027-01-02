package git

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
)

// dubiousOwnership matches git refusing a repository another user owns, and the path it checked,
// which for a clone is the repository's .git folder rather than the folder that holds it.
var dubiousOwnership = regexp.MustCompile(`detected dubious ownership in repository at '([^']+)'`)

// OwnershipRefusal says what to do about git refusing a repository another user owns, and reports
// whether message is that refusal. Git explains it over several lines and ends a failed clone with
// a general one about access, so a reader shown one line sees neither the cause nor the setting.
// The path comes last, because a narrow column cuts the end.
func OwnershipRefusal(message string) (string, bool) {
	m := dubiousOwnership.FindStringSubmatch(message)
	if m == nil {
		return "", false
	}
	return "another user owns it; if trusted, add to Git's safe.directory: " + path.Clean(m[1]), true
}

// refusedForOwner returns git's error when it would refuse to clone the repository at url because
// another user owns it, and nil otherwise.
//
// Commands run inside a checkout ask whether its folder is trusted, and a clone asks about its .git
// folder. A safe.directory setting can name the first and not the second, and then `rev-parse`
// answers for a repository no scan can read. `ls-remote` opens the repository the way a clone does.
func refusedForOwner(ctx context.Context, url string) error {
	_, err := exec.CommandContext(ctx, "git", "ls-remote", "--quiet", cloned(ctx, url), "HEAD").Output() // #nosec G204 -- the descriptor's own repository path
	if exit, ok := err.(*exec.ExitError); ok {
		if _, refused := OwnershipRefusal(string(exit.Stderr)); refused {
			return err
		}
	}
	return nil
}

// cloned is the repository a scan of the local path url clones: the root of the checkout holding it, or
// url itself where it is in none, such as a bare repository.
func cloned(ctx context.Context, url string) string {
	if root, _, ok := Subdirectory(ctx, url); ok {
		return root
	}
	return url
}

// refusedInside reports whether err is git refusing a command run inside another user's checkout.
func refusedInside(err error) bool {
	exit, ok := errors.AsType[*exec.ExitError](err)
	return ok && dubiousOwnership.Match(exit.Stderr)
}

// refusedRoot is Subdirectory's answer where err is git refusing the checkout that holds dir because
// another user owns it: the root is the folder the refusal names.
//
// A bare repository is refused by its own folder, and a command run inside .git by that one. Neither is
// a work tree, and neither holds a .git, which a work tree's root always does.
func refusedRoot(dir string, err error) (root, rel string, ok bool) {
	exit, isExit := errors.AsType[*exec.ExitError](err)
	if !isExit {
		return "", "", false
	}
	m := dubiousOwnership.FindSubmatch(exit.Stderr)
	if m == nil {
		return "", "", false
	}
	root = string(m[1])
	if _, err := os.Lstat(filepath.Join(root, ".git")); err != nil {
		return "", "", false
	}
	// Git names the root with every symbolic link followed, so dir is compared the same way.
	at, err := filepath.Abs(dir)
	if err != nil {
		return "", "", false
	}
	if at, err = filepath.EvalSymlinks(at); err != nil {
		return "", "", false
	}
	rel, err = filepath.Rel(filepath.FromSlash(root), at)
	if err != nil || !filepath.IsLocal(rel) {
		return "", "", false
	}
	if rel == "." {
		rel = ""
	}
	return root, filepath.ToSlash(rel), true
}

// refusesInside reports whether git refuses commands run inside the checkout at path because
// another user owns it.
func refusesInside(ctx context.Context, path string) bool {
	_, err := exec.CommandContext(ctx, "git", "-C", path, "rev-parse", "--git-dir").Output() // #nosec G204 -- the descriptor's own repository path
	return refusedInside(err)
}

// ResolveForClone is ResolveRevision for a caller that reports whether a scan can read the
// repository: a local one git would refuse to clone is an error, with git's words.
//
// The other way around, a git can refuse commands inside another user's checkout and still clone
// it. The repository then answers for itself, as it does to a clone.
func ResolveForClone(ctx context.Context, url, revision string) (string, error) {
	commit, err := ResolveRevision(ctx, url, revision)
	if IsLocalPath(url) && refusedInside(err) {
		if served, servedErr := resolveServed(ctx, cloned(ctx, url), revision); servedErr == nil {
			return served, nil
		}
	}
	if err != nil || !IsLocalPath(url) {
		return commit, err
	}
	if err := refusedForOwner(ctx, url); err != nil {
		return "", err
	}
	return commit, nil
}
