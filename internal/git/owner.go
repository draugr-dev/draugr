package git

import (
	"context"
	"os/exec"
	"path"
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
	source := url
	if root, _, ok := Subdirectory(ctx, url); ok {
		source = root
	}
	_, err := exec.CommandContext(ctx, "git", "ls-remote", "--quiet", source, "HEAD").Output() // #nosec G204 -- the descriptor's own repository path
	if exit, ok := err.(*exec.ExitError); ok {
		if _, refused := OwnershipRefusal(string(exit.Stderr)); refused {
			return err
		}
	}
	return nil
}

// ResolveForClone is ResolveRevision for a caller that reports whether a scan can read the
// repository: a local one git would refuse to clone is an error, with git's words.
func ResolveForClone(ctx context.Context, url, revision string) (string, error) {
	commit, err := ResolveRevision(ctx, url, revision)
	if err != nil || !IsLocalPath(url) {
		return commit, err
	}
	if err := refusedForOwner(ctx, url); err != nil {
		return "", err
	}
	return commit, nil
}
