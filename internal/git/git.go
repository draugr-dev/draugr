// Package git provides repository checkouts for scanners that operate on source trees.
package git

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
)

// Tree is a materialized copy of a repository, and the revision it actually holds.
//
// The resolved revision matters because a descriptor usually does not name one: `revision` is
// empty far more often than not, meaning "the default branch", which is a moving answer. A report
// that cannot say which commit it describes cannot be reproduced or compared, and that is the
// entire justification for scanning a committed revision in the first place.
type Tree struct {
	// Dir is the checkout on disk.
	Dir string
	// Revision is the SHA that was materialized, as `git rev-parse HEAD` reports it. Empty only
	// when git could not be asked, which is not worth failing a scan over.
	Revision string
	// Dirty counts uncommitted files in the source. For a clone they are what the tree is
	// missing; for a working-tree copy they are what it uniquely contains. WorkingTree says
	// which, so nothing has to infer it from a count.
	Dirty int
	// DirtyUnread is why git could not count them, and empty when it did. Dirty is 0 then, which on
	// its own would read as a clean checkout.
	DirtyUnread string
	// WorkingTree reports that this copy came from a checkout on disk, uncommitted work included,
	// rather than from a commit. So it is not reproducible.
	WorkingTree bool
}

// Checkout clones url into a fresh temporary directory, materializing only what scope allows.
// With an empty revision it does a shallow clone of the default branch; otherwise it clones and
// checks out revision. The returned cleanup removes the directory (call it even on error paths
// that returned a dir).
func Checkout(ctx context.Context, url, revision string, scope Scope) (tree Tree, cleanup func(), err error) {
	if notRepository(ctx, url) {
		return Tree{}, nil, errNotRepository
	}
	if err := refuseLocal(ctx, url); err != nil {
		return Tree{}, nil, err
	}
	dir, err := os.MkdirTemp("", tempPrefix(repoPrefix))
	if err != nil {
		return Tree{}, nil, err
	}
	cleanup = func() { _ = os.RemoveAll(dir) }

	// Both optimizations are off when history is wanted. A shallow clone has no history, and a
	// partial one has history whose blobs were never fetched, which walks commits it cannot read and
	// finds nothing in them.
	keep := selected(scope.Paths)
	sparse := len(keep) > 0 && !scope.History
	// --no-local reads a source on this machine the way it reads a remote one. A local clone links
	// or copies the source's object files one at a time and stops at any that a process writing to
	// that repository replaced during the walk, and it ignores --depth and --filter. A URL is
	// unaffected by the flag.
	cloneArgs := []string{"clone", "--quiet", "--no-local"}
	if revision == "" && !scope.History {
		cloneArgs = append(cloneArgs, "--depth", "1")
	}
	if sparse {
		// --sparse starts the working tree at the root files only, and --filter leaves the
		// blobs under the directories we never ask for unfetched. Together they are the
		// difference between scoping a monorepo and downloading one to delete most of it.
		cloneArgs = append(cloneArgs, "--sparse", "--filter=blob:none")
	}
	cloneArgs = append(cloneArgs, url, dir)

	if err := gitRun(ctx, cloneArgs...); err != nil {
		if !sparse {
			cleanup()
			return Tree{}, nil, fmt.Errorf("git clone: %w", err)
		}
		// Partial clone needs the server's cooperation and sparse checkout needs a recent git.
		// Neither is a reason to refuse to scan: fall back to a full clone and cut the tree down
		// afterwards, which produces the same tree by a slower route.
		if err := retryPlain(ctx, dir, url, revision); err != nil {
			cleanup()
			return Tree{}, nil, err
		}
		if err := requirePaths(ctx, dir, keep); err != nil {
			cleanup()
			return Tree{}, nil, err
		}
		if err := prune(dir, scope, true); err != nil {
			cleanup()
			return Tree{}, nil, fmt.Errorf("restrict checkout to paths: %w", err)
		}
		return resolved(ctx, dir, url), cleanup, nil
	}

	if revision != "" {
		if err := checkoutRevision(ctx, dir, url, revision); err != nil {
			cleanup()
			return Tree{}, nil, err
		}
	}
	if err := requirePaths(ctx, dir, keep); err != nil {
		cleanup()
		return Tree{}, nil, err
	}
	if sparse {
		args := append([]string{"-C", dir, "sparse-checkout", "set", "--no-cone"}, sparsePatterns(keep)...)
		if err := gitRun(ctx, args...); err != nil {
			cleanup()
			return Tree{}, nil, fmt.Errorf("git sparse-checkout: %w", err)
		}
	}
	if scope.History && len(keep) > 0 {
		// Sparse checkout was skipped, so the tree still holds everything. Cut it down the slow
		// way, which produces the same tree.
		if err := prune(dir, scope, true); err != nil {
			cleanup()
			return Tree{}, nil, fmt.Errorf("restrict checkout to paths: %w", err)
		}
	} else if len(scope.Ignore) > 0 {
		if err := prune(dir, scope, false); err != nil {
			cleanup()
			return Tree{}, nil, fmt.Errorf("apply ignore: %w", err)
		}
	}
	return resolved(ctx, dir, url), cleanup, nil
}

// requirePaths refuses a selected entry the checked-out commit does not hold.
//
// Read from the commit's trees, which a partial clone has fetched, so it costs no blob and works
// before sparse checkout has materialized anything.
func requirePaths(ctx context.Context, dir string, keep []string) error {
	if len(keep) == 0 {
		return nil
	}
	missing := missingPaths(keep, func(rel string) bool {
		return gitRun(ctx, "-C", dir, "rev-parse", "--verify", "--quiet", "HEAD:"+rel) == nil
	})
	if len(missing) == 0 {
		return nil
	}
	head, _ := exec.CommandContext(ctx, "git", "-C", dir, "rev-parse", "HEAD").Output() // #nosec G204 -- Draugr's own temporary checkout
	return errMissingPaths(missing, strings.TrimSpace(string(head)))
}

// resolved reports the tree, the commit it holds, and what the scan is therefore not seeing.
//
// A local checkout with edits in it is the normal state of somewhere someone is working. The
// useful form of that fact is the report saying which commit it read and how much of the tree it
// left out, not a warning on every run.
//
// Best effort on both counts: a checkout that cannot be interrogated still scans. Failing a scan
// because `rev-parse` did not answer would trade a whole result for a line of provenance.
//
// Both of Checkout's exit paths go through here, so neither can forget one of the two.
func resolved(ctx context.Context, dir, source string) Tree {
	t := Tree{Dir: dir}
	t.Dirty, t.DirtyUnread = UncommittedFiles(ctx, source)
	out, err := exec.CommandContext(ctx, "git", "-C", dir, "rev-parse", "HEAD").Output() // #nosec G204 -- Draugr's own temporary checkout
	if err != nil {
		return t
	}
	t.Revision = strings.TrimSpace(string(out))
	return t
}

// retryPlain re-clones url into dir without sparse checkout, for a server or a git that could
// not do it the fast way. dir already exists and may hold a partial clone.
func retryPlain(ctx context.Context, dir, url, revision string) error {
	if err := emptyDir(dir); err != nil {
		return err
	}
	args := []string{"clone", "--quiet", "--no-local"}
	if revision == "" {
		args = append(args, "--depth", "1")
	}
	args = append(args, url, dir)
	if err := gitRun(ctx, args...); err != nil {
		return fmt.Errorf("git clone: %w", err)
	}
	if revision != "" {
		return checkoutRevision(ctx, dir, url, revision)
	}
	return nil
}

// checkoutRevision checks out revision in the clone at dir.
//
// A clone over the transport holds what the source's branches, tags and HEAD reach. A commit only a
// pull-request ref or nothing reaches is in a repository on this machine and not in that clone, so
// for a local source the second attempt is a local clone, which copies every object. It can stop on a
// concurrent writer, which the first attempt cannot, and it is taken only for such a commit.
func checkoutRevision(ctx context.Context, dir, url, revision string) error {
	err := gitRun(ctx, "-C", dir, "checkout", "--quiet", revision)
	if err != nil && IsLocalPath(url) {
		if err := emptyDir(dir); err != nil {
			return err
		}
		if err := gitRun(ctx, "clone", "--quiet", url, dir); err != nil {
			return fmt.Errorf("git clone: %w", err)
		}
		err = gitRun(ctx, "-C", dir, "checkout", "--quiet", revision)
	}
	if err != nil {
		return fmt.Errorf("git checkout %q: %w", revision, err)
	}
	return nil
}

// emptyDir removes what dir holds and keeps dir.
func emptyDir(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if err := os.RemoveAll(filepath.Join(dir, e.Name())); err != nil {
			return err
		}
	}
	return nil
}

// gitRun runs git. A var so a test can make one invocation fail. The fallback below is taken only
// when a server refuses a partial clone, which is not something a local fixture can be asked to
// do, and an untested fallback is one that breaks for whoever self-hosts.
var gitRun = func(ctx context.Context, args ...string) error {
	cmd := exec.CommandContext(ctx, "git", args...) // #nosec G204 -- args are constructed, not shell-interpreted
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%w: %s", err, out)
	}
	return nil
}

// UncommittedFiles counts a local repository's uncommitted changes: 0 when there are none, or when
// url has no working tree to hold any. unread is why git could not count them, and empty otherwise.
//
// Exists because a local path is cloned like any other source: the scan sees the *committed*
// state, not the files on disk. That is right. A scan has to describe a revision someone else can
// reproduce. And it is invisible, so a change that introduces a finding passes until it is
// committed. A count git refuses is returned as unread rather than failing the scan, which read the
// commit all the same: a gate that fails on uncommitted files then fails on not knowing.
func UncommittedFiles(ctx context.Context, url string) (n int, unread string) {
	if !IsLocalPath(url) {
		return 0, ""
	}
	// -uall names each untracked file rather than the folder holding it, so a folder an earlier run
	// wrote its reports into can have those reports left out and anything else in it still counted.
	// -z keeps a path with a space or a quote in it whole.
	args := append([]string{"-C", url, "status", "--porcelain", "-z", "--untracked-files=all", "--", "."}, ownExcludes(ctx, url)...)
	status := exec.CommandContext(ctx, "git", args...) // #nosec G204 -- the descriptor's own repository path and Draugr's own files
	status.Env = append(os.Environ(), "LC_ALL=C")      // uncountedReason reads git's words
	out, err := status.Output()
	if err != nil {
		return 0, uncountedReason(err)
	}
	root, err := exec.CommandContext(ctx, "git", "-C", url, "rev-parse", "--show-toplevel").Output() // #nosec G204 -- the descriptor's own repository path
	if err != nil {
		return 0, uncountedReason(err)
	}
	top := strings.TrimSpace(string(root))
	held := map[string]bool{} // folder → whether it holds a report Draugr wrote
	entries := strings.Split(string(out), "\x00")
	for i := 0; i < len(entries); i++ {
		e := entries[i]
		if len(e) < 4 {
			continue
		}
		if strings.ContainsAny(e[:2], "RC") {
			i++ // a rename or copy is followed by the path it came from, which is the same change
		}
		path := filepath.Join(top, filepath.FromSlash(e[3:]))
		if IsEarlierRunsOutput(held, path) {
			continue
		}
		n++
	}
	return n, ""
}

// uncountedReason is why git could not list a checkout's uncommitted files, or "" where there is no
// checkout to hold any: a folder in no repository, whose clone says so, and a bare repository.
func uncountedReason(err error) string {
	exit, ok := errors.AsType[*exec.ExitError](err)
	if !ok {
		return "" // git did not start, and then neither did the clone
	}
	said := string(exit.Stderr)
	if dubiousOwnership.MatchString(said) {
		return "another user owns the checkout; if trusted, add it to Git's safe.directory"
	}
	if strings.Contains(said, "not a git repository") || strings.Contains(said, "must be run in a work tree") {
		return ""
	}
	line, _, _ := strings.Cut(strings.TrimSpace(said), "\n")
	return "git status failed: " + cmp.Or(strings.TrimPrefix(line, "fatal: "), exit.Error())
}

// reportNames are the files a run writes into its output folder, one for each report format.
// pkg/report's tests hold this list to its own table of names, which cannot be imported here.
var reportNames = map[string]bool{
	"report.json": true, "results.sarif": true, "report.md": true, "report.html": true,
	"report.junit.xml": true, "report.txt": true, "openvex.json": true, "code-scanning.sarif": true,
	"evidence.txt": true, "gl-sast-report.json": true, "gl-secret-detection-report.json": true,
	"gl-dependency-scanning-report.json": true, "gl-container-scanning-report.json": true,
	"gl-code-quality-report.json": true, "gl-sbom-draugr.cdx.json": true,
}

// sbomSuffixes are the endings pkg/sbom gives a document in each format it writes. Its tests hold
// every name it writes to IsReportName, since it cannot be imported here either.
var sbomSuffixes = []string{".cdx.json", ".cdx.xml", ".spdx.json", ".spdx", ".sbom"}

// IsReportName reports whether name is what a run calls one of the files it writes into an output
// folder: a report, or a software bill of materials, which pkg/sbom names `sbom-` and then the
// project or the component and target.
func IsReportName(name string) bool {
	if reportNames[name] {
		return true
	}
	if !strings.HasPrefix(name, "sbom-") {
		return false
	}
	for _, suffix := range sbomSuffixes {
		if strings.HasSuffix(name, suffix) && len(name) > len("sbom-")+len(suffix) {
			return true
		}
	}
	return false
}

// IsEarlierRunsOutput reports whether the file at path is one an earlier run wrote: a name a run
// gives a report (IsReportName), in a folder whose report.json or results.sarif says, by its
// content, that Draugr wrote it (DirHoldsReportDraugrWrote). held remembers each folder's answer
// and may be nil.
func IsEarlierRunsOutput(held map[string]bool, path string) bool {
	return IsReportName(filepath.Base(path)) && DirHoldsReportDraugrWrote(held, filepath.Dir(path))
}

// DirHoldsReportDraugrWrote reports whether dir holds a report.json or results.sarif whose
// content says Draugr wrote it, remembering the answer in held where held is not nil.
//
// What marks a folder as an earlier run's output, wherever `-o` put it. The name alone would also
// take in a reader's own report.json, which is work the scan did not read, so the file is read and
// has to say Draugr wrote it: report.json opens with Draugr's version and the SARIF names Draugr as
// its tool.
func DirHoldsReportDraugrWrote(held map[string]bool, dir string) bool {
	if v, ok := held[dir]; ok {
		return v
	}
	v := draugrJSON(filepath.Join(dir, "report.json")) || draugrSARIF(filepath.Join(dir, "results.sarif"))
	if held != nil {
		held[dir] = v
	}
	return v
}

func draugrJSON(path string) bool {
	data, err := os.ReadFile(path) // #nosec G304 -- a file in the repository being scanned, read to see who wrote it
	if err != nil {
		return false
	}
	var doc struct {
		Draugr struct {
			Version string `json:"version"`
		} `json:"draugr"`
	}
	return json.Unmarshal(data, &doc) == nil && doc.Draugr.Version != ""
}

func draugrSARIF(path string) bool {
	data, err := os.ReadFile(path) // #nosec G304 -- a file in the repository being scanned, read to see who wrote it
	if err != nil {
		return false
	}
	var doc struct {
		Runs []struct {
			Tool struct {
				Driver struct {
					Name string `json:"name"`
				} `json:"driver"`
			} `json:"tool"`
		} `json:"runs"`
	}
	if json.Unmarshal(data, &doc) != nil {
		return false
	}
	for _, r := range doc.Runs {
		if r.Tool.Driver.Name == "Draugr" {
			return true
		}
	}
	return false
}

// DefaultOutput is the folder, relative to a repository, where the console suggests a run write its
// reports. It is left out of the count of uncommitted files whether or not this run writes there,
// because an earlier run that followed the suggestion did.
const DefaultOutput = ".draugr/out"

type ownOutputKey struct{}

type ownInputsKey struct{}

// WithOwnOutput records the folders this run writes its reports into, so UncommittedFiles leaves
// them out. Reports written inside the repository are Draugr's output rather than the reader's
// work, and counting them would tell the reader a scan left out files that are only its own reports.
func WithOwnOutput(ctx context.Context, dirs ...string) context.Context {
	var abs []string
	for _, d := range dirs {
		if d == "" {
			continue
		}
		if a, err := filepath.Abs(d); err == nil {
			abs = append(abs, a)
		}
	}
	return context.WithValue(ctx, ownOutputKey{}, abs)
}

// WithOwnInputs records the files that configure this run, the descriptor, its fragments and a
// configuration file, so UncommittedFiles leaves them out. They say how to scan the repository and
// are not code the scan reads, so a descriptor `draugr init` has just written, and nobody has
// committed yet, is no file the scan left out.
func WithOwnInputs(ctx context.Context, files ...string) context.Context {
	var abs []string
	for _, f := range files {
		if f == "" {
			continue
		}
		if a, err := filepath.Abs(f); err == nil {
			abs = append(abs, a)
		}
	}
	return context.WithValue(ctx, ownInputsKey{}, abs)
}

// ownExcludes are the pathspecs that leave Draugr's own files inside repo out of `git status`:
// DefaultOutput, each folder WithOwnOutput recorded, and each file WithOwnInputs recorded, that lies
// inside repo.
func ownExcludes(ctx context.Context, repo string) []string {
	out := []string{":(exclude)" + DefaultOutput}
	root, err := filepath.Abs(repo)
	if err != nil {
		return out
	}
	dirs, _ := ctx.Value(ownOutputKey{}).([]string)
	inputs, _ := ctx.Value(ownInputsKey{}).([]string)
	for _, d := range append(slices.Clone(dirs), inputs...) {
		rel, err := filepath.Rel(root, d)
		if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			continue
		}
		out = append(out, ":(exclude)"+filepath.ToSlash(rel))
	}
	return out
}

// IsLocalPath reports whether url names a directory on this machine rather than a remote.
//
// Deliberately a filesystem question rather than a URL-parsing one: "." and "../service" and an
// absolute path are all local, and anything with a scheme or an scp-style host is not.
func IsLocalPath(url string) bool {
	if url == "" || strings.Contains(url, "://") {
		return false
	}
	if i := strings.Index(url, ":"); i > 0 && !strings.HasPrefix(url, "/") && !strings.HasPrefix(url, ".") {
		return false // scp-style, e.g. git@github.com:org/repo.git
	}
	info, err := os.Stat(url)
	return err == nil && info.IsDir()
}

// errNotRepository is the error for a local directory that no git repository holds.
//
// git's own words for it are `repository '<path>' does not exist`, about a directory that does,
// which sends a reader to check the path rather than to create the repository.
var errNotRepository = errors.New("not a git repository; `git init` and a commit make it one")

// notRepository reports whether path is a local directory git says is in no repository.
//
// Only on git saying exactly that. A repository git refuses for another reason, such as one owned
// by a different user, is still a repository, and the clone's own error says what is wrong with it.
func notRepository(ctx context.Context, path string) bool {
	if !IsLocalPath(path) {
		return false
	}
	out, err := exec.CommandContext(ctx, "git", "-C", path, "rev-parse", "--git-dir").CombinedOutput() // #nosec G204 -- the descriptor's own repository path
	return err != nil && strings.Contains(string(out), "not a git repository")
}

// Subdirectory returns the root of the work tree holding path, and where path sits in it as a
// slash-separated path with no trailing slash. rel is empty when path is the root, and ok is false
// when path is not a local directory in a work tree, which includes a bare repository.
//
// It answers for a checkout another user owns too, which git may still clone. Whether it does is for
// the clone to say, about the root rather than about a folder that is no repository.
func Subdirectory(ctx context.Context, path string) (root, rel string, ok bool) {
	if !IsLocalPath(path) || RefuseCommittedRepository(ctx, path) != nil {
		return "", "", false
	}
	ask := exec.CommandContext(ctx, "git", "-C", path, "rev-parse", "--show-toplevel", "--show-prefix") // #nosec G204 -- the descriptor's own repository path
	ask.Env = append(os.Environ(), "LC_ALL=C")                                                          // refusedRoot reads git's words
	out, err := ask.Output()
	if err != nil {
		return refusedRoot(path, err)
	}
	lines := strings.Split(strings.TrimRight(string(out), "\n"), "\n")
	if len(lines) == 0 || lines[0] == "" {
		return "", "", false
	}
	if len(lines) > 1 {
		rel = strings.TrimSuffix(lines[1], "/")
	}
	return lines[0], rel, true
}

// WorkingTreeFiles lists the files of the working tree at path, relative to it with forward
// slashes: tracked files and untracked ones that are not ignored, `git ls-files -co
// --exclude-standard`. An error where path is in no work tree or git cannot run.
func WorkingTreeFiles(ctx context.Context, path string) ([]string, error) {
	if err := RefuseCommittedRepository(ctx, path); err != nil {
		return nil, err
	}
	out, err := exec.CommandContext(ctx, "git", "-C", path, "ls-files", "-co", "--exclude-standard", "-z").Output() // #nosec G204 -- the descriptor's own repository path
	if err != nil {
		return nil, err
	}
	var files []string
	for _, rel := range strings.Split(string(out), "\x00") {
		if rel != "" {
			files = append(files, rel)
		}
	}
	return files, nil
}

// CheckoutWorkingTree copies a local checkout. Including uncommitted work, into a temporary
// directory and scopes it exactly as Checkout does.
//
// A copy rather than the path itself, which is the whole point. Scanning in place would mean a
// tool writing its caches into somebody's repository, and `paths`/`ignore` are applied by deleting
// what is not wanted, against a real checkout that is not scoping, it is data loss.
//
// The file list comes from `git ls-files -co --exclude-standard`: tracked files plus untracked
// ones that are not ignored. That is git's own answer to "what is in this working tree", so a
// build artifact directory or a local .env is left behind for the same reason a commit would leave
// it behind, rather than by a rule Draugr invented.
func CheckoutWorkingTree(ctx context.Context, path string, scope Scope) (Tree, func(), error) {
	if !IsLocalPath(path) {
		return Tree{}, nil, fmt.Errorf("%s is not a local path, so it has no working tree", path)
	}
	if notRepository(ctx, path) {
		return Tree{}, nil, errNotRepository
	}
	dir, err := os.MkdirTemp("", tempPrefix(worktreePrefix))
	if err != nil {
		return Tree{}, nil, err
	}
	cleanup := func() { _ = os.RemoveAll(dir) }

	files, err := WorkingTreeFiles(ctx, path)
	if err != nil {
		cleanup()
		return Tree{}, nil, fmt.Errorf("list working tree of %s: %w", path, err)
	}
	for _, rel := range files {
		if err := copyInto(dir, path, rel); err != nil {
			cleanup()
			return Tree{}, nil, err
		}
	}

	keep := selected(scope.Paths)
	if missing := missingPaths(keep, func(rel string) bool {
		_, err := os.Lstat(filepath.Join(dir, filepath.FromSlash(rel)))
		return err == nil
	}); len(missing) > 0 {
		cleanup()
		return Tree{}, nil, errMissingPaths(missing, "")
	}
	if len(keep) > 0 || len(scope.Ignore) > 0 {
		if err := prune(dir, scope, len(keep) > 0); err != nil {
			cleanup()
			return Tree{}, nil, fmt.Errorf("restrict working tree to paths: %w", err)
		}
	}

	t := Tree{Dir: dir, WorkingTree: true}
	t.Dirty, t.DirtyUnread = UncommittedFiles(ctx, path)
	// The commit the tree sits on, kept plain. Rendering marks it as dirty; storing a "+" in the
	// value would make it something no consumer could compare against a real revision.
	if head, err := exec.CommandContext(ctx, "git", "-C", path, "rev-parse", "HEAD").Output(); err == nil { // #nosec G204 -- the descriptor's own repository path
		t.Revision = strings.TrimSpace(string(head))
	}
	return t, cleanup, nil
}

// copyInto copies one file from a working tree into the temporary copy, creating its parents.
//
// Both ends are checked to stay inside their root. git does not emit paths that escape a
// repository, but this reads a list produced by a subprocess and then writes files from it, the
// one place where being wrong writes outside the temporary directory, so it is checked rather than
// assumed.
func copyInto(dstRoot, srcRoot, rel string) error {
	src, err := containedPath(srcRoot, rel)
	if err != nil {
		return err
	}
	dst, err := containedPath(dstRoot, rel)
	if err != nil {
		return err
	}
	info, err := os.Lstat(src)
	if err != nil {
		// Raced with an edit, or a symlink to nowhere. One missing file is not a reason to refuse
		// to scan the rest of a tree somebody is actively working in.
		return nil //nolint:nilerr // deliberate: a vanished file is not a scan failure
	}
	if !info.Mode().IsRegular() {
		// Directories arrive implicitly, and a symlink copied as a link could point outside the copy.
		// Which would put a scanner back in the real checkout.
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
		return err
	}
	data, err := os.ReadFile(src) // #nosec G304 -- checked by containedPath above
	if err != nil {
		return nil //nolint:nilerr // as above
	}
	return os.WriteFile(dst, data, info.Mode().Perm()&0o755) // #nosec G703 -- checked by containedPath above
}

// containedPath joins rel onto root and refuses anything that would land outside it.
func containedPath(root, rel string) (string, error) {
	p := filepath.Join(root, rel)
	inside, err := filepath.Rel(root, p)
	if err != nil || inside == ".." || strings.HasPrefix(inside, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("path %q escapes %s", rel, root)
	}
	return p, nil
}

// RemoteURL returns the canonical remote a local checkout came from, or "" when it has none.
//
// A local path says where a repository sits on one machine; the remote says which repository it
// is. Those are different questions, and only the second belongs in a report, a cache key, or
// anything handed to a third party. The same distinction that keeps credentials out of a
// repository's identity.
//
// Resolving it makes a laptop and a pipeline agree: `draugr scan .` and a CI run against the
// remote become one source at one revision, so they share a cache entry and can be diffed against
// each other. Without it they are two unrelated repositories that happen to hold the same code.
//
// "origin" by convention, then the first remote by name so the answer does not depend on map
// ordering. No remote is not a failure: a repository that exists only on this machine is
// legitimate, and the caller keeps the path.
func RemoteURL(ctx context.Context, path string) string {
	_, url := canonicalRemote(ctx, path)
	return url
}

// RemoteName is the name of the remote RemoteURL reads, as `git fetch` takes it, or "" when the
// checkout has none.
func RemoteName(ctx context.Context, path string) string {
	name, _ := canonicalRemote(ctx, path)
	return name
}

// canonicalRemote is the remote RemoteURL describes, by name and fetch URL.
func canonicalRemote(ctx context.Context, path string) (name, url string) {
	if RefuseCommittedRepository(ctx, path) != nil {
		return "", ""
	}
	if url := remote(ctx, path, "origin"); url != "" {
		return "origin", url
	}
	out, err := exec.CommandContext(ctx, "git", "-C", path, "remote").Output() // #nosec G204 -- the descriptor's own repository path
	if err != nil {
		return "", ""
	}
	names := strings.Fields(string(out))
	sort.Strings(names)
	for _, n := range names {
		if url := remote(ctx, path, n); url != "" {
			return n, url
		}
	}
	return "", ""
}

// remote reads one remote's fetch URL.
func remote(ctx context.Context, path, name string) string {
	out, err := exec.CommandContext(ctx, "git", "-C", path, "remote", "get-url", name).Output() // #nosec G204 -- the descriptor's own repository path
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// commitSHA matches a full 40-character object name, which is the only revision that cannot mean
// something different tomorrow.
var commitSHA = regexp.MustCompile(`^[0-9a-f]{40}$`)

// IsCommitSHA reports whether revision already names one commit for good.
//
// A branch or a tag is a name for whatever it points at now. Anything keyed on one describes a
// moving target, which is fine for fetching and wrong for anything that has to stay true, and an
// empty revision is the same problem with nothing written down.
func IsCommitSHA(revision string) bool { return commitSHA.MatchString(revision) }

// ResolveRevision returns the commit revision names in the repository at url.
//
// A local path is answered by `rev-parse`, which touches nothing outside the machine. A remote is
// answered by `ls-remote`, one round trip against the same server a clone would use, and far
// cheaper than the clone it lets a caller skip.
//
// An empty revision means the repository's default: HEAD locally, and the remote's own HEAD
// otherwise, which is what a clone with no revision would check out.
//
// Errors rather than guessing. A caller that cannot learn the commit has to decide what to do
// about that, and the one decision it must not make is to carry on using the name it was given as
// though it were an answer.
func ResolveRevision(ctx context.Context, url, revision string) (string, error) {
	if err := refuseLocal(ctx, url); err != nil {
		return "", err
	}
	if IsCommitSHA(revision) {
		return revision, nil
	}
	if IsLocalPath(url) {
		ref := revision
		if ref == "" {
			ref = "HEAD"
		}
		out, err := exec.CommandContext(ctx, "git", "-C", url, "rev-parse", ref).Output() // #nosec G204 -- the descriptor's own repository path
		if err != nil {
			return "", fmt.Errorf("resolve %s in %s: %w", ref, url, err)
		}
		got := strings.TrimSpace(string(out))
		if !IsCommitSHA(got) {
			return "", fmt.Errorf("resolve %s in %s: %q is not a commit", ref, url, got)
		}
		return got, nil
	}

	return resolveServed(ctx, url, revision)
}

// resolveServed asks the repository at url which commit revision names, as `git ls-remote` lists
// what a clone could ask it for.
func resolveServed(ctx context.Context, url, revision string) (string, error) {
	args := []string{"ls-remote", "--quiet", url}
	if revision != "" {
		// A pattern matches a ref's name and never its peeled line, so the commit an annotated tag
		// points at is only listed when it is asked for by name.
		args = append(args, revision, revision+"^{}")
	} else {
		args = append(args, "HEAD")
	}
	// #nosec G204 -- the descriptor's own repository URL
	out, err := exec.CommandContext(ctx, "git", args...).Output()
	if err != nil {
		return "", fmt.Errorf("resolve %s in %s: %w", revision, url, err)
	}
	// `ls-remote <ref>` can answer with several lines: a tag and its dereferenced commit, or a
	// branch and a tag sharing a name. The first line is the one a clone would take, and a `^{}`
	// suffix marks the commit a tag points at, which is what a scan actually reads.
	var first string
	for line := range strings.SplitSeq(strings.TrimSpace(string(out)), "\n") {
		name, ref, ok := strings.Cut(strings.TrimSpace(line), "\t")
		if !ok || !IsCommitSHA(name) {
			continue
		}
		if strings.HasSuffix(ref, "^{}") {
			return name, nil
		}
		if first == "" {
			first = name
		}
	}
	if first == "" {
		return "", fmt.Errorf("resolve %s in %s: the remote names no such revision", revision, url)
	}
	return first, nil
}

// ResolveTree returns an identity for the content of paths at commit, or "" where one cannot be
// read without fetching the repository.
//
// `git rev-parse <commit>:<path>` names the tree object a directory is at that commit, which
// changes when and only when something under it changes. That is what lets a job scoped to part of
// a repository be keyed on the part it can actually read: in a monorepo, a commit touching one
// component leaves every other component's cached result valid, where a key carrying the
// repository's commit invalidates all of them.
//
// Local checkouts only. A remote is resolved with ls-remote, which answers about refs and knows
// nothing about trees, and fetching one to build a cache key would cost more than the cache saves.
// The caller falls back to the commit, which is what it used before.
//
// The scanners' configuration at the root is part of the identity, because a scoped checkout holds
// it: a line added to `.trivyignore` changes what every component's scan reports, and a key blind
// to it would keep serving the result from before.
func ResolveTree(ctx context.Context, url, commit string, paths []string) (string, error) {
	if !IsLocalPath(url) || commit == "" || len(paths) == 0 || RefuseCommittedRepository(ctx, url) != nil {
		return "", nil
	}
	// Sorted, so two spellings of one scope produce one key. The caller's slice is left alone.
	sorted := append([]string(nil), paths...)
	sort.Strings(sorted)

	ids := make([]string, 0, len(sorted))
	for _, p := range sorted {
		p = strings.Trim(strings.TrimSpace(p), "/")
		if p == "" || p == "." {
			// The whole tree, which the commit already identifies exactly.
			return "", nil
		}
		// #nosec G204 -- the descriptor's own repository path and its declared paths
		out, err := exec.CommandContext(ctx, "git", "-C", url, "rev-parse", commit+":"+p).Output()
		if err != nil {
			// A path that is not in the tree at this commit, or a repository git will not read.
			// Either way there is no identity to compute, and the commit is the honest fallback.
			return "", nil
		}
		id := strings.TrimSpace(string(out))
		if id == "" {
			return "", nil
		}
		ids = append(ids, p+"="+id)
	}
	for _, c := range rootConfig {
		// #nosec G204 -- the descriptor's own repository path and a fixed file name
		out, err := exec.CommandContext(ctx, "git", "-C", url, "rev-parse", "--verify", "--quiet", commit+":"+c).Output()
		if err != nil {
			continue // absent at this commit, and adding one changes the key by appearing
		}
		ids = append(ids, c+"="+strings.TrimSpace(string(out)))
	}
	return strings.Join(ids, ";"), nil
}
