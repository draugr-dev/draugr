package git

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/draugr-dev/draugr/pkg/saga"
)

// RecordExclusionHistory sets each exclusion's History to the last commit that changed what the
// exclusion says.
//
// The entry is compared as a whole across the commits that touched its file, rather than read from
// git blame. Blame knows only the lines that are there, so it cannot see that a commit deleted an
// entry's `expires`, which is the edit that makes an exception permanent. Comparing what the entry
// says also leaves out a commit that only moved it, reformatted it or changed a comment.
//
// Read-only. Nothing here fetches: a shallow clone stays shallow and its boundary is reported as
// such, and a partial clone is not allowed to fetch the objects it lacks. A rule with no file or
// line, which is one built in code rather than read from a descriptor, gets no history.
func RecordExclusionHistory(ctx context.Context, rules []saga.ExcludeRule) {
	byFile := map[string][]int{}
	var files []string
	for i, r := range rules {
		if r.File == "" || r.Line <= 0 {
			continue
		}
		if _, ok := byFile[r.File]; !ok {
			files = append(files, r.File)
		}
		byFile[r.File] = append(byFile[r.File], i)
	}
	for _, file := range files {
		lines := make([]int, 0, len(byFile[file]))
		for _, i := range byFile[file] {
			lines = append(lines, rules[i].Line)
		}
		histories := exclusionHistories(ctx, file, lines)
		for _, i := range byFile[file] {
			h := histories[rules[i].Line]
			rules[i].History = &h
		}
	}
}

// exclusionHistories reports the history of the exclusion starting at each of lines in file, keyed
// by line. Each carries a commit or the reason there is none.
func exclusionHistories(ctx context.Context, file string, lines []int) map[int]saga.LineHistory {
	ctx, cancel := context.WithTimeout(ctx, historyTimeout)
	defer cancel()

	out := make(map[int]saga.LineHistory, len(lines))
	all := func(h saga.LineHistory) map[int]saga.LineHistory {
		for _, l := range lines {
			out[l] = h
		}
		return out
	}
	if _, err := exec.LookPath("git"); err != nil {
		return all(saga.LineHistory{Unavailable: HistoryNoGit})
	}
	// Git stores a symlink as the path it points to, so the history is that of the file it names.
	abs, err := filepath.EvalSymlinks(file)
	if err != nil {
		abs = file
	}
	if a, err := filepath.Abs(abs); err == nil {
		abs = a
	}
	dir, base := filepath.Split(abs)

	where, err := historyGit(ctx, dir, "rev-parse", "--show-prefix", "--git-path", "shallow")
	if err != nil {
		if strings.Contains(err.Error(), "not a git repository") {
			return all(saga.LineHistory{Unavailable: HistoryNoRepository})
		}
		return all(saga.LineHistory{Unavailable: historyFailure(ctx, "git rev-parse", err)})
	}
	parts := strings.Split(strings.TrimRight(string(where), "\n"), "\n")
	if len(parts) < 2 {
		return all(saga.LineHistory{Unavailable: "git rev-parse gave no repository path"})
	}
	path := filepath.ToSlash(parts[0] + base)

	content, err := os.ReadFile(abs) // #nosec G304 -- the descriptor or fragment being scanned
	if err != nil {
		return all(saga.LineHistory{Path: path, Unavailable: "the file could not be read"})
	}
	if _, err := historyGit(ctx, dir, "rev-parse", "--verify", "--quiet", "HEAD"); err != nil {
		if ctx.Err() != nil {
			return all(saga.LineHistory{Path: path, Unavailable: historyFailure(ctx, "git rev-parse", err)})
		}
		// A repository with no commit.
		return all(saga.LineHistory{Path: path, Unavailable: HistoryFileUncommitted})
	}
	w := &exclusionWalk{ctx: ctx, dir: dir, shallow: shallowCommits(dir, parts[1]), files: map[string]*fileVersions{}}
	entries := exclusionEntries(content)
	for _, l := range lines {
		entry, ok := entries[l]
		if !ok {
			out[l] = saga.LineHistory{Path: path, Unavailable: "no exclusion starts at the line"}
			continue
		}
		h, err := w.lastChange(path, entry)
		if err != nil {
			h = saga.LineHistory{Unavailable: historyFailure(ctx, "git", err)}
		}
		h.Path = path
		out[l] = h
	}
	return out
}

// exclusionEntries is what each config.exclude entry in a descriptor or a fragment says, keyed by
// the line it starts at. Nil for content that does not parse or excludes nothing.
func exclusionEntries(content []byte) map[int]string {
	if !bytes.Contains(content, []byte("exclude")) {
		return nil
	}
	var root yaml.Node
	if err := yaml.Unmarshal(content, &root); err != nil || len(root.Content) == 0 {
		return nil
	}
	exclude := yamlValue(yamlValue(root.Content[0], "config"), "exclude")
	if exclude == nil || exclude.Kind != yaml.SequenceNode {
		return nil
	}
	w := entryWriter{open: map[*yaml.Node]bool{}}
	out := make(map[int]string, len(exclude.Content))
	for _, item := range exclude.Content {
		if says, ok := w.says(item); ok {
			out[yamlTarget(item).Line] = says
		}
	}
	return out
}

// yamlTarget follows an alias to the node it names.
func yamlTarget(n *yaml.Node) *yaml.Node {
	if n != nil && n.Kind == yaml.AliasNode {
		return n.Alias
	}
	return n
}

// yamlValue is the value of key in a mapping, or nil.
func yamlValue(n *yaml.Node, key string) *yaml.Node {
	n = yamlTarget(n)
	if n == nil || n.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == key {
			return yamlTarget(n.Content[i+1])
		}
	}
	return nil
}

// maxEntryNodes bounds the nodes read from one version of a file, aliases counted each time they are
// followed. An earlier version is whatever somebody once committed, and a few nested aliases can
// name millions of nodes.
const maxEntryNodes = 100_000

// entryWriter writes what an exclusion says.
type entryWriter struct {
	nodes int
	open  map[*yaml.Node]bool
}

// says writes n so that two nodes saying the same thing read the same: aliases are followed, keys
// sorted, and comments, quoting and layout left out. It reports false for a node that holds itself
// through an alias, which the parser accepts, and past maxEntryNodes.
func (w *entryWriter) says(n *yaml.Node) (string, bool) {
	n = yamlTarget(n)
	w.nodes++
	if n == nil || w.open[n] || w.nodes > maxEntryNodes {
		return "", false
	}
	if n.Kind != yaml.MappingNode && n.Kind != yaml.SequenceNode {
		return strconv.Quote(n.Value), true
	}
	w.open[n] = true
	defer delete(w.open, n)
	items := make([]string, 0, len(n.Content))
	for _, child := range n.Content {
		s, ok := w.says(child)
		if !ok {
			return "", false
		}
		items = append(items, s)
	}
	if n.Kind == yaml.SequenceNode {
		return "[" + strings.Join(items, ",") + "]", true
	}
	pairs := make([]string, 0, len(items)/2)
	for i := 0; i+1 < len(items); i += 2 {
		pairs = append(pairs, items[i]+":"+items[i+1])
	}
	slices.Sort(pairs)
	return "{" + strings.Join(pairs, ",") + "}", true
}

const (
	// versionBatch is how many versions of a file one git command reads. Most exclusions changed
	// recently, so reading a long history whole would mostly be wasted.
	versionBatch = 64
	// maxRenames bounds how many times a file's history is followed to an earlier name.
	maxRenames = 20
)

// exclusionWalk finds the commits that last changed the exclusions of one file.
type exclusionWalk struct {
	ctx     context.Context
	dir     string
	shallow map[string]bool
	files   map[string]*fileVersions
}

// fileVersions is a path's history from one commit back: the commits that changed it, children
// before parents, each one's parents among them, and what the versions read so far exclude.
type fileVersions struct {
	path    string
	commits []string
	parents map[string][]string
	entries map[string]map[string]bool
	absent  map[string]bool
}

// lastChange is the last commit to change what entry says in the file at path, found by following
// the entry back through every parent that says the same.
func (w *exclusionWalk) lastChange(path, entry string) (saga.LineHistory, error) {
	f, err := w.versions("HEAD", path)
	if err != nil {
		return saga.LineHistory{}, err
	}
	if len(f.commits) == 0 {
		return saga.LineHistory{Unavailable: HistoryFileUncommitted}, nil
	}
	at := f.commits[0]
	found, err := w.holds(f, at, entry)
	if err != nil {
		return saga.LineHistory{}, err
	}
	if f.absent[at] {
		return saga.LineHistory{Unavailable: HistoryFileUncommitted}, nil
	}
	if !found {
		return saga.LineHistory{Unavailable: HistoryLineUncommitted}, nil
	}
	for renames := 0; ; {
		next := ""
		for _, parent := range f.parents[at] {
			same, err := w.holds(f, parent, entry)
			if err != nil {
				return saga.LineHistory{}, err
			}
			if same {
				next = parent
				break
			}
		}
		if next != "" {
			at = next
			continue
		}
		if w.shallow[at] {
			return saga.LineHistory{Unavailable: HistoryShallow}, nil
		}
		if len(f.parents[at]) > 0 || renames == maxRenames {
			return w.describe(at)
		}
		// The commit that added the path: the same entry may be in the file it was renamed from.
		earlier, err := w.renamedFrom(at, f.path)
		if err != nil {
			return saga.LineHistory{}, err
		}
		if earlier == nil || len(earlier.commits) == 0 {
			return w.describe(at)
		}
		same, err := w.holds(earlier, earlier.commits[0], entry)
		if err != nil {
			return saga.LineHistory{}, err
		}
		if !same {
			return w.describe(at)
		}
		f, at = earlier, earlier.commits[0]
		renames++
	}
}

// versions lists the commits that changed path, from rev back.
func (w *exclusionWalk) versions(rev, path string) (*fileVersions, error) {
	key := rev + ":" + path
	if f, ok := w.files[key]; ok {
		return f, nil
	}
	out, err := historyGit(w.ctx, w.dir, "rev-list", "--topo-order", "--parents", rev, "--", ":(top,literal)"+path)
	if err != nil {
		return nil, err
	}
	f := &fileVersions{path: path, parents: map[string][]string{}, entries: map[string]map[string]bool{}, absent: map[string]bool{}}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if fields := strings.Fields(line); len(fields) > 0 {
			f.commits = append(f.commits, fields[0])
			f.parents[fields[0]] = fields[1:]
		}
	}
	w.files[key] = f
	return f, nil
}

// holds reports whether the version of f at commit has an exclusion that says entry.
func (w *exclusionWalk) holds(f *fileVersions, commit, entry string) (bool, error) {
	if _, read := f.entries[commit]; !read {
		if err := w.read(f, commit); err != nil {
			return false, err
		}
	}
	return f.entries[commit][entry], nil
}

// read reads the versions of f at commit and at the commits listed after it.
func (w *exclusionWalk) read(f *fileVersions, commit string) error {
	batch := []string{commit}
	if i := slices.Index(f.commits, commit); i >= 0 {
		batch = f.commits[i:min(i+versionBatch, len(f.commits))]
	}
	var ask bytes.Buffer
	for _, c := range batch {
		fmt.Fprintf(&ask, "%s:%s\n", c, f.path)
	}
	out, err := historyGitInput(w.ctx, w.dir, ask.Bytes(), "cat-file", "--batch")
	if err != nil {
		return err
	}
	for _, c := range batch {
		head, rest, _ := bytes.Cut(out, []byte("\n"))
		if bytes.HasSuffix(head, []byte(" missing")) {
			out = rest
			if c != commit {
				continue // read when it is asked for, if it ever is
			}
			// A commit that deleted the file, or a file a partial clone has not fetched.
			listed, err := historyGit(w.ctx, w.dir, "ls-tree", "--full-tree", c, "--", f.path)
			if err != nil {
				return err
			}
			if len(bytes.TrimSpace(listed)) > 0 {
				return errors.New("cat-file: this clone does not hold an earlier version of the file")
			}
			f.entries[c], f.absent[c] = map[string]bool{}, true
			continue
		}
		fields := bytes.Fields(head)
		if len(fields) != 3 {
			return fmt.Errorf("cat-file: unexpected answer %q", head)
		}
		size, err := strconv.Atoi(string(fields[2]))
		if err != nil || size < 0 || size >= len(rest) {
			return fmt.Errorf("cat-file: unexpected answer %q", head)
		}
		says := map[string]bool{}
		for _, e := range exclusionEntries(rest[:size]) {
			says[e] = true
		}
		f.entries[c] = says
		out = rest[size+1:]
	}
	return nil
}

// renamedFrom is the history of the file commit renamed to path, or nil when it renamed none.
func (w *exclusionWalk) renamedFrom(commit, path string) (*fileVersions, error) {
	out, err := historyGit(w.ctx, w.dir, "diff-tree", "-r", "-M", "-z", "--no-commit-id", "--name-status", "--diff-filter=R", commit)
	if err != nil {
		return nil, err
	}
	// R<similarity> NUL <old path> NUL <new path> NUL, repeated.
	fields := strings.Split(string(out), "\x00")
	for i := 0; i+2 < len(fields); i += 3 {
		if fields[i+2] == path {
			return w.versions(commit+"^", fields[i+1])
		}
	}
	return nil, nil
}

// describe is the history that names commit, with its author's name as .mailmap gives it, which is
// how git blame names an author too, and no address.
func (w *exclusionWalk) describe(commit string) (saga.LineHistory, error) {
	out, err := historyGit(w.ctx, w.dir, "log", "-1", "--no-show-signature", "--no-color", "--date=raw", "--format=%ad%x00%aN", commit)
	if err != nil {
		return saga.LineHistory{}, err
	}
	date, author, _ := strings.Cut(strings.TrimRight(string(out), "\n"), "\x00")
	seconds, tz, _ := strings.Cut(date, " ")
	at, err := strconv.ParseInt(seconds, 10, 64)
	if err != nil {
		return saga.LineHistory{}, fmt.Errorf("log: unexpected date %q", date)
	}
	return saga.LineHistory{Commit: commit, Author: author, Date: authorDate(at, tz)}, nil
}
