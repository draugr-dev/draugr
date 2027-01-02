package scanners

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/draugr-dev/draugr/internal/english"
	"github.com/draugr-dev/draugr/internal/git"
	"github.com/draugr-dev/draugr/pkg/saga"
	"github.com/draugr-dev/draugr/pkg/sarif"
)

// A .gitleaksignore entry a history scan writes names a commit, `<commit>:<file>:<rule>:<line>`,
// and Gitleaks matches it only against a finding it made at that commit. The tree pass makes its
// findings at no commit, so such an entry sets nothing aside there, and the finding it was written
// for would read as one nobody had looked at.
//
// Gitleaks' history scan names the commit that added a line. Where the checkout holds the history,
// git blame says which commit last changed each line, and a tree finding at an entry's file, rule
// and line whose line last changed in the entry's commit is on the line as the owner reviewed it. It
// is set aside as the scanner's own exclusion, with the entry and the commit in its reason.
//
// A shallow clone of a repository on this machine is deepened from it first (see
// git.DeepenFromLocalSource). Anything short of the match leaves the finding reported: no history,
// as in a shallow clone of a remote or of a source that is itself shallow, a blame that fails, a
// line changed since the commit, or a commit the entry abbreviates, which Gitleaks never matches
// either. A changed line may hold a different secret, and one set aside on a near match is a secret
// nobody is shown again. The run says how many entries set nothing aside, and why.

// gitleaksLineHistories says which commit last changed each of lines in a file. A var so a test can
// make it fail.
var gitleaksLineHistories = git.LineHistories

// gitleaksDeepen fetches the history of a shallow clone of a repository on this machine from it. A
// var so a test can make it fail.
var gitleaksDeepen = git.DeepenFromLocalSource

// gitleaksInHistory says whether a commit is in the history of the checkout at dir. A var so a test
// can make it fail.
var gitleaksInHistory = git.InHistory

// gitleaksHistoryOf words why an entry whose line blame gives to another commit missed: the line
// changed since its commit, or its commit is not in the branch's history at all, as a history scan
// of a branch later merged by squash leaves. Each commit is asked once.
func gitleaksHistoryOf(ctx context.Context, dir string) func(commit string) gitleaksMissed {
	asked := map[string]gitleaksMissed{}
	return func(commit string) gitleaksMissed {
		if why, ok := asked[commit]; ok {
			return why
		}
		in, err := gitleaksInHistory(ctx, dir, commit)
		why := gitleaksChanged
		switch {
		case err != nil:
			slog.WarnContext(ctx, "could not tell whether a .gitleaksignore entry's commit is in the branch's history",
				"commit", commit, "error", err.Error())
			why = gitleaksHistoryUnread
		case !in:
			why = gitleaksElsewhere
		}
		asked[commit] = why
		return why
	}
}

// gitleaksLineKey is what a .gitleaksignore entry names besides a commit: a path relative to the
// repository root, a rule and a line.
type gitleaksLineKey struct {
	file, rule string
	line       int
}

// gitleaksCommitEntry is one .gitleaksignore entry that names a commit: the entry as written and
// the commit.
type gitleaksCommitEntry struct {
	text, commit string
}

// abbreviated reports whether the entry names its commit by a prefix of the id. Gitleaks compares
// the whole id, so such an entry matches nothing in its own history scan either.
func (e gitleaksCommitEntry) abbreviated() bool {
	return len(e.commit) != 40 && len(e.commit) != 64
}

// matches reports whether the entry covers a line whose history is h: true where git blame names
// the entry's commit, written in full, as the one that last changed the line, and otherwise false
// and why not.
func (e gitleaksCommitEntry) matches(h saga.LineHistory) (gitleaksMissed, bool) {
	switch {
	case e.abbreviated():
		return gitleaksAbbreviated, false
	case h.Unavailable != "" || h.Commit == "":
		return gitleaksUnavailable(h.Unavailable), false
	case h.Commit != e.commit:
		return gitleaksChanged, false
	}
	return 0, true
}

// gitleaksCommitEntries reads the entries of the .gitleaksignore at dir's root that name a commit,
// by what else they name. The file is read as Gitleaks 8.30.1 reads it: each line trimmed, a blank
// line or one starting with `#` skipped, and a line of four colon-separated fields an entry naming
// a commit, with backslashes in its path turned to slashes. Only an entry whose commit is
// lower-case hex and whose line is a number written as Gitleaks writes one is kept: Gitleaks
// compares an entry with a finding's fingerprint as text, and any other spelling matches nothing.
func gitleaksCommitEntries(dir string) (map[gitleaksLineKey][]gitleaksCommitEntry, error) {
	f, err := os.Open(filepath.Join(dir, ".gitleaksignore")) // #nosec G304 -- the checkout's own file at a fixed name
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	out := map[gitleaksLineKey][]gitleaksCommitEntry{}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		text := strings.TrimSpace(sc.Text())
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		fields := strings.Split(text, ":")
		if len(fields) != 4 || !gitleaksCommitID(fields[0]) {
			continue
		}
		line, err := strconv.Atoi(fields[3])
		if err != nil || strconv.Itoa(line) != fields[3] {
			continue
		}
		key := gitleaksLineKey{file: strings.ReplaceAll(fields[1], `\`, "/"), rule: fields[2], line: line}
		e := gitleaksCommitEntry{text: text, commit: fields[0]}
		if !slices.Contains(out[key], e) {
			out[key] = append(out[key], e)
		}
	}
	return out, sc.Err()
}

// gitleaksCommitID reports whether s could be a commit id, whole or abbreviated: lower-case hex, of
// the length git abbreviates to at the shortest and at most a SHA-256 id's.
func gitleaksCommitID(s string) bool {
	if len(s) < 4 || len(s) > 64 {
		return false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// gitleaksMissed is why an entry naming a commit set nothing aside in the tree.
type gitleaksMissed int

// The reasons, in the order the run names them.
const (
	gitleaksNoHistory gitleaksMissed = iota
	gitleaksChanged
	gitleaksElsewhere
	gitleaksHistoryUnread
	gitleaksAbbreviated
)

// gitleaksMissedWords are each reason as the run words it: for one entry, for several, and after a
// count where entries miss for more than one reason.
var gitleaksMissedWords = map[gitleaksMissed][3]string{
	gitleaksNoHistory: {"the checkout holds no history to match it in",
		"the checkout holds no history to match them in", "with no history to match in"},
	gitleaksChanged: {"its line has changed since that commit",
		"their lines have changed since that commit", "whose line changed since"},
	gitleaksElsewhere: {"its commit is not in the history of the branch scanned, as when a branch is merged by squash",
		"their commits are not in the history of the branch scanned, as when a branch is merged by squash",
		"whose commit is not in the branch's history"},
	gitleaksHistoryUnread: {"git could not read the line's history",
		"git could not read the lines' history", "whose line's history git could not read"},
	gitleaksAbbreviated: {"its commit is abbreviated, and Gitleaks matches only a full id",
		"their commits are abbreviated, and Gitleaks matches only a full id", "with an abbreviated commit"},
}

// gitleaksMissedReason is what the run says about the .gitleaksignore file when entries naming a
// commit set nothing aside: how many, why, and the form an entry takes to match a scan of the tree.
func gitleaksMissedReason(missed map[string]gitleaksMissed) string {
	counts := map[gitleaksMissed]int{}
	for _, why := range missed {
		counts[why]++
	}
	var whys []string
	for why := gitleaksNoHistory; why <= gitleaksAbbreviated; why++ {
		if counts[why] == 0 {
			continue
		}
		words := gitleaksMissedWords[why]
		switch {
		case len(counts) > 1:
			whys = append(whys, fmt.Sprintf("%d %s", counts[why], words[2]))
		case counts[why] == 1:
			whys = append(whys, words[0])
		default:
			whys = append(whys, words[1])
		}
	}
	n := len(missed)
	// The commit form is what Gitleaks' own history scans match, so the advice is to add the tree
	// form beside each entry, never to replace it.
	return fmt.Sprintf("%s a commit and %s nothing aside: %s · add %s again without its commit, <file>:<rule>:<line>, to match a tree scan",
		english.Count(n, "entry")+english.Choose(n, " names", " name"), english.Choose(n, "sets", "set"), english.And(whys),
		english.Choose(n, "it", "each of these"))
}

// gitleaksSetAsideByCommit marks as set aside each result of a tree pass's report that an entry of
// the checkout's .gitleaksignore naming a commit covers, where git blame shows the line last changed
// in that commit. It returns the report, and where entries that bear on a reported result set
// nothing aside, the file as an unread input saying how many and why. A checkout with no such entry,
// or none at the file, rule and line of a result still reported, gives the report as it was.
//
// An entry whose file, rule and line no reported result has is not counted: it was written for a
// secret no longer in the tree, which only the history pass can find, and Gitleaks matches it there.
func gitleaksSetAsideByCommit(ctx context.Context, dir string, report []byte) ([]byte, []sarif.Input, error) {
	if !gitleaksIgnoreFile(dir) {
		return report, nil, nil
	}
	entries, err := gitleaksCommitEntries(dir)
	if err != nil {
		return nil, nil, fmt.Errorf("read .gitleaksignore: %w", err)
	}
	if len(entries) == 0 {
		return report, nil, nil
	}
	dec := json.NewDecoder(bytes.NewReader(report))
	dec.UseNumber()
	var doc map[string]any
	if err := dec.Decode(&doc); err != nil {
		return nil, nil, fmt.Errorf("read the report of the tree: %w", err)
	}

	type covered struct {
		result map[string]any
		key    gitleaksLineKey
	}
	var found []covered
	lines := map[string][]int{}
	runs, _ := doc["runs"].([]any)
	for _, run := range runs {
		r, _ := run.(map[string]any)
		results, _ := r["results"].([]any)
		for _, res := range results {
			m, ok := res.(map[string]any)
			if !ok {
				continue
			}
			if sups, _ := m["suppressions"].([]any); len(sups) > 0 {
				continue
			}
			key, ok := gitleaksLineKeyOf(m, dir)
			if !ok || len(entries[key]) == 0 {
				continue
			}
			found = append(found, covered{m, key})
			lines[key.file] = append(lines[key.file], key.line)
		}
	}
	if len(found) == 0 {
		return report, nil, nil
	}

	// A scan of a repository on this machine clones it one commit deep unless told otherwise, and
	// blame there names the clone's boundary for every older line. The source is on this machine, so
	// the clone fetches its history from it before blame; a remote is never fetched from.
	if _, err := gitleaksDeepen(ctx, dir); err != nil {
		slog.WarnContext(ctx, "could not fetch the history of a local repository into its shallow clone, so a .gitleaksignore entry naming a commit sets nothing aside there",
			"error", err.Error())
	}
	histories := gitleaksBlame(ctx, dir, lines)
	inHistory := gitleaksHistoryOf(ctx, dir)
	missed := map[string]gitleaksMissed{}
	setAside := 0
	for _, f := range found {
		h := histories[f.key.file][f.key.line]
		var whys []gitleaksMissed
		var matched *gitleaksCommitEntry
		for _, e := range entries[f.key] {
			why, ok := e.matches(h)
			if ok {
				matched = &e
				break
			}
			if why == gitleaksChanged {
				why = inHistory(e.commit)
			}
			whys = append(whys, why)
		}
		if matched != nil {
			f.result["suppressions"] = []any{map[string]any{"kind": "external",
				"justification": fmt.Sprintf(".gitleaksignore entry %s: the line last changed in %s", matched.text, matched.commit)}}
			setAside++
			continue
		}
		for i, e := range entries[f.key] {
			if _, seen := missed[e.text]; !seen {
				missed[e.text] = whys[i]
			}
		}
	}

	var notes []sarif.Input
	if len(missed) > 0 {
		notes = []sarif.Input{{Path: ".gitleaksignore", Unread: gitleaksMissedReason(missed)}}
	}
	if setAside == 0 {
		return report, notes, nil
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(doc); err != nil {
		return nil, nil, err
	}
	return buf.Bytes(), notes, nil
}

// gitleaksUnavailable is why an entry missed when git could not say which commit last changed its
// line, from git's reason.
func gitleaksUnavailable(reason string) gitleaksMissed {
	switch reason {
	case git.HistoryShallow, git.HistoryNoRepository, git.HistoryNoGit:
		return gitleaksNoHistory
	case git.HistoryFileUncommitted, git.HistoryLineUncommitted:
		return gitleaksChanged
	}
	return gitleaksHistoryUnread
}

// gitleaksBlame says, for each file under dir and each of its lines, which commit last changed the
// line. A checkout with no .git at its root, such as a copy of a working tree, has no history of its
// own, and asking git from inside it would read whichever repository happens to hold the copy.
func gitleaksBlame(ctx context.Context, dir string, lines map[string][]int) map[string]map[int]saga.LineHistory {
	out := map[string]map[int]saga.LineHistory{}
	_, err := os.Lstat(filepath.Join(dir, ".git"))
	for file, at := range lines {
		if err != nil {
			out[file] = map[int]saga.LineHistory{}
			for _, l := range at {
				out[file][l] = saga.LineHistory{Unavailable: git.HistoryNoRepository}
			}
			continue
		}
		out[file] = gitleaksLineHistories(ctx, filepath.Join(dir, filepath.FromSlash(file)), at)
		warnUnreadHistory(ctx, file, out[file])
	}
	return out
}

// warnUnreadHistory warns, once for the file, how many of its lines git could not say who last
// changed. The lines asked about are where Gitleaks found a credential, and a warning reaches a CI
// log, which on a public repository anybody signed in can read: so the warning counts them, and the
// file, the lines and git's reason, which can quote the path, are a debug record, for a run on the
// operator's own machine with --log-level debug.
func warnUnreadHistory(ctx context.Context, file string, histories map[int]saga.LineHistory) {
	unread := 0
	for l, h := range histories {
		if h.Unavailable == "" || gitleaksUnavailable(h.Unavailable) != gitleaksHistoryUnread {
			continue
		}
		unread++
		slog.DebugContext(ctx, "could not read which commit last changed a line",
			"file", file, "line", l, "reason", h.Unavailable)
	}
	if unread > 0 {
		slog.WarnContext(ctx, "could not read which commit last changed the lines of a secret finding, so a .gitleaksignore entry naming a commit sets nothing aside there",
			"lines", unread, "hint", "--log-level debug names the file, the lines and why")
	}
}

// gitleaksLineKeyOf is the file, rule and line a decoded Gitleaks result is at, the file relative
// to dir with slashes. False for a result that names none, or a file outside dir.
func gitleaksLineKeyOf(result map[string]any, dir string) (gitleaksLineKey, bool) {
	rule, _ := result["ruleId"].(string)
	locations, _ := result["locations"].([]any)
	if rule == "" || len(locations) == 0 {
		return gitleaksLineKey{}, false
	}
	l, _ := locations[0].(map[string]any)
	physical, _ := l["physicalLocation"].(map[string]any)
	artifact, _ := physical["artifactLocation"].(map[string]any)
	region, _ := physical["region"].(map[string]any)
	uri, _ := artifact["uri"].(string)
	n, _ := region["startLine"].(json.Number)
	line, err := strconv.Atoi(n.String())
	file := filepath.ToSlash(strings.TrimPrefix(repoRelPath(dir, uri), "./"))
	if err != nil || line <= 0 || !filepath.IsLocal(filepath.FromSlash(file)) {
		return gitleaksLineKey{}, false
	}
	return gitleaksLineKey{file: file, rule: rule, line: line}, true
}
