// Package diff compares two Draugr scan results and classifies every finding as new, fixed, or
// unchanged, the security delta of a change (typically a PR's head vs the base branch). It powers
// `draugr diff` and its differential gate ("fail only on findings this change introduces").
//
// Inputs are SARIF reports (the results.sarif that `draugr scan -o` writes): SARIF is Draugr's
// complete, structured result currency, whereas the JSON summary can be trimmed by --min-priority.
package diff

import (
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/draugr-dev/draugr/pkg/prioritization"
	"github.com/draugr-dev/draugr/pkg/sarif"
)

// Result is the classified delta between a base and a head report.
type Result struct {
	New       []sarif.Result // present and active in head, absent from base
	Fixed     []sarif.Result // active in base, absent from head
	Unchanged []sarif.Result // active in both at the same band, or suppressed in both (head copy)
	// Accepted is a finding somebody excused between the two scans, and one that arrived already
	// excused by a rule that was already there.
	//
	// Its own category because accepting a risk is not fixing it, and reporting it as a fix tells
	// a reviewer the opposite of what happened: nobody removed the finding, somebody decided to
	// live with it. That decision is the change most worth a second pair of eyes, and it used to
	// read as good news.
	Accepted []sarif.Result
	// Unaccepted is a finding that was excused in the base and counts again in the head, an
	// exclusion removed, or one that reached its expiry date.
	//
	// Distinct from New because nobody introduced it. It was known, it was accepted, and the
	// acceptance ended; reporting it as a fresh discovery loses the part somebody needs to act on,
	// which is that a decision has to be made again.
	//
	// Named for the decision rather than for the finding. "Reopened" is issue-tracker vocabulary
	// for something that was fixed and came back, and nothing here was ever fixed.
	Unaccepted []sarif.Result
	// Moved is a finding the head reports under a different component from the base, in the same
	// repository, file, tool and rule, and in the same state: counting in both, or excused in both.
	//
	// A pull request that divides a repository into components differently changes every finding's
	// component and nothing else. Reported as fixed under the old component and new under the
	// other, each one would trip a gate on new findings. The gate does not read Moved, the same way
	// it does not read Accepted.
	Moved []Move
	// Reranked is a finding counting in both scans, in the same component, whose priority band
	// changed: declared exposure or criticality, an exploitation signal, a reachability verdict.
	//
	// Kept out of Unchanged rather than counted in it as well. A band change is often what the
	// comparison was run to see, and a total that holds both the findings that changed band and the
	// ones that did not reads as "nothing changed" to anybody who adds the headline up. Every finding
	// in head stays in exactly one state. The gate does not read Reranked: nobody introduced these.
	Reranked []Rerank
	// Objects are the checks listing objects whose list changed between the scans, with what joined
	// and left each, in the same state in both: counting in both, or excused in both.
	Objects []ObjectChange
	// Rules is what the scanners said about the rules these findings cite, carried over from the
	// reports being compared.
	//
	// A diff that keeps only results keeps only identifiers. `CVE-2018-1000656` in a table is a
	// string to copy into a search box, and the same id uploaded to code scanning arrives with no
	// description and whatever link can be guessed from its shape, while the scanner that found it
	// published both. Keeping the rules is what lets a reader click the finding instead of looking it
	// up.
	Rules map[string]sarif.Rule
	// AutomationID is the head report's automationDetails.id, which analysis the head scan is, empty
	// where it names none. The sarif format writes it, so code scanning files a pull request's new
	// findings under the category of the scan the branch will receive once the change merges, and
	// compares them with that analysis rather than finding none to compare with.
	AutomationID string
	// Gate is the differential rule this run applied, so every rendering can say what the verdict
	// was measured against rather than leaving a reader to assume it.
	Gate Gate
	// Tripped is the new findings that met the gate. Empty where none did, and where no gate was
	// asked for at all, which are different states the Gate itself tells apart.
	Tripped []sarif.Result
	// NoBase marks a comparison with no base scan, as for the pull request that adds the
	// descriptor. Every finding at the head is then new, which a reader would otherwise take for a
	// change that introduced all of them.
	NoBase bool
	// Held is what the base's declaration decided beyond the head's: see HoldToBase.
	Held Held
	// LeftOut are the head's local repositories whose uncommitted files the head scan did not read,
	// because it read their commit: see LeftOutOf. A change that is not committed is not in the head
	// scan, so a diff with nothing new may have compared everything but the change.
	LeftOut []sarif.RepositoryRef
	// Unrun are the controls the head scan could not run, and NoBaseFor those that ran at the head
	// and could not run at the base: see UnrunOf. UnrunAccepted is --allow-scan-errors accepting the
	// first, which it does only where `draugr scan` would.
	Unrun         []string
	NoBaseFor     []string
	UnrunAccepted bool
	// UnreadBy are the controls that left files unread in the head scan: see sarif.Report.UnreadBy.
	UnreadBy []string
	// NotCompared are the base's findings from a control the head scan could not run. They are not
	// fixed: nothing at the head looked for them.
	NotCompared []sarif.Result

	// baseClassUnknown is set where the base report cannot say what its components declared, so a
	// reranked finding's causes leave the classification out: see recordsClassification.
	baseClassUnknown bool
	// arrived are the accepted findings the base had no finding of: excused on arrival, by a rule
	// that was already there or by one the change adds.
	arrived []sarif.Result
}

// CompareWithoutBase is the comparison with no base scan: nothing at the base, so every finding
// active in head is new.
func CompareWithoutBase(head sarif.Report) Result {
	r := Compare(sarif.Report{}, head)
	r.NoBase = true
	return r
}

// Move is a finding in a different component in the head from the one it had in the base: the
// head's copy, with the base's beside it, so a row can name both components and both priorities.
// A priority that changed with the component is the new component's classification, not a sign
// the finding is new.
type Move struct {
	sarif.Result
	Was sarif.Result
}

// Rerank is a finding whose band changed between the scans and nothing else did: the head's copy,
// with the band the base gave it.
type Rerank struct {
	sarif.Result
	// From is the band the finding had in the base, "" where the base did not prioritize it.
	From string
	// Was is the base's copy, which records the inputs the base ranked it by. Zero where the base
	// copy is not known, and Causes is then nil.
	Was sarif.Result
	// classUnknown is set where the base report cannot say what the component declared, so Causes
	// names no change to the classification.
	classUnknown bool
}

// Raised reports whether the head ranks the finding more urgent than the base did.
func (r Rerank) Raised() bool {
	return prioritization.Priority(r.Priority).Rank() > prioritization.Priority(r.From).Rank()
}

// HelpURI is where a reader can look up a rule: what the scanner published, or a URL derived from
// a well-known identifier scheme. Empty when neither applies. A wrong link is worse than none.
func (r Result) HelpURI(ruleID string) string {
	return sarif.Report{Rules: r.Rules}.HelpURI(ruleID)
}

// Compare classifies every finding across the two reports by stable identity.
//
// Five outcomes rather than three, because a suppression is a state a finding can be in and not a
// reason to stop tracking it. A finding that became suppressed was accepted, not fixed; one that
// stopped being suppressed came back, and nobody introduced it.
func Compare(base, head sarif.Report) Result {
	baseRes, headRes := distinct(base.Results), distinct(head.Results)
	pair := match(baseRes, headRes)

	r := Result{baseClassUnknown: !recordsClassification(base)}
	matched := make([]bool, len(baseRes))
	var held []int
	for h, res := range headRes {
		var was sarif.Result
		b, inBase := pair[h]
		if !inBase && countsOthers(res) {
			// Placed once every head finding is paired, since what decides it is whether another
			// scanner's copy of the same flaw was paired.
			held = append(held, h)
			continue
		}
		if inBase {
			was, matched[b] = baseRes[b], true
			if res.Suppressed() == was.Suppressed() {
				if joined, left := objectDelta(res, was); len(joined)+len(left) > 0 {
					r.Objects = append(r.Objects, ObjectChange{Result: res, Joined: joined, Left: left})
				}
			}
		}
		if inBase && gainedObjects(res, was) && !res.Suppressed() && !was.Suppressed() {
			// The check failed at the base and fails for more at the head: an object joined it. The
			// base finding is not fixed, since every object it listed may still be there, and the head's
			// is new, so a gate on new findings trips on what this change added.
			r.New = append(r.New, res)
			continue
		}
		r.place(res, was, inBase)
	}
	for _, c := range carriedOver(headRes, pair, held) {
		var was sarif.Result
		if c.base >= 0 {
			was = baseRes[c.base]
		}
		r.place(headRes[c.head], was, c.base >= 0)
	}
	found := stillFound(baseRes, matched)
	for b, res := range baseRes {
		if !matched[b] && !res.Suppressed() && !found[b] {
			// A finding that was suppressed in the base and is gone from the head was not
			// counting either way, so calling it fixed would inflate the good news.
			r.Fixed = append(r.Fixed, res)
		}
	}

	sortResults(r.New)
	sortResults(r.Fixed)
	sortResults(r.Unchanged)
	sortResults(r.Accepted)
	sortResults(r.Unaccepted)
	sortMoves(r.Moved)
	sortReranks(r.Reranked)
	sortObjectChanges(r.Objects)
	// Head first, so a rule the change updated is described as it is now; base fills in whatever
	// only the old scan saw, which is every fixed finding's rule.
	r.Rules = map[string]sarif.Rule{}
	for _, src := range []map[string]sarif.Rule{base.Rules, head.Rules} {
		for id, rule := range src {
			r.Rules[id] = rule
		}
	}
	r.AutomationID = head.AutomationID
	return r
}

// place files a head finding under the state it is in, given the base finding it was paired with,
// where inBase says there was one.
func (r *Result) place(res, was sarif.Result, inBase bool) {
	switch {
	case inBase && res.Component != was.Component && res.Suppressed() == was.Suppressed():
		// Moved even where the band changed too, and never reranked as well. The new component's
		// declared context is usually why the band changed, so the move is the explanation, and
		// its listing already names both bands beside both components. A finding in two lists
		// would be counted twice in the strips, which add up to the head scan.
		r.Moved = append(r.Moved, Move{Result: res, Was: was})
	case res.Suppressed() && (!inBase || !was.Suppressed()):
		// Excused in this change: either somebody wrote a rule for a finding that was counting, or a
		// finding arrived that an existing rule already covers. Both are a decision to live with
		// something, and the second is the one with nothing else to announce it, no line moved, no
		// count rose, and a reader is told a finding arrived only if this says so.
		r.Accepted = append(r.Accepted, res)
		if !inBase {
			r.arrived = append(r.arrived, res)
		}
	case res.Suppressed():
		// Suppressed in both. The decision did not change, so neither did anything.
		r.Unchanged = append(r.Unchanged, res)
	case inBase && was.Suppressed():
		r.Unaccepted = append(r.Unaccepted, res)
	case inBase && res.Priority != was.Priority:
		// Counting in both, and ranked differently. Only a counting finding: one excused in both
		// scans is still accepted whatever its band, because nobody is working from it.
		r.Reranked = append(r.Reranked, Rerank{Result: res, From: was.Priority, Was: was, classUnknown: r.baseClassUnknown})
	case inBase:
		r.Unchanged = append(r.Unchanged, res)
	default:
		r.New = append(r.New, res)
	}
}

// countsOthers reports whether a finding is the counted copy of a flaw other scanners reported too.
func countsOthers(res sarif.Result) bool {
	return res.Correlation != nil && res.Correlation.CountedUnder == "" && len(res.Correlation.AlsoFoundBy) > 0
}

// carried is a counted copy at the head and the base finding its flaw had, -1 where it had none.
type carried struct{ head, base int }

// carriedOver pairs each counted copy the base has no finding of with the base finding that another
// scanner's copy of the same flaw was paired with, in the order held lists them.
//
// Which scanner's copy of a flaw is counted is a fact about the run, not about the flaw: turning a
// second scanner on can move the count to its copy, and a rating that differs between two scanners
// decides it. The counted copy is then one the base never saw, while the copy the base did see
// matches and is left out of every count as correlated. Read by its own fingerprint alone, the flaw
// would be new at the head, and a gate on new findings would fail a change on a flaw the base
// already had. So a counted copy whose flaw the base held in another scanner's name takes that base
// finding's place: unchanged, reranked from its band, or whatever else the pair makes it.
//
// A copy is the counted one's where it is counted under it, in the same component, repository and
// image, under a scanner and rule its alsoFoundBy names, and it was paired with a base finding. One
// in the counted copy's own file is preferred, so a rule two files both break pairs file to file,
// and each copy stands for one counted copy at most. A flaw none of whose copies the base had stays
// new.
func carriedOver(head []sarif.Result, pair map[int]int, held []int) []carried {
	var copies []int
	for c, res := range head {
		if _, inBase := pair[c]; inBase && res.Correlated() {
			copies = append(copies, c)
		}
	}
	out := make([]carried, len(held))
	for i, c := range standIns(head, held, copies) {
		out[i] = carried{head: held[i], base: -1}
		if c >= 0 {
			out[i].base = pair[c]
		}
	}
	return out
}

// stillFound marks each counted base finding that matched nothing at the head while another
// scanner's copy of its flaw, in the base, matched something there.
//
// The other direction of carriedOver. Turning a scanner off, or a scanner's database dropping an
// advisory, moves the count of a flaw to a copy the base had as correlated. That copy matches at the
// head and is classified there, while the base's counted copy matches nothing. Read by its own
// fingerprint alone it would be fixed, and a reviewer would be told of a fix for a flaw every head
// scan still finds. A flaw is fixed only where no copy of it, under any scanner, is in the head.
func stillFound(base []sarif.Result, matched []bool) map[int]bool {
	var counted, copies []int
	for b, res := range base {
		switch {
		case !matched[b] && countsOthers(res):
			counted = append(counted, b)
		case matched[b] && res.Correlated():
			copies = append(copies, b)
		}
	}
	found := map[int]bool{}
	for i, c := range standIns(base, counted, copies) {
		if c >= 0 {
			found[counted[i]] = true
		}
	}
	return found
}

// standIns gives each counted finding another scanner's copy of its flaw, from copies, all indexes
// into rs, in the order counted lists them: the copy's index, or -1 where none is left.
//
// A copy in the counted finding's own file is preferred, so a rule two files both break pairs file
// to file, and each copy stands for one counted finding at most.
func standIns(rs []sarif.Result, counted, copies []int) []int {
	out := make([]int, len(counted))
	for i := range out {
		out[i] = -1
	}
	claimed := make(map[int]bool, len(copies))
	for _, sameFile := range []bool{true, false} {
		for i, n := range counted {
			if out[i] >= 0 {
				continue
			}
			for _, c := range copies {
				cp := rs[c]
				if claimed[c] || !copyOf(cp, rs[n]) || sameFile && cp.Location.URI != rs[n].Location.URI {
					continue
				}
				claimed[c], out[i] = true, c
				break
			}
		}
	}
	return out
}

// copyOf reports whether cp is another scanner's copy of the flaw counted is counted for.
func copyOf(cp, counted sarif.Result) bool {
	if cp.Correlation.CountedUnder != counted.Reporter() || cp.Component != counted.Component ||
		cp.Image != counted.Image ||
		sarif.RepositoryIdentity(cp.Repository) != sarif.RepositoryIdentity(counted.Repository) {
		return false
	}
	for _, o := range counted.Correlation.AlsoFoundBy {
		if o.Tool == cp.Reporter() && o.RuleID == cp.RuleID {
			return true
		}
	}
	return false
}

// distinct drops a result that repeats another in every respect, place included.
//
// Only an exact repeat. Two findings of one rule in one file are two findings, even where their
// identity is the same. Keyed on identity alone, the second would be dropped, and a change adding
// a second instance of a flaw the file already has would report nothing new and pass a gate on new
// findings.
func distinct(results []sarif.Result) []sarif.Result {
	seen := make(map[string]bool, len(results))
	out := make([]sarif.Result, 0, len(results))
	for _, res := range results {
		k := identity(res) + "\x00" + strconv.Itoa(res.Location.StartLine) + "\x00" + res.PartialFingerprints[sarif.LineHashKey]
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, res)
	}
	return out
}

// match pairs each head finding with the base finding it is, by index, one to one.
//
// Eight passes, most specific first. The content fingerprint pairs a finding that moved within its
// file; identity then pairs one whose surrounding lines were edited, which changes the fingerprint
// and nothing else; the package pairs an advisory about an installed package whose wording the
// feed changed; the object set pairs a finding listing the objects failing a check whose list
// changed. The last four repeat all of them without the component, pairing a finding whose
// component changed and nothing about it did. The passes are separate so that a finding matched
// loosely never takes the base finding another one matched exactly, and a finding still in its own
// component is never paired with a copy in another one.
//
// One to one is the point. Three instances in the head against two in the base leave one unpaired,
// and that one is new. Within one identity, findings pair in line order, which is the order an
// unedited file keeps them in.
func match(base, head []sarif.Result) map[int]int {
	pair := make(map[int]int, len(head))
	used := make([]bool, len(base))
	for _, key := range []func(sarif.Result) string{
		contentKey, identity, packageKey, objectSetKey,
		anyComponent(contentKey), anyComponent(identity), anyComponent(packageKey), anyComponent(objectSetKey),
	} {
		pool := map[string][]int{}
		for _, b := range byLine(base) {
			if k := key(base[b]); k != "" && !used[b] {
				pool[k] = append(pool[k], b)
			}
		}
		for _, h := range byLine(head) {
			if _, done := pair[h]; done {
				continue
			}
			k := key(head[h])
			if k == "" || len(pool[k]) == 0 {
				continue
			}
			b := pool[k][0]
			pool[k] = pool[k][1:]
			pair[h], used[b] = b, true
		}
	}
	return pair
}

// byLine is the indexes of rs, in order of where each finding starts.
func byLine(rs []sarif.Result) []int {
	idx := make([]int, len(rs))
	for i := range idx {
		idx[i] = i
	}
	sort.SliceStable(idx, func(a, b int) bool { return rs[idx[a]].Location.StartLine < rs[idx[b]].Location.StartLine })
	return idx
}

// contentKey is a finding's content fingerprint with its tool and subject, or empty where the
// finding has no fingerprint.
//
// **The message is the weak part of the identity, and some scanners put the commit in it.**
// Gitleaks describes a secret with context that changes between two scans of the same unchanged
// file, so the finding hashes differently on either side and is reported as new *and* fixed at
// once. A diff that invents a finding and retires it in the same breath is one a reviewer learns
// to scroll past, which costs more than the case it was built for.
//
// So a content fingerprint, where the finding has one, is tried first. Draugr computes it from the
// lines around the finding rather than taking a scanner's word for it, so it means the same thing
// whichever tool reported it.
//
// Identity is still tried after it, because matching on either can only find more pairs than
// matching on one. A fingerprint that differs, which is what happens when the lines around a
// finding were edited, would otherwise make it new and fixed for the opposite reason.
func contentKey(r sarif.Result) string {
	hash := r.PartialFingerprints[sarif.LineHashKey]
	if hash == "" {
		return ""
	}
	// The tool and the subject stay in the key. A content hash identifies a place in a file, and
	// two scanners finding different things there are two findings.
	return strings.Join([]string{
		"content", r.Tool, r.RuleID, r.Location.URI, hash, r.Component,
		sarif.RepositoryIdentity(r.Repository),
	}, "\x00")
}

// packageKey is a finding about an installed package, keyed by the advisory and the package at its
// version without the message, or empty for a finding that names no package.
//
// Such a finding's message is the vulnerability feed's prose: the advisory's description, the
// version that fixes it, and whether it has an exploit score yet. The feed rewrites all three
// without the package changing, and an image finding has no line to fingerprint, so keyed on
// identity alone the same package in the same image would be reported fixed under the old wording
// and new under the current one, failing a gate on a change that touched nothing. The package at
// its version is what the finding is about: upgrading it changes the key, and the old finding is
// fixed.
func packageKey(r sarif.Result) string {
	if r.Package == nil || r.Package.Name == "" {
		return ""
	}
	return strings.Join([]string{
		"package", r.Tool, r.RuleID, r.Location.URI, r.Package.Name, r.Package.Version, r.Component,
		sarif.RepositoryIdentity(r.Repository),
	}, "\x00")
}

// objectSetKey is a finding that lists the objects failing one check, keyed by the check and where
// it was read without the message, or empty for a finding that lists none.
//
// Such a finding's message is its list of objects, so one pod joining a check's list changes the
// message of a check that still fails for every object it failed for before. Keyed on identity
// alone, the check would be reported fixed under its old message and new under its current one,
// telling a reviewer a change fixed what it did not.
//
// The objects themselves decide what the pair is: Compare reports a check that gained one as new,
// and one that kept or lost some as unchanged.
func objectSetKey(r sarif.Result) string {
	if len(r.Objects) == 0 {
		return ""
	}
	return strings.Join([]string{
		"objects", r.Tool, r.RuleID, r.Location.URI, r.Component,
		sarif.RepositoryIdentity(r.Repository),
	}, "\x00")
}

// gainedObjects reports whether head lists an object base did not, for two findings that both list
// the objects failing a check.
func gainedObjects(head, base sarif.Result) bool {
	if len(head.Objects) == 0 || len(base.Objects) == 0 {
		return false
	}
	before := make(map[string]bool, len(base.Objects))
	for _, o := range base.Objects {
		before[o] = true
	}
	for _, o := range head.Objects {
		if !before[o] {
			return true
		}
	}
	return false
}

// anyComponent is key with the component left out, for pairing a finding whose component changed.
// The key's own fields are otherwise kept, so the repository, the file, the tool and the rule still
// have to agree.
func anyComponent(key func(sarif.Result) string) func(sarif.Result) string {
	return func(r sarif.Result) string {
		r.Component = ""
		return key(r)
	}
}

// identity is a stable, line-insensitive key for cross-scan comparison. It deliberately
// excludes the start line (line numbers drift as code moves, which would otherwise report an
// unchanged finding as fixed+new) and the severity level (a re-scored finding is still the same
// underlying issue). For CVE findings (SCA/images) the ruleID is the CVE and the URI is the
// package/image, so this is stable; for SAST it keys on rule + file + message.
//
// It names a kind of finding in a place, not one finding: a file can hold several findings with
// the same identity, and match pairs them one to one rather than as one.
func identity(r sarif.Result) string {
	// Component and repository are included for the opposite reason line and level are not: they do
	// not drift, they are the subject. The same flaw at the same line in two components is two
	// findings carrying two classifications, so one can be P1 and the other P4; the same file in two
	// repositories is two projects to fix. Keyed without them, a diff keeps whichever it saw first
	// and reports the other as neither new nor fixed. It simply is not there.
	//
	// The repository by its identity rather than as written, so a baseline from a scan that spelled
	// it `…/api.git` and a head that spelled it `…/api` agree about which findings they share.
	parts := []string{
		r.Tool, r.RuleID, r.Location.URI, r.Message, r.Component,
		sarif.RepositoryIdentity(r.Repository),
	}
	// An imported file can place one advisory in two packages at one line under one message, and the
	// package is then what makes them two findings, as it does for the fingerprint. Only there, so
	// every other finding pairs as it did.
	if pkg := r.ImportedPackage(); pkg != "" {
		parts = append(parts, pkg)
	}
	return strings.Join(parts, "\x00")
}

// sortMoves orders moves the way sortResults orders findings, by the head copy.
func sortMoves(ms []Move) {
	sort.SliceStable(ms, func(i, j int) bool { return moreUrgent(ms[i].Result, ms[j].Result) })
}

// sortReranks orders the raised findings before the lowered ones, each most urgent first by the
// head's band. A raised finding is more work than there was, which is what a reader looks for first.
func sortReranks(rs []Rerank) {
	sort.SliceStable(rs, func(i, j int) bool {
		if a, b := rs[i].Raised(), rs[j].Raised(); a != b {
			return a
		}
		return moreUrgent(rs[i].Result, rs[j].Result)
	})
}

// sortResults orders most-urgent first: by priority, then numeric score, then SARIF level, then
// ruleID for a stable tie-break.
func sortResults(rs []sarif.Result) {
	sort.SliceStable(rs, func(i, j int) bool { return moreUrgent(rs[i], rs[j]) })
}

// moreUrgent reports whether a sorts before b.
func moreUrgent(a, b sarif.Result) bool {
	if ra, rb := prioritization.Priority(a.Priority).Rank(), prioritization.Priority(b.Priority).Rank(); ra != rb {
		return ra > rb
	}
	// Severity before the number behind it. The rating is the comparable thing; the score
	// refines it where both have one, and a finding raised to critical by an exploitation
	// catalog usually carries no score at all. Ranked, as the column beside the band prints it.
	if sa, sb := a.RankedSeverity().Rank(), b.RankedSeverity().Rank(); sa != sb {
		return sa > sb
	}
	if a.Score != b.Score {
		return a.Score > b.Score
	}
	if a.Level.Rank() != b.Level.Rank() {
		return a.Level.Rank() > b.Level.Rank()
	}
	return a.RuleID < b.RuleID
}

// SeverityCounts tallies findings by Draugr's normalized severity band.
//
// Bands rather than SARIF levels, because a diff is read next to the scan report it came from
// and the two have to agree. error/warning/note is the wire vocabulary of the file; a reader
// deciding whether a pull request made things worse is thinking in critical/high/medium/low.
type SeverityCounts struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
}

// countSeverities tallies a finding slice by ranked severity, the value the scan report prints
// beside each band and a severity gate on new findings judges.
func countSeverities(rs []sarif.Result) SeverityCounts {
	var c SeverityCounts
	for _, r := range rs {
		switch r.RankedSeverity() {
		case sarif.SeverityCritical:
			c.Critical++
		case sarif.SeverityHigh:
			c.High++
		case sarif.SeverityMedium:
			c.Medium++
		case sarif.SeverityLow:
			c.Low++
		}
	}
	return c
}

// PriorityCounts tallies findings by action band. Unprioritized findings are not counted here.
type PriorityCounts struct {
	P1 int `json:"p1"`
	P2 int `json:"p2"`
	P3 int `json:"p3"`
	P4 int `json:"p4"`
}

// countPriorities tallies a finding slice by priority band.
func countPriorities(rs []sarif.Result) PriorityCounts {
	var c PriorityCounts
	for _, r := range rs {
		switch prioritization.Priority(r.Priority) {
		case prioritization.P1:
			c.P1++
		case prioritization.P2:
			c.P2++
		case prioritization.P3:
			c.P3++
		case prioritization.P4:
			c.P4++
		}
	}
	return c
}

// NarrowNew drops new findings below a priority band, leaving fixed and unchanged alone.
//
// Only the new ones, because they are what the diff is reporting and what a reviewer is asked to
// act on; fixed and unchanged are context, and a count of them that moved with a threshold would
// mean something different on every run.
//
// A finding the scanner never prioritized is kept. An empty Priority means prioritization did not
// run for it, not that it ranked low. Dropping it would hide a finding for the reason it was
// hardest to judge.
func (r Result) NarrowNew(band string) Result {
	if band == "" {
		return r
	}
	want := prioritization.Priority(band).Rank()
	if want == 0 {
		return r
	}
	kept := make([]sarif.Result, 0, len(r.New))
	for _, f := range r.New {
		if f.Priority == "" || prioritization.Priority(f.Priority).Rank() >= want {
			kept = append(kept, f)
		}
	}
	r.New = kept
	return r
}

// OnlyRepository keeps the new findings a given repository's checkout can actually anchor.
//
// Paths are repository-relative, so a finding from another repository uploaded against this one
// resolves to a same-named file here, an annotation on a line that does not have that problem.
// That is wrong rather than merely noisy, and there is no case where it is wanted, so this is not
// offered as a preference.
//
// A finding with no repository is kept. Not everything Draugr reports comes from a checkout: an
// image finding is located at an image reference and belongs to no repository, and dropping those
// would remove most of a container scan from the surface a reviewer reads.
func (r Result) OnlyRepository(ref string) Result {
	if ref == "" {
		return r
	}
	kept := make([]sarif.Result, 0, len(r.New))
	for _, f := range r.New {
		if f.Repository == "" || sarif.SameRepository(f.Repository, ref) {
			kept = append(kept, f)
		}
	}
	r.New = kept
	return r
}

// GateNew returns the new findings that meet the differential gate: ranked severity at or above
// failOn (when set) OR priority at or above failOnPriority (when set). An empty threshold disables
// that dimension. With both empty, nothing is returned.
//
// The ranked severity is the one the scan's own severity gate judges and its report prints, after
// the control's minimum severity and every signal, read from what results.sarif recorded. A gate on
// new findings that read the scanner's rating would pass a raised finding the scan itself fails.
func (r Result) GateNew(failOn sarif.Severity, failOnPriority string) []sarif.Result {
	var tripped []sarif.Result
	wantSeverity := failOn != ""
	wantPriority := failOnPriority != ""
	prioRank := prioritization.Priority(failOnPriority).Rank()
	// A finding the change excused with an exclusion of its own counts as new until the exclusion
	// merges: the change's descriptor is part of the change, so it cannot accept what it adds. A run
	// told to trust the change's descriptor lets it.
	newHere := r.New
	if !r.Held.Trusted {
		newHere = slices.Concat(r.New, r.Held.SelfAccepted)
	}
	for _, f := range newHere {
		// A second scanner's copy of a flaw already counted is not a new finding to gate on. It
		// reaches this list the day somebody enables a second matcher, and failing a pull request
		// over nine copies of nine vulnerabilities that were already there teaches people to turn
		// the matcher off. The copies stay in the diff's own counts, because nothing is deleted;
		// they are just not what the gate is asking about.
		if f.Correlated() {
			continue
		}
		if wantSeverity && f.RankedSeverity().AtLeast(failOn) {
			tripped = append(tripped, f)
			continue
		}
		if wantPriority && prioritization.Priority(f.Priority).Rank() >= prioRank && prioRank > 0 {
			tripped = append(tripped, f)
		}
	}
	return tripped
}

// Change is what happened to a finding between the two scans.
//
// One vocabulary for the four states, so a renderer, a gate and a reader all name them the same
// way. Unchanged is not here: it is the pre-existing backlog this exists to leave out.
type Change string

// The four states a diff reports, and the mark each one carries.
const (
	ChangeNew        Change = "new"
	ChangeUnaccepted Change = "unaccepted"
	ChangeAccepted   Change = "accepted"
	ChangeFixed      Change = "fixed"
)

// Mark is the sign this change wears in a listing.
//
// A glyph as well as a word, because a column of words is read and a column of marks is scanned,
// and the four are told apart at a glance where a reader is looking for the new ones among sixty.
func (c Change) Mark() string {
	switch c {
	case ChangeNew:
		return "+"
	case ChangeUnaccepted:
		return "!"
	case ChangeAccepted:
		return "~"
	case ChangeFixed:
		return "-"
	}
	return " "
}

// NeedsSomebody reports whether this change is work or a decision rather than good news.
//
// A fix is the one state nobody has to do anything about. The rest are something introduced,
// something whose acceptance ended, or something somebody chose to live with, and each of those
// wants a person.
func (c Change) NeedsSomebody() bool { return c != ChangeFixed }

// Entry is one finding and what happened to it.
type Entry struct {
	Change Change
	sarif.Result
	// arrived is set on an accepted finding the base had no finding of.
	arrived bool
}

// acceptedHere says, of an accepted finding the base did not have that a comment in the source
// sets aside, that the acceptance is this change's: "accepted by this change: suppressed in source
// (reason)". Empty for any other entry.
//
// Such a comment sits on the line the finding is on, so the change that brought the finding
// brought the comment, and nothing else in the listing tells a reviewer the acceptance is new. The
// gate does not hold it, since the finding stays in the report marked suppressed and is listed
// here for the review it asks for.
func acceptedHere(e Entry) string {
	if e.Change != ChangeAccepted || !e.arrived || !e.SilencedInSource() {
		return ""
	}
	out := "accepted by this change: suppressed in source"
	why := strings.TrimSpace(e.Suppression.Justification)
	if why == "" {
		why = directiveOf(e.Result)
	}
	if why != "" {
		out += " (" + why + ")"
	}
	return out
}

// directives are the comments each tool honors beside a line, by the name the tool gives itself or
// the scanner that ran it, for a suppression the tool recorded no reason for.
var directives = []struct{ tool, directive string }{
	{"gitleaks", "gitleaks:allow"},
	{"gosec", "#nosec"},
	{"semgrep", "nosemgrep"},
}

// directiveOf is the comment the tool that reported res honors to set a finding aside, empty for a
// tool with none listed.
func directiveOf(res sarif.Result) string {
	for _, name := range []string{res.Tool, res.Scanner} {
		name = strings.ToLower(strings.TrimSpace(name))
		for _, d := range directives {
			if strings.HasPrefix(name, d.tool) {
				return d.directive
			}
		}
	}
	return ""
}

// Changed is every finding this change touched, worst first.
//
// One list rather than four, because a reviewer asks "what did this change do" and gets the answer
// in priority order, where four sections make them read the same ranking four times and compare
// across the gaps. The lists stay separately addressable for the gate and the SARIF upload, which
// ask about the new findings alone.
func (r Result) Changed() []Entry {
	var out []Entry
	for _, group := range []struct {
		change Change
		fs     []sarif.Result
	}{
		{ChangeNew, r.New},
		{ChangeUnaccepted, r.Unaccepted},
		{ChangeAccepted, r.Accepted},
		{ChangeFixed, r.Fixed},
	} {
		for _, f := range group.fs {
			out = append(out, Entry{Change: group.change, Result: f,
				arrived: group.change == ChangeAccepted && r.arrivedHere(f)})
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if ra, rb := prioritization.Priority(a.Priority).Rank(), prioritization.Priority(b.Priority).Rank(); ra != rb {
			return ra > rb
		}
		// Within a band, what somebody has to act on or decide about before the one nobody does.
		if aw, bw := a.Change.NeedsSomebody(), b.Change.NeedsSomebody(); aw != bw {
			return aw
		}
		if sa, sb := a.RankedSeverity().Rank(), b.RankedSeverity().Rank(); sa != sb {
			return sa > sb
		}
		return a.RuleID < b.RuleID
	})
	return out
}

// Counted drops a second scanner's copy of a flaw the first one already accounts for, from every
// state a reader is shown a number for.
//
// Two scanners over one target report one flaw twice, and the scan already answers for that: the
// copy carries correlation.countedUnder, and every count a person reads leaves it out. A diff that
// did not would put two numbers for one change in front of the same reader, nine in the terminal
// and fourteen on the pull request, with nothing on either screen saying which is the arithmetic.
//
// The copies are dropped from the lists rather than from the report. renderSARIF works from the
// uncounted result, and sarif.ForCodeScanning leaves the copies out of what code scanning receives,
// where the counted finding's correlation.alsoFoundBy names the other scanners. The head scan's own
// SARIF keeps every scanner's finding.
//
// The gate already asked the right question, so Tripped is carried through untouched.
func (r Result) Counted() Result {
	out := r
	out.New = counted(r.New)
	out.Fixed = counted(r.Fixed)
	out.Unchanged = counted(r.Unchanged)
	out.Accepted = counted(r.Accepted)
	out.Unaccepted = counted(r.Unaccepted)
	out.Held.SelfAccepted = counted(r.Held.SelfAccepted)
	out.Held.Unscanned = counted(r.Held.Unscanned)
	out.NotCompared = counted(r.NotCompared)
	out.Moved = nil
	for _, m := range r.Moved {
		if !m.Correlated() {
			out.Moved = append(out.Moved, m)
		}
	}
	out.Reranked = nil
	for _, rr := range r.Reranked {
		if !rr.Correlated() {
			out.Reranked = append(out.Reranked, rr)
		}
	}
	return out
}

// counted keeps the findings that are somebody's to act on, and returns the input untouched when
// nothing in it is a copy, so the common case allocates nothing.
func counted(rs []sarif.Result) []sarif.Result {
	n := 0
	for _, r := range rs {
		if r.Correlated() {
			n++
		}
	}
	if n == 0 {
		return rs
	}
	out := make([]sarif.Result, 0, len(rs)-n)
	for _, r := range rs {
		if !r.Correlated() {
			out = append(out, r)
		}
	}
	return out
}

// Gate is the differential rule a run applied, carried on the result so every rendering can state
// what the verdict was measured against.
//
// Empty when nothing was asked for, which is a real state and not a default: `draugr diff` with no
// gate reports and exits 0, and a report claiming a verdict nobody asked for would be inventing one.
type Gate struct {
	FailOn         sarif.Severity
	FailOnPriority string
	// Base is the base scan's config.gate.failOnNew where it is in force because the head's own
	// gate is weaker, in another vocabulary, or absent, and empty where the head's decides alone.
	// A change's descriptor is part of the change, so a pull request that deletes or loosens the
	// gate is judged by the gate its base already enforces until it merges.
	Base string
	// Head is the head's config.gate.failOnNew beside Base, and empty where it sets none.
	Head string
	// HeadUnread is set where no descriptor was read for the head, so an empty Head says nothing
	// about the change: `draugr diff` run where no descriptor is in reach compares two reports and
	// cannot know what the change's descriptor sets.
	HeadUnread bool
	// FailOnUncommitted is set where the head's config.gate.failOnCaveats lists uncommitted-files,
	// so a head scan that left uncommitted files out fails the diff as it fails the scan.
	FailOnUncommitted bool
}

// Stated reports whether a gate was asked for at all.
func (g Gate) Stated() bool { return g.FailOn != "" || g.FailOnPriority != "" }

// Sentence is the rule in one clause, for a reader who was not there when it ran.
func (g Gate) Sentence() string {
	switch {
	case g.FailOnPriority != "" && g.FailOn != "":
		return "fails on any " + g.FailOnPriority + " or " + string(g.FailOn) + " severity this change introduces"
	case g.FailOnPriority != "":
		return "fails on any " + g.FailOnPriority + " this change introduces"
	case g.FailOn != "":
		return "fails on any " + string(g.FailOn) + " severity this change introduces"
	}
	return ""
}

// BaseNote says why the base's gate applies, and empty where it does not.
func (g Gate) BaseNote() string {
	if g.Base == "" {
		return ""
	}
	head := "this change's sets none"
	switch {
	case g.Head != "":
		head = "this change's sets " + thresholdWords(g.Head)
	case g.HeadUnread:
		head = "no descriptor was read for this change"
	}
	return "The base's config.gate.failOnNew is " + thresholdWords(g.Base) + " and " + head +
		", so the base's gate applies until the change merges"
}

// thresholdWords is a gate setting as a reader says it: a band as written, a severity with the word.
func thresholdWords(setting string) string {
	if prioritization.Priority(strings.ToUpper(setting)).Rank() > 0 {
		return strings.ToUpper(setting)
	}
	return setting + " severity"
}
