package diff

import (
	"slices"

	"github.com/draugr-dev/draugr/pkg/saga"
	"github.com/draugr-dev/draugr/pkg/sarif"
)

// ownExclusions are the findings the change adds and excuses with an exclusion the base did not have,
// where rules are the base's: what the comparison would call new had the change's own exclusions not
// applied. The result returned lists each of them as accepted.
//
// The reports are compared again with those exclusions undone, rather than the accepted findings
// read one by one, because an exclusion changes more than the finding it matches. One flaw's copies
// are counted once, under one of them, so a flaw the change adds in the application can be counted
// under the copy the base already had in an example, or stand in for a copy the base ranked lower.
// Each is new by the same rules as a finding nobody excused.
//
// The result counts the copies the change excused apart from those an exclusion of the base's did,
// since a copy counted under another is left out of every listing.
func (r Result) ownExclusions(rules []saga.ExcludeRule) (Result, []sarif.Result) {
	if !slices.ContainsFunc(r.headResults, excusedBy) {
		return r, nil
	}
	undone := slices.Clone(r.headResults)
	flaws, flawOf := flawsOf(undone)
	own := map[string]*sarif.Suppression{}
	for i, f := range r.headResults {
		if !excusedBy(f) || excusedByAny(rules, f, r.headResults, flaws[flawOf[i]]) {
			continue
		}
		own[placeKey(f)] = f.Suppression
		undone[i].Suppression = nil
	}
	if len(own) == 0 {
		return r, nil
	}
	for _, copies := range flaws {
		recount(undone, copies)
	}
	again := func(head []sarif.Result) Result {
		return Compare(sarif.Report{Results: r.baseResults}, sarif.Report{Results: head})
	}

	var excused []sarif.Result
	for _, f := range again(undone).New {
		if s, ok := own[placeKey(f)]; ok {
			f.Suppression = s
			excused = append(excused, f)
		}
	}

	// As the scan reported it, but for which copies are counted.
	apart := slices.Clone(undone)
	for i := range apart {
		apart[i].Suppression = r.headResults[i].Suppression
	}
	listed := again(apart)
	r.New, r.Fixed, r.Unchanged, r.Accepted, r.Unaccepted = listed.New, listed.Fixed, listed.Unchanged, listed.Accepted, listed.Unaccepted
	r.Moved, r.Objects, r.arrived, r.headResults = listed.Moved, listed.Objects, listed.arrived, apart
	r.InMoreFiles = listed.InMoreFiles
	return r, excused
}

// excusedByAny reports whether one of rules excuses f: by matching it, or by matching another
// scanner's copy of its flaw, copies, and covering f's file. A rule that names one scanner's id for a
// flaw excuses every scanner's copy of it in the files the rule covers, as the scan applies it.
func excusedByAny(rules []saga.ExcludeRule, f sarif.Result, head []sarif.Result, copies []int) bool {
	return slices.ContainsFunc(rules, func(rule saga.ExcludeRule) bool {
		return rule.MatchesResult(f) || rule.CoversFile(f.Location.URI) &&
			slices.ContainsFunc(copies, func(c int) bool { return rule.MatchesResult(head[c]) })
	})
}

// flawsOf groups the findings the scan counted once, as indexes into rs with the counted copy first,
// and gives each finding's group. A finding with no other copy is a group of its own, and so is a
// copy whose counted finding is not in the report.
func flawsOf(rs []sarif.Result) (flaws [][]int, flawOf []int) {
	type name struct{ tool, rule string }
	countedFor := map[name][]int{}
	flawOf = make([]int, len(rs))
	for i, res := range rs {
		if res.Correlated() {
			continue
		}
		flawOf[i] = len(flaws)
		flaws = append(flaws, []int{i})
		if countsOthers(res) {
			seen := map[name]bool{}
			for _, o := range res.Correlation.AlsoFoundBy {
				if n := (name{o.Tool, o.RuleID}); !seen[n] {
					seen[n] = true
					countedFor[n] = append(countedFor[n], i)
				}
			}
		}
	}
	for i, res := range rs {
		if !res.Correlated() {
			continue
		}
		if p := countedCopyOf(rs, i, countedFor[name{res.Reporter(), res.RuleID}]); p >= 0 {
			flawOf[i] = flawOf[p]
			flaws[flawOf[p]] = append(flaws[flawOf[p]], i)
			continue
		}
		flawOf[i] = len(flaws)
		flaws = append(flaws, []int{i})
	}
	return flaws, flawOf
}

// countedCopyOf is which of counted the copy at i is counted under, or -1 for none.
//
// One advisory can cover two packages, or two versions of one, and a copy then goes by a name both
// counted findings list. The one about the copy's own package, and then its own version, is
// preferred; a name two scanners spell differently is why neither is required.
func countedCopyOf(rs []sarif.Result, i int, counted []int) int {
	cp := rs[i]
	best, closest := -1, -1
	for _, c := range counted {
		if !copyOf(cp, rs[c]) {
			continue
		}
		near := 0
		if sameFlawIn(cp, rs[c]) {
			near = 1
			if cp.Package != nil && rs[c].Package != nil && cp.Package.Version == rs[c].Package.Version {
				near = 2
			}
		}
		if near > closest {
			best, closest = c, near
		}
	}
	return best
}

// recount counts one flaw's copies again after some were put back in the count: those that count
// under one of them, and those still set aside under another. A flaw whose copies are all on one
// side and have a counted one keeps the one the scan chose.
func recount(rs []sarif.Result, copies []int) {
	var counts, aside []int
	for _, i := range copies {
		if rs[i].Suppressed() {
			aside = append(aside, i)
		} else {
			counts = append(counts, i)
		}
	}
	if (len(counts) == 0 || len(aside) == 0) && !rs[copies[0]].Correlated() {
		return
	}
	for _, part := range [][]int{counts, aside} {
		if len(part) == 0 {
			continue
		}
		primary := part[0]
		for _, i := range part[1:] {
			if moreUrgent(rs[i], rs[primary]) {
				primary = i
			}
		}
		var others []sarif.Observation
		for _, i := range part {
			if i == primary {
				continue
			}
			others = append(others, sarif.Observation{Tool: rs[i].Reporter(), RuleID: rs[i].RuleID,
				Severity: rs[i].Severity(""), Score: rs[i].Score, Location: rs[i].Location.URI})
			rs[i].Correlation = &sarif.Correlation{CountedUnder: rs[primary].Reporter()}
		}
		rs[primary].Correlation = nil
		if len(others) > 0 {
			rs[primary].Correlation = &sarif.Correlation{AlsoFoundBy: others}
		}
	}
}
