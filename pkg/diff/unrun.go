package diff

import (
	"maps"
	"slices"
	"strings"

	"github.com/draugr-dev/draugr/internal/english"
	"github.com/draugr-dev/draugr/pkg/sarif"
)

// UnrunOf is what the two scans could not run: the controls that could not run in the head scan,
// and those that ran in the head scan and could not run in the base scan.
//
// A control that could not run read nothing, so the findings it would have made are absent from
// that side rather than fixed or unchanged. At the head that is the change itself left unread by
// it; at the base, every finding it makes at the head reads as new.
func UnrunOf(base, head sarif.Report) (unrun, noBaseFor []string) {
	unrun = slices.Sorted(maps.Keys(head.ScanErrors))
	for _, control := range slices.Sorted(maps.Keys(base.ScanErrors)) {
		if _, alsoHead := head.ScanErrors[control]; !alsoHead {
			noBaseFor = append(noBaseFor, control)
		}
	}
	return unrun, noBaseFor
}

// WithUnrun is the result with what the two scans could not run, from UnrunOf, and with the base's
// findings from a control the head could not run taken out of Fixed into NotCompared. A finding at
// the base whose control read nothing at the head is absent because nobody looked, so counting it
// fixed would report good news nothing checked.
//
// A head finding of a control the base could not run stays new, and the gate counts it: with
// nothing to compare it to, the change may have introduced it. UnrunNotes says why it is new.
func (r Result) WithUnrun(base, head sarif.Report) Result {
	r.Unrun, r.NoBaseFor = UnrunOf(base, head)
	if len(r.Unrun) == 0 {
		return r
	}
	fixed := r.Fixed[:0:0]
	for _, f := range r.Fixed {
		if _, unread := head.ScanErrors[f.Control]; unread && f.Control != "" {
			r.NotCompared = append(r.NotCompared, f)
			continue
		}
		fixed = append(fixed, f)
	}
	r.Fixed = fixed
	return r
}

// UnrunFails reports whether what the head scan could not run fails the diff: it does whatever gate
// was asked for, unless --allow-scan-errors accepted it, as it fails `draugr scan`.
func (r Result) UnrunFails() bool { return len(r.Unrun) > 0 && !r.UnrunAccepted }

// unrunCount is the headline's part for the controls the head scan could not run, empty where it
// ran them all.
func (r Result) unrunCount() string {
	if len(r.Unrun) == 0 {
		return ""
	}
	return strings.Join(r.Unrun, ", ") + " not run at the head"
}

// UnreadNote says which controls left files unread in the head scan, since a finding the change adds
// to one of them is not in the diff. Empty where every file was read, and on a diff that fails, which
// already asks to be read.
func (r Result) UnreadNote() string {
	if _, failed := verdict(r); failed || len(r.UnreadBy) == 0 {
		return ""
	}
	return "Partial: " + english.And(r.UnreadBy) + " did not check every file in full, so a finding there would be missing here"
}

// UnrunNotes are a sentence for the controls the head scan could not run and one for those the base
// scan could not run, empty where both ran everything.
func (r Result) UnrunNotes() []string {
	var out []string
	if len(r.Unrun) > 0 {
		note := strings.Join(r.Unrun, ", ") + " could not run in the head scan, so the change was not read by " +
			map[bool]string{true: "it", false: "them"}[len(r.Unrun) == 1]
		if n := len(r.NotCompared); n > 0 {
			note += ", and " + english.Count(n, "finding") + " from the base " +
				english.Choose(n, "reads", "read") + " as not compared rather than fixed"
		}
		if r.UnrunAccepted {
			note += "; --allow-scan-errors accepted the partial results"
		}
		out = append(out, note)
	}
	if len(r.NoBaseFor) > 0 {
		out = append(out, strings.Join(r.NoBaseFor, ", ")+" could not run in the base scan, so "+
			map[bool]string{true: "its", false: "their"}[len(r.NoBaseFor) == 1]+
			" findings at the head have no base to compare with and are listed as new")
	}
	return out
}
