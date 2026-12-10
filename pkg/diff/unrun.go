package diff

import (
	"maps"
	"slices"
	"strings"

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

// UnrunNotes are a sentence for the controls the head scan could not run and one for those the base
// scan could not run, empty where both ran everything.
func (r Result) UnrunNotes() []string {
	var out []string
	if len(r.Unrun) > 0 {
		note := strings.Join(r.Unrun, ", ") + " could not run in the head scan, so the change was not read by " +
			map[bool]string{true: "it", false: "them"}[len(r.Unrun) == 1]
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
