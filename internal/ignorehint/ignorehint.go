// Package ignorehint holds the clauses a scanner ends a file's unread reason with to name the
// descriptor's ignore list, which accepts the file unread. A report for a run with no descriptor
// leaves them out, because that reader has no ignore list to add to, and both sides read the words
// from here so the clause a scanner writes is the one a report can find.
package ignorehint

import "strings"

const (
	// Or follows a reason that already offers another fix:
	// `over 1 MB, not scanned · split it if it is source, or add to ignore`.
	Or = ", or add to ignore"
	// Accept is the clause on its own:
	// `archive extension, not read · add to ignore to accept it unread`.
	Accept = " · add to ignore to accept it unread"
)

// Without returns reason with every clause naming the ignore list taken out, wherever it falls,
// since a row folded from several files may join more than one reason.
func Without(reason string) string {
	return strings.NewReplacer(Or, "", Accept, "").Replace(reason)
}
