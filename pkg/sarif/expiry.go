package sarif

import "time"

// ExpiresLayout is how an acceptance's expiry is written: a plain calendar date, because an
// acceptance lapses on a day rather than at an instant, and a timezone here would be a decision
// nobody wants to make about a governance record.
const ExpiresLayout = "2006-01-02"

// LapsedOn reports whether an acceptance that expires on expires has lapsed as of now, whoever wrote
// it: a rule in the descriptor's config.exclude, or a tool's own suppression read from its file.
//
// Compared by date rather than by instant: an acceptance set to expire on the 14th applies throughout
// the 14th and stops on the 15th, which is what a reader expects from a date with no time on it. An
// empty expiry never lapses, and nor does one that does not parse, since dropping a suppression on a
// date nobody can read would be a guess; the descriptor's validation refuses such a date.
func LapsedOn(expires string, now time.Time) bool {
	if expires == "" {
		return false
	}
	d, err := time.Parse(ExpiresLayout, expires)
	if err != nil {
		return false
	}
	return now.Truncate(24 * time.Hour).After(d)
}
