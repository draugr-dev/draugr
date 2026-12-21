package sarif

import (
	"testing"
	"time"
)

// An acceptance holds throughout the day it names and lapses the day after, at any hour; one with no
// expiry, or one that does not parse, never lapses.
func TestAnAcceptanceLapsesTheDayAfterItsExpiry(t *testing.T) {
	day := func(s string, hour int) time.Time {
		d, err := time.Parse(time.DateOnly, s)
		if err != nil {
			t.Fatal(err)
		}
		return d.Add(time.Duration(hour) * time.Hour)
	}
	for _, c := range []struct {
		expires string
		now     time.Time
		lapsed  bool
	}{
		{"2027-06-29", day("2027-06-29", 23), false},
		{"2027-06-29", day("2027-06-30", 0), true},
		{"2027-06-29", day("2027-06-28", 12), false},
		{"", day("2099-01-01", 0), false},
		{"next year", day("2099-01-01", 0), false},
	} {
		if got := LapsedOn(c.expires, c.now); got != c.lapsed {
			t.Errorf("LapsedOn(%q, %s) = %v, want %v", c.expires, c.now, got, c.lapsed)
		}
	}
}
