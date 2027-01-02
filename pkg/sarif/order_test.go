package sarif

import (
	"reflect"
	"slices"
	"testing"
)

// Whatever order a scanner reports in, the report comes out in one, and the scanner's own slice is not
// touched.
func TestSortResultsIgnoresTheOrderTheyCameIn(t *testing.T) {
	at := func(uri string, line int, rule, msg string) Result {
		return Result{RuleID: rule, Message: msg, Location: Location{URI: uri, StartLine: line}}
	}
	want := []Result{at("", 0, "z", "no file"), at("a.py", 2, "a", "m"), at("a.py", 2, "b", "l"), at("a.py", 2, "b", "m"), at("a.py", 10, "a", "m"), at("b.py", 1, "a", "m")}
	// The same secret in two commits, which differ in nothing the reader sorts by.
	first, second := at("c.py", 1, "k", "m"), at("c.py", 1, "k", "m")
	first.PartialFingerprints, second.PartialFingerprints = map[string]string{"commit": "1"}, map[string]string{"commit": "2"}
	want = append(want, first, second)
	// Every rotation, each forward and reversed, so every result is met before and after every other.
	for i := range 2 * len(want) {
		at := i / 2
		got := Report{Results: slices.Concat(want[at:], want[:at])}
		if i%2 == 1 {
			slices.Reverse(got.Results)
		}
		given := append([]Result(nil), got.Results...)
		held := got.Results
		got.SortResults()
		if !reflect.DeepEqual(got.Results, want) {
			t.Fatalf("got %+v", got.Results)
		}
		if !reflect.DeepEqual(held, given) {
			t.Fatal("the slice the scanner returned was reordered")
		}
	}
}
