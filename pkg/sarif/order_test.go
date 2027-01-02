package sarif

import (
	"math/rand/v2"
	"reflect"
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
	for range 50 {
		got := Report{Results: append([]Result(nil), want...)}
		rand.Shuffle(len(got.Results), func(i, j int) { got.Results[i], got.Results[j] = got.Results[j], got.Results[i] })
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
