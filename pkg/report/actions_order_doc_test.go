package report

import (
	"os"
	"regexp"
	"slices"
	"testing"

	"github.com/draugr-dev/draugr/pkg/sarif"
)

// fixOrderKeys is the order moreUrgent compares two actions in, named as the concept doc names
// each key. Each entry pairs two actions that differ on that key and on the one after it, the
// second key favoring the other action, so the pair is ordered only if the first key is compared
// first.
var fixOrderKeys = []struct {
	name string
	// better and worse differ on this key in better's favor, and on the next key in worse's.
	better, worse rankKeys
}{
	{"Where its findings sit", rankKeys{later: 0, priority: "P2"}, rankKeys{later: 2, priority: "P1"}},
	{"Priority", rankKeys{priority: "P1", dropped: 1}, rankKeys{priority: "P2", dropped: 0}},
	{"Root already dropped", rankKeys{priority: "P1", dropped: 0}, rankKeys{priority: "P1", dropped: 1, signal: 2}},
	{"Exploitation", rankKeys{priority: "P1", signal: 2, reach: 0}, rankKeys{priority: "P1", signal: 0, reach: 2}},
	{"Reachability", rankKeys{priority: "P1", reach: 2, severity: sarif.SeverityLow}, rankKeys{priority: "P1", reach: 1, severity: sarif.SeverityCritical}},
	{"Severity", rankKeys{priority: "P1", severity: sarif.SeverityHigh, count: 1}, rankKeys{priority: "P1", severity: sarif.SeverityMedium, count: 40}},
	{"Count", rankKeys{priority: "P1", count: 2}, rankKeys{priority: "P1", count: 1}},
}

// TestFixOrderKeysAreComparedInTheOrderTheDocGives holds docs/concepts/what-to-fix-first.md to
// moreUrgent. A reader who orders a fix list by hand from the doc gets the list Draugr prints only
// if the doc names every key moreUrgent compares, in the order it compares them.
func TestFixOrderKeysAreComparedInTheOrderTheDocGives(t *testing.T) {
	for _, k := range fixOrderKeys {
		a, b := action{key: "a", rank: k.better}, action{key: "b", rank: k.worse}
		if !moreUrgent(a, b) || moreUrgent(b, a) {
			t.Errorf("%s is not compared before the key after it: %+v should come before %+v", k.name, k.better, k.worse)
		}
	}
	// The last key decides only between two steps of one upgrade alike in every key above it.
	within := action{key: "upgrade\x00x", rank: rankKeys{priority: "P1", count: 1}}
	past := action{key: "upgrade\x00x\x00beyond", rank: rankKeys{priority: "P1", count: 1}}
	if !moreUrgent(within, past) || moreUrgent(past, within) {
		t.Error("the step within the policy does not come before the step past it")
	}

	const doc = "../../docs/concepts/what-to-fix-first.md"
	body, err := os.ReadFile(doc)
	if err != nil {
		t.Fatal(err)
	}
	section := regexp.MustCompile(`(?s)## How the list is ordered\n(.*?)\n## `).FindSubmatch(body)
	if section == nil {
		t.Fatalf("%s has no section titled How the list is ordered", doc)
	}
	var got []string
	for _, m := range regexp.MustCompile(`(?m)^\d+\. \*\*(.+?)\.\*\*`).FindAllSubmatch(section[1], -1) {
		got = append(got, string(m[1]))
	}
	want := []string{}
	for _, k := range fixOrderKeys {
		want = append(want, k.name)
	}
	want = append(want, "The step within the policy")
	if !slices.Equal(got, want) {
		t.Errorf("%s orders by %q, and moreUrgent by %q", doc, got, want)
	}
}
