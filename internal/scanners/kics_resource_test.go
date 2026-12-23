package scanners

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/draugr-dev/draugr/internal/controllers"
	"github.com/draugr-dev/draugr/internal/git"
	"github.com/draugr-dev/draugr/internal/tools"
	"github.com/draugr-dev/draugr/pkg/cache"
	"github.com/draugr-dev/draugr/pkg/engine"
	"github.com/draugr-dev/draugr/pkg/saga"
	"github.com/draugr-dev/draugr/pkg/sarif"
)

// The reports in testdata/kics named etcd* read testdata/kics/etcd/etcd.yml, etcd's example cluster:
// three Pods, etcd0, etcd1 and etcd2, each with one container of the same name, and a Service beside
// each.
//
//   - etcd.json is the report KICS 2.2.3 wrote over the file, with the findings about a second file
//     in the same run removed and the file's path written under /src, where kicsArgs mounts the
//     checkout. Nothing else is changed.
//   - etcd-trivy.json is Trivy 0.76.1's `trivy fs --scanners misconfig --format json --show-suppressed
//     --offline-scan` over it, its ArtifactName shortened to the directory's name, and
//     etcd-trivy.sarif what `trivy convert --quiet --format sarif` wrote from that report, its
//     ROOTPATH written as the temporary file trivy-config converts.
//
// Trivy reports each container's checks at the lines of the whole container. KICS reports most of
// its queries at a line inside the container they are about, and a few at a line in a neighboring
// Pod: its "Invalid Image Tag" finding about etcd0 is at line 95, inside etcd1, and those about etcd1
// and etcd2 at lines 150 and 151, both inside etcd2. Its resource_name names the right Pod each time.

// etcdPods is the Pod each line of etcd.yml belongs to, by the metadata.name of the document holding
// it, and "" for a line of a document that is not a Pod.
func etcdPods(t *testing.T) map[int]string {
	t.Helper()
	body, err := os.ReadFile(filepath.Join("testdata", "kics", "etcd", "etcd.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var docs [][]string
	sc := bufio.NewScanner(bytes.NewReader(body))
	for sc.Scan() {
		if sc.Text() == "---" || len(docs) == 0 {
			docs = append(docs, nil)
		}
		docs[len(docs)-1] = append(docs[len(docs)-1], sc.Text())
	}
	pods, line := map[int]string{}, 0
	for _, doc := range docs {
		name := ""
		if slices.Contains(doc, "kind: Pod") {
			for _, l := range doc {
				if n, ok := strings.CutPrefix(l, "  name: "); ok {
					name = n
					break
				}
			}
		}
		for range doc {
			line++
			pods[line] = name
		}
	}
	return pods
}

// kicsPodOf is the resource KICS named, from the detail kicsResource writes: `Pod "etcd0"`.
func kicsPodOf(t *testing.T, r sarif.Result) string {
	t.Helper()
	quoted, ok := strings.CutPrefix(r.Detail, "Pod ")
	if !ok {
		return ""
	}
	name, err := strconv.Unquote(quoted)
	if err != nil {
		t.Fatalf("KICS detail %q: %v", r.Detail, err)
	}
	return name
}

// paired reports whether a finding is counted once with another tool's copy, either side.
func paired(r sarif.Result) bool {
	return r.Correlated() || (r.Correlation != nil && len(r.Correlation.AlsoFoundBy) > 0)
}

// A scanner can report a finding at a line inside a neighboring resource while naming the right one.
// KICS's finding and Trivy's are counted once only where KICS's line falls inside Trivy's region and
// both name the same Pod: KICS's "Invalid Image Tag" about etcd0, at a line inside etcd1, is not
// counted under Trivy's KSV-0013 about etcd1, and every pair the file holds is about one Pod. The
// pairs KICS places right are still made, in each of two repositories, and the same run served from
// the cache counts the same. Not parallel: it swaps kicsDetect and the Trivy version.
func TestKICSAndTrivyPairOnlyFindingsAboutOneResource(t *testing.T) {
	prior := kicsDetect
	t.Cleanup(func() { kicsDetect = prior })
	kicsDetect = func(context.Context) tools.Status { return tools.Status{Found: true} }
	was := sharedTrivyVersion.val
	t.Cleanup(func() { sharedTrivyVersion.val = was })
	sharedTrivyVersion.val = "trivy@0.76.1;db@2026-11-22T00:00:00Z"

	dir, err := filepath.Abs(filepath.Join("testdata", "kics", "etcd"))
	if err != nil {
		t.Fatal(err)
	}
	checkout := func(context.Context, string, string, git.Scope) (git.Tree, func(), error) {
		return git.Tree{Dir: dir}, func() {}, nil
	}
	var calls atomic.Int64
	kics := NewKICS().(repoScanner)
	kics.cacheVersion = nil
	kics.checkout = checkout
	var reportDir string
	fake := fakeKICS(string(readFixture(t, "etcd.json")), exitCode(t, 50), &reportDir)
	kics.run = kicsRun(func(ctx context.Context, dir string, argv []string) ([]byte, error) {
		calls.Add(1)
		return fake(ctx, dir, argv)
	})
	trivy := NewTrivyConfig().(repoScanner)
	trivy.cacheVersion, trivy.prewarm, trivy.dataState = nil, nil, nil
	trivy.checkout = checkout
	recorded := trivyRecordedAs(t, "etcd-trivy.json", "etcd-trivy.sarif")
	trivy.runLogged = trivyConfigRun(func(ctx context.Context, dir string, argv []string) ([]byte, []byte, error) {
		calls.Add(1)
		return recorded(ctx, dir, argv)
	})

	reg := engine.NewRegistry()
	reg.RegisterController(controllers.NewIAC())
	reg.RegisterScanner(trivy)
	reg.RegisterScanner(kics)
	const commit = "0123456789abcdef0123456789abcdef01234567"
	model := saga.Model{
		Config: saga.Config{Controls: map[string]saga.ControllerSettings{
			"iac": {"enabled": true, "kics": map[string]any{"enabled": true}},
		}},
		Components: []saga.Component{{Name: "etcd", Repositories: []saga.Repository{
			{URL: "app-a", Revision: commit}, {URL: "app-b", Revision: commit},
		}}},
	}
	store := cache.NewLocal(t.TempDir(), 0)
	run := func() []sarif.Result {
		t.Helper()
		res, err := engine.New(reg, engine.WithCache(store)).Run(context.Background(), model)
		if err != nil {
			t.Fatal(err)
		}
		return res.Controls["iac"].Report.Results
	}

	pods := etcdPods(t)
	first := run()
	fresh := calls.Load()
	if fresh == 0 {
		t.Fatal("no tool was run")
	}
	outcome := checkEtcdPairs(t, first, pods)
	second := run()
	if calls.Load() != fresh {
		t.Fatalf("the second run ran a tool %d times, want every job served from the cache", calls.Load()-fresh)
	}
	if again := checkEtcdPairs(t, second, pods); again != outcome {
		t.Errorf("served from the cache:\n%s\nwant what the scan counted:\n%s", again, outcome)
	}
}

// checkEtcdPairs checks how results pair KICS's findings with Trivy's, and returns the KSV-0013 rows.
//
// A KICS finding of a query paired with a Trivy check is counted with Trivy's finding of that check
// exactly where one Trivy region covers its line, that region is the Pod KICS names, and no other
// finding of the query names that Pod inside it. Every other is counted on its own.
func checkEtcdPairs(t *testing.T, results []sarif.Result, pods map[int]string) string {
	t.Helper()
	if len(results) == 0 {
		t.Fatal("no findings")
	}
	type place struct{ repo, rule string }
	trivyAt := map[place][]int{}
	for i, r := range results {
		if r.Tool == trivyTool {
			trivyAt[place{r.Repository, r.RuleID}] = append(trivyAt[place{r.Repository, r.RuleID}], i)
		}
	}
	covering := func(r sarif.Result, rule string) []int {
		var out []int
		for _, j := range trivyAt[place{r.Repository, rule}] {
			loc := results[j].Location
			if r.Location.StartLine >= loc.StartLine && r.Location.StartLine <= max(loc.EndLine, loc.StartLine) {
				out = append(out, j)
			}
		}
		return out
	}
	pairs := map[string]int{}
	for i, r := range results {
		same, ok := kicsSameChecks[r.RuleID]
		if r.Tool != kicsTool || !ok {
			continue
		}
		pod := kicsPodOf(t, r)
		in := covering(r, same.trivy)
		want := len(in) == 1 && pods[results[in[0]].Location.StartLine] == pod
		if want {
			for k, o := range results {
				if k != i && o.Tool == kicsTool && o.RuleID == r.RuleID && o.Repository == r.Repository &&
					kicsPodOf(t, o) == pod && slices.Equal(covering(o, same.trivy), in) {
					want = false
				}
			}
		}
		if paired(r) != want {
			t.Errorf("KICS %s about %q at %s:%d in %s: paired %v, want %v (Trivy regions covering it: %d)",
				r.RuleID, pod, r.Location.URI, r.Location.StartLine, r.Repository, paired(r), want, len(in))
			continue
		}
		if want {
			if !paired(results[in[0]]) {
				t.Errorf("KICS %s at line %d in %s is paired and Trivy's %s covering it is not",
					r.RuleID, r.Location.StartLine, r.Repository, same.trivy)
			}
			pairs[r.Repository]++
		}
	}
	for _, repo := range []string{"app-a", "app-b"} {
		if pairs[repo] == 0 {
			t.Errorf("no KICS finding in %s was counted with Trivy's", repo)
		}
	}
	if pairs["app-a"] != pairs["app-b"] {
		t.Errorf("pairs by repository %v, want the same in each", pairs)
	}

	var rows []string
	for _, r := range results {
		if r.Repository != "app-a" || (r.RuleID != "KSV-0013" && r.RuleID != "583053b7-e632-46f0-b989-f81ff8045385") {
			continue
		}
		pod := pods[r.Location.StartLine]
		if r.Tool == kicsTool {
			pod = kicsPodOf(t, r)
		}
		counted := "counted alone"
		switch {
		case r.Correlated():
			counted = "counted under " + r.Correlation.CountedUnder
		case paired(r):
			counted = "counted, also found by " + r.Correlation.AlsoFoundBy[0].Tool
		}
		rows = append(rows, fmt.Sprintf("%s %s line %d: %s", r.Tool, pod, r.Location.StartLine, counted))
	}
	slices.Sort(rows)
	got := strings.Join(rows, "\n")
	// KICS places etcd2's finding inside etcd2, so that one pair stands; the other two KICS findings
	// are about Pods whose regions they do not fall in, and each side is counted on its own.
	want := strings.Join([]string{
		"KICS etcd0 line 95: counted alone",
		"KICS etcd1 line 150: counted alone",
		"KICS etcd2 line 151: counted under Trivy",
		"Trivy etcd0 line 24: counted alone",
		"Trivy etcd1 line 79: counted alone",
		"Trivy etcd2 line 134: counted, also found by KICS",
	}, "\n")
	if got != want {
		t.Errorf("KSV-0013 and KICS's Invalid Image Tag:\n%s\nwant\n%s", got, want)
	}
	return got
}
