package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/draugr-dev/draugr/internal/builtins"
	"github.com/draugr-dev/draugr/internal/feeds"
)

const doctorSagaFeeds = `project: app
release:
  version: "1.0"
config:
  exploitability: { kev: cache, epss: cache }
  reachability: { analyzers: [govulncheck] }
  controllers:
    sca:
      enabled: true
components:
  - name: web
    repositories:
      - url: .
`

// doctor lists each feed the descriptor's scan reads with its date, and fails where the scan would
// stop for want of one, naming the command that fetches it.
func TestDoctorFailsOnAFeedTheScanCannotRunWithout(t *testing.T) {
	dir := cacheHome(t)
	t.Setenv("DRAUGR_OFFLINE", "1")
	path := writeSaga(t, doctorSagaFeeds)
	seed(t, dir, feeds.KEV, kevJSON, 27*time.Hour)
	day := time.Now().Add(-27 * time.Hour).UTC().Format(time.DateOnly)

	check := func(run doctorRun) (string, error) {
		var out bytes.Buffer
		err := runDoctor(context.Background(), &out, builtins.Registry(), path, run,
			fakeDetect("trivy", "git", "govulncheck", "go"), nil)
		return out.String(), err
	}
	out, err := check(doctorRun{data: fixedData()})
	if err == nil || !strings.Contains(err.Error(), "lack of epss and govulndb: run `draugr feeds update epss govulndb` on a machine with a network") {
		t.Errorf("err = %v", err)
	}
	// The directory this machine reads, which DRAUGR_HOME moves.
	if dir, derr := feeds.Dir(); derr != nil || err == nil || !strings.HasSuffix(err.Error(), "to this one, at "+dir) {
		t.Errorf("err = %v, want it to end with %s", err, dir)
	}
	for _, want := range []string{
		"  kev feed downloaded " + day + ", older than 24h, read and reported as stale\n",
		"  epss feed ✗ not in the cache\n",
		"  govulndb feed ✗ not in the cache\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in:\n%s", want, out)
		}
	}

	out, err = check(doctorRun{data: fixedData(), json: true})
	if err == nil {
		t.Error("the JSON form passed")
	}
	var doc struct {
		Feeds []feedReport `json:"feeds"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Feeds) != 3 || doc.Feeds[0].Downloaded == nil || doc.Feeds[0].Problem != "" || doc.Feeds[1].Problem == "" {
		t.Errorf("feeds = %+v", doc.Feeds)
	}
}

func TestFeedAdviceCountsWhatIsMissing(t *testing.T) {
	path := writeSaga(t, strings.Replace(doctorSagaFeeds, ", epss: cache", "", 1))
	cacheHome(t)
	err := runDoctor(context.Background(), &bytes.Buffer{}, builtins.Registry(), path, doctorRun{},
		fakeDetect("trivy", "git", "govulncheck", "go"), nil)
	if err == nil || !strings.HasSuffix(err.Error(), "for lack of kev: run `draugr feeds update kev`") {
		t.Errorf("err = %v", err)
	}
}
