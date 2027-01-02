package engine

import (
	"context"
	"os"
	"reflect"
	"sync/atomic"
	"testing"

	"github.com/draugr-dev/draugr/internal/git"
	"github.com/draugr-dev/draugr/pkg/cache"
	"github.com/draugr-dev/draugr/pkg/plugin"
	"github.com/draugr-dev/draugr/pkg/saga"
	"github.com/draugr-dev/draugr/pkg/sarif"
)

// imageScanner runs binary over an image, and counts its scans.
type imageScanner struct {
	name, binary string
	calls        *atomic.Int32
}

func (s imageScanner) Info() plugin.ScannerInfo {
	return plugin.ScannerInfo{Name: s.name, Binary: s.binary}
}

func (s imageScanner) Scan(context.Context, plugin.Target, plugin.Config) (sarif.Report, error) {
	s.calls.Add(1)
	return sarif.Report{Tool: s.name}, nil
}

// A scan of an image reads its tool's configuration from the working directory, so the files there are
// recorded with no repository, and a cached result stands only for the files it was read with.
func TestAnImageScanRecordsTheConfigurationInTheWorkingDirectory(t *testing.T) {
	t.Setenv("TRIVY_CONFIG", "")
	t.Setenv("GRYPE_CONFIG", "")
	t.Chdir(t.TempDir())
	write := func(name, body string) {
		if err := os.WriteFile(name, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	calls := new(atomic.Int32)
	reg := NewRegistry()
	reg.RegisterScanner(imageScanner{"trivy", "trivy", calls})
	reg.RegisterScanner(imageScanner{"grype", "grype", calls})
	reg.RegisterScanner(imageScanner{"dockle", "dockle", calls})
	var jobs []plugin.ScanJob
	for _, ref := range []string{"example.com/api:1", "example.com/web:1"} {
		for _, sc := range []string{"trivy", "grype", "dockle"} {
			jobs = append(jobs, plugin.ScanJob{Scanner: sc, Target: plugin.ImageTarget{Ref: ref}})
		}
	}
	reg.RegisterController(jobsController{name: "images", jobs: jobs})
	store := cache.NewMemory()
	run := func(wantScans int32) Result {
		t.Helper()
		calls.Store(0)
		res, err := New(reg, WithCache(store)).Run(context.Background(),
			saga.Model{Config: saga.Config{Controls: map[string]saga.ControllerSettings{"images": {"enabled": true}}}})
		if err != nil {
			t.Fatal(err)
		}
		if got := calls.Load(); got != wantScans {
			t.Errorf("%d scans, want %d", got, wantScans)
		}
		return res
	}

	if res := run(6); len(res.Declared.Files) != 0 || len(res.Unlisted) != 0 {
		t.Errorf("an empty directory records %v, %v", res.Declared.Files, res.Unlisted)
	}
	run(0)

	write("trivy.yaml", "severity: [LOW]\nignorefile: accepted.txt\n")
	write("accepted.txt", "CVE-1\n")
	write(".grype.yml", "exclude: [./usr/**]\n")
	res := run(4) // both images, by the two tools whose configuration is new
	file := func(name, body string) DeclaredFile {
		return DeclaredFile{Kind: FileScanner, Path: name, Digests: []string{git.ContentDigest([]byte(body))}}
	}
	want := []DeclaredFile{
		file(".grype.yml", "exclude: [./usr/**]\n"), file("accepted.txt", "CVE-1\n"),
		file("trivy.yaml", "severity: [LOW]\nignorefile: accepted.txt\n"),
	}
	if !reflect.DeepEqual(res.Declared.Files, want) {
		t.Errorf("files = %+v\nwant %+v", res.Declared.Files, want)
	}
	if want := []UnlistedSetAside{{File: ".grype.yml", Scanner: "grype"}, {File: "accepted.txt", Scanner: "trivy"}, {File: "trivy.yaml", Scanner: "trivy"}}; !reflect.DeepEqual(res.Unlisted, want) {
		t.Errorf("unlisted = %+v, want %+v", res.Unlisted, want)
	}

	write("accepted.txt", "CVE-1\nCVE-2\n")
	run(2)
	for _, name := range []string{"trivy.yaml", "accepted.txt", ".grype.yml"} {
		if err := os.Remove(name); err != nil {
			t.Fatal(err)
		}
	}
	run(0) // the first results, read with no configuration
}
