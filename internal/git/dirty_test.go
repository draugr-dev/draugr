package git

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestIsLocalPath(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "f")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	cases := map[string]bool{
		"":                                   false,
		"https://github.com/acme/web.git":    false,
		"ssh://git@github.com/acme/web.git":  false,
		"git@github.com:acme/web.git":        false,
		dir:                                  true,
		file:                                 false, // a file is not a checkout
		filepath.Join(dir, "does-not-exist"): false,
	}
	for url, want := range cases {
		if got := IsLocalPath(url); got != want {
			t.Errorf("IsLocalPath(%q) = %v, want %v", url, got, want)
		}
	}
}

func TestUncommittedFiles(t *testing.T) {
	ctx := context.Background()
	repo, _ := initRepo(t)

	if n, _ := UncommittedFiles(ctx, repo); n != 0 {
		t.Errorf("clean repository: got %d, want 0", n)
	}

	// Modified and untracked both count: neither is in the revision that gets scanned.
	if err := os.WriteFile(filepath.Join(repo, "file.txt"), []byte("two\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "b.txt"), []byte("new\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if n, _ := UncommittedFiles(ctx, repo); n != 2 {
		t.Errorf("dirty repository: got %d, want 2", n)
	}

	// A URL has no working tree, and a directory that is not a repository cannot answer.
	// Neither is an error, because this only ever decorates a warning.
	if n, _ := UncommittedFiles(ctx, "https://github.com/acme/web.git"); n != 0 {
		t.Errorf("remote url: got %d, want 0", n)
	}
	if n, _ := UncommittedFiles(ctx, t.TempDir()); n != 0 {
		t.Errorf("not a repository: got %d, want 0", n)
	}
}

// Reports Draugr writes inside the repository are its own output, not work the scan left out: the
// default folder whether or not this run writes there, and the folder this run writes to. A file
// the reader added beside them still counts, and a folder outside the repository changes nothing.
func TestUncommittedFilesLeavesOutDraugrsOwnReports(t *testing.T) {
	repo, _ := initRepo(t)
	write := func(rel string) {
		t.Helper()
		p := filepath.Join(repo, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(".draugr/out/report.json")
	write("reports/results.sarif")
	ctx := WithOwnOutput(context.Background(), filepath.Join(repo, "reports"), t.TempDir(), "")
	if n, _ := UncommittedFiles(ctx, repo); n != 0 {
		t.Errorf("only Draugr's reports: got %d, want 0", n)
	}
	if n, _ := UncommittedFiles(context.Background(), repo); n != 1 {
		t.Errorf("a folder this run does not write to: got %d, want 1", n)
	}
	write(".draugr/fragments/web.yaml")
	if n, _ := UncommittedFiles(ctx, repo); n != 1 {
		t.Errorf("a fragment beside the reports: got %d, want 1", n)
	}
}

// The files that configure a run, its descriptor and a fragment it includes, are not work the scan
// left out, whether new or edited since the last commit. A code file beside them still counts, and a
// file outside the repository changes nothing.
func TestUncommittedFilesLeavesOutTheRunsOwnDescriptor(t *testing.T) {
	repo, _ := initRepo(t)
	write := func(rel string) string {
		t.Helper()
		p := filepath.Join(repo, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	descriptor := write("draugr.saga.yaml")
	fragment := write(".draugr/fragments/web.yaml")
	outside := filepath.Join(t.TempDir(), "draugr.config.yaml")
	ctx := WithOwnInputs(context.Background(), descriptor, fragment, outside, "")
	if n, _ := UncommittedFiles(ctx, repo); n != 0 {
		t.Errorf("only the run's descriptor and fragment: got %d, want 0", n)
	}
	if n, _ := UncommittedFiles(context.Background(), repo); n != 2 {
		t.Errorf("a run given another descriptor: got %d, want 2", n)
	}
	write("file.txt")
	if n, _ := UncommittedFiles(ctx, repo); n != 1 {
		t.Errorf("an edited code file beside the descriptor: got %d, want 1", n)
	}
	// Both kinds at once: the run's reports and its descriptor.
	write(".draugr/out/report.json")
	if n, _ := UncommittedFiles(WithOwnOutput(ctx, filepath.Join(repo, "reports")), repo); n != 1 {
		t.Errorf("reports, descriptor and one code file: got %d, want 1", n)
	}
}

// A folder an earlier run wrote its reports into, wherever `-o` put it, is Draugr's output: its
// reports are left out without this run naming the folder. A file the reader put beside them still
// counts, and so does a report.json Draugr did not write.
func TestUncommittedFilesLeavesOutAnEarlierRunsReports(t *testing.T) {
	repo, _ := initRepo(t)
	write := func(rel, content string) {
		t.Helper()
		p := filepath.Join(repo, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ctx := context.Background()
	write("base/report.json", `{"draugr": {"version": "0.197.0"}, "scanners": []}`)
	write("base/results.sarif", `{"runs": [{"tool": {"driver": {"name": "Draugr"}}}]}`)
	write("base/report.html", "<html></html>")
	// A run with sbom on writes the inventories beside its reports.
	write("base/sbom-project.cdx.json", "{}")
	write("base/sbom-web-https-github-com-acme-web.spdx.json", "{}")
	write("sarif-only/results.sarif", `{"runs": [{"tool": {"driver": {"name": "Draugr"}}}]}`)
	if n, _ := UncommittedFiles(ctx, repo); n != 0 {
		t.Errorf("only an earlier run's reports and inventories: got %d, want 0", n)
	}

	write("base/notes.txt", "mine")
	if n, _ := UncommittedFiles(ctx, repo); n != 1 {
		t.Errorf("a reader's file beside the reports: got %d, want 1", n)
	}

	write("fixtures/report.json", `{"name": "a fixture"}`)
	// An inventory where no Draugr report sits beside it is the reader's, as a report would be.
	write("fixtures/sbom-project.cdx.json", "{}")
	write("other/results.sarif", `{"runs": [{"tool": {"driver": {"name": "Semgrep"}}}]}`)
	write("broken/report.json", `{`)
	write("broken/results.sarif", `{`)
	if n, _ := UncommittedFiles(ctx, repo); n != 6 {
		t.Errorf("reports Draugr did not write: got %d, want 6", n)
	}

	// Scanned from a subdirectory, git still names paths from the repository's root.
	sub := filepath.Join(repo, "base")
	if n, _ := UncommittedFiles(ctx, sub); n != 1 {
		t.Errorf("scanning base/ itself: got %d, want 1", n)
	}
}

// A path with a space in it is one file, and a rename is one change rather than two.
func TestUncommittedFilesCountsEachChangeOnce(t *testing.T) {
	repo, _ := initRepo(t)
	if err := os.WriteFile(filepath.Join(repo, "a b.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit(t, repo, "mv", "file.txt", "moved.txt")
	if n, _ := UncommittedFiles(context.Background(), repo); n != 2 {
		t.Errorf("a spaced name and a rename: got %d, want 2", n)
	}
}

// The folder check reads the report's content, and remembers its answer only where it is given
// somewhere to.
func TestDirHoldsReportDraugrWroteReadsTheReport(t *testing.T) {
	dir := t.TempDir()
	if DirHoldsReportDraugrWrote(nil, dir) {
		t.Error("an empty folder holds no report Draugr wrote")
	}
	if err := os.WriteFile(filepath.Join(dir, "report.json"), []byte(`{"draugr": {"version": "0.201.1"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if !DirHoldsReportDraugrWrote(nil, dir) {
		t.Error("a report.json naming Draugr's version is one Draugr wrote")
	}
	if !IsEarlierRunsOutput(nil, filepath.Join(dir, "report.html")) || IsEarlierRunsOutput(nil, filepath.Join(dir, "notes.html")) {
		t.Error("only a report's name beside Draugr's report is an earlier run's output")
	}
	held := map[string]bool{}
	DirHoldsReportDraugrWrote(held, dir)
	if !held[dir] {
		t.Error("the answer is remembered in held")
	}
}

// An inventory's name is the prefix, something after it, and a suffix pkg/sbom writes. pkg/sbom's
// tests hold every name it writes to this; here, what is not one of them.
func TestIsReportNameKnowsOnlyTheInventoriesNames(t *testing.T) {
	for name, want := range map[string]bool{
		"sbom-project.cdx.json":      true,
		"sbom-api-ghcr-io-acme.spdx": true,
		"sbom-.cdx.json":             false,
		"sbom-notes.txt":             false,
		"my-sbom-project.cdx.json":   false,
		"sbom-project.cdx.json.bak":  false,
		"report.json":                true,
		"gl-sbom-draugr.cdx.json":    true,
	} {
		if got := IsReportName(name); got != want {
			t.Errorf("IsReportName(%q) = %v, want %v", name, got, want)
		}
	}
}
