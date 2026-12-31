package engine

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"slices"

	"github.com/draugr-dev/draugr/internal/git"
	"github.com/draugr-dev/draugr/internal/toolconfig"
	"github.com/draugr-dev/draugr/pkg/plugin"
)

// A tool that scans anything but a checkout, such as an image, runs in the directory Draugr runs in and
// reads its configuration from there. In a pipeline that directory is the change's own checkout.

// readsWorkingFiles is the program a job runs where it takes its configuration from the working
// directory, and "" for a job over a repository, which runs in a checkout of it.
func readsWorkingFiles(scanner plugin.Scanner, target plugin.Target) string {
	if _, ok := target.(plugin.RepositoryTarget); ok {
		return ""
	}
	return scanner.Info().Binary
}

// workingFiles are the configuration files the planned jobs' tools read from the working directory, and
// those of them that can keep findings from a report with no record. Neither names a repository.
func (e *Engine) workingFiles(planned []PlannedJob) ([]DeclaredFile, []UnlistedSetAside) {
	var files []DeclaredFile
	var unlisted []UnlistedSetAside
	seen := map[string]bool{}
	for _, pj := range planned {
		sc, ok := e.reg.Scanner(pj.Job.Scanner)
		if !ok || seen[pj.Job.Scanner] {
			continue
		}
		binary := readsWorkingFiles(sc, pj.Job.Target)
		if binary == "" {
			continue
		}
		seen[pj.Job.Scanner] = true
		for _, name := range toolconfig.Files(binary, "") {
			if slices.ContainsFunc(files, func(f DeclaredFile) bool { return f.Path == name }) {
				continue
			}
			if digest, ok := git.TreeDigest(".", name); ok {
				files = append(files, DeclaredFile{Kind: FileScanner, Path: name, Digests: []string{digest}})
			}
		}
		// Trivy's report on an image does not list what a rule set aside, as its report on a checkout does.
		hiding := toolconfig.Rules(binary, "")
		if file, keys := toolconfig.Hides(binary, "", "misconfiguration."); len(keys) > 0 {
			hiding = append(hiding, file)
		}
		for _, name := range hiding {
			unlisted = append(unlisted, UnlistedSetAside{File: name, Scanner: pj.Job.Scanner})
		}
	}
	return files, unlisted
}

// workingFilesKey is what a job's cached result depends on beside its target: the configuration its
// tool reads from the working directory. Empty where it reads none.
func workingFilesKey(scanner plugin.Scanner, target plugin.Target) string {
	binary := readsWorkingFiles(scanner, target)
	if binary == "" {
		return ""
	}
	sum := sha256.New()
	names := toolconfig.Files(binary, "")
	for _, name := range names {
		digest, _ := git.TreeDigest(".", name)
		_, _ = sum.Write([]byte(name + "\x00" + digest + "\x00"))
	}
	if len(names) == 0 {
		return ""
	}
	return hex.EncodeToString(sum.Sum(nil)[:8])
}

// sortUnlisted puts the files in the order a report lists them: by repository, file and scanner.
func sortUnlisted(unlisted []UnlistedSetAside) {
	slices.SortFunc(unlisted, func(a, b UnlistedSetAside) int {
		return cmp.Or(cmp.Compare(a.Repository, b.Repository), cmp.Compare(a.File, b.File), cmp.Compare(a.Scanner, b.Scanner))
	})
}
