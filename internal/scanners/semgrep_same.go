package scanners

import "github.com/draugr-dev/draugr/pkg/sarif"

// semgrepSameChecks names, for each Semgrep rule that tests the setting one of Trivy's checks tests,
// that check, as kicsSameChecks does for KICS. The rule carries it as a sarif.SameCheckAs taxon, and
// the engine counts Semgrep's finding and Trivy's once where they are in one file and Semgrep's line
// falls inside the region Trivy reported (sameCheckGroupsOf in pkg/engine), across the controls the
// two report under: Trivy's Dockerfile checks run under iac and Semgrep's rules under sast.
//
// Both rules fire on a process start, an ENTRYPOINT or a CMD, that no USER anywhere above it
// precedes. Trivy's DS-0002 fails a Dockerfile whose final image runs as root, and where the file has
// no USER at all its finding has no lines, so it arrives with the whole file as its region (see
// withWholeFileRegions) and meets Semgrep's copy at the instruction. Where the last USER is root,
// Trivy reports that USER line and Semgrep's rules do not fire; where a USER follows the process
// start, Semgrep fires and Trivy does not. Neither meets the other in those files, and each stays a
// finding of its own.
//
// The rule text is semgrep-rules' dockerfile/security/missing-user.yaml and
// missing-user-entrypoint.yaml, which p/default runs. The ids are as Semgrep reports a registry
// rule; a copy loaded from disk under another prefix is not paired, which leaves a duplicate rather
// than a wrong pair.
var semgrepSameChecks = map[string]kicsSameCheck{
	"dockerfile.security.missing-user.missing-user":                       {"DS-0002", "Image user should not be 'root'"},
	"dockerfile.security.missing-user-entrypoint.missing-user-entrypoint": {"DS-0002", "Image user should not be 'root'"},
}

// markSemgrepSameChecks adds to each of report's rules that semgrepSameChecks lists the taxon that
// says which of Trivy's checks it is.
func markSemgrepSameChecks(report *sarif.Report) {
	for id, same := range semgrepSameChecks {
		rule, ok := report.Rules[id]
		if !ok {
			continue
		}
		rule.Taxa = append(rule.Taxa, sarif.SameCheckAs(trivyTool, same.trivy, same.title))
		report.Rules[id] = rule
	}
}
