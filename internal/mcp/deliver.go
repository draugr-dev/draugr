package mcp

import (
	"context"
	"strings"
	"time"

	"github.com/draugr-dev/draugr/internal/git"
	"github.com/draugr-dev/draugr/internal/surfaces"
	"github.com/draugr-dev/draugr/internal/version"

	"github.com/draugr-dev/draugr/pkg/engine"
	"github.com/draugr-dev/draugr/pkg/norn"
	"github.com/draugr-dev/draugr/pkg/publish"
	"github.com/draugr-dev/draugr/pkg/report"
	"github.com/draugr-dev/draugr/pkg/saga"
)

// reportData is the run as `draugr scan` hands it to its reports, publishers and gate: the data a
// caveat is read off, so the verdict this tool returns and a report it delivers name the same ones.
//
// unexamined are the files whose scanner config.detect chose and this machine cannot run, which a
// report names as not checked, as a report `draugr scan` delivers does.
func reportData(
	ctx context.Context,
	model *saga.Model,
	run engine.Result,
	verdict norn.Result,
	minPriority string,
	exploitability []report.FeedProvenance,
	unexamined []report.Unexamined,
) report.Data {
	data := report.Data{
		Release:      model.Release,
		Run:          run,
		Verdict:      verdict,
		MinPriority:  minPriority,
		Repositories: report.RepositoriesFrom(run),
		Uncovered:    uncoveredGaps(model),
		Unexamined:   unexamined,
		VEX:          model.Config.VEX,
		// What the ranking was measured against, as `draugr scan` records it.
		Exploitability: exploitability,
		// Stamped for the same reason the CLI stamps it: a report offered as evidence has to say
		// when it ran and what produced it.
		Generated: time.Now(),
		Version:   strings.TrimPrefix(version.Version, "v"),
		Commit:    buildCommit(),
		// Where `draugr scan` reads it, so a code-scanning upload places a finding on an image on the
		// line that declares it whichever of the two delivered it.
		Declared: report.ImageDeclarations(model, git.RepositoryPaths(ctx, ".")),
	}
	if g := model.Config.Gate; g != nil {
		data.FailOnCaveats, data.FailOnCaveatsFrom = g.FailOnCaveats, "config.gate.failOnCaveats"
	}
	return data
}

// failOnCaveats fails the run on each caveat of a kind config.gate.failOnCaveats lists, as `draugr
// scan` does, and returns them. A caveat is read off data, the same data a delivered report prints,
// so the verdict and the report cannot disagree about which ones there were. MCP has no
// --allow-scan-errors, so a listed caveat always fails the run.
func failOnCaveats(data *report.Data) []report.FailedCaveat {
	failed := report.FailedCaveats(*data)
	if len(failed) > 0 {
		data.Incomplete = true
		data.Verdict.Verdict = norn.Fail
	}
	return failed
}

// uncoveredGaps is each surface the descriptor declares that no enabled control examines, the
// not-checked caveats `draugr scan` reports for them.
func uncoveredGaps(model *saga.Model) []report.Gap {
	gaps := surfaces.Gaps(model)
	out := make([]report.Gap, 0, len(gaps))
	for _, g := range gaps {
		out = append(out, report.Gap{Component: g.Component, Surface: g.Surface, Controls: g.Controls})
	}
	return out
}

// deliver runs the descriptor's reports and publishers over data, and names where each one put the
// result.
//
// The names are what makes this useful to a caller rather than merely correct. An assistant that
// knows a SARIF file exists can point the user at it, or read it back with summarize_report
// instead of paying for another scan. Which is the whole reason the cheap tool exists.
//
// A publisher whose destination is decided by the environment (a code-scanning upload, a
// pull-request comment) is named by kind alone. Guessing at a URL from environment variables that
// may not be set would state something Draugr has not checked.
//
// Offline, a publisher that would deliver off this machine is held, and named as not delivered, so
// the caller is not told the report reached a place it never went.
func deliver(ctx context.Context, model *saga.Model, data report.Data) ([]string, error) {
	if len(model.Config.Publishers) == 0 {
		return nil, nil
	}
	if err := publish.Run(ctx, model.Config.Publishers, data); err != nil {
		return nil, err
	}
	kept, held := publish.HeldOffline(model.Config.Publishers)
	lines := deliveryLines(&saga.Model{Config: saga.Config{Publishers: kept}})
	for _, where := range held {
		lines = append(lines, "not delivered: offline ("+where+"); scan online to deliver it")
	}
	return lines, nil
}

// buildCommit is the commit the binary was built from, or "" when the build was not stamped.
//
// Version and commit are stamped raw, as `draugr scan` stamps them, so a report delivered through
// MCP and one delivered from the CLI cannot be told apart by either. The formats a person reads
// label the version themselves.
func buildCommit() string {
	if version.Commit == "none" {
		return ""
	}
	return version.Commit
}
