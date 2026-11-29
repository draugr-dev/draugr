package mcp

import (
	"context"
	"strings"
	"time"

	"github.com/draugr-dev/draugr/internal/git"
	"github.com/draugr-dev/draugr/internal/version"

	"github.com/draugr-dev/draugr/pkg/engine"
	"github.com/draugr-dev/draugr/pkg/norn"
	"github.com/draugr-dev/draugr/pkg/publish"
	"github.com/draugr-dev/draugr/pkg/report"
	"github.com/draugr-dev/draugr/pkg/saga"
)

// deliver runs the descriptor's reports and publishers, and names where each one put the result.
//
// The names are what makes this useful to a caller rather than merely correct. An assistant that
// knows a SARIF file exists can point the user at it, or read it back with summarize_report
// instead of paying for another scan. Which is the whole reason the cheap tool exists.
//
// A publisher whose destination is decided by the environment (a code-scanning upload, a
// pull-request comment) is named by kind alone. Guessing at a URL from environment variables that
// may not be set would state something Draugr has not checked.
//
// unexamined are the files whose scanner config.detect chose and this machine cannot run, which a
// delivered report names as not checked, as a report `draugr scan` delivers does.
func deliver(
	ctx context.Context,
	model *saga.Model,
	run engine.Result,
	verdict norn.Result,
	minPriority string,
	exploitability []report.FeedProvenance,
	unexamined []report.Unexamined,
) ([]string, error) {
	if len(model.Config.Publishers) == 0 {
		return nil, nil
	}
	data := report.Data{
		Release:      model.Release,
		Run:          run,
		Verdict:      verdict,
		MinPriority:  minPriority,
		Repositories: report.RepositoriesFrom(run),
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
	if err := publish.Run(ctx, model.Config.Publishers, data); err != nil {
		return nil, err
	}
	return deliveryLines(model), nil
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
