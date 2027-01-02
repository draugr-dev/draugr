// Command draugr is the Draugr CLI: developer-first, descriptor-driven security and
// compliance qualification. See docs/ARCHITECTURE.md.
package main

import (
	"context"
	"os"

	"github.com/draugr-dev/draugr/internal/cli"
	"github.com/draugr-dev/draugr/internal/git"
)

func main() {
	git.IgnoreRepositoryCommands()
	os.Exit(cli.Execute(context.Background()))
}
