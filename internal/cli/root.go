// Package cli assembles the Draugr command-line interface on top of Cobra.
package cli

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"unicode/utf8"

	"github.com/spf13/cobra"
	"go.opentelemetry.io/otel"

	"github.com/draugr-dev/draugr/internal/draugrhome"
	"github.com/draugr-dev/draugr/internal/netpolicy"
	"github.com/draugr-dev/draugr/internal/observability"
	"github.com/draugr-dev/draugr/internal/tools"
	"github.com/draugr-dev/draugr/internal/version"
	"github.com/draugr-dev/draugr/pkg/tui"
)

type globalOptions struct {
	logLevel  string
	logFormat string
	logFile   string
	offline   bool
	config    string
}

// closeLogFile closes the --log-file destination, if one was opened.
//
// A package-level value for the same reason rootConfigPath is one: it is decided once in the root
// command's PersistentPreRunE, and the only place that can close it is after the command has
// finished. Which is a different function. The zero value is a no-op, so a run without
// --log-file needs no special case.
var closeLogFile = func() error { return nil }

// rootConfigPath is the --config value, read by the config and scan commands.
//
// A package-level value for the same reason offline is one: it is decided once at startup and
// every command that loads configuration must see the same answer. Threading it through every
// constructor would let one path forget.
var rootConfigPath string

// Every command's own persistent hook runs after the root's, not instead of it. Without this,
// Cobra runs only the nearest such hook, so a subcommand that sets one of its own (survey does, to
// check its shared flags) skips the root's, and with it --offline, the configuration's offline
// setting, the log options and the palette. TestEveryCommandRunsTheRootHook holds every command to it.
func init() { cobra.EnableTraverseRunHooks = true }

func newRootCommand() *cobra.Command {
	opts := &globalOptions{}

	cmd := &cobra.Command{
		Use:   "draugr",
		Short: "Developer-first, descriptor-driven security and compliance qualification",
		Long: "Draugr, describe your app, and Draugr figures out which checks apply, runs\n" +
			"the right tools, and produces a pass/fail verdict with evidence.\n\n" +
			"Security controls (SAST, SCA, secrets, IaC, DAST, TLS, headers) and compliance\n" +
			"evidence (SBOMs) from the same descriptor and the same gate.",
		// `draugr version` is the command; this makes `--version` the same answer under the spelling
		// every other CLI uses. Cobra adds the flag from this field alone, without it the near-universal
		// `draugr --version` exits non-zero on "unknown flag", which a container smoke test or a
		// tool-cache probe reads as a broken binary.
		Version:       version.Version,
		SilenceUsage:  true,
		SilenceErrors: true,
		PersistentPreRunE: func(cmd *cobra.Command, _ []string) error {
			typed := changedFlags(cmd)
			// Before the logger exists, so log.level and log.format hold for every record the command
			// writes, and offline for every call it makes.
			startup := startupConfig(opts.config)
			logger, closeLog, err := observability.NewLogger(LogWriter(cmd.ErrOrStderr()),
				logOptions(opts, startup.File.Log, typed))
			if err != nil {
				return err
			}
			observability.SetDefault(logger)
			// Closed after the command, not here. Cobra has no "after everything" hook that runs
			// on an error path as well as a success one, and a log file closed early would be
			// missing exactly the records someone opened it for.
			closeLogFile = closeLog
			// Recorded once, here, so every network call in the process reads the same answer
			// rather than each deciding for itself.
			var offline *bool
			if typed["offline"] {
				offline = &opts.offline
			}
			by := ""
			if path := startup.OfflineBy(); path != "" {
				by = herePath(path)
			}
			netpolicy.Decide(offline, by)
			// The same way for color: one palette for every painter the command makes. startupConfig
			// left out a name that is not a palette, which loadConfig reports in the command's words.
			if err := tui.SetPalette(tui.Palette(startup.File.Output.Palette)); err != nil {
				return err
			}
			rootConfigPath = opts.config
			return nil
		},
	}

	cmd.PersistentFlags().StringVar(&opts.logLevel, "log-level", "info",
		"log level: trace, debug, info, warn, error (trace relays scanner output; also log.level in draugr.config.yaml)")
	cmd.PersistentFlags().StringVar(&opts.logFormat, "log-format", "console",
		"log format: console (human-readable, colorized on a terminal), json, or text (also log.format in draugr.config.yaml)")
	cmd.PersistentFlags().StringVar(&opts.logFile, "log-file", "",
		"also append every record to this file, at trace level and unclamped")
	cmd.PersistentFlags().StringVar(&opts.config, "config", "",
		"machine/organization settings file, used instead of the discovered ones (also DRAUGR_CONFIG)")
	cmd.PersistentFlags().BoolVar(&opts.offline, "offline", false,
		"make no network calls: skip optional fetches, and refuse rather than download "+
			"(also DRAUGR_OFFLINE=1, or offline: true in draugr.config.yaml)")

	cmd.AddCommand(newVersionCommand())
	cmd.AddCommand(newSchemaCommand())
	cmd.AddCommand(newInitCommand())
	cmd.AddCommand(newScanCommand())
	cmd.AddCommand(newDiffCommand())
	cmd.AddCommand(newExplainCommand())
	cmd.AddCommand(newSurveyCommand())
	cmd.AddCommand(newClassifyCommand())
	cmd.AddCommand(newValidateCommand())
	cmd.AddCommand(newDoctorCommand())
	cmd.AddCommand(newLoginCommand())
	cmd.AddCommand(newLogoutCommand())
	cmd.AddCommand(newToolsCommand())
	cmd.AddCommand(newFeedsCommand())
	cmd.AddCommand(newConfigCommand())
	cmd.AddCommand(newControlsCommand())
	cmd.AddCommand(newMCPCommand())
	cmd.AddCommand(newSelfUpdateCommand())
	// Cobra's default template prints "draugr version X". Overriding it means the flag and the
	// subcommand produce the same bytes, so a script that parses one parses the other.
	cmd.SetVersionTemplate(version.String() + "\n")
	// Cobra adds `completion` as it runs. Added here, it is held to the same rule as Draugr's own.
	cmd.InitDefaultCompletionCmd()
	refuseUnknownSubcommands(cmd)
	return cmd
}

// refuseUnknownSubcommands makes every command that only groups others fail on a name it does not have,
// listing the ones it does. Given no name it still prints its help.
//
// Cobra answers an unknown name under such a command with the help text and exit code 0, so
// `draugr completion "$shell" > file` in an install script leaves help where the script should be and
// reports success.
func refuseUnknownSubcommands(cmd *cobra.Command) {
	for _, c := range cmd.Commands() {
		refuseUnknownSubcommands(c)
	}
	if cmd.Runnable() || !cmd.HasParent() {
		return
	}
	cmd.Args = func(cmd *cobra.Command, args []string) error {
		if len(args) == 0 {
			return nil
		}
		var names []string
		for _, c := range cmd.Commands() {
			if c.IsAvailableCommand() {
				names = append(names, c.Name())
			}
		}
		return fmt.Errorf("unknown command %q for %q; use one of: %s", args[0], cmd.CommandPath(), strings.Join(names, ", "))
	}
	cmd.RunE = func(cmd *cobra.Command, _ []string) error { return cmd.Help() }
}

// Execute builds and runs the root command using the process arguments, wiring telemetry and
// interrupt handling around it. It returns a process exit code.
func Execute(ctx context.Context) int {
	ctx, stop := onInterrupt(ctx)
	defer stop()
	return execute(ctx, os.Args[1:])
}

// onInterrupt cancels the context on the first interrupt, and stops caring on the second.
//
// A scan holds things that have to be given back: a checkout in a temporary directory, and, for
// the Kubernetes benchmark, a privileged Job running in somebody's cluster. Every one of those is
// released by a deferred cleanup, and a deferred cleanup runs when a function returns, not when a
// process is killed. Without this the default signal disposition terminates the process where it
// stands, so Ctrl-C during that benchmark leaves the Job running with nobody left to remove it or
// to say that it is there.
//
// The first signal cancels, which is what unwinds the stack and lets each cleanup do its work
// against a context of its own. The second is a decision that waiting has gone on long enough, and
// is honored immediately. A cleanup that hangs must not be able to hold somebody's terminal, and
// the exit code is the one a shell reports for the signal itself.
func onInterrupt(ctx context.Context) (context.Context, func()) {
	ctx, cancel := context.WithCancel(ctx)
	sigs := make(chan os.Signal, 2)
	signal.Notify(sigs, os.Interrupt, syscall.SIGTERM)

	done := make(chan struct{})
	go func() {
		select {
		case <-done:
			return
		case <-sigs:
		}
		// To stderr and not through slog: this answers "did it hear me", which a reader needs
		// before the log level or format has any bearing on anything.
		fmt.Fprintln(os.Stderr, "\ninterrupted, finishing what has to be cleaned up. Interrupt again to stop now.")
		cancel()
		select {
		case <-done:
		case <-sigs:
			fmt.Fprintln(os.Stderr, "stopping now; anything a scan created may be left behind.")
			os.Exit(130) //nolint:gocritic // the point is to bypass the cleanup being waited on
		}
	}()

	// Idempotent: a cleanup that panics when it runs twice is a worse failure than the one it was
	// added to prevent, and it would happen at exactly the moment everything else is unwinding.
	var once sync.Once
	return ctx, func() {
		once.Do(func() {
			signal.Stop(sigs)
			close(done)
		})
		cancel()
	}
}

// execute runs the root command with the given args; separated from Execute so it can be
// driven in tests.
func execute(ctx context.Context, args []string) int {
	shutdownTraces, err := observability.InitTracing(ctx, "draugr", version.Version)
	if err != nil {
		fmt.Fprintln(os.Stderr, "draugr: telemetry init: "+err.Error())
		return 1
	}
	defer func() { _ = shutdownTraces(context.Background()) }()

	shutdownMetrics, err := observability.InitMetrics(ctx, "draugr", version.Version)
	if err != nil {
		fmt.Fprintln(os.Stderr, "draugr: telemetry init: "+err.Error())
		return 1
	}
	defer func() { _ = shutdownMetrics(context.Background()) }()

	ctx, span := otel.Tracer("draugr").Start(ctx, "cli.execute")
	defer span.End()

	// A DRAUGR_HOME that cannot be used stops every command, not only the ones that install. A scan
	// that skipped it would run whatever is on PATH, or report tools missing that were installed
	// where the variable says, and either reads as though the variable had been honored.
	if err := draugrhome.Check(); err != nil {
		fmt.Fprintln(os.Stderr, "draugr: "+err.Error())
		return 1
	}

	// Make tools provisioned by `draugr tools install` (~/.draugr/bin, or bin/ under DRAUGR_HOME)
	// discoverable to the scanners we spawn and to `doctor`, without the user editing their shell.
	// Best-effort: with no home directory there is nothing installed to find.
	if dir, err := tools.BinDir(); err == nil {
		_ = os.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	}
	// And with DRAUGR_HOME set, what those tools write as they run goes under it too, so a home
	// directory that cannot be written does not stop a scan whose tools were installed elsewhere.
	if err := tools.PointToolWritesUnderDraugrHome(); err != nil {
		fmt.Fprintln(os.Stderr, "draugr: "+err.Error())
		return 1
	}

	root := newRootCommand()
	root.SetArgs(args)
	// After the command, on the error path as well as the success one: the records worth keeping
	// are disproportionately the ones a failing run wrote.
	defer func() { _ = closeLogFile() }()
	if err := root.ExecuteContext(ctx); err != nil {
		span.RecordError(err)
		writeExitError(os.Stderr, err)
		return 1
	}
	return 0
}

// writeExitError writes the error a command ended on, the last line of a failing run. On a
// terminal each of its lines wraps between words to the width, so a setting it names is never split
// at the edge, nor parted from its value, nor a count from its noun; a file or a pipe gets each line
// as the error wrote it.
func writeExitError(w io.Writer, err error) {
	msg := "draugr: " + err.Error()
	if cols := tui.Columns(w); cols > 0 {
		lines := strings.Split(msg, "\n")
		for i, line := range lines {
			if utf8.RuneCountInString(line) <= cols {
				continue
			}
			// An indented line, such as an item in a list of problems, keeps its indent on each
			// line it wraps to.
			body := strings.TrimLeft(line, " ")
			indent := line[:len(line)-len(body)]
			wrapped := tui.Wrap(body, max(cols-len(indent), 20))
			lines[i] = indent + strings.Join(wrapped, "\n"+indent)
		}
		msg = strings.Join(lines, "\n")
	}
	_, _ = fmt.Fprintln(w, msg)
}
