// Package toolexec runs the external tools Draugr orchestrates, and reports what it ran.
//
// It exists so that every external invocation, scanners today, SBOM generation and whatever comes
// next, narrates itself the same way. Without that, a run is a black box: you can see that
// something failed but not the command, the directory, how long it took, or what the tool itself
// said about it.
package toolexec

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/draugr-dev/draugr/internal/observability"
	"github.com/draugr-dev/draugr/internal/toolconfig"
	"github.com/draugr-dev/draugr/internal/tools"
)

// Run executes argv and returns its stdout. dir sets the working directory; empty inherits the
// current one. Some tools resolve their target relative to the working directory rather than
// from an argument (gosec loads Go packages via `./...`), so for those the checkout has to be
// the cwd, not just a path passed in.
//
// No shell is involved, exec.CommandContext, not "sh -c". And argv is built from typed config by
// the caller, never from user shell input.
func Run(ctx context.Context, dir string, argv []string) ([]byte, error) {
	return RunWithEnv(ctx, dir, argv, nil)
}

// RunCombined is Run capturing stderr alongside stdout.
//
// For a tool asked a question rather than told to scan. Several write their answer to stderr,
// `nuclei -templates-version` prints its whole reply there and nothing at all to stdout, so a
// caller reading only stdout gets an empty string and concludes the wrong thing. Keeping this
// separate from Run is deliberate: a scanner's stdout is a report to be parsed, and folding stderr
// into it would corrupt the parse for every tool that logs while it works.
func RunCombined(ctx context.Context, dir string, argv []string) ([]byte, error) {
	return RunCombinedWithEnv(ctx, dir, argv, nil)
}

// RunCombinedWithEnv is RunCombined with extra environment variables layered over the parent's.
//
// For a tool that is told where to work through the environment and answers on stderr. notation
// reads its trust policy from NOTATION_CONFIG and says why verification failed on stderr, with
// nothing on stdout to parse, so a caller needs both halves at once.
func RunCombinedWithEnv(ctx context.Context, dir string, argv, env []string) ([]byte, error) {
	if len(argv) == 0 {
		return nil, errors.New("empty command")
	}
	argv, done, err := toolconfig.Hold(dir, argv)
	if err != nil {
		return nil, err
	}
	defer done()
	started := time.Now()
	cmd := command(ctx, dir, argv, env)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	over, err := wait(ctx, cmd)
	recordPeak(ctx, cmd.ProcessState)
	log(ctx, argv, dir, started, out.Bytes(), err)
	return out.Bytes(), explain(ctx, argv[0], stopped(ctx, over, err))
}

// RunWithEnv is Run with extra environment variables layered over the parent's, each "K=V".
//
// A tool that shells out to another tool cannot be told which context to work in through argv,
// kube-bench invokes kubectl itself, and kubectl takes its cluster from the environment. This is
// how a scanner points such a tool at the right target rather than whatever the machine happens to
// be configured for.
func RunWithEnv(ctx context.Context, dir string, argv, env []string) ([]byte, error) {
	if len(argv) == 0 {
		return nil, errors.New("empty command")
	}
	argv, done, err := toolconfig.Hold(dir, argv)
	if err != nil {
		return nil, err
	}
	defer done()
	started := time.Now()
	cmd := command(ctx, dir, argv, env)
	over, out, err := output(ctx, cmd)
	recordPeak(ctx, cmd.ProcessState)
	log(ctx, argv, dir, started, out, err)
	return out, explain(ctx, argv[0], stopped(ctx, over, err))
}

// command is the process for argv: run in dir, with the caller's environment, env layered over it,
// and, where the run limits tool threads (WithThreadLimit), the parallelism bound wherever neither
// chose it. Every entry point builds its process here, so the limit reaches every tool.
func command(ctx context.Context, dir string, argv, env []string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...) // #nosec G204 -- configured tool invocation // nosem: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command
	cmd.Dir = dir
	cmd.Env = environ(ctx, env)
	inOwnGroup(cmd)
	// Output() waits for the tool's pipes to close as well as for the tool, and a process the tool
	// started and that left its group, a daemon, can hold them open after the tool is gone. The wait
	// ends this long after the tool exits, or after a canceled tool was killed, whatever still holds
	// them. See explain for a tool that succeeded that way.
	cmd.WaitDelay = pipeWait
	return cmd
}

// pipeWait is how long a run waits for the tool's pipes once the tool itself has exited.
const pipeWait = 5 * time.Second

// RunWithStderr is RunWithEnv returning the tool's stderr beside its stdout, kept apart.
//
// For a tool that reports on stdout and logs on stderr what it could not do, then exits 0. Trivy
// logs each Terraform module it failed to load and scans on without it, and nothing in its report
// says so. A caller that reads only stdout sees a clean scan of less than was there.
func RunWithStderr(ctx context.Context, dir string, argv, env []string) (stdout, stderr []byte, err error) {
	return RunWithLog(ctx, dir, argv, env, Log{})
}

// Log says which lines of a tool's stderr a run holds, and which of those Draugr repeats.
type Log struct {
	// Keep, when not nil, is asked of each line as the tool writes it, without its newline, and a
	// line it refuses is dropped there and then. Nil holds every line.
	//
	// A tool asked for its debug or trace log, so that Draugr can read the one line that records a
	// file it skipped, writes a line or more for every file it reads. Held whole, that log grows
	// with the target, and the lines a caller reads are a handful of it.
	Keep func(line []byte) bool
	// Shown, when not nil, receives the lines held and returns the part Draugr may relay into its
	// own log and quote in the error. The caller still receives every line held.
	//
	// Gitleaks at trace level logs the path of each file it skips, which is the only record of the
	// skip, and in the same stream the value of each candidate secret it set aside. Relaying that
	// stream as it is would copy those values into `--log-level trace` output and any `--log-file`.
	Shown func([]byte) []byte
}

// RunWithLog is RunWithStderr holding only the lines of stderr log keeps, and repeating only those
// it shows.
func RunWithLog(ctx context.Context, dir string, argv, env []string, stream Log) (stdout, stderr []byte, err error) {
	if len(argv) == 0 {
		return nil, nil, errors.New("empty command")
	}
	shown := stream.Shown
	if shown == nil {
		shown = func(b []byte) []byte { return b }
	}
	argv, done, err := toolconfig.Hold(dir, argv)
	if err != nil {
		return nil, nil, err
	}
	defer done()
	started := time.Now()
	cmd := command(ctx, dir, argv, env)
	held := &keptLines{keep: stream.Keep}
	cmd.Stderr = held
	over, out, err := output(ctx, cmd)
	recordPeak(ctx, cmd.ProcessState)
	kept := held.Bytes()
	// output fills the exit error's Stderr only when it captured the stream itself, and explain and
	// log read it from there.
	if exit, ok := errors.AsType[*exec.ExitError](err); ok {
		exit.Stderr = shown(kept)
	} else if err == nil && tracing(ctx) {
		if relay := shown(kept); len(relay) > 0 {
			slog.Log(ctx, observability.LevelTrace, "tool stderr", "tool", argv[0], "stderr", string(relay))
		}
	}
	log(ctx, argv, dir, started, out, err)
	return out, kept, explain(ctx, argv[0], stopped(ctx, over, err))
}

// keptLines is a writer that holds, of what a tool writes to it, each line keep accepts, newline
// included. A line is judged once it is whole, so one the tool wrote in several pieces is joined
// first, and a last line with no newline is judged when the run reads what was held. With no keep,
// every line is held.
type keptLines struct {
	keep    func(line []byte) bool
	partial []byte
	held    bytes.Buffer
}

func (k *keptLines) Write(p []byte) (int, error) {
	if k.keep == nil {
		return k.held.Write(p)
	}
	n := len(p)
	for len(p) > 0 {
		i := bytes.IndexByte(p, '\n')
		if i < 0 {
			k.partial = append(k.partial, p...)
			break
		}
		line := p[:i+1]
		if len(k.partial) > 0 {
			k.partial = append(k.partial, line...)
			line = k.partial
		}
		if k.keep(line[:len(line)-1]) {
			k.held.Write(line)
		}
		k.partial = k.partial[:0]
		p = p[i+1:]
	}
	return n, nil
}

// Bytes is every line held, the last one judged first where the tool did not end it.
func (k *keptLines) Bytes() []byte {
	if len(k.partial) > 0 {
		if k.keep(k.partial) {
			k.held.Write(k.partial)
		}
		k.partial = nil
	}
	return k.held.Bytes()
}

// tracing reports whether Draugr's log records the trace level, where a tool's streams are
// relayed. A stream turned into a string for a record nobody keeps is a copy of a tool's whole
// output made for nothing.
func tracing(ctx context.Context) bool {
	return slog.Default().Enabled(ctx, observability.LevelTrace)
}

// ErrKilled is a tool ended by SIGKILL while the scan was still running. Nothing in the tool sends
// it, and the kernel does when memory runs out, killing the process using the most. A scan that was
// canceled kills its tools the same way, so a kill after the scan's context ended is not this.
var ErrKilled = errors.New("was killed")

// killedError is a tool ended by SIGKILL: one clause, because a report shows a failure's last clause
// as its reason, and Go's own "signal: killed" would cut it in two. It is ErrKilled, and it wraps the
// process's error.
type killedError struct{ err error }

func (e killedError) Error() string {
	return "was killed by SIGKILL, usually because memory ran out"
}

func (e killedError) Unwrap() []error { return []error{ErrKilled, e.err} }

// killed says the process was ended by SIGKILL.
func killed(exit *exec.ExitError) bool {
	status, ok := exit.Sys().(syscall.WaitStatus)
	return ok && status.Signaled() && status.Signal() == syscall.SIGKILL
}

// ErrCannotStart is a tool that was found and could not start: the shell's exit 127 for a command
// or interpreter it could not find, 126 for one it could not execute. A wrapper script whose
// Python environment is gone exits so, and so does a binary built for another platform. The
// tool never read its target, so a failure carrying this is about the machine, not the target.
var ErrCannotStart = errors.New("could not start")

// cannotStart is the error for a tool that exited 126 or 127: what the shell said, and the command
// that repairs the install.
func cannotStart(tool string, err error, exit *exec.ExitError) error {
	said := ""
	if line := firstLine(string(exit.Stderr)); line != "" {
		said = ": " + line
	}
	name := filepath.Base(tool)
	fix := "Check its installation; `draugr doctor` names the source"
	if tools.Provisionable(name) {
		fix = fmt.Sprintf("Reinstall it with `draugr tools install %s`, or run `draugr doctor`", name)
	}
	return fmt.Errorf("%w (%w)%s. %s", ErrCannotStart, err, said, fix)
}

// explain puts the tool's own first words into the error.
//
// `exit status 1` tells a reader nothing they can act on, and it is what reaches the terminal, the
// HTML report and the pull-request comment. The tool almost always said why on stderr, `--log-level
// trace` relays all of it, but nobody reaches for that before they know something is worth
// investigating. So the first line travels with the error, where it is seen.
//
// One line, clamped: some tools print a usage screen on failure, and a report is not the place
// for it. Trace still has the rest.
func explain(ctx context.Context, tool string, err error) error {
	// The tool exited 0 and something it started kept its output open. What the tool wrote is all
	// there, and the run is the tool's success; waiting on its helper could last forever.
	if errors.Is(err, exec.ErrWaitDelay) && ctx.Err() == nil {
		slog.WarnContext(ctx, "tool exited, and a process it started still held its output", "tool", tool, "waited", pipeWait)
		return nil
	}
	// A missing binary is the one failure whose fix is a single command, and the error says only that
	// the file was not found. That message is correct and it is the first thing a reader sees on their
	// first scan, after installing Draugr and before installing anything else, which is the likeliest
	// state for somebody who has just arrived.
	//
	// Which advice depends on whether `draugr tools install` fetches the tool. Draugr distributes
	// none: that command downloads pinned upstream releases it has verified. Suggesting it for a
	// tool it cannot fetch is worse than saying nothing: the command runs, finds no such tool, and
	// the reader concludes the fix does not work.
	if errors.Is(err, exec.ErrNotFound) {
		if tools.Provisionable(tool) {
			return fmt.Errorf("%w. Run `draugr tools install %s`", err, tool)
		}
		return fmt.Errorf("%w. `draugr tools install` does not fetch %s; install it and put it on PATH "+
			"(`draugr doctor` names the source)", err, tool)
	}
	exit, ok := errors.AsType[*exec.ExitError](err)
	if ok && (exit.ExitCode() == 126 || exit.ExitCode() == 127) {
		return cannotStart(tool, err, exit)
	}
	if errors.Is(err, ErrOverMemoryBound) {
		return err
	}
	if ok && killed(exit) && ctx.Err() == nil {
		return killedError{err}
	}
	if !ok || len(exit.Stderr) == 0 {
		return err
	}
	detail := firstLine(string(exit.Stderr))
	if detail == "" {
		return err
	}
	// No tool name here: every caller already wraps this with one ("run nuclei: …"), and
	// repeating it reads as a stutter in the place a reader is trying to parse quickly.
	return fmt.Errorf("%w: %s", err, detail)
}

// firstLine returns what a tool said about its failure: the first non-blank line of stderr,
// stripped of its log preamble, plus the list it promised if it ended by promising one.
//
// Where the tool logs levels, the first line at the most severe level it reached. A tool that logs
// its progress opens stderr with a line such as `INFO Misconfiguration scanning is enabled`, which
// is true of every run, and the line that ended this one comes after it at FATAL.
func firstLine(s string) string {
	var lines []string
	prefixed := 0
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(ansiEscape.ReplaceAllString(line, ""))
		if m := goLogPrefix.FindStringSubmatch(line); m != nil {
			line = strings.TrimSpace(m[1])
			prefixed++
		}
		if line = tabbed(line); line != "" {
			lines = append(lines, line)
		}
	}
	if len(lines) == 0 {
		return ""
	}
	// A tool logging through Go's log package with a prefix, as gosec does, writes every line the
	// same way and names no level: its settings first, `Including rules: default`, then the reason it
	// stopped. The last line is the one that ended the run.
	if prefixed == len(lines) {
		return shorten(lines[len(lines)-1])
	}
	// A Python tool that crashed prints its traceback, and the line that says what went wrong is
	// the last one, after the frames: "Traceback (most recent call last):" says only that it died.
	if strings.HasPrefix(lines[0], "Traceback (most recent call last)") {
		return shorten(lines[len(lines)-1])
	}
	if reason, ok := goCrash(lines); ok {
		return shorten(reason)
	}
	first, worst := 0, 0
	for i, line := range lines {
		if rank := severity(line); rank > worst {
			first, worst = i, rank
		}
	}
	if chain := errorChain(lines[first+1:]); len(chain) > 0 && !strings.HasSuffix(lines[first], ":") {
		return shorten(strings.Join(chain, ": "))
	}
	return shorten(withCauses(message(lines[first]), lines[first+1:]))
}

// errorChain reads the error a Go tool logs at debug level as a list after its message: each link
// of the wrapped chain on a line of its own, `- run error:`, followed by the stack frame that
// wrapped it, the function and then its file and line. It returns the links in order, without the
// dash and the colon, or nil where rest does not open with one.
//
// Trivy logs a failure that way under --debug, as `FATAL Fatal error` and then the chain, where
// without --debug it writes the chain after the message on one line, `run error: init error: …`.
// The chain is what identifies the failure, and joined it reads as the one-line form does, so a
// failure is worded the same whichever level the tool logged at.
func errorChain(rest []string) []string {
	var links []string
	for _, line := range rest {
		if link, ok := strings.CutPrefix(line, "- "); ok && strings.HasSuffix(link, ":") {
			links = append(links, strings.TrimSuffix(link, ":"))
			continue
		}
		if len(links) == 0 || !stackFrame(line) {
			break
		}
	}
	return links
}

// stackFrame reports whether a line is one of the two a Go stack trace writes per frame: the
// function, as `github.com/aquasecurity/trivy/pkg/db.(*Client).NeedsUpdate`, or its file and line,
// as `/home/runner/work/trivy/trivy/pkg/db/db.go:124`.
func stackFrame(line string) bool {
	if strings.ContainsAny(line, " \t") {
		return false
	}
	return goFrameFile.MatchString(line) || strings.Contains(line, "/") && strings.Contains(line, ".")
}

// goFrameFile is the file and line of a stack frame.
var goFrameFile = regexp.MustCompile(`\.go:\d+$`)

// goCrash reads the report the Go runtime prints when a program crashes: the reason, the signal
// where there was one, then every goroutine's stack.
//
// The first line names the reason only for a panic. A fault opens with `unexpected fault address
// 0x7331bdbb4000`, which says nothing a reader can act on; `fatal error: fault` and the signal
// after it say the tool crashed, which is the fact that decides whether to retry or report it.
// Only a report with a goroutine stack is read this way, so a tool that merely logs the word
// "panic" is left to the ordinary rules.
func goCrash(lines []string) (string, bool) {
	var reason, signal string
	stack := false
	for _, l := range lines {
		switch {
		case reason == "" && (strings.HasPrefix(l, "panic: ") || strings.HasPrefix(l, "fatal error: ")):
			reason = l
		case signal == "" && strings.HasPrefix(l, "[signal "):
			signal = strings.TrimPrefix(l, "[signal ")
			if i := strings.Index(signal, " code="); i > 0 {
				signal = signal[:i]
			}
			signal = strings.TrimSuffix(signal, "]")
		case strings.HasPrefix(l, "goroutine ") && strings.HasSuffix(l, "]:"):
			stack = true
		}
	}
	if !stack || reason == "" {
		return "", false
	}
	if signal != "" {
		return "crashed: " + reason + " (" + signal + ")", true
	}
	return "crashed: " + reason, true
}

// severity ranks a log line by the level in its preamble: 2 for FATAL or PANIC, 1 for ERROR, and 0
// for any other level or none.
func severity(line string) int {
	fields := strings.Split(line, "\t")
	for _, f := range fields[:len(fields)-1] {
		switch strings.ToUpper(strings.TrimSpace(f)) {
		case "FATAL", "PANIC":
			return 2
		case "ERROR":
			return 1
		}
	}
	return 0
}

// withCauses appends the sub-errors of a multi-error to the line that announced them.
//
// A tool that tried several ways to do one thing reports the attempt and then the reasons, and the
// reasons are the answer. Trivy looking for an image ends its first line with `4 errors occurred:`
// and puts them on the lines after, so a reader given only the first line is told the image could
// not be found in any of four places, and not that the registry answered 401.
//
// That difference decides what they do next: one sends them to check the image name, the other to
// log in. Reading the first line alone turns the second into the first.
//
// Only when the line ends by promising a list, and only for lines that look like its items, a tool
// that prints a usage screen after its error is not enumerating causes, and a report is not the
// place for it. The items come in two forms: `* ` bullets, and the compiler diagnostics a Go tool
// prints when it cannot load a package.
func withCauses(first string, rest []string) string {
	if !strings.HasSuffix(first, ":") {
		return first
	}
	if cmd, ok := goAdviceAfter(first, rest); ok {
		return first + " " + cmd
	}
	causes := bullets(rest)
	if len(causes) == 0 {
		causes = providerCauses(rest)
	}
	if len(causes) == 0 {
		causes = goDiagnostics(rest)
	}
	if len(causes) == 0 {
		return first
	}
	return first + " " + strings.Join(causes, "; ")
}

// bullets is the `* ` list at the start of rest, the form Trivy's `4 errors occurred:` takes.
func bullets(rest []string) []string {
	var items []string
	for _, line := range rest {
		item, ok := strings.CutPrefix(line, "* ")
		if !ok {
			break
		}
		items = append(items, strings.TrimSpace(item))
	}
	return items
}

// providerCauses reads the `- ` list Grype and Syft print when no source could provide an image:
// one line per source they tried, `- docker: pull failed: …`, `- oci-registry: …`, then
// `- additionally, the following providers failed with file does not exist: …`.
//
// Most of those lines say a source does not apply, a snap file that does not exist or a podman that
// is not installed, and printed in order they push the one that answers the question off the end:
// the registry refused the connection, or asked for a login. So a source that does not apply is
// left out, each other source is reduced to its cause, the last three links of its first error, and
// the cause the most sources share is given with their names. Sources that failed some other way
// are named after it, so a reader knows there was more and where to look.
func providerCauses(rest []string) []string {
	type group struct {
		cause     string
		providers []string
	}
	var groups []*group
	byCause := map[string]*group{}
	for _, line := range rest {
		item, ok := strings.CutPrefix(line, "- ")
		if !ok {
			break
		}
		provider, msg, ok := strings.Cut(item, ": ")
		if !ok || strings.Contains(provider, " ") || strings.Contains(msg, "does not exist") || strings.Contains(msg, "not available") {
			continue
		}
		first, _, _ := strings.Cut(msg, "; ")
		links := strings.Split(first, ": ")
		cause := strings.Trim(strings.Join(links[max(0, len(links)-3):], ": "), `"' `)
		g := byCause[cause]
		if g == nil {
			g = &group{cause: cause}
			byCause[cause] = g
			groups = append(groups, g)
		}
		if !slices.Contains(g.providers, provider) {
			g.providers = append(g.providers, provider)
		}
	}
	if len(groups) == 0 {
		return nil
	}
	top := groups[0]
	for _, g := range groups[1:] {
		if len(g.providers) > len(top.providers) {
			top = g
		}
	}
	out := []string{strings.Join(top.providers, ", ") + ": " + top.cause}
	var rest2 []string
	for _, g := range groups {
		if g == top {
			continue
		}
		for _, p := range g.providers {
			if !slices.Contains(rest2, p) && !slices.Contains(top.providers, p) {
				rest2 = append(rest2, p)
			}
		}
	}
	if len(rest2) > 0 {
		out = append(out, strings.Join(rest2, ", ")+": other errors")
	}
	return out
}

// goAdviceAfter is the command the go command offers on the line after first, where first is one of
// its own messages ending by offering one: `go: updates to go.mod needed; to update it:` and then,
// indented, `go mod tidy`. The command is what a reader can do about it, and a reader given only the
// first line is told there is a fix and not what it is.
//
// Only a message of the go command's own, `go: …`. A compiler diagnostic's offer, `; to add it:`
// before a `go get` line, is left to goDiagnostics, which drops it.
func goAdviceAfter(first string, rest []string) (string, bool) {
	if !strings.HasPrefix(first, "go: ") && !strings.Contains(first, ": go: ") {
		return "", false
	}
	return NextGoCommand(rest)
}

// NextGoCommand returns the first non-blank line of rest, trimmed, where it is a go command a reader
// can run, as `go mod tidy` or `go mod download golang.org/x/text`, which the go command prints
// indented on the line after a message that offers it.
func NextGoCommand(rest []string) (string, bool) {
	for _, line := range rest {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		return line, goCommand.MatchString(line)
	}
	return "", false
}

// goCommand is a go command line: `go`, a subcommand and its arguments.
var goCommand = regexp.MustCompile(`^go [a-z]+(?: \S+)*$`)

// goDiagnostic is a compiler diagnostic, `file.go:line:col: message`, capturing the file and the
// position.
var goDiagnostic = regexp.MustCompile(`^(\S+\.go)(:\d+(?::\d+)?): `)

// goDiagnostics reads what a Go tool prints after `loading packages:` when a package will not load:
// a header, then one compiler diagnostic per problem, which names the file and what is missing.
// That is the line that tells a package needing generated code from a module that failed to
// download, and the two are fixed differently.
//
// The go command and the type checker can report the same position twice, once relative and once
// absolute, so a position is kept once, the first time. A diagnostic that ends by promising more,
// `; to add it:` before a `go get` line, loses that clause, because the suggestion is wrong for a
// package a build step generates.
func goDiagnostics(rest []string) []string {
	var items []string
	seen := map[string]bool{}
	for _, line := range rest {
		m := goDiagnostic.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		at := filepath.Base(m[1]) + m[2]
		if seen[at] {
			continue
		}
		seen[at] = true
		if cut := strings.LastIndex(line, "; "); cut > len(m[0]) && strings.HasSuffix(line, ":") {
			line = line[:cut]
		}
		items = append(items, line)
	}
	return items
}

// message drops the log preamble a tool writes ahead of what it is actually saying.
//
// Several tools log as tab-separated fields, a timestamp, a level, sometimes a label, then the
// message. Trivy's is `<timestamp>\tFATAL\tFatal error\trun error: …`, which is four fields of
// ceremony before the first informative word. That matters more than it sounds: the clamp has a
// budget, and a preamble spends it on the part that is identical for every failure the tool ever
// reports, pushing the words that name *this* one out of the message entirely.
//
// Only when an earlier field looks like a timestamp or a level, so a line that merely contains a
// tab keeps all of itself.
func message(line string) string {
	fields := strings.Split(line, "\t")
	if len(fields) < 2 {
		return line
	}
	for _, f := range fields[:len(fields)-1] {
		if isLogLevel(strings.TrimSpace(f)) || looksLikeTimestamp(strings.TrimSpace(f)) {
			return strings.TrimSpace(fields[len(fields)-1])
		}
	}
	return line
}

// goLogPrefix is the preamble Go's log package writes with a prefix set: the bracketed tool name,
// then the date and time, as in `[gosec] 2026/11/07 01:07:06 No rules/analyzers are configured`.
var goLogPrefix = regexp.MustCompile(`^\[[A-Za-z0-9_.-]+\] \d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}(?:\.\d+)? (.*)$`)

// ansiEscape is a terminal color sequence. Grype colors its log whether or not stderr is a
// terminal, and a color code left in the error reaches the report as literal bytes.
var ansiEscape = regexp.MustCompile("\x1b\\[[0-9;]*m")

// counterPreamble is the preamble Grype and Syft write ahead of each log line: a bracketed count of
// seconds since the start, then the level padded to five characters, as in `[0000] ERROR …`.
var counterPreamble = regexp.MustCompile(`^\[\d+\]\s+([A-Za-z]+)\s+(.*)$`)

// tabbed rewrites a line with a counter preamble into the tab-separated form severity and message
// read, so the level ranks the line and the preamble is dropped from what is quoted. Any other
// line is returned as it is.
func tabbed(line string) string {
	m := counterPreamble.FindStringSubmatch(line)
	if m == nil || !isLogLevel(m[1]) {
		return line
	}
	return m[1] + "\t" + m[2]
}

// isLogLevel reports whether a field is a severity label rather than content.
func isLogLevel(f string) bool {
	switch strings.ToUpper(f) {
	case "TRACE", "DEBUG", "INFO", "WARN", "WARNING", "ERROR", "FATAL", "PANIC":
		return true
	}
	return false
}

// looksLikeTimestamp reports whether a field opens with an ISO-8601 date.
//
// Shape rather than a parse: tools differ on precision, zone and separator, and every variant is
// equally uninformative in an error message.
func looksLikeTimestamp(f string) bool {
	if len(f) < 10 {
		return false
	}
	for i, r := range f[:10] {
		digit := r >= '0' && r <= '9'
		if (i == 4 || i == 7) != (r == '-') || (i != 4 && i != 7 && !digit) {
			return false
		}
	}
	return true
}

// shorten reduces a tool's complaint to what identifies this failure.
//
// A tool reports a colon-chained wrapping, and the chain runs from general to specific:
//
//	run error: image scan error: scan error: unable to initialize a scan service:
//	unable to find the specified image "ghcr.io/x:1" in ["docker" "containerd" "podman" "remote"]
//
// Everything before the last link says a scan failed while scanning. Draugr has already said which
// scanner, which control and which component, so repeating the tool's own account of what it was
// doing spends the whole budget restating what the reader can see, and pushes the words naming the
// failure off the end.
//
// So leading links are dropped until what remains fits, never below the last two, and the result is
// marked with a leading ellipsis. A single link too long to fit falls back to eliding its middle,
// which is the only option left when there is no boundary to cut on.
func shorten(line string) string { return Shorten(line) }

// Shorten is shorten for a scanner whose tool's words are read from its output rather than from the
// error, because the tool gives its reason among log lines only the scanner can tell apart.
func Shorten(line string) string {
	if len([]rune(line)) <= maxErrDetail {
		return line
	}
	const sep = ": "
	links := strings.Split(line, sep)
	// Never below the last two: the final link alone is often a bare "timeout" or "not found",
	// true of a hundred different failures and identifying none of them.
	for i := 1; i <= len(links)-2; i++ {
		if candidate := strings.Join(links[i:], sep); len([]rune(candidate)) <= maxErrDetail-2 {
			return "… " + candidate
		}
	}
	return clamp(line)
}

// clamp shortens a tool's complaint by eliding its middle rather than its end.
//
// A tool reports a wrapped chain, and the two ends carry different information:
//
//	FATAL run error: image scan error: scan error: unable to initialize a scan service:
//	unable to initialize cache: unable to initialize fs cache: cache may be in use by
//	another process: timeout
//
// The left is the operation, which every failure of that tool shares. The right is the cause, which
// is the only part identifying this one. Keeping the head alone yields "unable to…", a message that
// says a scan failed while scanning, true of the failure and of nothing else.
//
// Both ends, so the reader knows what was being done as well as what went wrong. Sliced on
// runes: a byte offset can land inside a multi-byte character and produce a replacement glyph
// in the one message somebody is reading closely.
func clamp(line string) string {
	r := []rune(line)
	if len(r) <= maxErrDetail {
		return line
	}
	const sep = " … "
	head := maxErrDetail / 3
	tail := maxErrDetail - head - len([]rune(sep))
	return strings.TrimSpace(string(r[:head])) + sep + strings.TrimSpace(atWord(r[len(r)-tail:]))
}

// atWord drops a partial leading word, so the tail resumes at a word rather than mid-token.
//
// Only when a space is near the start: on a long unbroken token, a path, a digest, a URL. There is
// no boundary worth finding, and hunting for one would discard most of the tail.
func atWord(r []rune) string {
	limit := min(len(r), 24)
	for i := range limit {
		if r[i] == ' ' {
			return string(r[i+1:])
		}
	}
	return string(r)
}

// maxErrDetail keeps a tool's complaint to something that fits on a terminal line.
const maxErrDetail = 160

// log records what was actually run. At trace level the tool's own stderr is relayed, which is
// usually where the answer is when something has gone wrong.
func log(ctx context.Context, argv []string, dir string, started time.Time, out []byte, err error) {
	attrs := []any{
		"tool", argv[0],
		"argv", strings.Join(argv, " "),
		"duration", time.Since(started).Round(time.Millisecond).String(),
		"stdout_bytes", len(out),
	}
	if dir != "" {
		attrs = append(attrs, "dir", dir)
	}
	if exit, ok := errors.AsType[*exec.ExitError](err); ok {
		attrs = append(attrs, "exit_code", exit.ExitCode())
		// Output() captures the tool's stderr here; it explains failures far better than we can.
		if len(exit.Stderr) > 0 && tracing(ctx) {
			slog.Log(ctx, observability.LevelTrace, "tool stderr",
				"tool", argv[0], "stderr", string(exit.Stderr))
		}
	} else if err != nil {
		attrs = append(attrs, "error", err.Error())
	}
	// Stdout too, and on success as well as failure. Not every tool explains itself on stderr, and
	// ours are deliberately configured not to fail on findings (--exit-code 0, -no-fail). So err ==
	// nil is the normal path, and a tool producing an empty report because it was misconfigured looks
	// exactly like one that found nothing. Trace is the level where a reader has asked for everything;
	// holding half of it back leaves them reproducing the run by hand.
	if len(out) > 0 && tracing(ctx) {
		slog.Log(ctx, observability.LevelTrace, "tool stdout",
			"tool", argv[0], "stdout", string(out))
	}
	slog.DebugContext(ctx, "ran external tool", attrs...)
}

// The relayed stream is passed whole. How much of it a reader sees is the log handler's decision,
// not this one's: a terminal clamps it to something readable, and --log-file keeps all of it.
// Clamping here would put a ceiling on both, and the file exists to have no ceiling.
