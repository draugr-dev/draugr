package cli

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/spf13/cobra"

	"github.com/draugr-dev/draugr/internal/builtins"
	"github.com/draugr-dev/draugr/internal/controllers"
	"github.com/draugr-dev/draugr/internal/english"
	"github.com/draugr-dev/draugr/internal/sagafetch"
	"github.com/draugr-dev/draugr/pkg/engine"
	"github.com/draugr-dev/draugr/pkg/plugin"
	"github.com/draugr-dev/draugr/pkg/saga"
)

// sagaGlob is what Draugr recognizes as a Saga: the file *type*, not one filename. A repo
// commonly holds several, one per service, or per environment.
const sagaGlob = "*.saga.yaml"

func newValidateCommand() *cobra.Command {
	var resolved bool
	cmd := &cobra.Command{
		Use:   "validate [saga.yaml | glob ...]",
		Short: "Validate one or more Saga descriptors against the schema",
		Long: "Parse each Saga descriptor, resolve ${{ VAR }} references, and check it against\n" +
			"the schema. Runs no scanners and needs no tools, so it suits a pre-commit hook or a\n" +
			"CI lint step.\n\n" +
			"A descriptor is checked with its fragments merged in, and a fragment from another\n" +
			"repository is fetched with git. A fragment file (*.saga-fragment.yaml) is checked\n" +
			"on its own against the fragment schema, which does not require release:.\n\n" +
			"Accepts paths and globs, and with no arguments discovers *.saga.yaml and\n" +
			"*.saga-fragment.yaml (and their .yml forms) beneath the current directory. Reports\n" +
			"every file, then exits non-zero if any one of them is invalid.",
		Args: cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if resolved {
				return runResolved(args, cmd.OutOrStdout())
			}
			return runValidate(args, cmd.OutOrStdout())
		},
	}
	cmd.Flags().BoolVar(&resolved, "resolved", false,
		"print the descriptor with every fragment merged, instead of validating quietly")
	return cmd
}

// runResolved prints one descriptor as it stands after resolution.
//
// Deliberately one file. The output is itself a valid descriptor, and concatenating several would
// produce a stream that is not. The one property that makes this worth piping.
func runResolved(args []string, w io.Writer) error {
	paths, err := resolveSagaPaths(args)
	if err != nil {
		return err
	}
	switch {
	case len(paths) == 0:
		return fmt.Errorf("no Saga files found (looked for %s); pass a path explicitly", sagaGlob)
	case len(paths) > 1:
		return fmt.Errorf("--resolved prints one descriptor, but %d matched. Name the one you "+
			"want, since the output is itself a descriptor and several concatenated would not be",
			len(paths))
	}
	fetcher := sagafetch.New(context.Background())
	defer fetcher.Close()

	res, err := saga.ResolveFile(paths[0], fetcher)
	if err != nil {
		return err
	}
	if err := checkControlNames(builtins.Registry(), res.Model); err != nil {
		return err
	}
	return printResolved(w, res)
}

// runValidate validates every Saga the arguments resolve to. Each file is reported on its own
// line so a failure in one doesn't hide the others, and the command fails if any did.
func runValidate(args []string, w io.Writer) error {
	paths, err := resolveSagaPaths(args)
	if err != nil {
		return err
	}
	if len(paths) == 0 {
		return fmt.Errorf("no Saga files found (looked for %s); pass a path explicitly", sagaGlob)
	}

	// One file keeps the original shape: the loader's error is returned as-is, so the CLI prints
	// it as `draugr: <problem>`. Fanning out to a per-file report only helps when there are files
	// to tell apart.
	if len(paths) == 1 {
		warnings, err := loadAndWarn(paths[0])
		if err != nil {
			return err
		}
		_, _ = fmt.Fprintf(w, "✓ %s is valid\n", paths[0])
		writeWarnings(w, warnings)
		writeExplanations(w, explanationsFor(paths[0]))
		return nil
	}

	var failed int
	for _, p := range paths {
		warnings, err := loadAndWarn(p)
		if err != nil {
			failed++
			// Strip the loader's own path prefix: the file is already the line's subject.
			_, _ = fmt.Fprintf(w, "✗ %s\n    %s\n", p, strings.TrimPrefix(err.Error(), p+": "))
			continue
		}
		_, _ = fmt.Fprintf(w, "✓ %s is valid\n", p)
		writeWarnings(w, warnings)
		writeExplanations(w, explanationsFor(p))
	}

	if failed > 0 {
		return fmt.Errorf("%d of %s invalid", failed, english.Count(len(paths), "Saga file"))
	}
	if len(paths) > 1 {
		_, _ = fmt.Fprintf(w, "\n%s valid\n", english.Count(len(paths), "Saga file"))
	}
	return nil
}

// resolveSagaPaths expands arguments into a de-duplicated, ordered list of files. A literal
// path is taken as-is (so a mistyped filename reports "not found" rather than silently matching
// nothing); anything containing a glob metacharacter is expanded; no arguments means discover.
func resolveSagaPaths(args []string) ([]string, error) {
	if len(args) == 0 {
		return discoverSagas(".")
	}
	seen := map[string]bool{}
	var out []string
	for _, arg := range args {
		if !strings.ContainsAny(arg, "*?[") {
			if !seen[arg] {
				seen[arg] = true
				out = append(out, arg)
			}
			continue
		}
		matches, err := filepath.Glob(arg)
		if err != nil {
			return nil, fmt.Errorf("bad pattern %q: %w", arg, err)
		}
		if len(matches) == 0 {
			return nil, fmt.Errorf("no files match %q", arg)
		}
		sort.Strings(matches)
		for _, m := range matches {
			if !seen[m] {
				seen[m] = true
				out = append(out, m)
			}
		}
	}
	return out, nil
}

// discoverSagas walks root for *.saga.yaml / *.saga.yml, skipping directories that never hold
// hand-written config so a large repo doesn't pay for the walk.
func discoverSagas(root string) ([]string, error) {
	skip := map[string]bool{".git": true, "node_modules": true, "vendor": true, "dist": true}
	var out []string
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if skip[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if name := d.Name(); isSagaFile(name) || IsFragmentFile(name) {
			out = append(out, filepath.Clean(path))
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(out)
	return out, nil
}

// loadAndCheck is what `draugr validate` asks of a descriptor: that it parses, and that every
// control it names is one this build can run.
//
// Separate from loadSaga because validate *is* the check. LoadSaga's error tells the reader to
// run validate, which would be circular here.
func loadAndCheck(path string) error {
	_, err := loadAndWarn(path)
	return err
}

// writeWarnings prints what is legal and probably not what was meant, under the line saying the
// file is valid.
//
// Under it rather than instead of it, because the file is valid and saying otherwise would make a
// deliberate pattern into a failure. Indented to the same column as the failure detail above, so a
// run over many files reads as one list whichever kind of remark a file drew.
func writeWarnings(w io.Writer, warnings []string) {
	for _, warning := range warnings {
		_, _ = fmt.Fprintf(w, "  ! %s\n", warning)
	}
}

// loadAndWarn checks a descriptor and reports what is legal and suspicious.
//
// The warnings are taken against the directory the file sits in, which is the tree for a descriptor
// that describes its own repository and is nothing for one whose repositories are remote. A pattern
// is only a mistake against a tree, so no tree means no warning rather than a guess.
func loadAndWarn(path string) ([]string, error) {
	if err := loadAndCheckInner(path); err != nil {
		return nil, err
	}
	if IsFragmentFile(filepath.Base(path)) {
		// A fragment names no repository, so nothing says which tree its exclusion paths match. They
		// are checked for a line, as every exclusion is, when a descriptor that includes the fragment
		// is validated or scanned.
		data, err := os.ReadFile(path) // #nosec G304 -- operator-provided path, by design
		if err != nil {
			return nil, nil
		}
		frag, err := saga.LoadFragment(data, path)
		if err != nil {
			return nil, nil
		}
		return append(frag.TextWarnings(),
			(&saga.Model{Config: saga.Config{Exclude: frag.Config.Exclude}}).ExcludeWarnings(filepath.Dir(path))...), nil
	}
	fetcher := sagafetch.New(context.Background())
	defer fetcher.Close()
	res, err := saga.ResolveFile(path, fetcher)
	if err != nil {
		return nil, nil
	}
	// Against the repositories as a scan from here would read them. A descriptor whose repositories
	// are remote, or not checked out where validate runs, has no tree to check, and passes as before.
	if err := checkExclusionLines(context.Background(), res.Model); err != nil {
		return nil, err
	}
	warnings := append(res.Model.ExcludeWarnings(filepath.Dir(path)), res.Model.ClusterWarnings()...)
	warnings = append(warnings, res.Model.AccountWarnings()...)
	warnings = append(warnings, descriptorWarnings(builtins.Registry(), res.Model)...)
	return append(warnings, scannersOffWarnings(builtins.Registry(), res.Model)...), nil
}

// descriptorWarnings collects what a valid descriptor should write differently: a value YAML reads
// as a number or a boolean in a field that takes text, and what each control says about a
// deprecated setting and the key that replaces it, and options for a scanner nothing enables.
func descriptorWarnings(reg *engine.Registry, model *saga.Model) []string {
	if model == nil {
		return nil
	}
	out := append([]string{}, model.TextWarnings()...)
	infos := make([]plugin.ControllerInfo, 0, len(reg.Controllers()))
	for _, c := range reg.Controllers() {
		infos = append(infos, c.Info())
		if w, ok := c.(plugin.Warner); ok {
			out = append(out, w.Warnings(*model)...)
		}
	}
	return append(out, controllers.UnenabledScannerWarnings(*model, infos, func(name string) bool {
		_, ok := reg.Scanner(name)
		return ok
	})...)
}

// scannersOffWarnings names each control that is on for a component while the scanner that would check
// something it declares is off. For `validate` alone: a scan reports the same as a caveat, beside the
// verdict it qualifies.
//
// Nothing under config.detect, where the repositories' files turn scanners on and the descriptor does
// not say which.
func scannersOffWarnings(reg *engine.Registry, model *saga.Model) []string {
	if model == nil || model.Config.Detect {
		return nil
	}
	var out []string
	for _, u := range engine.New(reg).Unserved(*model) {
		var what []string
		if !u.Whole || u.Required != "" {
			what = u.Names()
		}
		out = append(out, controllers.ScannersOffWarning(u.Control, u.Component, u.Scanners, what, u.Required))
	}
	return out
}

// writeDescriptorWarnings writes them to w a line each, before a scan, where w is stderr so a
// machine format on stdout stays one document.
func writeDescriptorWarnings(w io.Writer, reg *engine.Registry, model *saga.Model) {
	for _, warning := range descriptorWarnings(reg, model) {
		_, _ = fmt.Fprintln(w, warning)
	}
}

// explanations collects what each control has to say about a descriptor that has already
// validated: what a shorthand in it expanded to, and nothing else.
func explanationsFor(path string) []string {
	fetcher := sagafetch.New(context.Background())
	defer fetcher.Close()
	res, err := saga.ResolveFile(path, fetcher)
	if err != nil || res.Model == nil {
		return nil
	}
	return explanations(builtins.Registry(), res.Model)
}

func explanations(reg *engine.Registry, model *saga.Model) []string {
	if model == nil {
		return nil
	}
	var out []string
	for _, c := range reg.Controllers() {
		if e, ok := c.(plugin.Explainer); ok {
			out = append(out, e.Explain(*model)...)
		}
	}
	return out
}

// writeExplanations prints them under the line saying the file is valid, marked apart from the
// warnings beside them: one says something may be wrong, the other says what a value became.
func writeExplanations(w io.Writer, notes []string) {
	for _, note := range notes {
		// One mark per note, whatever it spans. A continuation wearing its own mark reads as a
		// second remark about something else, and an identity is too long for one line.
		for i, line := range strings.Split(note, "\n") {
			mark := "  · "
			if i > 0 {
				mark = "    "
			}
			_, _ = fmt.Fprintf(w, "%s%s\n", mark, line)
		}
	}
}

func loadAndCheckInner(path string) error {
	// A fragment is checked as a fragment. Held to the Saga's rules it would fail on a missing
	// release, which every valid fragment lacks, and a fragment that only validates once merged is
	// one nobody can check before merging it.
	if IsFragmentFile(filepath.Base(path)) {
		data, err := os.ReadFile(path) // #nosec G304 -- operator-provided path, by design
		if err != nil {
			return fmt.Errorf("read fragment %q: %w", path, err)
		}
		_, err = saga.LoadFragment(data, path)
		return err
	}
	fetcher := sagafetch.New(context.Background())
	defer fetcher.Close()

	res, err := saga.ResolveFile(path, fetcher)
	if err != nil {
		return err
	}
	if err := checkControlNames(builtins.Registry(), res.Model); err != nil {
		return err
	}
	return checkReportNames(res.Model)
}

// isSagaFile reports whether a filename is a Saga descriptor.
func isSagaFile(name string) bool {
	return strings.HasSuffix(name, ".saga.yaml") || strings.HasSuffix(name, ".saga.yml")
}

// IsFragmentFile reports whether a filename is a Saga fragment.
//
// A distinct file type rather than a convention, because editors decide which schema to apply
// from the name: the Saga schema requires a release, so a fragment named `*.saga.yaml` would be
// flagged as invalid in every editor that reads the published catalog.
func IsFragmentFile(name string) bool {
	return strings.HasSuffix(name, ".saga-fragment.yaml") || strings.HasSuffix(name, ".saga-fragment.yml")
}
