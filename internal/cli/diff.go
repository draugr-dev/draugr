package cli

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/draugr-dev/draugr/internal/changegate"
	"github.com/draugr-dev/draugr/internal/git"
	"github.com/draugr-dev/draugr/pkg/config"
	"github.com/draugr-dev/draugr/pkg/diff"
	"github.com/draugr-dev/draugr/pkg/publish"
	"github.com/draugr-dev/draugr/pkg/report"
	"github.com/draugr-dev/draugr/pkg/saga"
	"github.com/draugr-dev/draugr/pkg/sarif"
)

type diffOptions struct {
	format            string
	view              string
	top               int
	failOnNew         string
	failOnNewPriority string
	minPriority       string
	repository        string
	publish           bool
	// allowScanErrors accepts a head scan that could not run a control, where `draugr scan
	// --allow-scan-errors` would accept it.
	allowScanErrors bool
	// saga is --saga as typed: the descriptor, or a directory holding one, whose
	// config.gate.failOnNew applies where neither --fail-on-new spelling is passed.
	saga string
	// gate is that descriptor's gate block, read by the command before runDiff, and nil where no
	// descriptor was read or it sets none.
	gate *saga.GateConfig
	// descriptorRead is whether a descriptor was read for the head, which tells a descriptor that
	// sets no gate from one nobody read.
	descriptorRead bool
	// declared is where that descriptor declares each image in this repository, read for the sarif
	// format, and nil where no descriptor was read.
	declared sarif.Declarations
	// trustDescriptorChange is --trust-descriptor-change: the digest of the descriptor that decides
	// the comparison instead of the base's, where the head's is that one.
	trustDescriptorChange string
}

func newDiffCommand() *cobra.Command {
	opts := &diffOptions{}
	cmd := &cobra.Command{
		Use:   "diff [base.sarif] <head.sarif>",
		Short: "Compare two scans and classify findings as new, unaccepted, accepted, fixed, moved, reranked or unchanged",
		Long: "Compare two Draugr SARIF results (the results.sarif that `draugr scan -o` writes)\n" +
			"and classify every finding as new / unaccepted / accepted / fixed / moved / reranked /\n" +
			"unchanged, the security delta of a change, typically a PR's head vs its base branch.\n\n" +
			"Accepted is a finding somebody excused rather than fixed. Unaccepted is one whose\n" +
			"exclusion was removed or reached its expiry date, so it counts again; nobody\n" +
			"introduced it and nothing about it was ever fixed.\n\n" +
			"Moved is a finding now reported under another component. Reranked is one counting\n" +
			"in both scans whose priority band changed, as declaring a component's exposure or\n" +
			"criticality changes it; it is listed with both bands and not counted as unchanged.\n\n" +
			"With the head report alone every finding is new, because there is no base to compare\n" +
			"against. It is the form for the pull request that adds a repository's first descriptor.\n\n" +
			"--fail-on-new gates on findings the change introduces, not on the existing backlog,\n" +
			"and takes a priority band or a severity. Exits non-zero when that gate trips. Without\n" +
			"it, config.gate.failOnNew in the descriptor applies: the one --saga names, or the one\n" +
			"in the working directory.\n\n" +
			"output.view and output.top in draugr.config.yaml set the --view and --top defaults,\n" +
			"as they do for `draugr scan`. A diff has no evidence section, so output.evidence\n" +
			"sets nothing here.",
		// One report is a head with no base to compare against: the pull request that adds the
		// descriptor has nothing at its base to scan.
		Args: cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			wd, err := os.Getwd()
			if err != nil {
				return err
			}
			res, err := loadConfig(wd)
			if err != nil {
				return err
			}
			diffOutputFrom(opts, res.File.Output, changedFlags(cmd))
			// The descriptor is read only where it can decide something: a named one always, so a
			// path that names nothing is an error, and the working directory's only where no
			// threshold was typed.
			var model *saga.Model
			readGate := opts.saga != "" || (opts.failOnNew == "" && opts.failOnNewPriority == "")
			if readGate {
				if model, err = diffDescriptor(opts.saga, cmd.ErrOrStderr()); err != nil {
					return err
				}
				if model != nil {
					opts.gate, opts.descriptorRead = model.Config.Gate, true
				}
			}
			// The sarif report goes to code scanning, which can show a new finding on an image on
			// the line of the head's descriptor that declares the image. Read for that alone where
			// the gate did not need it, and then a descriptor that cannot be read is said rather
			// than failing a diff that asked for none.
			if opts.format == "sarif" {
				if !readGate {
					model = placingDescriptor(cmd.ErrOrStderr())
				}
				opts.declared = report.ImageDeclarations(model, git.RepositoryPaths(cmd.Context(), "."))
			}
			if len(args) == 1 {
				return runDiff(cmd.Context(), "", args[0], *opts, cmd.OutOrStdout())
			}
			return runDiff(cmd.Context(), args[0], args[1], *opts, cmd.OutOrStdout())
		},
	}
	cmd.Flags().StringVar(&opts.format, "format", "console", "output format: "+strings.Join(diff.Formats(), ", "))
	cmd.Flags().StringVar(&opts.view, "view", string(diff.ViewFindings),
		"what the listing shows: `findings` (a row each, with the finding's own sentence under it), "+
			"actions (a row per thing to do), compact (one line each) or verdict (the gate and the "+
			"count of new and fixed findings in each band, no finding listed; console and markdown only)")
	// Zero, where `scan` defaults to ten. A diff is already narrowed to what one change did, so
	// truncating it silently removes the thing the command exists to show; the flag is for the
	// dependency bump that introduces forty, and the gate counts every one either way.
	cmd.Flags().IntVar(&opts.top, "top", 0,
		"console: max findings to list (0 = all; output.top sets the default)")
	cmd.Flags().StringVar(&opts.failOnNew, "fail-on-new", "",
		"fail if the change introduces a finding at or above this: a priority band (P1-P4) or a "+
			"severity (critical, high, medium, low); overrides config.gate.failOnNew")
	cmd.Flags().StringVar(&opts.trustDescriptorChange, "trust-descriptor-change", "",
		"`digest` of the descriptor that decides the comparison in place of the base's; a comparison "+
			"held to its base prints it")
	cmd.Flags().StringVar(&opts.saga, "saga", "",
		"descriptor, or directory holding one, whose config.gate.failOnNew applies when "+
			"--fail-on-new is not passed, and on whose image: lines --format sarif places new "+
			"findings on an image (default: the one in the working directory)")
	cmd.Flags().StringVar(&opts.failOnNewPriority, "fail-on-new-priority", "",
		"deprecated: write the band in --fail-on-new, which takes either vocabulary")
	_ = cmd.Flags().MarkDeprecated("fail-on-new-priority",
		"use --fail-on-new, which takes a band or a severity")
	cmd.Flags().StringVar(&opts.minPriority, "min-priority", "", "report only new findings at or above this priority band (P1-P4); fixed, moved, reranked and unchanged are unaffected")
	cmd.Flags().StringVar(&opts.repository, "repository", "",
		"keep only new findings from this repository, plus those belonging to none (an image, a "+
			"host). For a code-scanning upload, whose paths anchor to one checkout, a finding "+
			"from elsewhere would annotate a same-named file here")
	cmd.Flags().BoolVar(&opts.allowScanErrors, "allow-scan-errors", false,
		"pass a diff whose head scan could not run a control, as scan --allow-scan-errors passes "+
			"the scan; without it such a diff fails whatever gate was asked for")
	cmd.Flags().BoolVar(&opts.publish, "publish", false, "post the diff as a sticky pull-request comment (GitHub, GitLab or Azure DevOps, detected from the CI environment)")
	return cmd
}

// diffOutputFrom folds output.view and output.top under --view and --top, by the rule `scan`
// applies, so a flag typed on the command line wins and `top: 0` in the file keeps the built-in
// default. output.evidence has no flag here to default: a diff renders no evidence section.
func diffOutputFrom(opts *diffOptions, cfg config.OutputSettings, typed map[string]bool) {
	d := untypedOutput(cfg, typed)
	if d.view != "" {
		opts.view = d.view
	}
	if d.top != 0 {
		opts.top = d.top
	}
}

// runDiff loads both SARIF reports, compares them, renders the delta, optionally posts it as a
// PR comment, and applies the differential gate.
func runDiff(ctx context.Context, basePath, headPath string, opts diffOptions, w io.Writer) error {
	// The cheap check first. A mistyped gate level should not need two readable SARIF files
	// before it will admit to being mistyped, and it should certainly not be discovered after
	// the comment has already been posted.
	// One threshold in either vocabulary, the same as the gate `scan` applies. The older
	// --fail-on-new-priority still resolves, and the two together are refused for the reason the
	// pair on `scan` is: one of them would be doing nothing.
	failOn, failOnNewPriority, err := resolveDiffGate(opts.failOnNew, opts.failOnNewPriority, opts.gate)
	if err != nil {
		return err
	}
	// The same check `scan --min-priority` makes. A band outside P1-P4 would otherwise narrow
	// nothing, and the full list would read as the narrowed one.
	minPriority, err := validatePriority("--min-priority", opts.minPriority)
	if err != nil {
		return err
	}

	// No base path is a head with nothing to compare against. A base path that names nothing is
	// still an error: leaving the base out is a choice, and a missing file is a mistake.
	noBase := basePath == ""
	if err := checkTrust(opts.trustDescriptorChange, !noBase); err != nil {
		return err
	}
	var base sarif.Report
	if !noBase {
		if base, err = loadSARIF(basePath); err != nil {
			return fmt.Errorf("base report: %w", err)
		}
	}
	head, err := loadSARIF(headPath)
	if err != nil {
		return fmt.Errorf("head report: %w", err)
	}
	judged := changegate.Options{
		FailOn: failOn, FailOnPriority: failOnNewPriority,
		Typed: opts.failOnNew != "" || opts.failOnNewPriority != "",
		Gate:  opts.gate, DescriptorRead: opts.descriptorRead,
		MinPriority: minPriority, Repository: opts.repository,
		Trust: opts.trustDescriptorChange, AllowScanErrors: opts.allowScanErrors,
	}
	// With no base there is no scope to compare and nothing for a head finding to match.
	var result diff.Result
	if noBase {
		result = changegate.JudgeWithoutBase(head, judged)
	} else if result, err = changegate.Judge(ctx, basePath, base, headPath, head, judged); err != nil {
		return err
	}

	view, err := resolveDiffView(opts.view)
	if err != nil {
		return err
	}
	render := diff.Options{View: view, Top: opts.top, Declared: opts.declared}
	if err := diff.Render(w, opts.format, result, render); err != nil {
		return err
	}

	// The gate is the outcome; publishing is delivery. Returning a publish failure here would
	// replace the verdict rather than accompany it. The run reports a missing token, and the P1
	// this change introduced is never mentioned. That sends a reader to fix a credential when what
	// actually happened is that the change should not merge. `scan` reconciles the two the same
	// way, and a delivery problem still exits non-zero: a flag either does something or says why
	// it did not.
	var publishErr error
	if opts.publish {
		// The same view the run was asked for. Which of the two shapes a team wants is a property
		// of how they review rather than of the change, so it is set once in the pipeline template
		// and the comment follows it.
		publishErr = publishDiff(ctx, result, render)
	}

	if err := changegate.Failure(result); err != nil {
		return alsoPublish(err, publishErr)
	}
	// The gate passed and only delivery failed, which is still non-zero. But the message has to
	// say which, because the two are the same color in a checks list and only one of them is about
	// the code under review. Without the first clause a reader sees a red tick and a forge error
	// and has no way to tell it from a change that introduced a finding.
	if publishErr != nil {
		return fmt.Errorf("the gate passed, but publishing failed: %w", publishErr)
	}
	return nil
}

// diffPublisherKind picks the sticky-comment publisher for the CI system this is running on.
//
// Hardcoding GitHub would make --publish a flag that silently does nothing on an Azure agent:
// the GitHub publisher no-ops when it cannot see GITHUB_ACTIONS, so the run stays green and the
// comment never appears. A flag either does something or says why it did not.
func diffPublisherKind() string {
	switch {
	case os.Getenv("TF_BUILD") == "True":
		return "azure-pr-comment"
	case os.Getenv("GITLAB_CI") == "true":
		return "gitlab-mr-comment"
	}
	return "github-pr-comment"
}

// publishDiff renders the diff as markdown and delivers it as a sticky pull-request comment on
// whichever CI system is running it. Outside a pull request the publisher no-ops.
func publishDiff(ctx context.Context, result diff.Result, opts diff.Options) error {
	var md bytes.Buffer
	if err := diff.Render(&md, "markdown", result, opts); err != nil {
		return err
	}
	// A distinct marker from the Saga's own PR-comment publisher. A pipeline running both, a full
	// report and the delta this pull request introduced. Wants two comments, and sharing the
	// default meant the second silently replaced the first.
	pub, err := publish.For(saga.PublisherConfig{
		Kind: diffPublisherKind(), Marker: publish.DiffMarker,
	})
	if err != nil {
		return err
	}
	return pub.Publish(ctx, []report.Artifact{{
		Format:      "markdown",
		Filename:    "draugr-diff.md",
		ContentType: "text/markdown",
		Bytes:       md.Bytes(),
	}})
}

// loadSARIF reads and parses a SARIF report file.
func loadSARIF(path string) (sarif.Report, error) {
	data, err := os.ReadFile(path) // #nosec G304 -- operator-provided report path
	if err != nil {
		return sarif.Report{}, err
	}
	rep, err := sarif.FromSARIF(data)
	if err != nil {
		return sarif.Report{}, fmt.Errorf("%s: %w", path, err)
	}
	return rep, nil
}

// checkTrust refuses a --trust-descriptor-change value that cannot apply: one typed with no base
// report to compare against, which would set aside nothing and say nothing, and one that is not a
// digest a comparison prints.
func checkTrust(trust string, haveBase bool) error {
	if trust == "" {
		return nil
	}
	if !haveBase {
		return errors.New("--trust-descriptor-change needs a base to compare against: pass the base " +
			"report to draugr diff, or --base to draugr scan, or remove the flag")
	}
	if _, err := hex.DecodeString(trust); err != nil || len(trust) != 16 || strings.ToLower(trust) != trust {
		return fmt.Errorf("--trust-descriptor-change %q is not a digest: copy the 16 lowercase hexadecimal "+
			"characters the failing run printed", trust)
	}
	return nil
}

// diffDescriptor is the descriptor whose config.gate.failOnNew a diff applies: the one --saga
// names, or else the one in the working directory. Nil where there is none to read.
//
// A named descriptor that cannot be found or read is an error, because somebody asked for it. In
// the working directory, none is the diff of two reports with no descriptor beside them, which
// gates nothing as it always has. Several is said on w and read as none: picking one by name
// would apply a gate nobody chose, and refusing would stop a diff that asked for no gate at all.
func diffDescriptor(sagaPath string, w io.Writer) (*saga.Model, error) {
	path := ""
	if sagaPath != "" {
		found := false
		var err error
		if path, found, err = resolveDescriptor(sagaPath, "diff --saga"); err != nil {
			return nil, err
		}
		if !found {
			return nil, fmt.Errorf("--saga: no *.saga.yaml in %s. Name a descriptor file, or a directory that holds one", sagaPath)
		}
	} else {
		here, err := descriptorsIn(".")
		if err != nil {
			return nil, err
		}
		switch len(here) {
		case 0:
			return nil, nil
		case 1:
			path = here[0]
		default:
			names := make([]string, len(here))
			for i, p := range here {
				names[i] = filepath.Base(p)
			}
			_, _ = fmt.Fprintf(w, "config.gate.failOnNew not read: the working directory holds %d descriptors (%s). "+
				"Name one with --saga.\n", len(here), strings.Join(names, ", "))
			return nil, nil
		}
	}
	return loadSaga(path)
}

// placingDescriptor is the descriptor alone in the working directory, read only to say where it
// declares each image, for a diff that typed its threshold and so read no descriptor for the gate.
// Nil where there is none, several, or one that cannot be read, each but the first said on w: the
// diff's new findings on an image then go to code scanning with no location.
func placingDescriptor(w io.Writer) *saga.Model {
	const unplaced = "draugr diff: a new finding on an image goes to code scanning with no location: "
	here, err := descriptorsIn(".")
	switch {
	case err != nil:
		_, _ = fmt.Fprintf(w, "%s%v\n", unplaced, err)
		return nil
	case len(here) == 0:
		return nil
	case len(here) > 1:
		_, _ = fmt.Fprintf(w, "%sthe working directory holds %d descriptors. Name one with --saga.\n", unplaced, len(here))
		return nil
	}
	model, err := loadSaga(here[0])
	if err != nil {
		_, _ = fmt.Fprintf(w, "%s%v\n", unplaced, err)
		return nil
	}
	return model
}

// resolveDiffView turns the flag into a view, refusing a name that is not one.
//
// The same three names `scan` takes, so a reader who has learned one has learned the other, and a
// typo says which names exist rather than quietly falling back to the default.
func resolveDiffView(name string) (diff.View, error) {
	switch diff.View(name) {
	case "", diff.ViewFindings:
		return diff.ViewFindings, nil
	case diff.ViewActions:
		return diff.ViewActions, nil
	case diff.ViewCompact:
		return diff.ViewCompact, nil
	case diff.ViewVerdict:
		return diff.ViewVerdict, nil
	}
	return "", fmt.Errorf("unknown view %q (available: %s)", name, strings.Join(diff.Views(), ", "))
}
